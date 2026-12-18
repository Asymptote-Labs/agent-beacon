package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/accounthome"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/memoryinject"
)

type memoryInjectEnv struct {
	home, logPath string
	// remembers has one approved memory; plain has none.
	remembers, plain string
}

func newMemoryInjectEnv(t *testing.T) memoryInjectEnv {
	t.Helper()
	resetMemoryOpts(t)
	env := memoryInjectEnv{home: t.TempDir(), remembers: t.TempDir(), plain: t.TempDir()}
	testenv.SetHome(t, env.home)
	previousHome, previousHooked := accounthome.Dir, memoryInjectHookedInto
	accounthome.Dir = func() (string, error) { return env.home, nil }
	memoryInjectHookedInto = func() []string { return []string{"Claude Code"} }
	t.Cleanup(func() { accounthome.Dir, memoryInjectHookedInto = previousHome, previousHooked })

	env.logPath = filepath.Join(env.home, "store", "runtime.jsonl")
	project, err := learning.ResolveProject(env.remembers)
	if err != nil {
		t.Fatal(err)
	}
	if err := learning.Open(learning.PathForRuntimeLog(env.logPath)).PutMemory(asymptoteobserve.LearningMemoryV1{
		ID: "memory-1", CandidateID: "c1", Kind: "gotcha", Title: "Build hooks first", Project: project,
	}); err != nil {
		t.Fatal(err)
	}
	return env
}

func (e memoryInjectEnv) run(t *testing.T, c *cobra.Command, project string, jsonOutput bool, args ...string) string {
	t.Helper()
	memoryOpts.projectPath, memoryOpts.logPath, memoryOpts.jsonOutput = project, e.logPath, jsonOutput
	var out bytes.Buffer
	c.SetOut(&out)
	t.Cleanup(func() { c.SetOut(nil) })
	if err := c.RunE(c, args); err != nil {
		t.Fatalf("%s: %v", c.Name(), err)
	}
	return out.String()
}

func (e memoryInjectEnv) render(t *testing.T, dir string) string {
	t.Helper()
	return e.run(t, memoryInjectRenderCmd, "", false, dir)
}

func TestMemoryInjectIsOffUntilEnabled(t *testing.T) {
	env := newMemoryInjectEnv(t)
	if got := env.render(t, env.remembers); got != "" {
		t.Fatalf("rendered %q before anyone opted in", got)
	}
	if got := env.run(t, memoryInjectStatusCmd, env.remembers, false); !strings.Contains(got, "Memory injection: off") {
		t.Fatalf("status = %q", got)
	}
	if _, err := os.Stat(memoryinject.Path()); !os.IsNotExist(err) {
		t.Fatalf("reading the setting created it: %v", err)
	}

	env.run(t, memoryInjectEnableCmd, "", false)
	block := env.render(t, env.remembers)
	if !strings.Contains(block, "Build hooks first (memory-1)") {
		t.Fatalf("block = %q", block)
	}
	if got := env.render(t, env.plain); got != "" {
		t.Fatalf("a project without memory rendered %q", got)
	}
	var status memoryInjectStatus
	if err := json.Unmarshal([]byte(env.run(t, memoryInjectStatusCmd, env.remembers, true)), &status); err != nil {
		t.Fatal(err)
	}
	if !status.Enabled || !status.AllProjects || status.Listed != 1 || status.Block != block {
		t.Fatalf("status = %+v", status)
	}

	env.run(t, memoryInjectDisableCmd, "", false)
	if got := env.render(t, env.remembers); got != "" {
		t.Fatalf("rendered %q after disable", got)
	}
}

func TestMemoryInjectPerProject(t *testing.T) {
	env := newMemoryInjectEnv(t)
	env.run(t, memoryInjectEnableCmd, env.plain, false)
	if got := env.render(t, env.remembers); got != "" {
		t.Fatalf("enabling one project rendered %q in another", got)
	}
	env.run(t, memoryInjectEnableCmd, env.remembers, false)
	subdir := filepath.Join(env.remembers, "sub")
	if err := os.Mkdir(filepath.Join(env.remembers, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(subdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if env.render(t, subdir) == "" {
		t.Fatal("a session in a subdirectory of an enabled project got nothing")
	}
	// A project turned off stays off when injection is on for every project.
	env.run(t, memoryInjectEnableCmd, "", false)
	env.run(t, memoryInjectDisableCmd, env.remembers, false)
	if got := env.render(t, env.remembers); got != "" {
		t.Fatalf("a project turned off rendered %q", got)
	}
}

// Disable is the way out of a settings file that does not parse; nothing else overwrites one.
func TestMemoryInjectDisableRecoversABrokenSetting(t *testing.T) {
	env := newMemoryInjectEnv(t)
	env.run(t, memoryInjectEnableCmd, "", false)
	if err := os.WriteFile(memoryinject.Path(), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := memoryInjectEnableCmd.RunE(memoryInjectEnableCmd, nil); err == nil || !strings.Contains(err.Error(), "memory inject disable") {
		t.Fatalf("enable over a broken setting: %v", err)
	}
	env.run(t, memoryInjectDisableCmd, "", false)
	env.run(t, memoryInjectEnableCmd, "", false)
	if env.render(t, env.remembers) == "" {
		t.Fatal("nothing rendered after starting over")
	}
}

// The store is one setting for every project: a later enable keeps it unless a flag names a store,
// so turning one project on never repoints the others at a store they were not reading.
func TestMemoryInjectEnableKeepsTheStoreUnlessOneIsNamed(t *testing.T) {
	env := newMemoryInjectEnv(t)
	env.run(t, memoryInjectEnableCmd, "", false)
	original := learning.PathForRuntimeLog(env.logPath)

	other := filepath.Join(t.TempDir(), "runtime.jsonl")
	memoryOpts.projectPath, memoryOpts.logPath = env.plain, other
	if err := memoryInjectEnableCmd.RunE(memoryInjectEnableCmd, nil); err != nil {
		t.Fatal(err)
	}
	settings, err := memoryinject.Load(memoryinject.Path())
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := filepath.Abs(original); settings.Store != want {
		t.Fatalf("store = %q after enable --project with no store flag, want the first enable's %q", settings.Store, want)
	}
	if env.render(t, env.remembers) == "" {
		t.Fatal("the project with memory lost it when another project was turned on")
	}

	flag := memoryInjectEnableCmd.Flags().Lookup("log-path")
	t.Cleanup(func() { flag.Changed = false })
	if err := memoryInjectEnableCmd.Flags().Set("log-path", other); err != nil {
		t.Fatal(err)
	}
	memoryOpts.projectPath = env.plain
	if err := memoryInjectEnableCmd.RunE(memoryInjectEnableCmd, nil); err != nil {
		t.Fatal(err)
	}
	if settings, _ = memoryinject.Load(memoryinject.Path()); settings.Store != learning.PathForRuntimeLog(other) {
		t.Fatalf("store = %q, want the one --log-path names", settings.Store)
	}
}
