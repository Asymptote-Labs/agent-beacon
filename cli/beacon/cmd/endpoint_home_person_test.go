package cmd

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// stubHomePerson makes this run one in person's home (#1873), or one whose home's owner cannot be
// settled when err is set.
func stubHomePerson(t *testing.T, person consoleUserInfo, ok bool, err error) {
	t.Helper()
	prev, prevNoted := homePerson, homePersonSkipNoted
	homePerson = func() (consoleUserInfo, bool, error) { return person, ok, err }
	homePersonSkipNoted = new(sync.Once)
	t.Cleanup(func() { homePerson, homePersonSkipNoted = prev, prevNoted })
}

// A root run in a person's home has the apply-native child, as that person, write the runtime
// configs: lifecycle writes none, and the Copilot profiles are recorded apart from the files.
func TestRootInAPersonsHomeWritesTheirConfigsAsThem(t *testing.T) {
	alice := consoleUserInfo{Username: "alice", HomeDir: "/home/alice"}
	stubHomePerson(t, alice, true, nil)
	prev := runNativeConfigAsUser
	t.Cleanup(func() { runNativeConfigAsUser = prev })
	var gotUser consoleUserInfo
	var gotTargets []string
	var gotOpts nativeConfigOptions
	runNativeConfigAsUser = func(info consoleUserInfo, targets []string, opts nativeConfigOptions) (nativeConfigResult, error) {
		gotUser, gotTargets, gotOpts = info, targets, opts
		return nativeConfigResult{
			Targets:         targets,
			Paths:           []string{"/home/alice/.codex/config.toml", "/home/alice/.copilot/settings.json", "/home/alice/.profile"},
			CopilotProfiles: []string{"/home/alice/.profile"},
		}, nil
	}
	var warn bytes.Buffer
	write := harnessConfigWriterForHome(&warn)
	if write == nil {
		t.Fatal("no writer for a root run in a person's home")
	}
	cfg := endpointconfig.Config{Collector: endpointconfig.Collector{GRPCPort: 54317, HTTPPort: 54318}, ClaudeCaptureModelContext: true}
	paths, profiles, err := write(cfg, []string{"codex", "copilot"})
	if err != nil {
		t.Fatal(err)
	}
	if gotUser != alice || !reflect.DeepEqual(gotTargets, []string{"codex", "copilot"}) {
		t.Fatalf("child ran as %+v for %v", gotUser, gotTargets)
	}
	if gotOpts.GRPCPort != 54317 || gotOpts.HTTPPort != 54318 || !gotOpts.CaptureModelContext {
		t.Fatalf("child options = %+v", gotOpts)
	}
	if !reflect.DeepEqual(paths, []string{"/home/alice/.codex/config.toml", "/home/alice/.copilot/settings.json"}) || !reflect.DeepEqual(profiles, []string{"/home/alice/.profile"}) {
		t.Fatalf("writer reported %v and %v", paths, profiles)
	}
	if warn.Len() != 0 {
		t.Fatalf("unexpected warning: %s", warn.String())
	}
}

// When the child cannot set the person up, the install goes on with a warning naming the retry:
// the endpoint works, and only that person's runtimes are not pointed at it yet.
func TestRootInAPersonsHomeWarnsWhenTheirConfigsCannotBeWritten(t *testing.T) {
	stubHomePerson(t, consoleUserInfo{Username: "alice", HomeDir: "/home/alice"}, true, nil)
	prev := runNativeConfigAsUser
	t.Cleanup(func() { runNativeConfigAsUser = prev })
	runNativeConfigAsUser = func(consoleUserInfo, []string, nativeConfigOptions) (nativeConfigResult, error) {
		return nativeConfigResult{}, errors.New("sudo: unable to execute beacon: Permission denied")
	}
	var warn bytes.Buffer
	paths, profiles, err := harnessConfigWriterForHome(&warn)(endpointconfig.Config{}, []string{"claude", "codex"})
	if err != nil || len(paths) != 0 || len(profiles) != 0 {
		t.Fatalf("writer = %v, %v, %v; want nothing and no error", paths, profiles, err)
	}
	for _, want := range []string{"could not point alice's runtimes (claude, codex)", "Permission denied", "user-config repair-installed --system --harness claude,codex"} {
		if !strings.Contains(warn.String(), want) {
			t.Fatalf("warning %q does not say %q", warn.String(), want)
		}
	}
}

// Not root in someone else's home: lifecycle writes the configs itself, as before.
func TestOwnHomeKeepsWritingConfigsInProcess(t *testing.T) {
	stubHomePerson(t, consoleUserInfo{}, false, nil)
	if harnessConfigWriterForHome(&bytes.Buffer{}) != nil {
		t.Fatal("a writer was set for a run in its own home")
	}
}

// A home whose owner cannot be settled gets nothing written into it, configs or hooks, and one
// note saying so.
func TestUnsettledHomeGetsNothingWritten(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	stubHomePerson(t, consoleUserInfo{}, false, errors.New("HOME (/home/alice) belongs to alice, but sudo was run by bob"))
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })
	endpointOpts.userMode = true
	endpointOpts.logPath = filepath.Join(home, "runtime.jsonl")
	var warn bytes.Buffer
	paths, _, err := harnessConfigWriterForHome(&warn)(endpointconfig.Config{}, []string{"codex"})
	if err != nil || len(paths) != 0 {
		t.Fatalf("writer = %v, %v", paths, err)
	}
	var report bytes.Buffer
	installHookTargetsFromEndpointInstall(&report, &warn, []string{"codex", "claude"})
	if n := strings.Count(warn.String(), "not writing runtime configs or hooks into this home as root"); n != 1 {
		t.Fatalf("note given %d times:\n%s", n, warn.String())
	}
	if !strings.Contains(warn.String(), "sudo was run by bob") {
		t.Fatalf("note does not give the reason:\n%s", warn.String())
	}
	if entries, _ := os.ReadDir(home); len(entries) != 0 {
		t.Fatalf("files were written into the home: %v", entries)
	}
}

// Hooks for a root run in a person's home are installed by `endpoint hooks install` run as them,
// in one call, at the level asked for (user when unset), writing to the endpoint's log.
func TestRootInAPersonsHomeInstallsTheirHooksAsThem(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	alice := consoleUserInfo{Username: "alice", HomeDir: "/home/alice"}
	stubHomePerson(t, alice, true, nil)
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })
	endpointOpts.userMode = true
	endpointOpts.logPath = filepath.Join(home, "runtime.jsonl")
	endpointOpts.hookLevel = ""
	prev := runHookRepairAsUser
	t.Cleanup(func() { runHookRepairAsUser = prev })
	var calls [][]string
	var as []consoleUserInfo
	runHookRepairAsUser = func(info consoleUserInfo, args ...string) error {
		as = append(as, info)
		calls = append(calls, args)
		return nil
	}
	var report, out bytes.Buffer
	installHookTargetsFromEndpointInstall(&report, &out, []string{"cursor", "codex"})
	want := []string{"endpoint", "hooks", "install", "--harness", "cursor,codex", "--level", "user", "--log-path", endpointOpts.logPath}
	if len(calls) != 1 || !reflect.DeepEqual(calls[0], want) || as[0] != alice {
		t.Fatalf("hooks installed by %v as %v; want one call %v as alice", calls, as, want)
	}
	if !strings.Contains(report.String(), "Hooks installed for alice: cursor, codex") {
		t.Fatalf("report = %q", report.String())
	}
	if entries, _ := os.ReadDir(home); len(entries) != 0 {
		t.Fatalf("this process wrote hooks itself: %v", entries)
	}

	// A failure is a warning naming the retry, as a hook that could not be written always was.
	runHookRepairAsUser = func(consoleUserInfo, ...string) error { return errors.New("exit status 1") }
	out.Reset()
	installHookTargetsFromEndpointInstall(&report, &out, []string{"cursor"})
	if !strings.Contains(out.String(), "Warning: cursor hooks were not installed for alice") || !strings.Contains(out.String(), "repair-installed --system --harness cursor") {
		t.Fatalf("out = %q", out.String())
	}
}

// stubManagedHooks makes the targets in managed the ones whose hooks go into a runtime's
// administrator layer, recording each target it is asked about.
func stubManagedHooks(t *testing.T, managed ...string) *[]string {
	t.Helper()
	prev := installManagedHookTarget
	t.Cleanup(func() { installManagedHookTarget = prev })
	var asked []string
	installManagedHookTarget = func(_ io.Writer, target string, _ endpointconfig.Config) (bool, error) {
		asked = append(asked, target)
		return slices.Contains(managed, target), nil
	}
	return &asked
}

// A home whose owner cannot be settled still gets the managed hooks, which sit outside every home
// and serve every account: only what goes into the home is skipped.
func TestUnsettledHomeStillGetsManagedHooks(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	stubHomePerson(t, consoleUserInfo{}, false, errors.New("HOME (/home/alice) belongs to alice, but sudo was run by bob"))
	asked := stubManagedHooks(t, "codex")
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })
	endpointOpts.userMode = true
	endpointOpts.logPath = filepath.Join(home, "runtime.jsonl")
	var report, out bytes.Buffer
	installHookTargetsFromEndpointInstall(&report, &out, []string{"codex", "claude"})
	if !reflect.DeepEqual(*asked, []string{"codex", "claude"}) {
		t.Fatalf("managed hooks asked for %v", *asked)
	}
	if !strings.Contains(out.String(), "not writing runtime configs or hooks into this home as root") {
		t.Fatalf("no skip note:\n%s", out.String())
	}
	if entries, _ := os.ReadDir(home); len(entries) != 0 {
		t.Fatalf("files were written into the home: %v", entries)
	}
}

// In a person's home, every runtime with an administrator layer gets its hooks there from root, and
// only the rest go to the person's own `endpoint hooks install`.
func TestRootInAPersonsHomeKeepsManagedHooksRoots(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	stubHomePerson(t, consoleUserInfo{Username: "alice", HomeDir: "/home/alice"}, true, nil)
	stubManagedHooks(t, "codex", "cursor", "copilot", "grok")
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })
	endpointOpts.userMode = true
	endpointOpts.logPath = filepath.Join(home, "runtime.jsonl")
	prev := runHookRepairAsUser
	t.Cleanup(func() { runHookRepairAsUser = prev })
	var calls [][]string
	runHookRepairAsUser = func(_ consoleUserInfo, args ...string) error {
		calls = append(calls, args)
		return nil
	}
	var report, out bytes.Buffer
	installHookTargetsFromEndpointInstall(&report, &out, []string{"cursor", "codex", "claude", "grok", "copilot"})
	if len(calls) != 1 || calls[0][4] != "claude" {
		t.Fatalf("person's hooks install = %v; want claude alone", calls)
	}
	// Nothing left for the person: no child at all.
	calls = nil
	installHookTargetsFromEndpointInstall(&report, &out, []string{"cursor", "codex"})
	if len(calls) != 0 {
		t.Fatalf("person's hooks install ran for managed targets: %v", calls)
	}
}

// A runtime the child leaves unconfigured without an error, such as a Copilot CLI whose person's
// shell has no profile Beacon writes, is named in a warning rather than reported set up.
func TestRootInAPersonsHomeWarnsOnASkippedRuntime(t *testing.T) {
	stubHomePerson(t, consoleUserInfo{Username: "alice", HomeDir: "/home/alice"}, true, nil)
	prev := runNativeConfigAsUser
	t.Cleanup(func() { runNativeConfigAsUser = prev })
	runNativeConfigAsUser = func(consoleUserInfo, []string, nativeConfigOptions) (nativeConfigResult, error) {
		return nativeConfigResult{
			Targets: []string{"codex"},
			Paths:   []string{"/home/alice/.codex/config.toml"},
			Skipped: map[string]string{"copilot": "fish shell profiles are not written"},
		}, nil
	}
	var warn bytes.Buffer
	if _, _, err := harnessConfigWriterForHome(&warn)(endpointconfig.Config{}, []string{"codex", "copilot"}); err != nil {
		t.Fatal(err)
	}
	if want := "alice's copilot was not pointed at the collector: fish shell profiles are not written"; !strings.Contains(warn.String(), want) {
		t.Fatalf("warning %q does not say %q", warn.String(), want)
	}
	if strings.Contains(warn.String(), "codex") {
		t.Fatalf("configured codex warned about: %s", warn.String())
	}
}
