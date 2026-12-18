package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
)

// Once the managed Claude Code hooks are in place, a system install takes Beacon's own Claude Code
// hooks out of every account whose copy feeds the system log, as that account, and leaves a
// user-mode endpoint's hooks alone: the two copies name different binaries, so Claude Code runs both.
func TestManagedClaudeHooksRemoveReplacedCopiesFromEveryAccount(t *testing.T) {
	homes := map[string]string{"alice": t.TempDir(), "bob": t.TempDir(), "carol": t.TempDir()}
	write := func(name, log string) {
		path := filepath.Join(homes[name], ".claude", "settings.json")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		command := "'" + filepath.Join(homes[name], ".beacon", "endpoint", "hooks", "beacon-hooks") + "' --platform claude --log '" + log + "' session-start"
		text := `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":` + strconv.Quote(command) + `}]}]}}`
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("alice", endpointconfig.SystemLogPath())                                            // a copy the managed hooks replace
	write("bob", filepath.Join(homes["bob"], ".beacon", "endpoint", "logs", "runtime.jsonl")) // bob's own user-mode endpoint
	// carol has no Claude Code hooks at all.

	prevNames, prevLookup, prevRun := localAccountNames, lookupConsoleUser, runHookRepairAsUser
	t.Cleanup(func() { localAccountNames, lookupConsoleUser, runHookRepairAsUser = prevNames, prevLookup, prevRun })
	localAccountNames = func() ([]string, error) { return []string{"alice", "bob", "carol", "ghost"}, nil }
	lookupConsoleUser = func(name string) (consoleUserInfo, bool, error) {
		home, ok := homes[name]
		return consoleUserInfo{Username: name, HomeDir: home}, ok, nil
	}
	var ran []string
	runHookRepairAsUser = func(info consoleUserInfo, args ...string) error {
		ran = append(ran, info.Username+": "+strings.Join(args, " "))
		return nil
	}

	var out bytes.Buffer
	removeReplacedClaudeHooks(&out, endpointconfig.SystemLogPath())
	want := "alice: endpoint hooks uninstall --harness claude --level user"
	if len(ran) != 1 || ran[0] != want {
		t.Fatalf("ran %q, want only %q", ran, want)
	}
	if !strings.Contains(out.String(), "Removed Beacon's Claude Code hooks from "+filepath.Join(homes["alice"], ".claude", "settings.json")) {
		t.Fatalf("output = %q", out.String())
	}
}
