package managedtelemetry

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// policyRegistry stands in for the HKLM policy values for one test, keyed "<key>\<name>".
func policyRegistry(t *testing.T, values map[string]string) {
	t.Helper()
	previous := readPolicyValue
	readPolicyValue = func(key, name string) (string, bool, error) {
		value, ok := values[key+`\`+name]
		return value, ok, nil
	}
	t.Cleanup(func() { readPolicyValue = previous })
}

func windowsPaths(t *testing.T) Paths {
	t.Helper()
	p := testPaths(t)
	p.ClaudePolicyKey = ClaudePolicyKey
	p.CodexPolicyKey = CodexPolicyKey
	return p
}

// Windows has no configuration profiles: an administrator's policy for Claude Code is the JSON in
// the Settings value of HKLM\SOFTWARE\Policies\ClaudeCode, which ranks above the managed settings
// files as a macOS profile does. Its telemetry unit therefore decides as a profile's would.
func TestClaudeReadsTheWindowsPolicy(t *testing.T) {
	for _, tc := range []struct {
		name     string
		settings string
		want     State
	}{
		{name: "none", want: StateWritten},
		{name: "empty policy", settings: `{}`, want: StateWritten},
		// Without managedSourcesBehavior "merge", any setting in the policy has Claude Code
		// ignore the managed settings files, Beacon's drop-in and hooks included.
		{name: "unrelated policy without merge", settings: `{"permissions":{"disableBypassPermissionsMode":"disable"}}`, want: StateConflict},
		{name: "unrelated policy with another behavior", settings: `{"managedSourcesBehavior":"replace","permissions":{}}`, want: StateConflict},
		{name: "unrelated policy", settings: `{"managedSourcesBehavior":"merge","permissions":{"disableBypassPermissionsMode":"disable"}}`, want: StateWritten},
		{name: "same value", settings: `{"managedSourcesBehavior":"merge","env":{"CLAUDE_CODE_ENABLE_TELEMETRY":"1"}}`, want: StateWritten},
		{name: "telemetry off", settings: `{"managedSourcesBehavior":"merge","env":{"CLAUDE_CODE_ENABLE_TELEMETRY":"0"}}`, want: StateConflict},
		{name: "unit variable Beacon does not set", settings: `{"managedSourcesBehavior":"merge","env":{"OTEL_LOG_USER_PROMPTS":"0"}}`, want: StateConflict},
		{name: "headers helper", settings: `{"managedSourcesBehavior":"merge","otelHeadersHelper":"C:\\tools\\headers.cmd"}`, want: StateConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := windowsPaths(t)
			values := map[string]string{}
			if tc.settings != "" {
				values[ClaudePolicyKey+`\Settings`] = tc.settings
			}
			policyRegistry(t, values)
			r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude)
			if r.State != tc.want {
				t.Fatalf("apply = %+v, want %s", r, tc.want)
			}
			if tc.want == StateConflict && !strings.Contains(strings.Join(r.Conflicts, " "), `HKLM\SOFTWARE\Policies\ClaudeCode\Settings`) {
				t.Fatalf("conflicts %v do not name the policy value", r.Conflicts)
			}
		})
	}
}

// Claude Code refuses to start on a policy value that is not a JSON object, so Beacon leaves the
// drop-in alone and says why rather than guess what the administrator meant.
func TestClaudeRefusesToGuessPastAnUnreadableWindowsPolicy(t *testing.T) {
	for _, settings := range []string{"", "  ", "not json", `["env"]`, `{"env":`} {
		p := windowsPaths(t)
		policyRegistry(t, map[string]string{ClaudePolicyKey + `\Settings`: settings})
		r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeClaude)
		if r.State != StateFailed || !strings.Contains(r.Detail, "refuses to start") {
			t.Fatalf("settings %q: apply = %+v", settings, r)
		}
		if _, err := os.Stat(p.ClaudeDropIn()); !os.IsNotExist(err) {
			t.Fatalf("settings %q: drop-in written: %v", settings, err)
		}
	}
}

// An administrator can move Codex's requirements.toml with the RequirementsPath policy value. Codex
// then reads that file, not the one Beacon writes, and its requirements decide: Beacon writes no
// table, takes out the one it wrote before, and says so. A value naming the default file changes
// nothing.
func TestCodexRequirementsMovedByWindowsPolicy(t *testing.T) {
	p := windowsPaths(t)
	policyRegistry(t, nil)
	if r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeCodex); r.State != StateWritten {
		t.Fatalf("apply = %+v", r)
	}

	policyRegistry(t, map[string]string{CodexPolicyKey + `\RequirementsPath`: " " + strings.ToUpper(p.CodexRequirements) + " "})
	if r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeCodex); r.State != StateUnchanged {
		t.Fatalf("policy naming the default file: apply = %+v", r)
	}

	moved := filepath.Join(t.TempDir(), "requirements.toml")
	policyRegistry(t, map[string]string{CodexPolicyKey + `\RequirementsPath`: moved})
	r := byRuntime(Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeCodex)
	if r.State != StateConflict || !strings.Contains(strings.Join(r.Conflicts, " "), moved) {
		t.Fatalf("apply = %+v", r)
	}
	if _, err := os.Stat(p.CodexRequirements); !os.IsNotExist(err) {
		t.Fatalf("Beacon's table kept where Codex no longer reads: %v", err)
	}
	if _, err := os.Stat(moved); !os.IsNotExist(err) {
		t.Fatalf("Beacon wrote the file the policy names: %v", err)
	}
	if s := byRuntime(Status(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}), RuntimeCodex); s.State != StateConflict {
		t.Fatalf("status = %+v", s)
	}
}

// A registry Beacon cannot read is a failure for that runtime, never a guess that there is no policy.
func TestUnreadableWindowsPolicyFails(t *testing.T) {
	p := windowsPaths(t)
	previous := readPolicyValue
	readPolicyValue = func(string, string) (string, bool, error) { return "", false, errors.New("access denied") }
	t.Cleanup(func() { readPolicyValue = previous })
	for _, r := range Apply(p, Settings{Runtimes: Runtimes, Endpoint: endpoint}) {
		if r.State != StateFailed || !strings.Contains(r.Detail, "access denied") {
			t.Fatalf("apply = %+v", r)
		}
	}
}

// Prepare runs before each runtime's file is written, with the folder it is written in, and a
// runtime it refuses is left unwritten while the other goes ahead. Removing and reading need no
// preparing.
func TestPrepareRunsBeforeEachWrite(t *testing.T) {
	p := testPaths(t)
	var asked []string
	s := Settings{Runtimes: Runtimes, Endpoint: endpoint, Prepare: func(rt, dir string) error {
		asked = append(asked, rt+" "+dir)
		if rt == RuntimeCodex {
			return errors.New("unsafe folder")
		}
		return nil
	}}
	results := Apply(p, s)
	want := []string{
		RuntimeClaude + " " + filepath.Dir(p.ClaudeDropIn()),
		RuntimeCodex + " " + filepath.Dir(p.CodexRequirements),
	}
	if strings.Join(asked, "|") != strings.Join(want, "|") {
		t.Fatalf("prepare asked %v, want %v", asked, want)
	}
	if r := byRuntime(results, RuntimeClaude); r.State != StateWritten {
		t.Fatalf("claude = %+v", r)
	}
	if r := byRuntime(results, RuntimeCodex); r.State != StateFailed || !strings.Contains(r.Detail, "unsafe folder") {
		t.Fatalf("codex = %+v", r)
	}
	if _, err := os.Stat(p.CodexRequirements); !os.IsNotExist(err) {
		t.Fatalf("requirements.toml written after prepare refused: %v", err)
	}
	asked = nil
	Status(p, s)
	Remove(p)
	if len(asked) != 0 {
		t.Fatalf("status and remove prepared %v", asked)
	}
}
