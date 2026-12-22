package hooks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type hookFileChange struct {
	path      string
	installed bool
}

func TestCursorExtraHooksFollowBeaconHooks(t *testing.T) {
	withoutHookExtensions(t)
	var changes []hookFileChange
	enabled := true
	cursorExtraHooks = func(prefix string) map[string][]HookRef {
		if !enabled {
			// Named with no entries: the events are stripped of Beacon's and get nothing new.
			return map[string][]HookRef{"beforeSubmitPrompt": nil, "beforeMCPExecution": nil}
		}
		return map[string][]HookRef{
			"beforeSubmitPrompt": {{Command: prefix + " extra-prompt", Timeout: 10}},
			"beforeMCPExecution": {{Command: prefix + " extra-tool", Timeout: 15}},
		}
	}
	cursorHooksChanged = func(path string, installed bool) error {
		changes = append(changes, hookFileChange{path, installed})
		return nil
	}

	path := filepath.Join(t.TempDir(), "hooks.json")
	existing := `{"version":1,"hooks":{"beforeSubmitPrompt":[{"command":"echo keep"}],"beforeMCPExecution":[{"command":"echo mine","failClosed":true}]}}`
	if err := os.WriteFile(path, []byte(existing), 0644); err != nil {
		t.Fatal(err)
	}

	// Installing twice leaves one copy of each entry: the second install strips the first
	// install's, extra ones included, before writing them again.
	for i := 0; i < 2; i++ {
		if err := installCursorHooksJSON(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
			t.Fatal(err)
		}
	}
	commands := cursorCommands(t, path)
	prompt := commands["beforeSubmitPrompt"]
	if len(prompt) != 3 || prompt[0] != "echo keep" || !strings.HasSuffix(prompt[1], " prompt-submit") || !strings.HasSuffix(prompt[2], " extra-prompt") {
		t.Fatalf("beforeSubmitPrompt = %q, want the user's, Beacon's and the extra entry in that order", prompt)
	}
	mcp := commands["beforeMCPExecution"]
	if len(mcp) != 2 || mcp[0] != "echo mine" || !strings.HasSuffix(mcp[1], " extra-tool") {
		t.Fatalf("beforeMCPExecution = %q, want the user's entry and the extra one", mcp)
	}
	if !strings.Contains(readFile(t, path), `"failClosed": true`) {
		t.Fatalf("the user's entry lost a field Beacon does not model:\n%s", readFile(t, path))
	}
	if !isCursorInstalledAt(path) {
		t.Fatal("status does not see the installed hooks")
	}

	// A build that stops installing its hooks names their events with none.
	enabled = false
	if err := installCursorHooksJSON(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	commands = cursorCommands(t, path)
	if prompt := commands["beforeSubmitPrompt"]; len(prompt) != 2 || !strings.HasSuffix(prompt[1], " prompt-submit") {
		t.Fatalf("beforeSubmitPrompt after the extension dropped its entry = %q", prompt)
	}
	if mcp := commands["beforeMCPExecution"]; !reflect.DeepEqual(mcp, []string{"echo mine"}) {
		t.Fatalf("beforeMCPExecution after the extension dropped its entry = %q", mcp)
	}

	// An event that held only Beacon's entries goes away with them.
	enabled = true
	if err := os.WriteFile(path, []byte(`{"version":1,"hooks":{}}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := installCursorHooksJSON(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	enabled = false
	if err := installCursorHooksJSON(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	if _, ok := cursorCommands(t, path)["beforeMCPExecution"]; ok {
		t.Fatalf("an event left with nothing was kept:\n%s", readFile(t, path))
	}

	enabled = true
	if err := installCursorHooksJSON(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	if _, err := removeCursorEndpointHooks(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("uninstall left a file holding only Beacon's hooks behind: %v", err)
	}

	want := []hookFileChange{{path, true}, {path, true}, {path, true}, {path, true}, {path, true}, {path, true}, {path, false}}
	if !reflect.DeepEqual(changes, want) {
		t.Fatalf("hooks-changed calls = %+v, want %+v", changes, want)
	}
}

func TestCursorHooksChangedErrorIsReturned(t *testing.T) {
	withoutHookExtensions(t)
	cursorHooksChanged = func(string, bool) error { return os.ErrPermission }
	path := filepath.Join(t.TempDir(), "hooks.json")
	if err := installCursorHooksJSON(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != os.ErrPermission {
		t.Fatalf("install error = %v, want the callback's", err)
	}
	if _, err := removeCursorEndpointHooks(path); err != os.ErrPermission {
		t.Fatalf("uninstall error = %v, want the callback's", err)
	}
}

func TestCodexExtraHookGroupsFollowBeaconHooks(t *testing.T) {
	withoutHookExtensions(t)
	var changes []hookFileChange
	enabled := true
	codexExtraHookGroups = func(prefix string) map[string][]settingsHookGroup {
		if !enabled {
			return nil
		}
		return map[string][]settingsHookGroup{
			"SessionStart":     {{Hooks: []settingsHookRef{{Type: "command", Command: prefix + " extra-session", Timeout: 15}}}},
			"UserPromptSubmit": {{Hooks: []settingsHookRef{{Type: "command", Command: prefix + " extra-prompt", Timeout: 10}}}},
			"PreToolUse":       {{Matcher: "^mcp__.*", Hooks: []settingsHookRef{{Type: "command", Command: prefix + " extra-tool", Timeout: 15}}}},
		}
	}
	codexHooksChanged = func(path string, installed bool) error {
		changes = append(changes, hookFileChange{path, installed})
		return nil
	}

	path := filepath.Join(t.TempDir(), "hooks.json")
	existing := `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"echo keep"}]}]}}`
	if err := os.WriteFile(path, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := installCodexHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
			t.Fatal(err)
		}
	}
	settings, err := readSettingsHooks(path)
	if err != nil {
		t.Fatal(err)
	}
	pre := settings.hooks["PreToolUse"]
	if len(pre) != 2 || pre[0].Hooks[0].Command != "echo keep" || pre[1].Matcher != "^mcp__.*" || !strings.HasSuffix(pre[1].Hooks[0].Command, " extra-tool") || pre[1].Hooks[0].Timeout != 15 {
		t.Fatalf("PreToolUse groups = %+v, want the user's and the extra one", pre)
	}
	start := settings.hooks["SessionStart"]
	if len(start) != 2 || !strings.HasSuffix(start[0].Hooks[0].Command, " codex-session-context") || !strings.HasSuffix(start[1].Hooks[0].Command, " extra-session") {
		t.Fatalf("SessionStart groups = %+v, want Beacon's then the extra one", start)
	}
	if prompt := settings.hooks["UserPromptSubmit"]; len(prompt) != 1 || !strings.HasSuffix(prompt[0].Hooks[0].Command, " extra-prompt") {
		t.Fatalf("UserPromptSubmit groups = %+v", prompt)
	}

	// Without the extra groups a reinstall removes them.
	enabled = false
	if err := installCodexHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	text := readFile(t, path)
	if strings.Contains(text, "extra-") || strings.Contains(text, "UserPromptSubmit") {
		t.Fatalf("a reinstall without the extra groups kept them:\n%s", text)
	}
	if !strings.Contains(text, "echo keep") || !strings.Contains(text, "codex-session-context") {
		t.Fatalf("a reinstall lost the user's or Beacon's own hooks:\n%s", text)
	}

	enabled = true
	if err := installCodexHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	if !isCodexInstalledAt(path) {
		t.Fatal("status does not see the installed hooks")
	}
	if _, err := removeCodexEndpointHooks(path); err != nil {
		t.Fatal(err)
	}
	text = readFile(t, path)
	if strings.Contains(text, "beacon-hooks") || !strings.Contains(text, "echo keep") {
		t.Fatalf("uninstall left Beacon's hooks or removed the user's:\n%s", text)
	}

	want := []hookFileChange{{path, true}, {path, true}, {path, true}, {path, true}, {path, false}}
	if !reflect.DeepEqual(changes, want) {
		t.Fatalf("hooks-changed calls = %+v, want %+v", changes, want)
	}
}

func TestCodexHooksChangedErrorIsReturned(t *testing.T) {
	withoutHookExtensions(t)
	codexHooksChanged = func(string, bool) error { return os.ErrPermission }
	path := filepath.Join(t.TempDir(), "hooks.json")
	if err := installCodexHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != os.ErrPermission {
		t.Fatalf("install error = %v, want the callback's", err)
	}
	if _, err := removeCodexEndpointHooks(path); err != os.ErrPermission {
		t.Fatalf("uninstall error = %v, want the callback's", err)
	}
}

func TestCopilotExtraHooksFollowBeaconHooks(t *testing.T) {
	withoutHookExtensions(t)
	var changes []hookFileChange
	enabled := true
	copilotExtraHooks = func(prefix string) map[string][]copilotHookRef {
		if !enabled {
			return map[string][]copilotHookRef{"SessionStart": nil, "UserPromptSubmit": nil, "PreToolUse": nil}
		}
		return map[string][]copilotHookRef{
			"SessionStart":     {{Type: "command", Command: prefix + " extra-session", TimeoutSec: 15}},
			"UserPromptSubmit": {{Type: "command", Command: prefix + " extra-prompt", TimeoutSec: 10}},
			"PreToolUse":       {{Type: "command", Matcher: "(.+-.*|^mcp_.*)", Command: prefix + " extra-tool", TimeoutSec: 15}},
		}
	}
	copilotHooksChanged = func(path string, installed bool) error {
		changes = append(changes, hookFileChange{path, installed})
		return nil
	}

	path := filepath.Join(t.TempDir(), "beacon-copilot.json")
	existing := `{"version":1,"hooks":{"PreToolUse":[{"type":"command","command":"echo keep"}]}}`
	if err := os.WriteFile(path, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		if err := installCopilotHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := readCopilotHooks(path)
	if err != nil {
		t.Fatal(err)
	}
	pre := doc.Hooks["PreToolUse"]
	if len(pre) != 3 || pre[0].Command != "echo keep" || !strings.HasSuffix(pre[1].Command, " pre-tool") || !strings.HasSuffix(pre[2].Command, " extra-tool") || pre[2].Matcher != "(.+-.*|^mcp_.*)" || pre[2].TimeoutSec != 15 {
		t.Fatalf("PreToolUse = %+v, want user's, Beacon's, and extra entry", pre)
	}
	prompt := doc.Hooks["UserPromptSubmit"]
	if len(prompt) != 2 || !strings.HasSuffix(prompt[0].Command, " prompt-submit") || !strings.HasSuffix(prompt[1].Command, " extra-prompt") {
		t.Fatalf("UserPromptSubmit = %+v, want Beacon's and extra entry", prompt)
	}
	if !isCopilotInstalledAt(path) {
		t.Fatal("status does not see installed Copilot hooks")
	}

	enabled = false
	if err := installCopilotHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	doc, err = readCopilotHooks(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Hooks["PreToolUse"]) != 2 || strings.Contains(readFile(t, path), "extra-") {
		t.Fatalf("reinstall without extra hooks kept them:\n%s", readFile(t, path))
	}

	if _, err := removeCopilotEndpointHooks(path); err != nil {
		t.Fatal(err)
	}
	text := readFile(t, path)
	if strings.Contains(text, "beacon-hooks") || !strings.Contains(text, "echo keep") {
		t.Fatalf("uninstall left Beacon's hooks or dropped user's:\n%s", text)
	}
	want := []hookFileChange{{path, true}, {path, true}, {path, true}, {path, false}}
	if !reflect.DeepEqual(changes, want) {
		t.Fatalf("hooks-changed calls = %+v, want %+v", changes, want)
	}
}

func TestCopilotHooksChangedErrorIsReturned(t *testing.T) {
	withoutHookExtensions(t)
	copilotHooksChanged = func(string, bool) error { return os.ErrPermission }
	path := filepath.Join(t.TempDir(), "beacon-copilot.json")
	if err := installCopilotHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != os.ErrPermission {
		t.Fatalf("install error = %v, want the callback's", err)
	}
	if _, err := removeCopilotEndpointHooks(path); err != os.ErrPermission {
		t.Fatalf("uninstall error = %v, want the callback's", err)
	}
}

func TestCopilotManagedExtraHooksAndChangedCallback(t *testing.T) {
	withoutHookExtensions(t)
	hooksPath, _ := managedCopilotFixture(t)
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(hooksPath), 0o755); err != nil {
		t.Fatal(err)
	}
	adminJSON := `{"version":1,"hooks":{"PreToolUse":[{"type":"command","command":"/opt/corp/audit.sh"}]}}`
	if err := os.WriteFile(hooksPath, []byte(adminJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	var changes []hookFileChange
	enabled := true
	copilotExtraHooks = func(prefix string) map[string][]copilotHookRef {
		if !strings.Contains(prefix, "--managed") {
			t.Errorf("managed prefix missing --managed: %q", prefix)
		}
		if !enabled {
			return map[string][]copilotHookRef{"PreToolUse": nil, "CustomEvent": nil}
		}
		return map[string][]copilotHookRef{
			"PreToolUse":  {{Type: "command", Matcher: "^mcp_.*", Command: prefix + " extra-tool", TimeoutSec: 15}},
			"CustomEvent": {{Type: "command", Command: prefix + " extra-custom"}},
		}
	}
	copilotHooksChanged = func(path string, installed bool) error {
		changes = append(changes, hookFileChange{path, installed})
		return nil
	}

	if _, err := InstallCopilotManaged(logPath); err != nil {
		t.Fatalf("InstallCopilotManaged: %v", err)
	}
	doc, err := parseCopilotHooks([]byte(readFile(t, hooksPath)))
	if err != nil {
		t.Fatal(err)
	}
	pre := doc.Hooks["PreToolUse"]
	if len(pre) != 3 || pre[0].Command != "/opt/corp/audit.sh" || !strings.HasSuffix(pre[1].Command, " --managed pre-tool") || !strings.HasSuffix(pre[2].Command, " --managed extra-tool") || pre[2].Matcher != "^mcp_.*" || pre[2].TimeoutSec != 15 {
		t.Fatalf("managed PreToolUse = %+v, want admin's, Beacon's, and extra entry", pre)
	}
	// The policy.d drop-in is where Copilot CLI blocks a call whose hook names no shell: Beacon's
	// entries and the extension's carry one, and the administrator's own entry is left as written.
	if pre[0].Bash != "" || pre[0].PowerShell != "" {
		t.Fatalf("managed PreToolUse[0] = %+v, want the administrator's entry unchanged", pre[0])
	}
	for _, ref := range pre[1:] {
		if shell := ref.Bash + ref.PowerShell; shell != ref.Command {
			t.Fatalf("managed hook %+v names no shell for its command", ref)
		}
	}
	if custom := doc.Hooks["CustomEvent"]; len(custom) != 1 || !strings.HasSuffix(custom[0].Command, " --managed extra-custom") {
		t.Fatalf("managed CustomEvent = %+v, want extra entry", custom)
	}

	// Disabling extra hooks removes them and drops events that only held Beacon's entries.
	enabled = false
	if _, err := InstallCopilotManaged(logPath); err != nil {
		t.Fatalf("reinstall InstallCopilotManaged: %v", err)
	}
	doc, err = parseCopilotHooks([]byte(readFile(t, hooksPath)))
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Hooks["PreToolUse"]) != 2 || strings.Contains(readFile(t, hooksPath), "extra-") {
		t.Fatalf("managed reinstall without extra hooks kept them:\n%s", readFile(t, hooksPath))
	}
	if _, ok := doc.Hooks["CustomEvent"]; ok {
		t.Fatalf("managed reinstall kept empty CustomEvent:\n%s", readFile(t, hooksPath))
	}

	if _, err := UninstallCopilotManaged(); err != nil {
		t.Fatalf("UninstallCopilotManaged: %v", err)
	}
	text := readFile(t, hooksPath)
	if strings.Contains(text, "beacon-hooks") || !strings.Contains(text, "/opt/corp/audit.sh") {
		t.Fatalf("managed uninstall left Beacon hooks or dropped admin hook:\n%s", text)
	}
	want := []hookFileChange{{hooksPath, true}, {hooksPath, true}, {hooksPath, false}}
	if !reflect.DeepEqual(changes, want) {
		t.Fatalf("managed hooks-changed calls = %+v, want %+v", changes, want)
	}

	// Callback errors propagate from managed install and uninstall.
	copilotHooksChanged = func(string, bool) error { return os.ErrPermission }
	if _, err := InstallCopilotManaged(logPath); err != os.ErrPermission {
		t.Fatalf("managed install error = %v, want callback error", err)
	}
	if _, err := UninstallCopilotManaged(); err != os.ErrPermission {
		t.Fatalf("managed uninstall error = %v, want callback error", err)
	}
}

func TestVSCodeExtraHooksFollowBeaconHooks(t *testing.T) {
	setHooksOnWindows(t, false) // checks the POSIX commands
	withoutHookExtensions(t)
	var changes []hookFileChange
	enabled := true
	vscodeExtraHooks = func(prefix string) map[string][]vscodeHookRef {
		if !enabled {
			return map[string][]vscodeHookRef{"SessionStart": nil, "UserPromptSubmit": nil, "PreToolUse": nil}
		}
		return map[string][]vscodeHookRef{
			"SessionStart":     {{Type: "command", Command: prefix + " extra-session", TimeoutSec: 15}},
			"UserPromptSubmit": {{Type: "command", Command: prefix + " extra-prompt", TimeoutSec: 10}},
			"PreToolUse":       {{Type: "command", Matcher: "(.+-.*|^mcp_.*)", Command: prefix + " extra-tool", TimeoutSec: 15}},
		}
	}
	vscodeHooksChanged = func(path string, installed bool) error {
		changes = append(changes, hookFileChange{path, installed})
		return nil
	}

	path := filepath.Join(t.TempDir(), "beacon.json")
	existing := `{"hooks":{"PreToolUse":[{"type":"command","command":"echo keep"}]}}`
	if err := os.WriteFile(path, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		if err := installVSCodeHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
			t.Fatal(err)
		}
	}
	doc, err := readVSCodeHooks(path)
	if err != nil {
		t.Fatal(err)
	}
	pre := doc.Hooks["PreToolUse"]
	if len(pre) != 3 || pre[0].Command != "echo keep" || !strings.HasSuffix(pre[1].Command, " pre-tool") || !strings.HasSuffix(pre[2].Command, " extra-tool") || pre[2].Matcher != "(.+-.*|^mcp_.*)" || pre[2].TimeoutSec != 15 {
		t.Fatalf("PreToolUse = %+v, want user's, Beacon's, and extra entry", pre)
	}

	enabled = false
	if err := installVSCodeHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(readFile(t, path), "extra-") {
		t.Fatalf("reinstall without extra hooks kept them:\n%s", readFile(t, path))
	}

	if _, err := removeVSCodeEndpointHooks(path); err != nil {
		t.Fatal(err)
	}
	text := readFile(t, path)
	if strings.Contains(text, "beacon-hooks") || !strings.Contains(text, "echo keep") {
		t.Fatalf("uninstall left Beacon's hooks or dropped user's:\n%s", text)
	}
	want := []hookFileChange{{path, true}, {path, true}, {path, true}, {path, false}}
	if !reflect.DeepEqual(changes, want) {
		t.Fatalf("hooks-changed calls = %+v, want %+v", changes, want)
	}
}

func TestVSCodeHooksChangedErrorIsReturned(t *testing.T) {
	withoutHookExtensions(t)
	vscodeHooksChanged = func(string, bool) error { return os.ErrPermission }
	path := filepath.Join(t.TempDir(), "beacon.json")
	if err := installVSCodeHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != os.ErrPermission {
		t.Fatalf("install error = %v, want the callback's", err)
	}
	if _, err := removeVSCodeEndpointHooks(path); err != os.ErrPermission {
		t.Fatalf("uninstall error = %v, want the callback's", err)
	}
}

func TestDevinExtraHookGroupsFollowBeaconHooks(t *testing.T) {
	setHooksOnWindows(t, false) // checks the POSIX commands
	withoutHookExtensions(t)
	var changes []hookFileChange
	enabled := true
	devinExtraHookGroups = func(prefix string) map[string][]settingsHookGroup {
		if !enabled {
			return nil
		}
		return map[string][]settingsHookGroup{
			"SessionStart":     {{Hooks: []settingsHookRef{{Type: "command", Command: prefix + " extra-session", Timeout: 15}}}},
			"UserPromptSubmit": {{Hooks: []settingsHookRef{{Type: "command", Command: prefix + " extra-prompt", Timeout: 10}}}},
			"PreToolUse":       {{Matcher: "^mcp__.*", Hooks: []settingsHookRef{{Type: "command", Command: prefix + " extra-tool", Timeout: 15}}}},
			"ExtraOnlyEvent":   {{Hooks: []settingsHookRef{{Type: "command", Command: prefix + " extra-only"}}}},
		}
	}
	devinHooksChanged = func(path string, installed bool) error {
		changes = append(changes, hookFileChange{path, installed})
		return nil
	}

	path := filepath.Join(t.TempDir(), "config.json")
	existing := `{"devin":{"org_id":"org-1"},"hooks":{"PreToolUse":[{"matcher":"exec","hooks":[{"type":"command","command":"echo keep"}]}],"EmptyUserEvent":[],"NullUserEvent":null}}`
	if err := os.WriteFile(path, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := installDevinCLIHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := readDevinConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	pre := cfg.hooks["PreToolUse"]
	if len(pre) != 3 || pre[0].Hooks[0].Command != "echo keep" || !strings.HasSuffix(pre[1].Hooks[0].Command, " pre-tool") || pre[2].Matcher != "^mcp__.*" || !strings.HasSuffix(pre[2].Hooks[0].Command, " extra-tool") || pre[2].Hooks[0].Timeout != 15 {
		t.Fatalf("PreToolUse groups = %+v, want user's, Beacon's, and extra group", pre)
	}
	if !isDevinCLIInstalledAt(path) {
		t.Fatal("status does not see installed Devin hooks")
	}

	enabled = false
	if err := installDevinCLIHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	text := readFile(t, path)
	if strings.Contains(text, "extra-") || strings.Contains(text, "ExtraOnlyEvent") {
		t.Fatalf("reinstall without extra groups kept them:\n%s", text)
	}
	if !strings.Contains(text, "echo keep") || !strings.Contains(text, `"org_id"`) {
		t.Fatalf("reinstall lost user hooks or top-level settings:\n%s", text)
	}
	if !strings.Contains(text, `"EmptyUserEvent": []`) || !strings.Contains(text, `"NullUserEvent": null`) {
		t.Fatalf("reinstall dropped untouched empty or null user events:\n%s", text)
	}

	if _, err := removeDevinCLIEndpointHooks(path); err != nil {
		t.Fatal(err)
	}
	text = readFile(t, path)
	if strings.Contains(text, "beacon-hooks") || !strings.Contains(text, "echo keep") {
		t.Fatalf("uninstall left Beacon's hooks or dropped user's:\n%s", text)
	}
	if !strings.Contains(text, `"EmptyUserEvent": []`) || !strings.Contains(text, `"NullUserEvent": null`) {
		t.Fatalf("uninstall dropped untouched empty or null user events:\n%s", text)
	}
	want := []hookFileChange{{path, true}, {path, true}, {path, true}, {path, false}}
	if !reflect.DeepEqual(changes, want) {
		t.Fatalf("hooks-changed calls = %+v, want %+v", changes, want)
	}
}

func TestDevinHooksChangedErrorIsReturned(t *testing.T) {
	withoutHookExtensions(t)
	devinHooksChanged = func(string, bool) error { return os.ErrPermission }
	path := filepath.Join(t.TempDir(), "config.json")
	if err := installDevinCLIHooks(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != os.ErrPermission {
		t.Fatalf("install error = %v, want the callback's", err)
	}
	if _, err := removeDevinCLIEndpointHooks(path); err != os.ErrPermission {
		t.Fatalf("uninstall error = %v, want the callback's", err)
	}
}

func TestFactoryExtraHookGroupsFollowBeaconHooks(t *testing.T) {
	withoutHookExtensions(t)
	var changes []hookFileChange
	enabled := true
	factoryExtraHookGroups = func(prefix string) map[string][]settingsHookGroup {
		if !enabled {
			return nil
		}
		return map[string][]settingsHookGroup{
			"SessionStart":     {{Hooks: []settingsHookRef{{Type: "command", Command: prefix + " extra-session", Timeout: 15}}}},
			"UserPromptSubmit": {{Hooks: []settingsHookRef{{Type: "command", Command: prefix + " extra-prompt", Timeout: 10}}}},
			"PreToolUse":       {{Matcher: ".*__.*", Hooks: []settingsHookRef{{Type: "command", Command: prefix + " extra-tool", Timeout: 15}}}},
		}
	}
	factorySettingsChanged = func(path string, installed bool) error {
		changes = append(changes, hookFileChange{path, installed})
		return nil
	}

	path := filepath.Join(t.TempDir(), "settings.json")
	existing := `{"model":"custom:test","hooks":{"PreToolUse":[{"matcher":"Execute","hooks":[{"type":"command","command":"echo keep"}]}]}}`
	if err := os.WriteFile(path, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := installFactorySettings(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
			t.Fatal(err)
		}
	}
	settings, err := readFactorySettings(path)
	if err != nil {
		t.Fatal(err)
	}
	pre := settings.hooks["PreToolUse"]
	if len(pre) != 2 || pre[0].Hooks[0].Command != "echo keep" || pre[1].Matcher != ".*__.*" || !strings.HasSuffix(pre[1].Hooks[0].Command, " extra-tool") || pre[1].Hooks[0].Timeout != 15 {
		t.Fatalf("PreToolUse groups = %+v, want user's and extra group", pre)
	}
	if !isFactoryInstalledAt(path) {
		t.Fatal("status does not see installed Factory hooks")
	}

	enabled = false
	if err := installFactorySettings(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	text := readFile(t, path)
	if strings.Contains(text, "extra-") {
		t.Fatalf("reinstall without extra groups kept them:\n%s", text)
	}
	if !strings.Contains(text, "echo keep") || !strings.Contains(text, `"model"`) {
		t.Fatalf("reinstall lost user hooks or top-level settings:\n%s", text)
	}

	// Extra-only event with no user hooks must be deleted cleanly on disable.
	pathNoUser := filepath.Join(t.TempDir(), "settings.json")
	enabled = true
	if err := installFactorySettings(pathNoUser, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	enabled = false
	if err := installFactorySettings(pathNoUser, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != nil {
		t.Fatal(err)
	}
	if noUserText := readFile(t, pathNoUser); strings.Contains(noUserText, "PreToolUse") {
		t.Fatalf("extra-only PreToolUse event was not stripped:\n%s", noUserText)
	}

	if _, err := removeFactoryEndpointHooks(path); err != nil {
		t.Fatal(err)
	}
	text = readFile(t, path)
	if strings.Contains(text, "beacon-hooks") || !strings.Contains(text, "echo keep") {
		t.Fatalf("uninstall left Beacon's hooks or dropped user's:\n%s", text)
	}
	want := []hookFileChange{{path, true}, {path, true}, {path, true}, {pathNoUser, true}, {pathNoUser, true}, {path, false}}
	if !reflect.DeepEqual(changes, want) {
		t.Fatalf("settings-changed calls = %+v, want %+v", changes, want)
	}
}

func TestFactorySettingsChangedErrorIsReturned(t *testing.T) {
	withoutHookExtensions(t)
	factorySettingsChanged = func(string, bool) error { return os.ErrPermission }
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := installFactorySettings(path, "/tmp/beacon-hooks", "/tmp/runtime.jsonl", "/tmp/config.json"); err != os.ErrPermission {
		t.Fatalf("install error = %v, want the callback's", err)
	}
	if _, err := removeFactoryEndpointHooks(path); err != os.ErrPermission {
		t.Fatalf("uninstall error = %v, want the callback's", err)
	}
}

func cursorCommands(t *testing.T, path string) map[string][]string {
	t.Helper()
	var parsed struct {
		Hooks map[string][]HookRef `json:"hooks"`
	}
	if err := json.Unmarshal([]byte(readFile(t, path)), &parsed); err != nil {
		t.Fatal(err)
	}
	out := make(map[string][]string, len(parsed.Hooks))
	for event, refs := range parsed.Hooks {
		for _, ref := range refs {
			out[event] = append(out[event], ref.Command)
		}
	}
	return out
}
