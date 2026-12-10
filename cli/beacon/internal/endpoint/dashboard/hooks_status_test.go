package dashboard

import (
	"os"
	"path/filepath"
	"testing"

	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks/dshtest"
)

// The dashboard keeps its own hand-written list of hook runtimes, separate from the CLI's target
// registry, so a runtime wired into `beacon endpoint hooks` but not here is simply invisible in the
// inventory view -- an operator checking coverage would conclude it is unsupported. Each row also has
// to carry the path an operator opens: "not_installed" with no path tells them nothing. Where the
// runtime's status names several files, the expected path pins which one the row reports. And a
// row flips once its hooks are installed, rather than being a permanently empty placeholder.
func TestHookStatusesListEachRuntimeOnceWithItsPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, env := range []string{"CLINE_DIR", "QWEN_HOME", "DSH_HOME", "KIMI_CODE_HOME", "KIRO_HOME", "GOOSE_PATH_ROOT", "OH_PERSISTENCE_DIR", "XDG_CONFIG_HOME"} {
		t.Setenv(env, "")
	}
	dshtest.Ready(t, filepath.Join(home, ".dsh"), "0.2.1-rc.2")

	rows := map[string][]HookStatus{}
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	for _, status := range hookStatuses(logPath, true) {
		rows[status.Target] = append(rows[status.Target], status)
	}
	for target, wantPath := range map[string]string{
		"amp":       filepath.Join(home, ".config", "amp", "plugins", "beacon.ts"),
		"cline":     filepath.Join(home, ".cline", "plugins", "beacon.ts"),
		"qwen":      filepath.Join(home, ".qwen", "settings.json"),
		"opencode":  "",
		"dsh":       "",
		"kimi":      "",
		"kiro":      "",
		"goose":     filepath.Join(home, ".agents", "plugins", "beacon-endpoint", "hooks", "hooks.json"),
		"openhands": "",
	} {
		if len(rows[target]) != 1 {
			t.Errorf("%q appears %d times in the hook status list, want 1", target, len(rows[target]))
			continue
		}
		status := rows[target][0]
		if status.Installed || status.Status != "not_installed" {
			t.Errorf("%s reported %q (installed=%v) with nothing installed", target, status.Status, status.Installed)
		}
		if status.Path == "" || (wantPath != "" && status.Path != wantPath) {
			t.Errorf("%s path = %q, want %q", target, status.Path, wantPath)
		}
	}

	for _, dir := range []string{filepath.Join(home, ".kiro", "hooks"), filepath.Join(home, ".openhands")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	level := endpointhooks.LevelUser
	for target, install := range map[string]func() error{
		"dsh": func() error {
			_, err := endpointhooks.InstallDsh(endpointhooks.DshOptions{Level: level, LogPath: logPath, UserMode: true})
			return err
		},
		"kimi": func() error {
			_, err := endpointhooks.InstallKimi(endpointhooks.KimiOptions{Level: level, LogPath: logPath, UserMode: true})
			return err
		},
		"kiro": func() error {
			_, err := endpointhooks.InstallKiro(endpointhooks.KiroOptions{Level: level, LogPath: logPath, UserMode: true})
			return err
		},
		"goose": func() error {
			_, err := endpointhooks.InstallGoose(endpointhooks.GooseOptions{Level: level, LogPath: logPath, UserMode: true})
			return err
		},
		"openhands": func() error {
			_, err := endpointhooks.InstallOpenHands(endpointhooks.OpenHandsOptions{Level: level, LogPath: logPath, UserMode: true})
			return err
		},
	} {
		if err := install(); err != nil {
			t.Fatalf("install %s: %v", target, err)
		}
	}
	installed := map[string]HookStatus{}
	for _, status := range hookStatuses(logPath, true) {
		installed[status.Target] = status
	}
	for _, target := range []string{"dsh", "kimi", "kiro", "goose", "openhands"} {
		if status := installed[target]; !status.Installed || status.Status != "configured" {
			t.Errorf("%s still reported %q (installed=%v) after an install", target, status.Status, status.Installed)
		}
	}

	// Disabling the goose plugin in settings.json keeps Installed=true (so repair still knows
	// about it) but flips Status to "disabled" so the dashboard does not report it as configured.
	userSettings := filepath.Join(home, ".config", "goose", "settings.json")
	if err := os.MkdirAll(filepath.Dir(userSettings), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userSettings, []byte(`{"disabledPlugins":["beacon-endpoint"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, status := range hookStatuses(logPath, true) {
		if status.Target != "goose" {
			continue
		}
		if !status.Installed || status.Status != "disabled" {
			t.Fatalf("disabled goose row = %#v, want installed=true status=disabled", status)
		}
	}
}

// Legacy Antigravity hooks stay installed so repair rewrites them, but Antigravity does not run
// them, so the row must not read as configured and must carry the reinstall message.
func TestHookStatusesFlagLegacyAntigravityHooks(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	path := filepath.Join(home, ".gemini", "config", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	legacy := `{"beacon-endpoint":{"Stop":[{"hooks":[{"type":"command","command":"BEACON_ENDPOINT_MODE=1 beacon-hooks --platform antigravity stop"}]}]}}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, status := range hookStatuses(filepath.Join(t.TempDir(), "runtime.jsonl"), true) {
		if status.Target != "antigravity" {
			continue
		}
		if !status.Installed || status.Status != "needs_reinstall" || status.Message != endpointhooks.AntigravityLegacyHooksMessage(endpointhooks.LevelUser) {
			t.Fatalf("antigravity row = %#v, want installed, needs_reinstall and the reinstall message", status)
		}
		return
	}
	t.Fatal("antigravity is missing from the hook status list")
}
