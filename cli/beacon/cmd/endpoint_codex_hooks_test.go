package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/embedded"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

// systemCodexFixture is a privileged system-mode run with Codex's system hooks file in a temp
// directory and a temp home for the run's own ~/.codex. It returns the managed hooks file and the
// home's user-level one.
func systemCodexFixture(t *testing.T) (managedPath, userPath string) {
	t.Helper()
	if !embedded.HasEmbeddedBinary() {
		t.Skip("no hooks binary embedded; run make build-hooks-current")
	}
	if err := embedded.ValidateArchitecture(); err != nil {
		t.Skipf("embedded hooks binary is not usable here: %v", err)
	}
	dir := t.TempDir()
	managedPath = filepath.Join(dir, "etc", "codex", "hooks.json")
	t.Cleanup(endpointhooks.ReplaceCodexManagedForTests(managedPath, filepath.Join(dir, "system", "hooks", "beacon-hooks")))
	t.Cleanup(func() { endpointhooks.ReplaceCodexManagedForTests("", "") })
	prevPrivileged := codexHooksPrivileged
	codexHooksPrivileged = func() bool { return true }
	t.Cleanup(func() { codexHooksPrivileged = prevPrivileged })
	prevLevel := endpointOpts.hookLevel
	endpointOpts.hookLevel = string(endpointhooks.LevelUser)
	t.Cleanup(func() { endpointOpts.hookLevel = prevLevel })

	home := t.TempDir()
	testenv.SetHome(t, home)
	return managedPath, filepath.Join(home, ".codex", "hooks.json")
}

func TestSystemCodexInstallWritesTheManagedHooks(t *testing.T) {
	managedPath, userPath := systemCodexFixture(t)
	cfg := endpointconfig.Config{LogPath: "/var/log/beacon-agent/runtime.jsonl"}

	out, err := captureStdout(t, func() error { return installEndpointHookTarget("codex", cfg) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "Codex CLI managed hooks installed: "+managedPath) {
		t.Fatalf("output = %q", out)
	}
	if status := endpointhooks.CodexManagedHookStatus(); !status.Installed {
		t.Fatalf("managed status = %+v", status)
	}
	if _, err := os.Stat(userPath); !os.IsNotExist(err) {
		t.Fatalf("the privileged run also wrote %s: %v", userPath, err)
	}

	if _, err := captureStdout(t, func() error { return uninstallEndpointHookTarget("codex", cfg) }); err != nil {
		t.Fatal(err)
	}
	if status := endpointhooks.CodexManagedHookStatus(); status.Installed {
		t.Fatalf("managed hooks survived uninstall: %+v", status)
	}
}

// An administrator who chose per-person hooks gets the managed copy taken out, and the run goes on
// to a user-level install, so the per-person installs that follow write their own instead of
// stepping aside for it.
func TestSystemCodexInstallWithUserHooksRemovesTheManagedCopy(t *testing.T) {
	systemCodexFixture(t)
	cfg := endpointconfig.Config{LogPath: "/var/log/beacon-agent/runtime.jsonl"}
	if _, err := captureStdout(t, func() error { return installEndpointHookTarget("codex", cfg) }); err != nil {
		t.Fatal(err)
	}

	cfg.CodexHooks = endpointconfig.CodexHooksUser
	var out strings.Builder
	managed, err := installCodexHooksForSystem(&out, cfg)
	if err != nil || managed {
		t.Fatalf("installCodexHooksForSystem = %v, %v; want a user-level install to follow", managed, err)
	}
	if status := endpointhooks.CodexManagedHookStatus(); status.Installed {
		t.Fatalf("managed hooks kept with codex_hooks=user: %+v", status)
	}
}

// Neither a user-mode endpoint nor an unprivileged run writes the managed file.
func TestOnlyAPrivilegedSystemRunWritesManagedCodexHooks(t *testing.T) {
	systemCodexFixture(t)
	if writesManagedCodexHooks(endpointconfig.Config{UserMode: true}) {
		t.Fatal("a user-mode endpoint writes the managed hooks")
	}
	codexHooksPrivileged = func() bool { return false }
	if writesManagedCodexHooks(endpointconfig.Config{}) {
		t.Fatal("an unprivileged run writes the managed hooks")
	}
	codexHooksPrivileged = func() bool { return true }
	endpointOpts.hookLevel = string(endpointhooks.LevelProject)
	if writesManagedCodexHooks(endpointconfig.Config{}) {
		t.Fatal("a project-level install writes the managed hooks")
	}
}

func TestCodexHooksOption(t *testing.T) {
	prev := endpointOpts
	t.Cleanup(func() { endpointOpts = prev })

	for value, want := range map[string]string{"": "", "managed": "managed", " User ": "user"} {
		endpointOpts.codexHooks, endpointOpts.userMode, endpointOpts.systemMode = value, false, true
		got, err := codexHooksOption()
		if err != nil || got != want {
			t.Fatalf("--codex-hooks %q = %q, %v; want %q", value, got, err, want)
		}
	}
	endpointOpts.codexHooks = "both"
	if _, err := codexHooksOption(); err == nil {
		t.Fatal("--codex-hooks both was accepted")
	}
	endpointOpts.codexHooks, endpointOpts.userMode, endpointOpts.systemMode = "managed", true, false
	if _, err := codexHooksOption(); err == nil || !strings.Contains(err.Error(), "--system") {
		t.Fatalf("--codex-hooks in user mode = %v", err)
	}
}
