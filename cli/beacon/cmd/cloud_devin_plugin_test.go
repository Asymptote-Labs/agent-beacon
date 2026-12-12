package cmd

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRenderDevinCloudHooks(t *testing.T) {
	got := renderDevinCloudHooks("/tmp/beacon/bin/beacon-hooks", "/tmp/beacon/runtime.jsonl")
	var parsed map[string][]map[string]interface{}
	if err := json.Unmarshal([]byte(got), &parsed); err != nil {
		t.Fatalf("hooks.json is invalid JSON: %v\n%s", err, got)
	}
	for _, ev := range []string{"SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "PermissionRequest", "Stop", "SessionEnd"} {
		if len(parsed[ev]) == 0 {
			t.Fatalf("missing hook event %s in:\n%s", ev, got)
		}
	}
	for _, want := range []string{
		"BEACON_ENDPOINT_MODE=1",
		"BEACON_ORIGIN=cloud",
		"BEACON_RUN_PROVIDER=devin_cloud",
		"BEACON_RUN_EPHEMERAL=true",
		"--platform devin-cli",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("rendered hooks missing %q:\n%s", want, got)
		}
	}
}

func TestDevinCloudCommandsRequireExplicitVersion(t *testing.T) {
	if _, err := renderDevinCloudSetup(""); err == nil {
		t.Fatal("expected empty setup version to fail")
	}
	if _, err := renderDevinCloudSetup("not-a-tag"); err == nil {
		t.Fatal("expected invalid release tag to fail")
	}
	// Verify init() did not bind print-setup and write-plugin --version to a shared default.
	if devinCloudPluginOpts.setupVersion != "" {
		t.Fatalf("setupVersion defaulted to %q, want empty", devinCloudPluginOpts.setupVersion)
	}
	if devinCloudPluginOpts.pluginVersion != "" {
		t.Fatalf("pluginVersion defaulted to %q, want empty", devinCloudPluginOpts.pluginVersion)
	}

	script, err := renderDevinCloudSetup("v1.4.0")
	if err != nil {
		t.Fatalf("renderDevinCloudSetup: %v", err)
	}
	for _, want := range []string{
		`BEACON_VERSION="v1.4.0"`,
		"tar --no-same-owner -xzf",
		"/tmp/beacon/bin/beacon-hooks",
		"chmod 1777 /tmp/beacon",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("setup script missing %q:\n%s", want, script)
		}
	}
}

func TestWriteDevinCloudPluginMatchesRepoPluginAndPassesShellChecks(t *testing.T) {
	dir := t.TempDir()
	// Empty version produces the repo's checked-in plugin (resolves latest release unless BEACON_VERSION is set).
	if err := writeDevinCloudPlugin(dir, ""); err != nil {
		t.Fatalf("writeDevinCloudPlugin: %v", err)
	}

	// Ensure the checked-in plugins/devin-cloud-beacon/ stays byte-identical with the generator.
	repoPluginDir := filepath.Join("..", "..", "..", "plugins", "devin-cloud-beacon")
	for _, rel := range []string{
		filepath.Join(".devin-plugin", "plugin.json"),
		"hooks.json",
		filepath.Join("scripts", "beacon-hook.sh"),
	} {
		got, err := os.ReadFile(filepath.Join(dir, rel))
		if err != nil {
			t.Fatalf("read generated %s: %v", rel, err)
		}
		want, err := os.ReadFile(filepath.Join(repoPluginDir, rel))
		if err != nil {
			t.Fatalf("read repo %s: %v", rel, err)
		}
		if string(got) != string(want) {
			t.Fatalf("generated %s drifted from plugins/devin-cloud-beacon/%s", rel, rel)
		}
	}

	// Pinned write-plugin embeds the requested release version cleanly.
	pinnedDir := t.TempDir()
	if err := writeDevinCloudPlugin(pinnedDir, "v1.4.0"); err != nil {
		t.Fatalf("writeDevinCloudPlugin(v1.4.0): %v", err)
	}
	pinnedScript, err := os.ReadFile(filepath.Join(pinnedDir, "scripts", "beacon-hook.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pinnedScript), `DEFAULT_VERSION="v1.4.0"`) {
		t.Fatalf("pinned script did not embed v1.4.0")
	}

	var hooks map[string]interface{}
	hooksBytes, err := os.ReadFile(filepath.Join(dir, "hooks.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(hooksBytes, &hooks); err != nil {
		t.Fatalf("plugin hooks.json invalid JSON: %v", err)
	}
	if len(hooks) != 7 {
		t.Fatalf("plugin hooks.json has %d events, want 7", len(hooks))
	}

	if runtime.GOOS == "windows" {
		return
	}
	scriptPath := filepath.Join(dir, "scripts", "beacon-hook.sh")
	if out, err := exec.Command("/bin/sh", "-n", scriptPath).CombinedOutput(); err != nil {
		t.Fatalf("/bin/sh -n failed: %v\n%s", err, out)
	}

	// Workstation safety gate 1: without cloud variables, must no-op silently.
	cmd := exec.Command("/bin/sh", scriptPath, "post-tool")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir()}
	if out, err := cmd.CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatalf("workstation no-op failed: err=%v out=%q", err, out)
	}

	// Workstation safety gate 2: even with BEACON_CLOUD_S3_BUCKET exported in a workstation shell,
	// missing BEACON_ORIGIN=cloud must still no-op so local sessions are never uploaded as devin_cloud.
	cmdCredsOnly := exec.Command("/bin/sh", scriptPath, "post-tool")
	cmdCredsOnly.Env = []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + t.TempDir(),
		"BEACON_CLOUD_S3_BUCKET=workstation-bucket",
		"BEACON_CLOUD_DEVICE_KEY=dev-key",
	}
	if out, err := cmdCredsOnly.CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatalf("credentials without BEACON_ORIGIN=cloud failed or emitted output: err=%v out=%q", err, out)
	}

	// Workstation safety gate 3: BEACON_ORIGIN=cloud without any destination must also no-op.
	cmdOriginOnly := exec.Command("/bin/sh", scriptPath, "post-tool")
	cmdOriginOnly.Env = []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + t.TempDir(),
		"BEACON_ORIGIN=cloud",
	}
	if out, err := cmdOriginOnly.CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatalf("BEACON_ORIGIN=cloud without destination failed or emitted output: err=%v out=%q", err, out)
	}

	// Verify the subshell dry-run guard keeps non-interactive POSIX sh fail-open (exit 0)
	// when a sourced secrets file contains bash-only syntax such as array assignment.
	badSecrets := filepath.Join(t.TempDir(), "bad_secrets.sh")
	if err := os.WriteFile(badSecrets, []byte("a=(x)\nexport BEACON_ORIGIN=cloud\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rewritten := strings.ReplaceAll(string(pinnedScript), "/opt/.devin/.devin_secrets.sh", badSecrets)
	rewritten = strings.ReplaceAll(rewritten, "/opt/.devin", filepath.Dir(badSecrets))
	badScriptPath := filepath.Join(t.TempDir(), "beacon-hook-bad-secrets.sh")
	if err := os.WriteFile(badScriptPath, []byte(rewritten), 0o755); err != nil {
		t.Fatal(err)
	}
	shells := []string{"/bin/sh"}
	if _, err := os.Stat("/bin/dash"); err == nil {
		shells = append(shells, "/bin/dash")
	}
	for _, sh := range shells {
		cmdBadSecrets := exec.Command(sh, badScriptPath, "pre-tool")
		cmdBadSecrets.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir()}
		if out, err := cmdBadSecrets.CombinedOutput(); err != nil || len(out) != 0 {
			t.Fatalf("%s: bash-only secrets file should fail open cleanly (exit 0, no output): err=%v out=%q", sh, err, out)
		}
	}
}
