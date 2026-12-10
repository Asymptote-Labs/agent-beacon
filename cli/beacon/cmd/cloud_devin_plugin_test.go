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

func TestRenderDevinCloudSetup(t *testing.T) {
	if _, err := renderDevinCloudSetup("not-a-tag"); err == nil {
		t.Fatal("expected invalid release tag to fail")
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
	if err := writeDevinCloudPlugin(dir, devinCloudPluginDefaultVersion); err != nil {
		t.Fatalf("writeDevinCloudPlugin: %v", err)
	}

	// Ensure the checked-in plugins/devin-cloud-beacon/ stays byte-identical with write-plugin.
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

	// Workstation safety gate: without cloud upload variables, the hook script must exit 0 with
	// empty stdout/stderr without touching /tmp/beacon or the network.
	cmd := exec.Command("/bin/sh", scriptPath, "post-tool")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir()}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("workstation no-op failed: %v\n%s", err, out)
	}
	if len(out) != 0 {
		t.Fatalf("workstation no-op produced output %q, want empty", out)
	}

	// Explicit BEACON_ORIGIN=local must also no-op even if a cloud bucket variable happens to exist.
	cmdLocal := exec.Command("/bin/sh", scriptPath, "post-tool")
	cmdLocal.Env = []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + t.TempDir(),
		"BEACON_ORIGIN=local",
		"BEACON_CLOUD_S3_BUCKET=ignored",
	}
	if out, err := cmdLocal.CombinedOutput(); err != nil || len(out) != 0 {
		t.Fatalf("BEACON_ORIGIN=local failed or emitted output: err=%v out=%q", err, out)
	}
}
