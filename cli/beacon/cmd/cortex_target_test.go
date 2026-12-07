package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/harness"
	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
)

// The install -> status -> uninstall round trip for Snowflake Cortex Code, through the CLI entry
// points rather than the package API: each of the switches in `beacon endpoint hooks` fails by
// omission, so this proves the cases do what their names claim.

func cortexCLIHome(t *testing.T) (home, hooksPath string, cfg endpointconfig.Config) {
	t.Helper()
	home = t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("CORTEX_HOME", "")
	t.Setenv("SNOWFLAKE_HOME", "")

	origLevel := endpointOpts.hookLevel
	t.Cleanup(func() { endpointOpts.hookLevel = origLevel })
	endpointOpts.hookLevel = "user"

	return home,
		filepath.Join(home, ".snowflake", "cortex", "hooks.json"),
		endpointconfig.Config{LogPath: filepath.Join(home, "runtime.jsonl"), UserMode: true}
}

func TestEndpointHooksInstallAndUninstallCortex(t *testing.T) {
	_, hooksPath, cfg := cortexCLIHome(t)
	if err := os.MkdirAll(filepath.Dir(hooksPath), 0700); err != nil {
		t.Fatal(err)
	}
	original := `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"/usr/local/bin/mine.sh"}]}]},"team":"data"}`
	if err := os.WriteFile(hooksPath, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}

	if err := installEndpointHookTarget("cortex", cfg); err != nil {
		t.Fatalf("installEndpointHookTarget(cortex): %v", err)
	}
	written, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatalf("install did not write %s: %v", hooksPath, err)
	}
	if !strings.Contains(string(written), "--platform cortex") || !strings.Contains(string(written), "/usr/local/bin/mine.sh") {
		t.Fatalf("hooks.json after install:\n%s", written)
	}
	opts := endpointhooks.CortexOptions{Level: endpointhooks.LevelUser, LogPath: cfg.LogPath, UserMode: true}
	if !endpointhooks.IsCortexInstalled(opts) {
		t.Fatal("IsCortexInstalled = false after installEndpointHookTarget")
	}

	if err := uninstallEndpointHookTarget("cortex", cfg); err != nil {
		t.Fatalf("uninstallEndpointHookTarget(cortex): %v", err)
	}
	after, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatalf("uninstall removed the hooks file: %v", err)
	}
	var got, want any
	if err := json.Unmarshal(after, &got); err != nil {
		t.Fatalf("hooks.json after uninstall does not parse: %v\n%s", err, after)
	}
	_ = json.Unmarshal([]byte(original), &want)
	gotJSON, _ := json.Marshal(got)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("uninstall did not restore the file:\nwant %s\ngot  %s", wantJSON, gotJSON)
	}
}

// A project install writes Cortex Code's own `.cortex/settings.json`, never Claude Code's
// `.claude/settings.json` beside it, and says it runs only in a trusted folder.
func TestEndpointHooksCortexProjectLevel(t *testing.T) {
	_, _, cfg := cortexCLIHome(t)
	project := t.TempDir()
	t.Chdir(project)
	endpointOpts.hookLevel = "project"

	if err := installEndpointHookTarget("cortex", cfg); err != nil {
		t.Fatalf("project install: %v", err)
	}
	if _, err := os.Stat(filepath.Join(project, ".cortex", "settings.json")); err != nil {
		t.Fatalf("project install did not write .cortex/settings.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(project, ".claude")); !os.IsNotExist(err) {
		t.Fatal("project install wrote into .claude")
	}
	status := endpointhooks.CortexHookStatus(endpointhooks.CortexOptions{Level: endpointhooks.LevelProject, LogPath: cfg.LogPath, UserMode: true})
	if !status.Installed || !strings.Contains(status.Message, "trusted") {
		t.Fatalf("project status = %#v, want installed with the trust caveat", status)
	}
}

func TestCortexHookTargetSpellings(t *testing.T) {
	for spelling, want := range map[string]string{
		"cortex": "cortex", "cortex-code": "cortex", "cortex_code": "cortex", " Cortex-Code ": "cortex",
		"snowflake-cortex-code": "cortex",
		// The vendor and its other products called Cortex are not this agent.
		"snowflake": "", "snowflake-cortex": "", "cortex-analyst": "", "cortex-search": "", "cortex-xdr": "",
	} {
		hook, ok := normalizeHookTarget(spelling)
		target, endpointOK := normalizeEndpointTarget(spelling)
		if want == "" {
			if ok || endpointOK {
				t.Errorf("%q resolved to %q / %+v; it does not name Cortex Code", spelling, hook, target)
			}
			continue
		}
		if !ok || hook != want {
			t.Errorf("normalizeHookTarget(%q) = %q, %t; want %q", spelling, hook, ok, want)
		}
		if !endpointOK || target.Name != want || target.Kind != endpointTargetHook {
			t.Errorf("normalizeEndpointTarget(%q) = %+v, %t; want the %s hook target", spelling, target, endpointOK, want)
		}
	}
}

// Discovery reads the file the installer writes and has to agree with it about "installed", and
// report a file the installer refuses as misconfigured rather than missing.
func TestCortexDiscoveryTracksTheInstall(t *testing.T) {
	_, hooksPath, cfg := cortexCLIHome(t)
	row := func(t *testing.T) harness.Harness {
		t.Helper()
		for _, h := range harness.DiscoverAll() {
			if h.Name == "cortex_code" {
				return h
			}
		}
		t.Fatal("cortex_code is missing from endpoint discovery")
		return harness.Harness{}
	}

	if h := row(t); h.TelemetryStatus != harness.TelemetryMissing || h.ConfigPath != hooksPath {
		t.Fatalf("discovery before install = %q at %q, want missing at %q", h.TelemetryStatus, h.ConfigPath, hooksPath)
	}
	if err := installEndpointHookTarget("cortex", cfg); err != nil {
		t.Fatalf("install: %v", err)
	}
	if h := row(t); h.TelemetryStatus != harness.TelemetryEnabled || !h.Detected {
		t.Fatalf("discovery after install = %q detected=%t (%s), want enabled and detected from the directory", h.TelemetryStatus, h.Detected, h.Message)
	}

	data, _ := os.ReadFile(hooksPath)
	var doc map[string]any
	_ = json.Unmarshal(data, &doc)
	doc["disableAllHooks"] = true
	data, _ = json.Marshal(doc)
	if err := os.WriteFile(hooksPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	if h := row(t); h.TelemetryStatus != harness.TelemetryDisabled || !strings.Contains(h.Message, "disableAllHooks") {
		t.Fatalf("discovery with disableAllHooks = %q (%s), want disabled naming the switch", h.TelemetryStatus, h.Message)
	}

	if err := os.WriteFile(hooksPath, []byte(`{"hooks":`), 0600); err != nil {
		t.Fatal(err)
	}
	if h := row(t); h.TelemetryStatus != harness.TelemetryMisconfigured {
		t.Fatalf("discovery of a file that does not parse = %q (%s), want misconfigured", h.TelemetryStatus, h.Message)
	}
	if err := installEndpointHookTarget("cortex", cfg); err == nil {
		t.Fatal("install replaced a hooks.json that does not parse")
	}
}

// Named explicitly, a Cortex Code hooks.json Beacon cannot parse is an error; swept up by --all it
// is skipped with a warning, and the targets after Cortex Code still install and uninstall.
func TestHooksSweepSkipsUnparsableCortexHooks(t *testing.T) {
	home, hooksPath, cfg := cortexCLIHome(t)
	t.Setenv("KIRO_HOME", "")
	if err := os.MkdirAll(filepath.Dir(hooksPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hooksPath, []byte(`{"hooks": `), 0600); err != nil {
		t.Fatal(err)
	}
	kiroHooks := filepath.Join(home, ".kiro", "hooks", "beacon-endpoint.json")

	var warnings bytes.Buffer
	var unreadable *endpointhooks.UnreadableConfigError
	if err := installEndpointHookTargets(&warnings, []string{"cortex", "kiro"}, cfg, false); !errors.As(err, &unreadable) {
		t.Fatalf("explicit install err = %v, want UnreadableConfigError", err)
	}
	if err := uninstallEndpointHookTargets(&warnings, []string{"cortex"}, cfg, false); !errors.As(err, &unreadable) {
		t.Fatalf("explicit uninstall err = %v, want UnreadableConfigError", err)
	}
	if warnings.Len() != 0 {
		t.Fatalf("explicit targets warned instead of failing: %q", warnings.String())
	}

	if err := installEndpointHookTargets(&warnings, []string{"cortex", "kiro"}, cfg, true); err != nil {
		t.Fatalf("install sweep err = %v, want cortex skipped", err)
	}
	if _, err := os.Stat(kiroHooks); err != nil {
		t.Fatalf("the target after cortex was not installed: %v", err)
	}
	if err := uninstallEndpointHookTargets(&warnings, []string{"cortex", "kiro"}, cfg, true); err != nil {
		t.Fatalf("uninstall sweep err = %v, want cortex skipped", err)
	}
	if _, err := os.Stat(kiroHooks); !os.IsNotExist(err) {
		t.Fatalf("the target after cortex was not uninstalled: %v", err)
	}
	if got := strings.Count(warnings.String(), "Warning: skipped Cortex Code"); got != 2 {
		t.Fatalf("warnings = %q, want one per sweep", warnings.String())
	}
	if data, _ := os.ReadFile(hooksPath); string(data) != `{"hooks": ` {
		t.Fatalf("the unparsable hooks.json was rewritten: %q", data)
	}
}
