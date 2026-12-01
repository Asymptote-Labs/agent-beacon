package diagnostics

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/rulestore"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
)

func TestCheckFileRequiredOptionalAndDirectory(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")

	if check := checkFile("required", missing, true); check.Status != "fail" || check.Severity != "medium" {
		t.Fatalf("required missing check = %#v", check)
	}
	if check := checkFile("optional", missing, false); check.Status != "warn" || check.Severity != "low" {
		t.Fatalf("optional missing check = %#v", check)
	}
	if check := checkFile("dir", dir, true); check.Status != "fail" || check.Severity != "medium" {
		t.Fatalf("directory check = %#v", check)
	}

	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("ok"), 0644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if check := checkFile("file", file, true); check.Status != "ok" || check.Severity != "info" {
		t.Fatalf("file check = %#v", check)
	}
}

func TestCheckLogPermissions(t *testing.T) {
	// Mode bits are the POSIX form of this question; Windows answers it through the ACL and the
	// per-user write test instead, both of which need a real Windows host to exercise.
	testenv.RequirePOSIXFileModes(t)
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")

	if check := checkLogPermissions(logPath, false); check.Status != "warn" || check.Severity != "low" {
		t.Fatalf("missing log permissions check = %#v", check)
	}

	// 0644 is owner-write only. In system mode the owner is root and the hooks are not, so this is
	// a log no hook can append to -- their events are lost silently. This case asserted "ok" until
	// the check learned to ask whether a *non-root* process can write, rather than whether anyone
	// can.
	if err := os.WriteFile(logPath, []byte("{}\n"), 0644); err != nil {
		t.Fatalf("write log: %v", err)
	}
	if check := checkLogPermissions(logPath, false); check.Status != "fail" || check.Evidence != "not_writable_by_hooks" {
		t.Fatalf("0644 log permissions check = %#v", check)
	}

	// 0666 is what install actually creates, and the only mode that lets the root collector and
	// the user's hooks share one file.
	if err := os.Chmod(logPath, 0666); err != nil {
		t.Fatalf("chmod writable log: %v", err)
	}
	if check := checkLogPermissions(logPath, false); check.Status != "ok" {
		t.Fatalf("0666 log permissions check = %#v", check)
	}

	// 0200 is owner-write, no read for anyone. Previously reported as a low-severity readability
	// warning; the more serious half is that hooks cannot write it either.
	if err := os.Chmod(logPath, 0200); err != nil {
		t.Fatalf("chmod unreadable log: %v", err)
	}
	if check := checkLogPermissions(logPath, false); check.Status != "fail" || check.Evidence != "not_writable_by_hooks" {
		t.Fatalf("0200 log permissions check = %#v", check)
	}

	if err := os.Chmod(logPath, 0444); err != nil {
		t.Fatalf("chmod non-writable log: %v", err)
	}
	if check := checkLogPermissions(logPath, false); check.Status != "fail" || check.Severity != "high" || check.Evidence != "not_writable" {
		t.Fatalf("0444 log permissions check = %#v", check)
	}
}

func TestRunAndHasFailures(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	cfg := endpointconfig.Default(true, filepath.Join(home, ".beacon", "endpoint", "logs", "runtime.jsonl"))
	if _, err := endpointconfig.Save(cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(cfg.Collector.ConfigPath), 0755); err != nil {
		t.Fatalf("mkdir collector dir: %v", err)
	}
	if err := os.WriteFile(cfg.Collector.ConfigPath, []byte("receivers: {}\n"), 0644); err != nil {
		t.Fatalf("write collector config: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(cfg.LogPath), 0755); err != nil {
		t.Fatalf("mkdir log dir: %v", err)
	}
	if err := os.WriteFile(cfg.LogPath, []byte("{}\n"), 0644); err != nil {
		t.Fatalf("write log: %v", err)
	}
	// Run names the service-definition check after whichever manager the host actually uses, so
	// the fixture has to satisfy that manager rather than a hardcoded one. Keying off GOOS was
	// enough while launchd was the only backend; it made this test pass on any host without
	// systemd and fail on a GitHub runner, where systemd genuinely is PID 1 and a unit check runs
	// that nothing had created a unit for.
	if path := serviceUnitPathForTest(true); path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatalf("mkdir service dir: %v", err)
		}
		if err := os.WriteFile(path, []byte("# fixture\n"), 0644); err != nil {
			t.Fatalf("write service definition: %v", err)
		}
	}

	checks := Run(cfg)
	if HasFailures(checks) {
		t.Fatalf("expected no failures, got %#v", checks)
	}
	if !HasFailures([]Check{{Name: "x", Status: "fail"}}) {
		t.Fatal("expected HasFailures to report failed check")
	}
}

// serviceUnitPathForTest is the definition file the host's own service manager expects, or empty
// when it has none -- the supervised backend has no unit file, so there is nothing to create.
func serviceUnitPathForTest(userMode bool) string {
	mgr := service.Manager{UserMode: userMode}
	switch mgr.ResolvedKind() {
	case service.KindLaunchd, service.KindSystemd:
		path, err := mgr.UnitPath()
		if err != nil {
			return ""
		}
		return path
	}
	return ""
}

// Install, repair, and doctor all tell the user how to give the collector logout persistence, and
// the user should get the same command from each. They used to write it out independently, which
// is how a command meant for copy-and-paste drifts between the places that print it.
func TestLingerCheckOffersTheSharedRemediation(t *testing.T) {
	u, err := user.Current()
	if err != nil || u.Username == "" {
		t.Skip("needs a resolvable current user")
	}
	check := lingerCheck()
	if check.Status == StatusOK {
		// Linger is already on for this user, so there is nothing to remediate.
		if check.Action != "" {
			t.Errorf("an enabled linger needs no action, got %q", check.Action)
		}
		return
	}
	if check.Evidence == "linger_unknown" {
		t.Skip("linger state is unverifiable on this host")
	}
	if want := service.LingerRemediation(u.Username); check.Action != want {
		t.Errorf("doctor action = %q, want the shared remediation %q", check.Action, want)
	}
}

func TestLaunchAgentVolumeCheck(t *testing.T) {
	onBoot := launchAgentVolumeCheck(service.LaunchAgentVolume{PlistDir: "/Users/test/Library/LaunchAgents"})
	if onBoot.Status != StatusOK || onBoot.Evidence != "launch_agents_startup_volume" {
		t.Fatalf("startup-volume check = %#v", onBoot)
	}

	staged := launchAgentVolumeCheck(service.LaunchAgentVolume{
		PlistDir:   "/Volumes/Ext/Library/LaunchAgents",
		External:   true,
		StagingDir: "/var/folders/xx/T/beacon-launchd-502",
		Reason:     "/Volumes/Ext/Library/LaunchAgents is on a different volume than /Users",
	})
	if staged.Status != StatusWarn || staged.Severity != SeverityMedium ||
		staged.Evidence != "launch_agents_external_volume_staged" ||
		staged.Action != "beacon endpoint repair --user" ||
		!strings.Contains(staged.Message, "/var/folders/xx/T/beacon-launchd-502") ||
		!strings.Contains(staged.Message, "not guaranteed") {
		t.Fatalf("staged external-volume check = %#v", staged)
	}

	unstaged := launchAgentVolumeCheck(service.LaunchAgentVolume{
		PlistDir:     "/Volumes/Ext/Library/LaunchAgents",
		External:     true,
		StagingError: "/private/tmp/beacon-launchd-502 is mode 770",
		Reason:       "/Volumes/Ext/Library/LaunchAgents is under /Volumes",
	})
	if unstaged.Status != StatusFail || unstaged.Evidence != "launch_agents_external_volume_unstaged" ||
		!strings.Contains(unstaged.Action, "--no-start") || !strings.Contains(unstaged.Action, "launchctl bootstrap gui/") ||
		!strings.Contains(unstaged.Message, "mode 770") {
		t.Fatalf("unstaged external-volume check = %#v", unstaged)
	}
}

// Doctor says whether the writers can use the rules store's excerpt plan, and how to write it
// again when they cannot: a store with none, one with a plan they refuse, and one repair wrote.
func TestDoctorChecksTheExcerptPlan(t *testing.T) {
	home := t.TempDir()
	testenv.SetHome(t, home)
	cfg := endpointconfig.Default(true, filepath.Join(home, ".beacon", "endpoint", "logs", "runtime.jsonl"))
	store := filepath.Join(endpointconfig.BaseDir(true), "rules")
	planCheck := func() Check {
		t.Helper()
		for _, check := range Run(cfg) {
			if check.Name == "excerpt_plan" {
				return check
			}
		}
		t.Fatal("doctor ran no excerpt_plan check")
		return Check{}
	}
	if check := planCheck(); check.Status != StatusWarn || check.Evidence != "excerpt_plan_missing" || check.Action != "beacon endpoint repair --user" {
		t.Fatalf("no plan: %#v", check)
	}
	if err := os.MkdirAll(store, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(textscan.PlanPath(store), []byte(`{"version": 99}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if check := planCheck(); check.Status != StatusWarn || check.Evidence != "excerpt_plan_unusable" || !strings.Contains(check.Message, "version 99") {
		t.Fatalf("a plan of another format: %#v", check)
	}
	if _, err := rulestore.EnsureStore(store); err != nil {
		t.Fatal(err)
	}
	if check := planCheck(); check.Status != StatusOK {
		t.Fatalf("the plan install writes: %#v", check)
	}
}
