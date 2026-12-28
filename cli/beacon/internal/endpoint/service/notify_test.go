package service

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func TestNotifyUnitRenderGoldenFiles(t *testing.T) {
	cases := []struct {
		name   string
		golden string
		got    string
	}{
		{
			name:   "macOS LaunchAgent plist",
			golden: filepath.Join("testdata", "notify.plist"),
			got: notifyPlist(
				NotifyLabel,
				"/usr/local/bin/beacon",
				notifyWatchArgs("/Users/alice/.beacon/endpoint/logs/runtime.jsonl"),
				"/Users/alice/Library/Logs/Beacon/com.beacon.endpoint.notify.out",
				"/Users/alice/Library/Logs/Beacon/com.beacon.endpoint.notify.err",
				nil,
			),
		},
		{
			name:   "Linux systemd user service",
			golden: filepath.Join("testdata", "notify.service"),
			got: notifyServiceUnit(
				"/usr/local/bin/beacon",
				notifyWatchArgs("/home/alice/.beacon/endpoint/logs/runtime.jsonl"),
				nil,
			),
		},
		{
			name:   "Windows Task Scheduler logon XML",
			golden: filepath.Join("testdata", "notify.task.xml"),
			got: notifyTaskDefinition(
				`C:\Users\Alice Smith\bin\beacon.exe`,
				notifyWatchArgs(`C:\Users\Alice Smith\.beacon\endpoint\logs\runtime.jsonl`),
				"S-1-5-21-1-2-3-1001",
			),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantBytes, err := os.ReadFile(tc.golden)
			if err != nil {
				t.Fatalf("read golden %s: %v", tc.golden, err)
			}
			want := strings.ReplaceAll(string(wantBytes), "\r\n", "\n")
			if tc.got != want {
				t.Fatalf("rendered unit does not match %s\ngot:\n%s\nwant:\n%s", tc.golden, tc.got, want)
			}
		})
	}
}

func TestNotifyUnitPathsFollowBackend(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("launchd and systemd unit paths are POSIX-only")
	}
	home := t.TempDir()
	testenv.SetHome(t, home)

	gotLaunchd, err := (NotifyManager{Kind: KindLaunchd}).UnitPath()
	if err != nil {
		t.Fatal(err)
	}
	wantLaunchd := filepath.Join(home, "Library", "LaunchAgents", NotifyLabel+".plist")
	if gotLaunchd != wantLaunchd {
		t.Fatalf("launchd UnitPath = %q, want %q", gotLaunchd, wantLaunchd)
	}

	gotSystemd, err := (NotifyManager{Kind: KindSystemd}).UnitPath()
	if err != nil {
		t.Fatal(err)
	}
	wantSystemd := filepath.Join(home, ".config", "systemd", "user", NotifySystemdUnit)
	if gotSystemd != wantSystemd {
		t.Fatalf("systemd UnitPath = %q, want %q", gotSystemd, wantSystemd)
	}
}

func TestNotifyRefusesSupervisedMode(t *testing.T) {
	m := NotifyManager{Kind: KindSupervised}
	if m.Supported() {
		t.Fatal("supervised mode must not report support for NotifyManager")
	}
	if !strings.Contains(m.UnsupportedReason(), "beacon notify watch") {
		t.Fatalf("unsupported reason should mention `beacon notify watch`: %s", m.UnsupportedReason())
	}
	if _, err := m.WriteUnit("/usr/local/bin/beacon", ""); err == nil {
		t.Fatal("WriteUnit must fail when unsupported")
	}
	if err := m.Load(); err == nil {
		t.Fatal("Load must fail when unsupported")
	}
	if err := m.Unload(); err != nil {
		t.Fatalf("Unload must be a no-op when unsupported, got %v", err)
	}
}

func TestNotifyWindowsTaskLifecycle(t *testing.T) {
	fake := useFakeTaskScheduler(t)
	home := t.TempDir()
	testenv.SetHome(t, home)

	job := NotifyManager{Kind: KindWindowsService}
	if !job.Supported() {
		t.Fatalf("expected Task Scheduler support: %s", job.UnsupportedReason())
	}
	if got := job.Label(); got != "BeaconNotify.CORP_bob" {
		t.Fatalf("Label = %q, want BeaconNotify.CORP_bob", got)
	}

	path, err := job.WriteUnit(`C:\bin\beacon.exe`, `C:\Users\bob\.beacon\endpoint\logs\runtime.jsonl`)
	if err != nil {
		t.Fatalf("WriteUnit: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	xmlText := decodeUTF16LE(t, data)
	for _, want := range []string{
		"<LogonTrigger>",
		"<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>",
		`--headless C:\bin\beacon.exe notify watch --user --log-path C:\Users\bob\.beacon\endpoint\logs\runtime.jsonl`,
	} {
		if !strings.Contains(xmlText, want) {
			t.Fatalf("Windows notify task missing %q:\n%s", want, xmlText)
		}
	}

	fake.calls = nil
	if err := job.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(fake.calls) != 3 ||
		!strings.HasPrefix(fake.calls[0], "/Create /TN BeaconNotify.CORP_bob") ||
		fake.calls[1] != "/End /TN BeaconNotify.CORP_bob" ||
		fake.calls[2] != "/Run /TN BeaconNotify.CORP_bob" {
		t.Fatalf("Load calls = %q", fake.calls)
	}

	// Re-loading when no instance is running must tolerate /End returning an error and still /Run.
	fake.calls = nil
	fake.failEnd = true
	if err := job.Load(); err != nil {
		t.Fatalf("Load with not-running /End error: %v", err)
	}
	if len(fake.calls) != 3 || fake.calls[1] != "/End /TN BeaconNotify.CORP_bob" || fake.calls[2] != "/Run /TN BeaconNotify.CORP_bob" {
		t.Fatalf("Load calls (not running) = %q", fake.calls)
	}
	fake.failEnd = false

	if st := job.Status(); !st.Loaded || !st.Running {
		t.Fatalf("Status after Load = %+v", st)
	}

	fake.calls = nil
	if err := job.Unload(); err != nil {
		t.Fatalf("Unload: %v", err)
	}
	if len(fake.tasks) != 0 {
		t.Fatalf("tasks left after Unload: %v", fake.tasks)
	}
	job.RemoveUnits()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("RemoveUnits left %s behind", path)
	}
}
