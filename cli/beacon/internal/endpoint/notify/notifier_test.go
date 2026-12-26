package notify

import (
	"bytes"
	"context"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func TestBuildPlatformCommandDarwinUsesArgvWithoutInterpolation(t *testing.T) {
	hostile := `"; do shell script "whoami`
	spec, ok := BuildPlatformCommand("darwin", Notification{
		Trigger:  TriggerApproval,
		Title:    "Beacon · " + hostile,
		Subtitle: "Approval waiting",
		Body:     "Run: " + hostile,
	})
	if !ok {
		t.Fatal("darwin should be supported")
	}
	if spec.Name != "osascript" {
		t.Fatalf("name = %q, want osascript", spec.Name)
	}
	if len(spec.Args) != 6 || spec.Args[0] != "-e" || spec.Args[2] != "--" {
		t.Fatalf("args = %q, want [-e script -- body title subtitle]", spec.Args)
	}
	// The AppleScript source must be static and never contain user-derived text.
	if strings.Contains(spec.Args[1], "whoami") {
		t.Fatalf("AppleScript source interpolated untrusted content: %s", spec.Args[1])
	}
	if !strings.Contains(spec.Args[3], "whoami") || !strings.Contains(spec.Args[4], "whoami") {
		t.Fatalf("body/title should be passed as argv elements after --: %q", spec.Args[3:])
	}
}

func TestBuildPlatformCommandLinuxUsesNotifySend(t *testing.T) {
	spec, ok := BuildPlatformCommand("linux", Notification{
		Trigger:  TriggerFinding,
		Urgency:  UrgencyCritical,
		Title:    "Beacon · Claude Code (demo)",
		Subtitle: "HIGH security finding",
		Body:     "[HIGH] Secret exfiltration",
	})
	if !ok {
		t.Fatal("linux should be supported")
	}
	if spec.Name != "notify-send" {
		t.Fatalf("name = %q, want notify-send", spec.Name)
	}
	want := []string{
		"--app-name", "Beacon",
		"--urgency", "critical",
		"--",
		"Beacon · Claude Code (demo) — HIGH security finding",
		"[HIGH] Secret exfiltration",
	}
	if !slices.Equal(spec.Args, want) {
		t.Fatalf("args = %q, want %q", spec.Args, want)
	}
}

func TestBuildPlatformCommandWindowsUsesBurntToastFreeXMLAndEnv(t *testing.T) {
	spec, ok := BuildPlatformCommand("windows", Notification{
		Trigger:  TriggerApproval,
		Title:    `Beacon · Codex ("app")`,
		Subtitle: "Approval waiting",
		Body:     `Run <script> & "cmd"`,
		OpenURL:  "http://127.0.0.1:8787/session.html?id=s1",
	})
	if !ok {
		t.Fatal("windows should be supported")
	}
	if spec.Name != "powershell.exe" {
		t.Fatalf("name = %q, want powershell.exe", spec.Name)
	}
	if strings.Contains(strings.Join(spec.Args, " "), "BurntToast") {
		t.Fatal("windows notifier must not depend on BurntToast")
	}
	if strings.Contains(strings.Join(spec.Args, " "), "CreateToastNotifier('Beacon')") {
		t.Fatal("windows notifier must not use unregistered AUMID 'Beacon'")
	}
	if !strings.Contains(strings.Join(spec.Args, " "), windowsToastAppID) {
		t.Fatalf("windows notifier must use registered AUMID %q", windowsToastAppID)
	}
	if strings.Contains(strings.Join(spec.Args, " "), "<script>") {
		t.Fatal("windows notifier must pass untrusted strings via env, not interpolate into script")
	}
	joinedEnv := strings.Join(spec.Env, "\n")
	for _, want := range []string{
		`BEACON_NOTIFY_TITLE=Beacon · Codex ("app") — Approval waiting`,
		`BEACON_NOTIFY_BODY=Run <script> & "cmd"`,
		`BEACON_NOTIFY_URL=http://127.0.0.1:8787/session.html?id=s1`,
	} {
		if !strings.Contains(joinedEnv, want) {
			t.Fatalf("env missing %q:\n%s", want, joinedEnv)
		}
	}
}

func TestPlatformNotifierMissingToolLogsOnceAndContinues(t *testing.T) {
	var warn bytes.Buffer
	ran := 0
	p := &PlatformNotifier{
		GOOS: "linux",
		LookPath: func(file string) (string, error) {
			return "", &exec.Error{Name: file, Err: exec.ErrNotFound}
		},
		RunCommand: func(context.Context, CommandSpec) error {
			ran++
			return nil
		},
		WarnOut: &warn,
	}

	for i := 0; i < 3; i++ {
		if err := p.Notify(context.Background(), Notification{Title: "Beacon", Body: "hello"}); err != nil {
			t.Fatalf("Notify #%d returned error %v, want nil", i, err)
		}
	}
	if ran != 0 {
		t.Fatalf("RunCommand ran %d times when tool was missing", ran)
	}
	lines := strings.Split(strings.TrimSpace(warn.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "notify-send") {
		t.Fatalf("expected exactly 1 warning naming notify-send, got: %q", warn.String())
	}
}

func TestSessionDashboardURL(t *testing.T) {
	if got := SessionDashboardURL("http://127.0.0.1:8787/", "sess/1 2"); got != "http://127.0.0.1:8787/session.html?id=sess%2F1+2" {
		t.Fatalf("got %q", got)
	}
	if got := SessionDashboardURL("http://localhost:8787", "sess-1"); got != "http://localhost:8787/session.html?id=sess-1" {
		t.Fatalf("localhost got %q", got)
	}
	if got := SessionDashboardURL("http://[::1]:8787", "sess-1"); got != "http://[::1]:8787/session.html?id=sess-1" {
		t.Fatalf("ipv6 loopback got %q", got)
	}
	if got := SessionDashboardURL("", "sess-1"); got != "" {
		t.Fatalf("empty baseURL gave %q", got)
	}
	for _, bad := range []string{
		"javascript:alert(1)",
		"https://beacon.sh",
		"http://beacon.sh",
		"http://example.com:8787",
		"https://127.0.0.1:8787",
		"file:///tmp/session.html",
	} {
		if got := SessionDashboardURL(bad, "sess-1"); got != "" {
			t.Fatalf("SessionDashboardURL(%q) = %q, want empty", bad, got)
		}
	}
}
