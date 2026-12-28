package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/notify"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func resetNotifyOpts(t *testing.T) {
	t.Helper()
	prev := notifyOpts
	notifyOpts = struct {
		userMode          bool
		systemMode        bool
		logPath           string
		rulesDir          string
		dashboardURL      string
		approvalWait      time.Duration
		longTaskThreshold time.Duration
		rateLimit         time.Duration
		jsonOutput        bool
	}{
		userMode:          true,
		approvalWait:      notify.DefaultApprovalWait,
		longTaskThreshold: notify.DefaultLongTaskThreshold,
		rateLimit:         notify.DefaultRateLimit,
	}
	t.Cleanup(func() { notifyOpts = prev })
}

func TestNotifyEnableDisableStatusCommands(t *testing.T) {
	resetNotifyOpts(t)

	oldSet, oldStatus := setNotify, getNotifyStatus
	t.Cleanup(func() {
		setNotify = oldSet
		getNotifyStatus = oldStatus
	})

	var calls []bool
	setNotify = func(opts lifecycle.NotifyJobOptions, enabled bool) (lifecycle.NotifyJobResult, error) {
		calls = append(calls, enabled)
		if enabled {
			return lifecycle.NotifyJobResult{Enabled: true, UnitPath: "/fake/com.beacon.endpoint.notify.plist", Loaded: true}, nil
		}
		return lifecycle.NotifyJobResult{Enabled: false, Removed: true}, nil
	}
	getNotifyStatus = func(string) lifecycle.NotifyStatus {
		return lifecycle.NotifyStatus{
			Enabled: true,
			Events:  endpointconfig.NotifyEventDefaults(),
			Job:     service.Status{Label: service.NotifyLabel, Loaded: true, Running: true},
		}
	}

	var out bytes.Buffer
	notifyEnableCmd.SetOut(&out)
	if err := runNotifySet(notifyEnableCmd, true); err != nil {
		t.Fatalf("enable: %v", err)
	}
	if !strings.Contains(out.String(), "com.beacon.endpoint.notify.plist") {
		t.Fatalf("enable output = %q", out.String())
	}

	out.Reset()
	notifyDisableCmd.SetOut(&out)
	if err := runNotifySet(notifyDisableCmd, false); err != nil {
		t.Fatalf("disable: %v", err)
	}
	if !strings.Contains(out.String(), "off") {
		t.Fatalf("disable output = %q", out.String())
	}

	if len(calls) != 2 || !calls[0] || calls[1] {
		t.Fatalf("setNotify calls = %v, want [true false]", calls)
	}

	out.Reset()
	notifyStatusCmd.SetOut(&out)
	if err := runNotifyStatus(notifyStatusCmd, nil); err != nil {
		t.Fatalf("status: %v", err)
	}
	if !strings.Contains(out.String(), "Desktop notifications: on") || !strings.Contains(out.String(), "session_idle=false") {
		t.Fatalf("status output = %q", out.String())
	}

	// --system must be refused.
	notifyOpts.systemMode = true
	if err := runNotifySet(notifyEnableCmd, true); err == nil || !strings.Contains(err.Error(), "user-mode only") {
		t.Fatalf("--system enable err = %v, want user-mode only", err)
	}
}

func TestNotifyWatchFollowsRuntimeLogWithFakeNotifier(t *testing.T) {
	resetNotifyOpts(t)
	home := t.TempDir()
	testenv.SetHome(t, home)

	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	if err := os.WriteFile(logPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// Empty rules dir so no baseline rules need to be scanned in this focused follower test.
	rulesDir := t.TempDir()

	var (
		mu   sync.Mutex
		sent []notify.Notification
	)
	gotCh := make(chan notify.Notification, 4)
	oldSender := newNotifySender
	newNotifySender = func(*cobra.Command) notify.Notifier {
		return notify.NotifierFunc(func(_ context.Context, n notify.Notification) error {
			mu.Lock()
			sent = append(sent, n)
			mu.Unlock()
			gotCh <- n
			return nil
		})
	}
	t.Cleanup(func() { newNotifySender = oldSender })

	notifyOpts.logPath = logPath
	notifyOpts.rulesDir = rulesDir
	notifyOpts.approvalWait = 100 * time.Millisecond
	notifyOpts.rateLimit = time.Minute
	// Hosted Beacon account URL must never leak into local desktop notification links.
	t.Setenv("BEACON_DASHBOARD_URL", "https://staging.beacon.sh")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := &cobra.Command{}
	cmd.SetContext(ctx)
	var stderr bytes.Buffer
	cmd.SetErr(&stderr)

	ready := make(chan struct{})
	var readyOnce sync.Once
	oldAfterRead := notifyWatchAfterRead
	notifyWatchAfterRead = func() {
		readyOnce.Do(func() { close(ready) })
	}
	t.Cleanup(func() { notifyWatchAfterRead = oldAfterRead })

	done := make(chan error, 1)
	go func() {
		done <- runNotifyWatch(cmd, nil)
	}()

	// Wait until the follower has opened the log at EOF and completed its initial read pass before
	// appending the event, so slow runners never race wall-clock sleep against setup.
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for watcher initial read pass (stderr=%q)", stderr.String())
	}
	ev := asymptoteobserve.Event{
		Timestamp: asymptoteobserve.FormatTimestamp(time.Now()),
		Event:     asymptoteobserve.EventInfo{ID: "ev-1", Action: "approval.requested"},
		Harness:   asymptoteobserve.HarnessInfo{Name: "claude_code"},
		Session:   &asymptoteobserve.SessionInfo{ID: "sess-live", WorkingDirectory: "/Users/dev/demo"},
		Tool:      &asymptoteobserve.ToolInfo{Name: "Bash"},
		Command:   &asymptoteobserve.CommandInfo{Command: "git push origin main"},
	}
	line, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	select {
	case n := <-gotCh:
		if n.Trigger != notify.TriggerApproval || !strings.Contains(n.Body, "git push origin main") {
			t.Fatalf("unexpected notification: %+v", n)
		}
		if n.OpenURL != "" {
			t.Fatalf("BEACON_DASHBOARD_URL leaked into OpenURL = %q, want empty", n.OpenURL)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for approval notification (stderr=%q)", stderr.String())
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("runNotifyWatch exited with error: %v", err)
	}
}
