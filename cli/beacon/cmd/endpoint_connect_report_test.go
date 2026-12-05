package cmd

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/account"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/agentreport"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/asymptote"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
)

// stubConnect makes connect enroll without a network or a forwarder, as the signed-in account.
func stubConnect(t *testing.T) {
	t.Helper()
	originalLoad, originalConnect := connectAccountLoad, connectManagedEndpoint
	originalConnectOpts, originalEndpointOpts := connectOpts, endpointOpts
	t.Cleanup(func() {
		connectAccountLoad, connectManagedEndpoint = originalLoad, originalConnect
		connectOpts, endpointOpts = originalConnectOpts, originalEndpointOpts
	})
	connectOpts.privacyMode = "standard"
	connectAccountLoad = func() (*account.Session, error) {
		return &account.Session{
			BaseURL: "https://beacon.sh", AccessToken: "bcn_cli_secret", ExpiresAt: time.Now().Add(time.Hour),
			Scopes: []string{account.ScopeProfileRead, account.ScopeDeviceEnroll},
		}, nil
	}
	connectManagedEndpoint = func(_ context.Context, options asymptote.ConnectOptions) (*asymptote.ConnectResult, error) {
		return &asymptote.ConnectResult{
			Enrollment:     asymptote.Enrollment{DeviceID: "dev-1", DashboardURL: "https://beacon.sh", PrivacyMode: options.PrivacyMode},
			Forwarder:      "test",
			ForwarderState: service.Status{Loaded: true, Running: true},
		}, nil
	}
}

func runStubbedConnect(t *testing.T, logPath string) string {
	t.Helper()
	var out bytes.Buffer
	command := &cobra.Command{}
	command.SetOut(&out)
	command.SetErr(&out)
	if err := connectEndpoint(command, true, logPath, true); err != nil {
		t.Fatalf("connect: %v\n%s", err, out.String())
	}
	return out.String()
}

func TestConnectPrintsTheAgentReportRightAfterEnrolling(t *testing.T) {
	logPath := reportFixture(t, "")
	t.Setenv(connectReportEnv, "")
	stubConnect(t)
	out := runStubbedConnect(t, logPath)

	connected := strings.Index(out, "Connected to Beacon Cloud as device dev-1")
	report := strings.Index(out, "What your AI agents did in the last 30 days")
	next := strings.Index(out, "Next:")
	if connected < 0 || report < connected || next < report {
		t.Fatalf("want the report between the connected line and Next:\n%s", out)
	}
	for _, want := range []string{"Agents read credentials 1 time in 1 session: AWS shared credentials file.", "Full report: beacon report (add --intel"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// Connect's report is the brief form, offline: no sections, no Intel.
	if strings.Contains(out, "\nMCP servers\n") || strings.Contains(out, "[Intel:") {
		t.Errorf("connect printed the full report:\n%s", out)
	}
	if strings.Contains(out, "alice") {
		t.Errorf("connect's report quotes a path:\n%s", out)
	}
}

func TestConnectReportNeverFailsConnect(t *testing.T) {
	stubConnect(t)
	t.Setenv(connectReportEnv, "")
	original := connectReportBuild
	t.Cleanup(func() { connectReportBuild = original })
	connectReportBuild = func(agentReportRequest) (agentreport.Report, error) {
		return agentreport.Report{}, errors.New("rule store unreadable")
	}
	out := runStubbedConnect(t, filepath.Join(t.TempDir(), "runtime.jsonl"))
	if strings.Contains(out, "What your AI agents did") || strings.Contains(out, "rule store unreadable") {
		t.Errorf("a failed report should print nothing:\n%s", out)
	}
	if !strings.Contains(out, "Next:") {
		t.Errorf("connect stopped early:\n%s", out)
	}
}

func TestConnectReportIsQuietWithoutActivityOrWhenTurnedOff(t *testing.T) {
	stubConnect(t)
	called := 0
	original := connectReportBuild
	t.Cleanup(func() { connectReportBuild = original })
	connectReportBuild = func(in agentReportRequest) (agentreport.Report, error) {
		called++
		if got := in.Until.Sub(in.Since); got != endpointBackfillWindow {
			t.Errorf("window = %v, want the backfill's %v", got, endpointBackfillWindow)
		}
		if in.Intel != nil {
			t.Error("connect asked Beacon Intel; only an explicit --intel may")
		}
		return agentreport.Report{}, nil
	}
	t.Setenv(connectReportEnv, "")
	if out := runStubbedConnect(t, "/tmp/runtime.jsonl"); strings.Contains(out, "What your AI agents did") {
		t.Errorf("an empty window printed a report:\n%s", out)
	}
	t.Setenv(connectReportEnv, "0")
	runStubbedConnect(t, "/tmp/runtime.jsonl")
	if called != 1 {
		t.Errorf("report built %d times, want once: BEACON_CONNECT_REPORT=0 skips it", called)
	}
}
