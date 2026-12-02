package cmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/asymptote"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
)

const deniedReason = "Access is denied."

func statusFixture(svc service.Status, cloud asymptote.ManagedIngestStatus, checks ...diagnostics.Check) lifecycle.Status {
	return lifecycle.Status{Version: "test", Service: svc, ManagedIngest: cloud, Diagnostics: checks}
}

// Issue #1395: a status that could not be read must say unknown, and one that was read and is
// false must keep saying false.
func TestEndpointStatusSeparatesUnknownFromFalse(t *testing.T) {
	old := endpointOpts
	t.Cleanup(func() { endpointOpts = old })
	endpointOpts.userMode, endpointOpts.systemMode = false, true

	denied := service.Status{Label: "BeaconCollector", Unknown: true, Message: "open the Windows Service Control Manager (this needs an elevated shell): " + deniedReason}
	tests := []struct {
		name          string
		status        lifecycle.Status
		want          []string
		wantAbsent    []string
		wantJSON      []string
		wantJSONAbsnt []string
	}{
		{
			name: "permission denied everywhere",
			status: statusFixture(denied, asymptote.ManagedIngestStatus{Unknown: true, Message: "open enrollment.json: " + deniedReason},
				diagnostics.Check{Name: "runtime_log", Status: diagnostics.StatusUnknown, Message: "CreateFile runtime.jsonl: " + deniedReason}),
			want: []string{
				"Service: unknown (open the Windows Service Control Manager",
				"Diagnostic: runtime_log unknown (CreateFile runtime.jsonl: " + deniedReason,
				"Beacon Cloud: unknown (open enrollment.json: " + deniedReason + ")",
				"Some checks are unknown because this account cannot read them; run `beacon endpoint status --system` " + elevatedRunHint(),
			},
			wantAbsent:    []string{"loaded=false", "running=false", "not connected", "fail"},
			wantJSON:      []string{`"unknown":true`, `"loaded":false`, `"running":false`, `"status":"unknown"`},
			wantJSONAbsnt: []string{`"status":"fail"`},
		},
		{
			name:          "genuinely stopped and not connected",
			status:        statusFixture(service.Status{Label: "BeaconCollector", Message: "service state: stopped"}, asymptote.ManagedIngestStatus{Message: "disconnected; credentials kept"}),
			want:          []string{"Service: loaded=false running=false (service state: stopped)", "Beacon Cloud: not connected (disconnected; credentials kept)"},
			wantAbsent:    []string{"unknown", "Some checks"},
			wantJSON:      []string{`"loaded":false`, `"running":false`},
			wantJSONAbsnt: []string{`"unknown"`},
		},
		{
			name: "running and connected",
			status: statusFixture(service.Status{Label: "BeaconCollector", Loaded: true, Running: true},
				asymptote.ManagedIngestStatus{Enabled: true, DeviceID: "dev-1", Forwarder: service.Status{Loaded: true, Running: true}}),
			want:          []string{"Service: loaded=true running=true", "Beacon Cloud: connected as device dev-1; forwarder loaded=true running=true"},
			wantAbsent:    []string{"unknown", "Some checks"},
			wantJSON:      []string{`"loaded":true`, `"running":true`},
			wantJSONAbsnt: []string{`"unknown"`},
		},
		{
			name: "connected with an unreadable forwarder",
			status: statusFixture(service.Status{Label: "BeaconCollector", Loaded: true, Running: true},
				asymptote.ManagedIngestStatus{Enabled: true, DeviceID: "dev-1", Forwarder: service.Status{Unknown: true, Message: deniedReason}}),
			want:       []string{"Beacon Cloud: connected as device dev-1; forwarder unknown", "Some checks are unknown"},
			wantAbsent: []string{"forwarder loaded=false"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := writeEndpointStatus(&out, tc.status); err != nil {
				t.Fatal(err)
			}
			for _, want := range tc.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("output missing %q:\n%s", want, out.String())
				}
			}
			for _, absent := range tc.wantAbsent {
				if strings.Contains(out.String(), absent) {
					t.Errorf("output must not contain %q:\n%s", absent, out.String())
				}
			}
			encoded, err := json.Marshal(tc.status)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range tc.wantJSON {
				if !strings.Contains(string(encoded), want) {
					t.Errorf("JSON missing %s: %s", want, encoded)
				}
			}
			for _, absent := range tc.wantJSONAbsnt {
				if strings.Contains(string(encoded), absent) {
					t.Errorf("JSON must not contain %s: %s", absent, encoded)
				}
			}
		})
	}
}

func TestUnknownStatusHintNamesTheModeItRuns(t *testing.T) {
	if got := unknownStatusHint(true); strings.Contains(got, "--system") {
		t.Errorf("user-mode hint must not name --system: %q", got)
	}
	if got := unknownStatusHint(false); !strings.Contains(got, "`beacon endpoint status --system`") {
		t.Errorf("system-mode hint must name --system: %q", got)
	}
}

// Doctor reads the same status, so a check it could not run is a warning to look again with more
// permission, never a failure and never a repair.
func TestDoctorTreatsUnknownAsAWarningWithoutARepair(t *testing.T) {
	unknown := diagnostics.Check{Name: "runtime_log", Status: diagnostics.StatusUnknown, Evidence: "permission_denied"}
	if got := aggregateCheckStatus([]diagnostics.Check{unknown}); got != diagnostics.StatusWarn {
		t.Errorf("aggregate = %q, want warn", got)
	}
	if got := aggregateCheckStatus([]diagnostics.Check{unknown, {Status: diagnostics.StatusFail}}); got != diagnostics.StatusFail {
		t.Errorf("a failure still wins: %q", got)
	}
	if failures, warnings := checkCounts([]diagnostics.Check{unknown}); failures != 0 || warnings != 1 {
		t.Errorf("counts = %d failures, %d warnings, want 0 and 1", failures, warnings)
	}

	plan := planDoctorFixes(doctorResult{Checks: []diagnostics.Check{
		unknown,
		{Name: "collector_config", Status: diagnostics.StatusUnknown, Evidence: "permission_denied"},
		{Name: "service", Status: diagnostics.StatusUnknown, Evidence: "service_state_unknown"},
	}}, lifecycle.Status{})
	if len(plan.Fixes) != 0 || len(plan.Skipped) != 0 {
		t.Errorf("unknown checks must plan neither a fix nor a skip: %+v", plan)
	}

	check := serviceCheck(lifecycle.Status{Service: service.Status{Unknown: true, Message: deniedReason}})
	if check.Status != diagnostics.StatusUnknown || check.Evidence != "service_state_unknown" || check.Action != "" {
		t.Errorf("service check for an unreadable service = %+v", check)
	}
	if check := serviceCheck(lifecycle.Status{}); check.Status != diagnostics.StatusWarn || check.Evidence != "service_not_loaded" {
		t.Errorf("a service read as not loaded still warns with a repair: %+v", check)
	}
}

// An unreadable log is not a log with the wrong mode: the advice for it must never be a chmod, and
// --fix plans nothing for it.
func TestActionForUnknownChecksAsksToRerunElevated(t *testing.T) {
	for _, name := range []string{"runtime_log", "runtime_log_permissions", "collector_config"} {
		check := diagnostics.Check{Name: name, Target: "/var/log/beacon/runtime.jsonl", Status: diagnostics.StatusUnknown, Evidence: "permission_denied"}
		for userMode, want := range map[bool]string{
			false: diagnostics.ElevatedCommand("beacon endpoint doctor --system"),
			true:  "check that this account owns /var/log/beacon/runtime.jsonl, then run beacon endpoint doctor again",
		} {
			got := actionForCheck(check, lifecycle.RuntimeLogSource{EffectiveUserMode: userMode})
			if got != want || strings.Contains(got, "chmod") || strings.Contains(got, "--fix") || (userMode && strings.Contains(got, "--system")) {
				t.Errorf("%s (user mode %t): action = %q, want %q", name, userMode, got, want)
			}
		}
	}
	// A check that was read keeps its own advice.
	missing := diagnostics.Check{Name: "runtime_log", Status: diagnostics.StatusWarn, Evidence: "missing_optional_file"}
	if got := actionForCheck(missing, lifecycle.RuntimeLogSource{}); got != "beacon endpoint doctor --fix" {
		t.Errorf("missing runtime log action = %q", got)
	}
	notWritable := diagnostics.Check{Name: "runtime_log_permissions", Target: "/x", Status: diagnostics.StatusFail, Evidence: "not_writable_by_hooks"}
	if got := actionForCheck(notWritable, lifecycle.RuntimeLogSource{}); got != "chmod 666 /x" {
		t.Errorf("not-writable action = %q", got)
	}
}
