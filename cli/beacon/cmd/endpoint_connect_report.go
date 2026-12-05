package cmd

import (
	"io"
	"os"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/agentreport"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/telemetry"
)

// The first impression of Beacon Cloud should not wait for the next finding. Connect has just read
// the last 30 days of sessions into the runtime log (the session backfill), so it summarizes them
// on the spot: which agents and models ran, what they cost, which credential stores they read, and
// the top findings. The report is built locally and offline from the same log the forwarder is
// about to upload, so it is on screen before the first upload lands in the dashboard.

// connectReportEnv set to 0 turns the report off, for scripts that parse connect's output.
const connectReportEnv = "BEACON_CONNECT_REPORT"

// connectReportBuild is a seam for tests.
var connectReportBuild = buildAgentReport

func connectReportEnabled() bool {
	return strings.TrimSpace(os.Getenv(connectReportEnv)) != "0"
}

// printConnectReport prints the brief agent report over the backfill window, then how to see the
// whole of it. It never fails connect: the device is enrolled and forwarding by now, and a report
// that cannot be built only costs this one view. It reports whether it printed one, and the report.
//
// started is when connect began, so cli_agent_report_shown can say how long the person waited
// from running connect to seeing what their agents did.
func printConnectReport(out io.Writer, userMode bool, logPath string, started time.Time) (agentreport.Report, bool) {
	if !connectReportEnabled() || strings.TrimSpace(logPath) == "" {
		return agentreport.Report{}, false
	}
	until := installTelemetryNow()
	report, err := connectReportBuild(agentReportRequest{
		UserMode: userMode,
		LogPath:  logPath,
		Since:    until.Add(-endpointBackfillWindow),
		Until:    until,
	})
	if err != nil {
		return report, false
	}
	if report.Events == 0 {
		agentReportTelemetry(telemetry.ReportSourceConnect, report, false, installTelemetryNow().Sub(started))
		return report, false
	}
	_, _ = io.WriteString(out, "\n")
	agentreport.RenderText(out, report, agentreport.RenderOptions{Brief: true})
	_, _ = io.WriteString(out, "Full report: beacon report"+systemFlagSuffix(userMode)+" (add --intel to check MCP servers and skills against Beacon Intel)\n")
	agentReportTelemetry(telemetry.ReportSourceConnect, report, true, installTelemetryNow().Sub(started))
	return report, true
}

func systemFlagSuffix(userMode bool) string {
	if userMode {
		return ""
	}
	return " --system"
}
