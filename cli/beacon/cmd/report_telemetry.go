package cmd

import (
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/agentreport"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/telemetry"
)

// agentReportTelemetry sends cli_agent_report_shown. elapsed is the time to first value from
// connect, and zero from `beacon report`, which leaves duration_ms out.
func agentReportTelemetry(source string, r agentreport.Report, shown bool, elapsed time.Duration) {
	props := map[string]any{
		telemetry.PropSource:              source,
		telemetry.PropHasActivity:         shown && r.Events > 0,
		telemetry.PropAgentsCount:         len(r.Agents),
		telemetry.PropSessionsCount:       r.Sessions,
		telemetry.PropModelsCount:         len(r.Models),
		telemetry.PropMCPServersCount:     len(r.MCPServers),
		telemetry.PropSkillsCount:         len(r.Skills),
		telemetry.PropFindingsCount:       r.Findings.Total,
		telemetry.PropHighFindingsCount:   r.Findings.Critical + r.Findings.High,
		telemetry.PropCredentialReadCount: r.CredentialReads.Reads,
		telemetry.PropRiskyCommandCount:   agentreport.RiskyCommandCount(r),
		telemetry.PropHasSpend:            r.Spend != nil && r.Spend.EffectiveUSD > 0,
		telemetry.PropIntelChecked:        r.IntelChecked,
		telemetry.PropIntelFlaggedCount:   agentreport.IntelFlaggedCount(r),
	}
	if elapsed > 0 {
		props[telemetry.PropDurationMS] = elapsed.Milliseconds()
	}
	telemetryCapture(telemetry.EventAgentReportShown, props)
}
