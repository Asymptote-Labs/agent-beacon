// Package claudeapibodyprocessor applies Beacon's policy for Claude Code API body events to every
// log record before any exporter sees it.
//
// The policy has to run here rather than in an exporter. The logs pipeline fans out to splunk_hec,
// the upstream exporter that forwards OTLP attributes as they arrive, so a body stripped only by
// beaconjson would still reach a configured SIEM with the system prompt, conversation history and
// tool results in it.
package claudeapibodyprocessor

import (
	"context"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/collector/processor/processorhelper"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/internal/beaconevent"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

var componentType = component.MustNewType("claude_api_body")

// Config is rendered by `beacon endpoint install`. CaptureModelContext is the
// --claude-capture-model-context opt-in; without it every API body event is dropped, whoever
// turned the bodies on. ExcerptPlan is the excerpt plan of the endpoint's rules store
// (.excerpt-plan-2.json), which finds the excerpts of a page or tool description past where the
// policy cuts it; empty uses the plan of the rules embedded in Beacon, as does one the processor
// cannot use, which it logs (beaconevent.WatchExcerptPlan).
type Config struct {
	CaptureModelContext bool   `mapstructure:"capture_model_context"`
	ExcerptPlan         string `mapstructure:"excerpt_plan"`
}

func NewFactory() processor.Factory {
	return processor.NewFactory(
		componentType,
		func() component.Config { return &Config{} },
		processor.WithLogs(createLogs, component.StabilityLevelBeta),
	)
}

func createLogs(ctx context.Context, set processor.Settings, cfg component.Config, next consumer.Logs) (processor.Logs, error) {
	c := cfg.(*Config)
	excerpts := asymptoteobserve.ExcerptsFor(c.ExcerptPlan, asymptoteobserve.BackgroundExcerptBudget)
	stopPlanReports := func() {}
	return processorhelper.NewLogs(ctx, set, cfg, next, processLogs(c.CaptureModelContext, &beaconevent.ContextListings{}, excerpts),
		processorhelper.WithCapabilities(consumer.Capabilities{MutatesData: true}),
		processorhelper.WithStart(func(context.Context, component.Host) error {
			stopPlanReports = beaconevent.WatchExcerptPlan(excerpts, set.Logger)
			return nil
		}),
		processorhelper.WithShutdown(func(context.Context) error {
			stopPlanReports()
			return nil
		}))
}

// processLogs applies the policy with listings remembering, for the life of the processor, which
// tools and system prompt sections each session has already been sent, and excerpts finding what
// a cut page or description keeps past its cut.
func processLogs(capture bool, listings *beaconevent.ContextListings, excerpts *asymptoteobserve.Excerpter) processorhelper.ProcessLogsFunc {
	drop := func(record plog.LogRecord) bool {
		return beaconevent.SanitizeClaudeAPIBodyRecord(record, capture, listings, excerpts)
	}
	return func(_ context.Context, logs plog.Logs) (plog.Logs, error) {
		logs.ResourceLogs().RemoveIf(func(resource plog.ResourceLogs) bool {
			resource.ScopeLogs().RemoveIf(func(scope plog.ScopeLogs) bool {
				scope.LogRecords().RemoveIf(drop)
				return scope.LogRecords().Len() == 0
			})
			return resource.ScopeLogs().Len() == 0
		})
		if logs.LogRecordCount() == 0 {
			return logs, processorhelper.ErrSkipProcessingData
		}
		return logs, nil
	}
}
