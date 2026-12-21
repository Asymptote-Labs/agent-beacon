// Package forwardfilterprocessor keeps only the runtimes an OTLP forward is meant to carry, and,
// when the forward sends metadata only, only what those runtimes export with their content
// switches off.
//
// The OTLP forward replaces the export a runtime had to another backend before Beacon pointed it at
// the local collector. The collector's receiver is shared by every OTLP source Beacon sets up
// (Gemini CLI, VS Code, SDKs, the browser extension's claude.ai and ChatGPT chats), so without this
// filter the forward would hand that backend telemetry it never received before. A resource whose
// harness is not listed, or cannot be named, is dropped from the forward only.
//
// With content: metadata, each forwarded runtime's logs and spans go through its content statement
// (asymptoteobserve.OTLPContentOf): prompts and replies are redacted as the runtime redacts them,
// tool arguments, commands, file paths and results are removed, and records that are content as a
// whole (API bodies, a tool's output) are dropped. A runtime with no statement sends only its
// metrics. Beacon's own pipelines, and so the local runtime log, are unchanged.
package forwardfilterprocessor

import (
	"context"
	"fmt"
	"strings"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/collector/processor/processorhelper"

	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/internal/beaconevent"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

var componentType = component.MustNewType("beacon_forward_filter")

// Content values: what the forward carries of each record.
const (
	ContentFull     = "full"
	ContentMetadata = "metadata"
)

// Config lists the canonical harness names (asymptoteobserve.NormalizeHarnessName) to forward, and
// whether to forward their content ("full", the default when empty) or metadata only.
type Config struct {
	Harnesses []string `mapstructure:"harnesses"`
	Content   string   `mapstructure:"content"`
}

// Validate refuses a content value the processor does not know, so a typo never forwards content.
func (c *Config) Validate() error {
	switch strings.ToLower(strings.TrimSpace(c.Content)) {
	case "", ContentFull, ContentMetadata:
		return nil
	}
	return fmt.Errorf("content must be %s or %s, not %q", ContentFull, ContentMetadata, c.Content)
}

func NewFactory() processor.Factory {
	return processor.NewFactory(componentType, func() component.Config { return &Config{} },
		processor.WithLogs(createLogs, component.StabilityLevelBeta),
		processor.WithTraces(createTraces, component.StabilityLevelBeta),
		processor.WithMetrics(createMetrics, component.StabilityLevelBeta))
}

type filter struct {
	allowed  map[string]bool
	metadata bool
}

func newFilter(cfg component.Config) filter {
	c := cfg.(*Config)
	f := filter{allowed: map[string]bool{}, metadata: strings.EqualFold(strings.TrimSpace(c.Content), ContentMetadata)}
	for _, name := range c.Harnesses {
		if normalized := asymptoteobserve.NormalizeHarnessName(name); normalized != "" {
			f.allowed[normalized] = true
		}
	}
	return f
}

// harness is the runtime a resource's telemetry is forwarded as, and false when it stays out of the
// forward. The harness is resolved from the resource attributes the way the beaconjson exporter
// resolves it, so an explicit beacon.harness.name (the browser extension's claude_web/chatgpt_web)
// wins over service.name; a resource nothing names is dropped rather than taken for the exporter's
// "otel" fallback.
func (f filter) harness(resource pcommon.Resource) (string, bool) {
	name, ok := beaconevent.NamedHarness(resource.Attributes().AsRaw())
	return name, ok && f.allowed[name]
}

// content is the content statement a forwarded resource's logs and spans go through, and false
// when they are not forwarded at all: a metadata forward of a runtime that has none.
func (f filter) content(harness string) (asymptoteobserve.OTLPContent, bool) {
	if !f.metadata {
		return asymptoteobserve.OTLPContent{}, true
	}
	return asymptoteobserve.OTLPContentOf(harness)
}

// strip applies what a record holds to its attributes.
func strip(attrs pcommon.Map, record asymptoteobserve.OTLPRecordContent, marker string) {
	for _, key := range record.Redact {
		if value, ok := attrs.Get(key); ok {
			value.SetStr(marker)
		}
	}
	for _, key := range record.Remove {
		attrs.Remove(key)
	}
}

// logName is a log record's name: its event.name, or its body for a runtime that names the event
// there (Claude Code writes both).
func logName(record plog.LogRecord) string {
	if name, ok := record.Attributes().Get("event.name"); ok && name.Str() != "" {
		return name.Str()
	}
	return record.Body().AsString()
}

var mutates = processorhelper.WithCapabilities(consumer.Capabilities{MutatesData: true})

func createLogs(ctx context.Context, set processor.Settings, cfg component.Config, next consumer.Logs) (processor.Logs, error) {
	f := newFilter(cfg)
	return processorhelper.NewLogs(ctx, set, cfg, next, func(_ context.Context, logs plog.Logs) (plog.Logs, error) {
		logs.ResourceLogs().RemoveIf(func(r plog.ResourceLogs) bool {
			harness, ok := f.harness(r.Resource())
			if !ok {
				return true
			}
			content, ok := f.content(harness)
			if !ok {
				return true
			}
			if !f.metadata {
				return false
			}
			for i := range r.ScopeLogs().Len() {
				r.ScopeLogs().At(i).LogRecords().RemoveIf(func(record plog.LogRecord) bool {
					held := content.Record(logName(record))
					if held.Drop {
						return true
					}
					strip(record.Attributes(), held, content.Marker)
					return false
				})
			}
			return false
		})
		if logs.ResourceLogs().Len() == 0 {
			return logs, processorhelper.ErrSkipProcessingData
		}
		return logs, nil
	}, mutates)
}

func createTraces(ctx context.Context, set processor.Settings, cfg component.Config, next consumer.Traces) (processor.Traces, error) {
	f := newFilter(cfg)
	return processorhelper.NewTraces(ctx, set, cfg, next, func(_ context.Context, traces ptrace.Traces) (ptrace.Traces, error) {
		traces.ResourceSpans().RemoveIf(func(r ptrace.ResourceSpans) bool {
			harness, ok := f.harness(r.Resource())
			if !ok {
				return true
			}
			content, ok := f.content(harness)
			if !ok {
				return true
			}
			if !f.metadata {
				return false
			}
			for i := range r.ScopeSpans().Len() {
				r.ScopeSpans().At(i).Spans().RemoveIf(func(span ptrace.Span) bool {
					held := content.Record(span.Name())
					if held.Drop {
						return true
					}
					strip(span.Attributes(), held, content.Marker)
					span.Events().RemoveIf(func(event ptrace.SpanEvent) bool {
						held := content.Record(event.Name())
						if held.Drop {
							return true
						}
						strip(event.Attributes(), held, content.Marker)
						return false
					})
					return false
				})
			}
			return false
		})
		if traces.ResourceSpans().Len() == 0 {
			return traces, processorhelper.ErrSkipProcessingData
		}
		return traces, nil
	}, mutates)
}

// createMetrics forwards a listed runtime's metrics whatever the content setting: datapoints carry
// counts, durations and names, never content.
func createMetrics(ctx context.Context, set processor.Settings, cfg component.Config, next consumer.Metrics) (processor.Metrics, error) {
	f := newFilter(cfg)
	return processorhelper.NewMetrics(ctx, set, cfg, next, func(_ context.Context, metrics pmetric.Metrics) (pmetric.Metrics, error) {
		metrics.ResourceMetrics().RemoveIf(func(r pmetric.ResourceMetrics) bool {
			_, ok := f.harness(r.Resource())
			return !ok
		})
		if metrics.ResourceMetrics().Len() == 0 {
			return metrics, processorhelper.ErrSkipProcessingData
		}
		return metrics, nil
	}, mutates)
}
