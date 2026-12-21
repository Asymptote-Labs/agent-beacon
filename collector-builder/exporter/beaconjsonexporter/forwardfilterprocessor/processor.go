// Package forwardfilterprocessor keeps only the runtimes an OTLP forward is meant to carry, and,
// when the forward sends metadata only, none of the content of their logs and spans.
//
// The OTLP forward replaces the export a runtime had to another backend before Beacon pointed it at
// the local collector. The collector's receiver is shared by every OTLP source Beacon sets up
// (Gemini CLI, VS Code, SDKs, the browser extension's claude.ai and ChatGPT chats), so without this
// filter the forward would hand that backend telemetry it never received before. A resource whose
// harness is not listed, or cannot be named, is dropped from the forward only.
//
// With content: metadata, every forwarded log record and span is sent with its text replaced by
// asymptoteobserve.OTLPRedacted, except text known to be a label (asymptoteobserve.OTLPLabel): the
// names, ids and categories that say what ran. The names a record carries outside its attributes
// (span, span event, scope) are sent when they are written as names (redactName). It names what may be sent rather than what may not,
// so a record or an attribute no Beacon release has seen, from a new version of a runtime or from
// an app whose service.name resolves to one, is redacted and never sent whole. Attribute names,
// numbers and booleans are sent, so counts, durations and cost need no list, and what was left out
// shows. Beacon's own pipelines, and so the local runtime log, are unchanged.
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

// forwards reports whether a resource's telemetry is forwarded: its harness is listed. The harness is resolved from the resource attributes the way the beaconjson exporter
// resolves it, so an explicit beacon.harness.name (the browser extension's claude_web/chatgpt_web)
// wins over service.name; a resource nothing names is dropped rather than taken for the exporter's
// "otel" fallback.
func (f filter) forwards(resource pcommon.Resource) bool {
	name, ok := beaconevent.NamedHarness(resource.Attributes().AsRaw())
	return ok && f.allowed[name]
}

// redactValue replaces the text in value, an attribute's under key, unless it is a label. A map, a
// byte string, and a list holding anything but labels are replaced whole.
func redactValue(key string, value pcommon.Value) {
	if !sendable(key, value) {
		value.SetStr(asymptoteobserve.OTLPRedacted)
	}
}

func sendable(key string, value pcommon.Value) bool {
	switch value.Type() {
	case pcommon.ValueTypeEmpty, pcommon.ValueTypeBool, pcommon.ValueTypeInt, pcommon.ValueTypeDouble:
		return true
	case pcommon.ValueTypeStr:
		return asymptoteobserve.OTLPLabel(key, value.Str())
	case pcommon.ValueTypeSlice:
		for i := range value.Slice().Len() {
			if !sendable(key, value.Slice().At(i)) {
				return false
			}
		}
		return true
	}
	return false
}

func redactAttributes(attrs pcommon.Map) {
	for key, value := range attrs.All() {
		redactValue(key, value)
	}
}

// redactName is what is sent for a name a record carries outside its attributes: the name itself
// when it is written as one, a single short word ("claude_code.tool", "tool.output"), and
// otherwise OTLPRedacted. A tracing library can put a message there: Rust's OpenTelemetry bridge
// names a span event by its message, and an app can name a span or an event anything.
func redactName(name string) string {
	if asymptoteobserve.OTLPLabel("event.name", name) && !strings.ContainsAny(name, " \t") {
		return name
	}
	return asymptoteobserve.OTLPRedacted
}

func redactScope(scope pcommon.InstrumentationScope) {
	scope.SetName(redactName(scope.Name()))
	scope.SetVersion(redactName(scope.Version()))
	redactAttributes(scope.Attributes())
}

// redactLog leaves record without content in any text it has: attributes, event name, severity and
// body. A body that only names the event, as Claude Code's does ("claude_code.user_prompt" for
// event.name "user_prompt"), is kept.
func redactLog(record plog.LogRecord) {
	redactAttributes(record.Attributes())
	record.SetEventName(redactName(record.EventName()))
	record.SetSeverityText(redactName(record.SeverityText()))
	if name, ok := record.Attributes().Get("event.name"); ok && record.Body().Type() == pcommon.ValueTypeStr {
		body := record.Body().Str()
		if redactName(body) == body && (body == name.Str() || name.Str() != "" && strings.HasSuffix(body, "."+name.Str())) {
			return
		}
	}
	redactValue("", record.Body())
}

// redactSpan leaves span without content in any text it has: name, status message (a failed span's
// is the error's text), attributes, events and links. Trace state is left as it is: it is the
// tracing systems' own routing data, and a backend reads it to join traces.
func redactSpan(span ptrace.Span) {
	span.SetName(redactName(span.Name()))
	redactAttributes(span.Attributes())
	if span.Status().Message() != "" {
		span.Status().SetMessage(asymptoteobserve.OTLPRedacted)
	}
	for i := range span.Events().Len() {
		event := span.Events().At(i)
		event.SetName(redactName(event.Name()))
		redactAttributes(event.Attributes())
	}
	for i := range span.Links().Len() {
		redactAttributes(span.Links().At(i).Attributes())
	}
}

var mutates = processorhelper.WithCapabilities(consumer.Capabilities{MutatesData: true})

func createLogs(ctx context.Context, set processor.Settings, cfg component.Config, next consumer.Logs) (processor.Logs, error) {
	f := newFilter(cfg)
	return processorhelper.NewLogs(ctx, set, cfg, next, func(_ context.Context, logs plog.Logs) (plog.Logs, error) {
		logs.ResourceLogs().RemoveIf(func(r plog.ResourceLogs) bool {
			if !f.forwards(r.Resource()) {
				return true
			}
			if !f.metadata {
				return false
			}
			for i := range r.ScopeLogs().Len() {
				scope := r.ScopeLogs().At(i)
				redactScope(scope.Scope())
				for j := range scope.LogRecords().Len() {
					redactLog(scope.LogRecords().At(j))
				}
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
			if !f.forwards(r.Resource()) {
				return true
			}
			if !f.metadata {
				return false
			}
			for i := range r.ScopeSpans().Len() {
				scope := r.ScopeSpans().At(i)
				redactScope(scope.Scope())
				for j := range scope.Spans().Len() {
					redactSpan(scope.Spans().At(j))
				}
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
			return !f.forwards(r.Resource())
		})
		if metrics.ResourceMetrics().Len() == 0 {
			return metrics, processorhelper.ErrSkipProcessingData
		}
		return metrics, nil
	}, mutates)
}
