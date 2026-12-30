// Package privacyprocessor redacts secrets before telemetry fans out to exporters.
// Exporter-local sanitization cannot protect a sibling exporter such as splunk_hec.
package privacyprocessor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/collector/processor/processorhelper"
	"go.uber.org/zap"
)

var componentType = component.MustNewType("beacon_privacy")

// Config is the processor's settings. The zero value is the beacon_privacy the Beacon pipelines
// run before their fanout: secrets redacted, strings kept whole for the converter.
type Config struct {
	// StringLimit, when set, also cuts every string at this many bytes, with the mark the JSONL
	// writer leaves, after redacting it. It is for a pipeline whose exporter sends OTLP as it
	// arrives (splunk_hec): beaconjson and falcon_hec convert first and cut each field
	// themselves, but splunk_hec sees only what this processor leaves. A collector from before
	// the setting refuses it; the CLI renders it only for a collector that lists the
	// beacon_privacy_string_limit marker (see privacylimitextension).
	StringLimit int `mapstructure:"string_limit"`
	// DeidentifyConfig is the path to the endpoint config.json (or deidentify.json sidecar)
	// configuring local de-identification on OTLP records before they reach exporters such as
	// splunk_hec or an OTLP forward. Empty disables de-identification.
	DeidentifyConfig string `mapstructure:"deidentify_config"`
}

func (c *Config) Validate() error {
	if c.StringLimit < 0 {
		return errors.New("string_limit must not be negative")
	}
	return nil
}

func NewFactory() processor.Factory {
	return processor.NewFactory(componentType, func() component.Config { return &Config{} },
		processor.WithLogs(createLogs, component.StabilityLevelBeta),
		processor.WithTraces(createTraces, component.StabilityLevelBeta),
		processor.WithMetrics(createMetrics, component.StabilityLevelBeta))
}

// Keep encoded message lists intact until the converter parses them. The JSONL
// writer still applies its normal per-field limits after conversion. This bound
// is above the generated receiver's largest accepted message (32 MiB).
const preConversionStringLimit = 64 << 20

// redactor is one processor's treatment of every string: redacted, cut at limit when configured,
// and de-identified when DeidentifyConfig is configured and enabled.
type redactor struct {
	privacy      asymptoteobserve.PrivacyOptions
	limit        int
	deidentifier *asymptoteobserve.Deidentifier
}

func newRedactor(cfg component.Config, logger *zap.Logger) redactor {
	limit := 0
	var deidentifier *asymptoteobserve.Deidentifier
	if c, ok := cfg.(*Config); ok {
		limit = c.StringLimit
		if c.DeidentifyConfig != "" {
			deidentifier = asymptoteobserve.DeidentifierForConfigWithWarn(c.DeidentifyConfig, func(err error) {
				if logger != nil {
					logger.Warn("deidentify config has invalid custom rules; falling back to built-in and valid rules",
						zap.String("path", c.DeidentifyConfig), zap.Error(err))
				}
			})
		}
	}
	if limit <= 0 {
		return redactor{
			privacy:      asymptoteobserve.PrivacyOptions{RedactSecrets: true, StringLimit: preConversionStringLimit},
			deidentifier: deidentifier,
		}
	}
	return redactor{
		privacy:      asymptoteobserve.PrivacyOptions{RedactSecrets: true, StringLimit: limit},
		limit:        limit,
		deidentifier: deidentifier,
	}
}

func sessionKeyForOTLP(resAttrs, recAttrs pcommon.Map) string {
	harness := ""
	if v, ok := resAttrs.Get("service.name"); ok {
		harness = v.AsString()
	}
	for _, key := range []string{"session.id", "gen_ai.conversation.id", "conversation.id", "beacon.session.id"} {
		if v, ok := recAttrs.Get(key); ok && v.AsString() != "" {
			return asymptoteobserve.DeidentifySessionKey(harness, v.AsString())
		}
	}
	for _, key := range []string{"session.id", "gen_ai.conversation.id", "conversation.id", "beacon.session.id"} {
		if v, ok := resAttrs.Get(key); ok && v.AsString() != "" {
			return asymptoteobserve.DeidentifySessionKey(harness, v.AsString())
		}
	}
	return asymptoteobserve.DeidentifySessionKey(harness, "")
}

// str is a lone string's treatment (a log body, a span or event name, a status message, a metric
// description), as SanitizeMap gives an attribute's.
func (r redactor) str(sessionKey, value string) string {
	var out string
	if r.limit <= 0 {
		out = asymptoteobserve.RedactString(value)
	} else {
		out = asymptoteobserve.CleanString(value, r.limit, true)
	}
	if r.deidentifier != nil {
		out, _ = r.deidentifier.DeidentifyString(sessionKey, out)
	}
	return out
}

func (r redactor) redactMap(sessionKey string, attrs pcommon.Map) error {
	raw := attrs.AsRaw()
	var cleaned map[string]interface{}
	if r.limit <= 0 {
		cleaned = asymptoteobserve.SanitizeMap(raw, r.privacy)
	} else {
		cleaned = r.limitMap(raw)
	}
	if r.deidentifier != nil {
		if next, ok := r.deidentifier.DeidentifyValue(sessionKey, cleaned); ok {
			if m, isMap := next.(map[string]interface{}); isMap {
				cleaned = m
			}
		}
	}
	return attrs.FromRaw(cleaned)
}

// limitMap is SanitizeMap at the limit, except that a string holding a JSON object or array too
// long to keep whole (Claude Code's tool_parameters, gen_ai.input.messages, Codex's arguments) is
// cut leaf by leaf and written back as JSON, as beaconjson decodes and cuts it: cutting its text
// would leave Splunk a fragment no search can parse.
func (r redactor) limitMap(input map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(input))
	rest := make(map[string]interface{}, len(input))
	for key, value := range input {
		switch typed := value.(type) {
		case map[string]interface{}:
			out[key] = r.limitMap(typed)
		case string:
			if doc, ok := r.limitJSON(key, typed); ok {
				out[key] = doc
				continue
			}
			rest[key] = value
		default:
			rest[key] = value
		}
	}
	for key, value := range asymptoteobserve.SanitizeMap(rest, r.privacy) {
		out[key] = value
	}
	return out
}

// limitJSON is value, held under key, sanitized as a JSON document when it is an object or array
// longer than the limit: every object key redacted (redactKeys), every leaf redacted and cut
// (under key, so a field named for a credential is still one), then encoded again. ok is false for any other string, and for one
// held under a key named for a credential, which SanitizeMap redacts whole.
func (r redactor) limitJSON(key, value string) (string, bool) {
	trimmed := bytes.TrimSpace([]byte(value))
	if len(value) <= r.limit || len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return "", false
	}
	if r.privacy.RedactSecrets && asymptoteobserve.IsSecretField(key, value) {
		return "", false
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	var doc interface{}
	if decoder.Decode(&doc) != nil || decoder.More() {
		return "", false
	}
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(asymptoteobserve.SanitizeMap(map[string]interface{}{key: redactKeys(doc)}, r.privacy)[key]) != nil {
		return "", false
	}
	return string(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), true
}

// redactKeys redacts every object key in doc, at every depth. SanitizeMap cleans only values, and
// RedactString over the document's text, which limitJSON replaces, also redacted a secret written
// as a key. Two keys that redact to the same text are both kept, the later ones numbered, so
// nothing is dropped; map order is not stable, so which one is numbered is by sorted original key.
func redactKeys(doc interface{}) interface{} {
	switch typed := doc.(type) {
	case map[string]interface{}:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		out := make(map[string]interface{}, len(typed))
		// Each key is redacted once, and each redacted name remembers the next number to try, so
		// a document of many keys that redact alike costs one redaction and few probes per key.
		next := map[string]int{}
		for _, key := range keys {
			base := asymptoteobserve.RedactString(key)
			name := base
			if _, taken := out[name]; taken {
				n := max(next[base], 2)
				for {
					name = fmt.Sprintf("%s (%d)", base, n)
					n++
					if _, taken := out[name]; !taken {
						break
					}
				}
				next[base] = n
			}
			out[name] = redactKeys(typed[key])
		}
		return out
	case []interface{}:
		for i, item := range typed {
			typed[i] = redactKeys(item)
		}
	}
	return doc
}

func (r redactor) redactValue(sessionKey string, value pcommon.Value) error {
	switch value.Type() {
	case pcommon.ValueTypeStr:
		if r.limit > 0 {
			if doc, ok := r.limitJSON("body", value.Str()); ok {
				if r.deidentifier != nil {
					doc, _ = r.deidentifier.DeidentifyString(sessionKey, doc)
				}
				value.SetStr(doc)
				return nil
			}
		}
		value.SetStr(r.str(sessionKey, value.Str()))
	case pcommon.ValueTypeMap:
		return r.redactMap(sessionKey, value.Map())
	case pcommon.ValueTypeSlice:
		cleaned := asymptoteobserve.SanitizeSlice(value.Slice().AsRaw(), r.privacy)
		if r.deidentifier != nil {
			if next, ok := r.deidentifier.DeidentifyValue(sessionKey, cleaned); ok {
				if sl, isSlice := next.([]interface{}); isSlice {
					cleaned = sl
				}
			}
		}
		return value.FromRaw(cleaned)
	case pcommon.ValueTypeBytes:
		rawBytes := value.Bytes().AsRaw()
		if r.limit > 0 {
			// A bytes body as SanitizeMap treats a bytes attribute: redacted text, and cut.
			cleaned := asymptoteobserve.SanitizeMap(map[string]interface{}{"body": rawBytes}, r.privacy)["body"]
			if b, ok := cleaned.([]byte); ok {
				rawBytes = b
			}
		}
		if r.deidentifier != nil && len(rawBytes) > 0 {
			if next, ok := r.deidentifier.DeidentifyString(sessionKey, string(rawBytes)); ok {
				rawBytes = []byte(next)
			}
		}
		if r.limit > 0 || r.deidentifier != nil {
			value.SetEmptyBytes().FromRaw(rawBytes)
		}
	}
	return nil
}

func createLogs(ctx context.Context, set processor.Settings, cfg component.Config, next consumer.Logs) (processor.Logs, error) {
	return processorhelper.NewLogs(ctx, set, cfg, next, newRedactor(cfg, set.Logger).processLogs,
		processorhelper.WithCapabilities(consumer.Capabilities{MutatesData: true}))
}

func (r redactor) processLogs(_ context.Context, logs plog.Logs) (plog.Logs, error) {
	for resourceIndex := 0; resourceIndex < logs.ResourceLogs().Len(); resourceIndex++ {
		resource := logs.ResourceLogs().At(resourceIndex)
		resAttrs := resource.Resource().Attributes()
		resSessionKey := sessionKeyForOTLP(resAttrs, pcommon.NewMap())
		if err := r.redactMap(resSessionKey, resAttrs); err != nil {
			return logs, err
		}
		for scopeIndex := 0; scopeIndex < resource.ScopeLogs().Len(); scopeIndex++ {
			scope := resource.ScopeLogs().At(scopeIndex)
			if err := r.redactMap(resSessionKey, scope.Scope().Attributes()); err != nil {
				return logs, err
			}
			for recordIndex := 0; recordIndex < scope.LogRecords().Len(); recordIndex++ {
				record := scope.LogRecords().At(recordIndex)
				recSessionKey := sessionKeyForOTLP(resAttrs, record.Attributes())
				if err := r.redactMap(recSessionKey, record.Attributes()); err != nil {
					return logs, err
				}
				if err := r.redactValue(recSessionKey, record.Body()); err != nil {
					return logs, err
				}
			}
		}
	}
	return logs, nil
}

func createTraces(ctx context.Context, set processor.Settings, cfg component.Config, next consumer.Traces) (processor.Traces, error) {
	return processorhelper.NewTraces(ctx, set, cfg, next, newRedactor(cfg, set.Logger).processTraces,
		processorhelper.WithCapabilities(consumer.Capabilities{MutatesData: true}))
}

func (r redactor) processTraces(_ context.Context, traces ptrace.Traces) (ptrace.Traces, error) {
	for resourceIndex := 0; resourceIndex < traces.ResourceSpans().Len(); resourceIndex++ {
		resource := traces.ResourceSpans().At(resourceIndex)
		resAttrs := resource.Resource().Attributes()
		resSessionKey := sessionKeyForOTLP(resAttrs, pcommon.NewMap())
		if err := r.redactMap(resSessionKey, resAttrs); err != nil {
			return traces, err
		}
		for scopeIndex := 0; scopeIndex < resource.ScopeSpans().Len(); scopeIndex++ {
			scope := resource.ScopeSpans().At(scopeIndex)
			if err := r.redactMap(resSessionKey, scope.Scope().Attributes()); err != nil {
				return traces, err
			}
			for spanIndex := 0; spanIndex < scope.Spans().Len(); spanIndex++ {
				span := scope.Spans().At(spanIndex)
				spanSessionKey := sessionKeyForOTLP(resAttrs, span.Attributes())
				span.SetName(r.str(spanSessionKey, span.Name()))
				span.Status().SetMessage(r.str(spanSessionKey, span.Status().Message()))
				if err := r.redactMap(spanSessionKey, span.Attributes()); err != nil {
					return traces, err
				}
				for eventIndex := 0; eventIndex < span.Events().Len(); eventIndex++ {
					event := span.Events().At(eventIndex)
					event.SetName(r.str(spanSessionKey, event.Name()))
					if err := r.redactMap(spanSessionKey, event.Attributes()); err != nil {
						return traces, err
					}
				}
				for linkIndex := 0; linkIndex < span.Links().Len(); linkIndex++ {
					link := span.Links().At(linkIndex)
					if err := r.redactMap(spanSessionKey, link.Attributes()); err != nil {
						return traces, err
					}
				}
			}
		}
	}
	return traces, nil
}

func createMetrics(ctx context.Context, set processor.Settings, cfg component.Config, next consumer.Metrics) (processor.Metrics, error) {
	return processorhelper.NewMetrics(ctx, set, cfg, next, newRedactor(cfg, set.Logger).processMetrics,
		processorhelper.WithCapabilities(consumer.Capabilities{MutatesData: true}))
}

func (r redactor) redactExemplars(sessionKey string, exemplars pmetric.ExemplarSlice) error {
	for exemplarIndex := 0; exemplarIndex < exemplars.Len(); exemplarIndex++ {
		exemplar := exemplars.At(exemplarIndex)
		if err := r.redactMap(sessionKey, exemplar.FilteredAttributes()); err != nil {
			return err
		}
	}
	return nil
}

func (r redactor) redactNumberPoints(resAttrs pcommon.Map, points pmetric.NumberDataPointSlice) error {
	for pointIndex := 0; pointIndex < points.Len(); pointIndex++ {
		point := points.At(pointIndex)
		sk := sessionKeyForOTLP(resAttrs, point.Attributes())
		if err := r.redactMap(sk, point.Attributes()); err != nil {
			return err
		}
		if err := r.redactExemplars(sk, point.Exemplars()); err != nil {
			return err
		}
	}
	return nil
}

func (r redactor) processMetrics(_ context.Context, metrics pmetric.Metrics) (pmetric.Metrics, error) {
	for resourceIndex := 0; resourceIndex < metrics.ResourceMetrics().Len(); resourceIndex++ {
		resource := metrics.ResourceMetrics().At(resourceIndex)
		resAttrs := resource.Resource().Attributes()
		resSessionKey := sessionKeyForOTLP(resAttrs, pcommon.NewMap())
		if err := r.redactMap(resSessionKey, resAttrs); err != nil {
			return metrics, err
		}
		for scopeIndex := 0; scopeIndex < resource.ScopeMetrics().Len(); scopeIndex++ {
			scope := resource.ScopeMetrics().At(scopeIndex)
			if err := r.redactMap(resSessionKey, scope.Scope().Attributes()); err != nil {
				return metrics, err
			}
			for metricIndex := 0; metricIndex < scope.Metrics().Len(); metricIndex++ {
				metric := scope.Metrics().At(metricIndex)
				metric.SetDescription(r.str(resSessionKey, metric.Description()))
				switch metric.Type() {
				case pmetric.MetricTypeGauge:
					if err := r.redactNumberPoints(resAttrs, metric.Gauge().DataPoints()); err != nil {
						return metrics, err
					}
				case pmetric.MetricTypeSum:
					if err := r.redactNumberPoints(resAttrs, metric.Sum().DataPoints()); err != nil {
						return metrics, err
					}
				case pmetric.MetricTypeHistogram:
					for pointIndex := 0; pointIndex < metric.Histogram().DataPoints().Len(); pointIndex++ {
						point := metric.Histogram().DataPoints().At(pointIndex)
						sk := sessionKeyForOTLP(resAttrs, point.Attributes())
						if err := r.redactMap(sk, point.Attributes()); err != nil {
							return metrics, err
						}
						if err := r.redactExemplars(sk, point.Exemplars()); err != nil {
							return metrics, err
						}
					}
				case pmetric.MetricTypeExponentialHistogram:
					for pointIndex := 0; pointIndex < metric.ExponentialHistogram().DataPoints().Len(); pointIndex++ {
						point := metric.ExponentialHistogram().DataPoints().At(pointIndex)
						sk := sessionKeyForOTLP(resAttrs, point.Attributes())
						if err := r.redactMap(sk, point.Attributes()); err != nil {
							return metrics, err
						}
						if err := r.redactExemplars(sk, point.Exemplars()); err != nil {
							return metrics, err
						}
					}
				case pmetric.MetricTypeSummary:
					for pointIndex := 0; pointIndex < metric.Summary().DataPoints().Len(); pointIndex++ {
						point := metric.Summary().DataPoints().At(pointIndex)
						sk := sessionKeyForOTLP(resAttrs, point.Attributes())
						if err := r.redactMap(sk, point.Attributes()); err != nil {
							return metrics, err
						}
					}
				}
			}
		}
	}
	return metrics, nil
}
