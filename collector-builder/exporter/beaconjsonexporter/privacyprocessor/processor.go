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
// and de-identified when DeidentifyConfig is configured and enabled (reloading live when
// config.json / deidentify.json changes on disk).
type redactor struct {
	privacy          asymptoteobserve.PrivacyOptions
	limit            int
	deidentifyConfig string
	warnDeidentify   func(error)
}

func newRedactor(cfg component.Config, logger *zap.Logger) redactor {
	limit := 0
	deidPath := ""
	var warnFn func(error)
	if c, ok := cfg.(*Config); ok {
		limit = c.StringLimit
		deidPath = c.DeidentifyConfig
		if deidPath != "" {
			warnFn = func(err error) {
				if logger != nil {
					logger.Warn("deidentify config has invalid custom rules; falling back to built-in and valid rules",
						zap.String("path", deidPath), zap.Error(err))
				}
			}
			_ = asymptoteobserve.DeidentifierForConfigWithWarn(deidPath, warnFn)
		}
	}
	if limit <= 0 {
		return redactor{
			privacy:          asymptoteobserve.PrivacyOptions{RedactSecrets: true, StringLimit: preConversionStringLimit},
			deidentifyConfig: deidPath,
			warnDeidentify:   warnFn,
		}
	}
	return redactor{
		privacy:          asymptoteobserve.PrivacyOptions{RedactSecrets: true, StringLimit: limit},
		limit:            limit,
		deidentifyConfig: deidPath,
		warnDeidentify:   warnFn,
	}
}

func (r redactor) currentDeidentifier() *asymptoteobserve.Deidentifier {
	if r.deidentifyConfig == "" {
		return nil
	}
	return asymptoteobserve.DeidentifierForConfigWithWarn(r.deidentifyConfig, r.warnDeidentify)
}

// deidentifyTextOrJSON de-identifies text while preserving JSON structure: if text is a valid
// JSON object or array, it decodes the JSON first, de-identifies decoded string leaves via
// DeidentifyValue, and re-encodes it so escaped newlines never break word boundaries or produce
// malformed escape sequences.
func deidentifyTextOrJSON(deid *asymptoteobserve.Deidentifier, sessionKey, text string) string {
	if deid == nil || text == "" {
		return text
	}
	trimmed := bytes.TrimSpace([]byte(text))
	if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
		decoder := json.NewDecoder(bytes.NewReader(trimmed))
		decoder.UseNumber()
		var doc interface{}
		if decoder.Decode(&doc) == nil && !decoder.More() {
			next, changed := deid.DeidentifyValue(sessionKey, doc)
			if !changed {
				return text
			}
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			if enc.Encode(next) == nil {
				return string(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
			}
		}
	}
	out, _ := deid.DeidentifyString(sessionKey, text)
	return out
}

// deidentifyOTLPValue walks a sanitized OTLP map/slice/string/bytes tree and de-identifies
// every string leaf using deidentifyTextOrJSON so JSON-encoded string attributes (such as
// gen_ai.input.messages or tool_parameters) are decoded before de-identification.
func deidentifyOTLPValue(deid *asymptoteobserve.Deidentifier, sessionKey string, v interface{}) interface{} {
	if deid == nil || v == nil {
		return v
	}
	switch typed := v.(type) {
	case string:
		return deidentifyTextOrJSON(deid, sessionKey, typed)
	case []byte:
		if len(typed) == 0 {
			return typed
		}
		return []byte(deidentifyTextOrJSON(deid, sessionKey, string(typed)))
	case map[string]interface{}:
		out := make(map[string]interface{}, len(typed))
		for k, val := range typed {
			if isOTLPCorrelationKey(k) {
				out[k] = val
				continue
			}
			out[k] = deidentifyOTLPValue(deid, sessionKey, val)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(typed))
		for i, item := range typed {
			out[i] = deidentifyOTLPValue(deid, sessionKey, item)
		}
		return out
	default:
		next, _ := deid.DeidentifyValue(sessionKey, v)
		return next
	}
}

func isOTLPCorrelationKey(key string) bool {
	switch key {
	case "session.id", "gen_ai.conversation.id", "conversation.id", "beacon.session.id",
		"service.name", "event.name", "trace_id", "span_id", "session_id",
		"gen_ai.request.model", "gen_ai.response.model", "model":
		return true
	}
	return false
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
func (r redactor) str(deid *asymptoteobserve.Deidentifier, sessionKey, value string) string {
	var out string
	if r.limit <= 0 {
		out = asymptoteobserve.RedactString(value)
	} else {
		out = asymptoteobserve.CleanString(value, r.limit, true)
	}
	return deidentifyTextOrJSON(deid, sessionKey, out)
}

func (r redactor) redactMap(deid *asymptoteobserve.Deidentifier, sessionKey string, attrs pcommon.Map) error {
	raw := attrs.AsRaw()
	var cleaned map[string]interface{}
	if r.limit <= 0 {
		cleaned = asymptoteobserve.SanitizeMap(raw, r.privacy)
		if deid != nil {
			if m, ok := deidentifyOTLPValue(deid, sessionKey, cleaned).(map[string]interface{}); ok {
				cleaned = m
			}
		}
	} else {
		cleaned = r.limitMap(deid, sessionKey, raw)
	}
	return attrs.FromRaw(cleaned)
}

// limitMap is SanitizeMap at the limit, except that a string holding a JSON object or array too
// long to keep whole (Claude Code's tool_parameters, gen_ai.input.messages, Codex's arguments) is
// cut leaf by leaf and written back as JSON, as beaconjson decodes and cuts it: cutting its text
// would leave Splunk a fragment no search can parse.
func (r redactor) limitMap(deid *asymptoteobserve.Deidentifier, sessionKey string, input map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(input))
	rest := make(map[string]interface{}, len(input))
	for key, value := range input {
		switch typed := value.(type) {
		case map[string]interface{}:
			out[key] = r.limitMap(deid, sessionKey, typed)
		case string:
			if doc, ok := r.limitJSON(deid, sessionKey, key, typed); ok {
				out[key] = doc
				continue
			}
			rest[key] = value
		default:
			rest[key] = value
		}
	}
	sanitized := asymptoteobserve.SanitizeMap(rest, r.privacy)
	if deid != nil {
		if m, ok := deidentifyOTLPValue(deid, sessionKey, sanitized).(map[string]interface{}); ok {
			sanitized = m
		}
	}
	for key, value := range sanitized {
		out[key] = value
	}
	return out
}

// limitJSON is value, held under key, sanitized as a JSON document when it is an object or array
// longer than the limit: every object key redacted (redactKeys), every leaf redacted, cut, and
// (when deid is active) de-identified before re-encoding as valid JSON.
func (r redactor) limitJSON(deid *asymptoteobserve.Deidentifier, sessionKey, key, value string) (string, bool) {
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
	sanitized := asymptoteobserve.SanitizeMap(map[string]interface{}{key: redactKeys(doc)}, r.privacy)[key]
	if deid != nil {
		sanitized, _ = deid.DeidentifyValue(sessionKey, sanitized)
	}
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(sanitized) != nil {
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

func (r redactor) redactValue(deid *asymptoteobserve.Deidentifier, sessionKey string, value pcommon.Value) error {
	switch value.Type() {
	case pcommon.ValueTypeStr:
		if r.limit > 0 {
			if doc, ok := r.limitJSON(deid, sessionKey, "body", value.Str()); ok {
				value.SetStr(doc)
				return nil
			}
		}
		value.SetStr(r.str(deid, sessionKey, value.Str()))
	case pcommon.ValueTypeMap:
		return r.redactMap(deid, sessionKey, value.Map())
	case pcommon.ValueTypeSlice:
		cleaned := asymptoteobserve.SanitizeSlice(value.Slice().AsRaw(), r.privacy)
		if deid != nil {
			if sl, ok := deidentifyOTLPValue(deid, sessionKey, cleaned).([]interface{}); ok {
				cleaned = sl
			}
		}
		return value.FromRaw(cleaned)
	case pcommon.ValueTypeBytes:
		rawBytes := value.Bytes().AsRaw()
		if r.limit > 0 {
			cleaned := asymptoteobserve.SanitizeMap(map[string]interface{}{"body": rawBytes}, r.privacy)["body"]
			if b, ok := cleaned.([]byte); ok {
				rawBytes = b
			}
		}
		if deid != nil && len(rawBytes) > 0 {
			next := deidentifyTextOrJSON(deid, sessionKey, string(rawBytes))
			rawBytes = []byte(next)
		}
		if r.limit > 0 || deid != nil {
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
	deid := r.currentDeidentifier()
	for resourceIndex := 0; resourceIndex < logs.ResourceLogs().Len(); resourceIndex++ {
		resource := logs.ResourceLogs().At(resourceIndex)
		resAttrs := resource.Resource().Attributes()
		resSessionKey := sessionKeyForOTLP(resAttrs, pcommon.NewMap())
		if err := r.redactMap(deid, resSessionKey, resAttrs); err != nil {
			return logs, err
		}
		for scopeIndex := 0; scopeIndex < resource.ScopeLogs().Len(); scopeIndex++ {
			scope := resource.ScopeLogs().At(scopeIndex)
			if err := r.redactMap(deid, resSessionKey, scope.Scope().Attributes()); err != nil {
				return logs, err
			}
			for recordIndex := 0; recordIndex < scope.LogRecords().Len(); recordIndex++ {
				record := scope.LogRecords().At(recordIndex)
				recSessionKey := sessionKeyForOTLP(resAttrs, record.Attributes())
				if err := r.redactMap(deid, recSessionKey, record.Attributes()); err != nil {
					return logs, err
				}
				if err := r.redactValue(deid, recSessionKey, record.Body()); err != nil {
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
	deid := r.currentDeidentifier()
	for resourceIndex := 0; resourceIndex < traces.ResourceSpans().Len(); resourceIndex++ {
		resource := traces.ResourceSpans().At(resourceIndex)
		resAttrs := resource.Resource().Attributes()
		resSessionKey := sessionKeyForOTLP(resAttrs, pcommon.NewMap())
		if err := r.redactMap(deid, resSessionKey, resAttrs); err != nil {
			return traces, err
		}
		for scopeIndex := 0; scopeIndex < resource.ScopeSpans().Len(); scopeIndex++ {
			scope := resource.ScopeSpans().At(scopeIndex)
			if err := r.redactMap(deid, resSessionKey, scope.Scope().Attributes()); err != nil {
				return traces, err
			}
			for spanIndex := 0; spanIndex < scope.Spans().Len(); spanIndex++ {
				span := scope.Spans().At(spanIndex)
				spanSessionKey := sessionKeyForOTLP(resAttrs, span.Attributes())
				span.SetName(r.str(deid, spanSessionKey, span.Name()))
				span.Status().SetMessage(r.str(deid, spanSessionKey, span.Status().Message()))
				if err := r.redactMap(deid, spanSessionKey, span.Attributes()); err != nil {
					return traces, err
				}
				for eventIndex := 0; eventIndex < span.Events().Len(); eventIndex++ {
					event := span.Events().At(eventIndex)
					event.SetName(r.str(deid, spanSessionKey, event.Name()))
					if err := r.redactMap(deid, spanSessionKey, event.Attributes()); err != nil {
						return traces, err
					}
				}
				for linkIndex := 0; linkIndex < span.Links().Len(); linkIndex++ {
					link := span.Links().At(linkIndex)
					if err := r.redactMap(deid, spanSessionKey, link.Attributes()); err != nil {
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

func (r redactor) redactExemplars(deid *asymptoteobserve.Deidentifier, sessionKey string, exemplars pmetric.ExemplarSlice) error {
	for exemplarIndex := 0; exemplarIndex < exemplars.Len(); exemplarIndex++ {
		exemplar := exemplars.At(exemplarIndex)
		if err := r.redactMap(deid, sessionKey, exemplar.FilteredAttributes()); err != nil {
			return err
		}
	}
	return nil
}

func (r redactor) redactNumberPoints(deid *asymptoteobserve.Deidentifier, resAttrs pcommon.Map, points pmetric.NumberDataPointSlice) error {
	for pointIndex := 0; pointIndex < points.Len(); pointIndex++ {
		point := points.At(pointIndex)
		sk := sessionKeyForOTLP(resAttrs, point.Attributes())
		if err := r.redactMap(deid, sk, point.Attributes()); err != nil {
			return err
		}
		if err := r.redactExemplars(deid, sk, point.Exemplars()); err != nil {
			return err
		}
	}
	return nil
}

func (r redactor) processMetrics(_ context.Context, metrics pmetric.Metrics) (pmetric.Metrics, error) {
	deid := r.currentDeidentifier()
	for resourceIndex := 0; resourceIndex < metrics.ResourceMetrics().Len(); resourceIndex++ {
		resource := metrics.ResourceMetrics().At(resourceIndex)
		resAttrs := resource.Resource().Attributes()
		resSessionKey := sessionKeyForOTLP(resAttrs, pcommon.NewMap())
		if err := r.redactMap(deid, resSessionKey, resAttrs); err != nil {
			return metrics, err
		}
		for scopeIndex := 0; scopeIndex < resource.ScopeMetrics().Len(); scopeIndex++ {
			scope := resource.ScopeMetrics().At(scopeIndex)
			if err := r.redactMap(deid, resSessionKey, scope.Scope().Attributes()); err != nil {
				return metrics, err
			}
			for metricIndex := 0; metricIndex < scope.Metrics().Len(); metricIndex++ {
				metric := scope.Metrics().At(metricIndex)
				metric.SetDescription(r.str(deid, resSessionKey, metric.Description()))
				switch metric.Type() {
				case pmetric.MetricTypeGauge:
					if err := r.redactNumberPoints(deid, resAttrs, metric.Gauge().DataPoints()); err != nil {
						return metrics, err
					}
				case pmetric.MetricTypeSum:
					if err := r.redactNumberPoints(deid, resAttrs, metric.Sum().DataPoints()); err != nil {
						return metrics, err
					}
				case pmetric.MetricTypeHistogram:
					for pointIndex := 0; pointIndex < metric.Histogram().DataPoints().Len(); pointIndex++ {
						point := metric.Histogram().DataPoints().At(pointIndex)
						sk := sessionKeyForOTLP(resAttrs, point.Attributes())
						if err := r.redactMap(deid, sk, point.Attributes()); err != nil {
							return metrics, err
						}
						if err := r.redactExemplars(deid, sk, point.Exemplars()); err != nil {
							return metrics, err
						}
					}
				case pmetric.MetricTypeExponentialHistogram:
					for pointIndex := 0; pointIndex < metric.ExponentialHistogram().DataPoints().Len(); pointIndex++ {
						point := metric.ExponentialHistogram().DataPoints().At(pointIndex)
						sk := sessionKeyForOTLP(resAttrs, point.Attributes())
						if err := r.redactMap(deid, sk, point.Attributes()); err != nil {
							return metrics, err
						}
						if err := r.redactExemplars(deid, sk, point.Exemplars()); err != nil {
							return metrics, err
						}
					}
				case pmetric.MetricTypeSummary:
					for pointIndex := 0; pointIndex < metric.Summary().DataPoints().Len(); pointIndex++ {
						point := metric.Summary().DataPoints().At(pointIndex)
						sk := sessionKeyForOTLP(resAttrs, point.Attributes())
						if err := r.redactMap(deid, sk, point.Attributes()); err != nil {
							return metrics, err
						}
					}
				}
			}
		}
	}
	return metrics, nil
}
