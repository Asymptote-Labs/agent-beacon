package privacyprocessor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/processor/processortest"
)

const credential = "synthetic-private-value"

func secretAttrs(t *testing.T, attrs pcommon.Map) {
	t.Helper()
	if err := attrs.FromRaw(map[string]any{
		"password":                  credential,
		"nested":                    map[string]any{"Cookie": []any{credential}, "text": "token=" + credential},
		"gen_ai.usage.input_tokens": int64(812),
		"model":                     "ordinary-model",
		"payload":                   []byte("token=" + credential),
		"blob":                      []byte{0xff, 0x00, 0x01},
	}); err != nil {
		t.Fatal(err)
	}
}

func assertRedacted(t *testing.T, attrs pcommon.Map) {
	t.Helper()
	data, err := json.Marshal(attrs.AsRaw())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), credential) || !strings.Contains(string(data), "[REDACTED]") {
		t.Fatalf("secret reached downstream consumer: %s", data)
	}
	if count, ok := attrs.Get("gen_ai.usage.input_tokens"); !ok || count.Int() != 812 {
		t.Fatal("numeric token usage changed")
	}
	if model, ok := attrs.Get("model"); !ok || model.Str() != "ordinary-model" {
		t.Fatal("non-sensitive metadata changed")
	}
	// A bytes attribute stays bytes: text in it is redacted, binary data is kept.
	if payload, ok := attrs.Get("payload"); !ok || payload.Type() != pcommon.ValueTypeBytes ||
		strings.Contains(string(payload.Bytes().AsRaw()), credential) {
		t.Fatalf("bytes attribute not kept as redacted bytes: %#v", attrs.AsRaw()["payload"])
	}
	if blob, ok := attrs.Get("blob"); !ok || blob.Type() != pcommon.ValueTypeBytes || !bytes.Equal(blob.Bytes().AsRaw(), []byte{0xff, 0x00, 0x01}) {
		t.Fatalf("binary bytes attribute changed: %#v", attrs.AsRaw()["blob"])
	}
}

func TestLogsRedactedBeforeDownstreamConsumer(t *testing.T) {
	sink := new(consumertest.LogsSink)
	proc, err := NewFactory().CreateLogs(context.Background(), processortest.NewNopSettings(componentType), &Config{}, sink)
	if err != nil {
		t.Fatal(err)
	}
	logs := plog.NewLogs()
	resource := logs.ResourceLogs().AppendEmpty()
	secretAttrs(t, resource.Resource().Attributes())
	scope := resource.ScopeLogs().AppendEmpty()
	secretAttrs(t, scope.Scope().Attributes())
	for _, kind := range []string{"string", "map", "slice"} {
		record := scope.LogRecords().AppendEmpty()
		secretAttrs(t, record.Attributes())
		switch kind {
		case "string":
			record.Body().SetStr("Authorization: Bearer " + credential)
		case "map":
			secretAttrs(t, record.Body().SetEmptyMap())
		case "slice":
			if err := record.Body().FromRaw([]any{"token=" + credential, map[string]any{"password": credential}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	// A message-list attribute must still be parseable by the event converter;
	// applying the JSONL field cap at this boundary would corrupt its JSON.
	longMessages := `[{"role":"user","content":"` + strings.Repeat("x", 8192) + ` token=` + credential + `"}]`
	scope.LogRecords().At(0).Attributes().PutStr("gen_ai.input.messages", longMessages)
	if err := proc.ConsumeLogs(context.Background(), logs); err != nil {
		t.Fatal(err)
	}
	got := sink.AllLogs()[0].ResourceLogs().At(0)
	assertRedacted(t, got.Resource().Attributes())
	assertRedacted(t, got.ScopeLogs().At(0).Scope().Attributes())
	for recordIndex := 0; recordIndex < got.ScopeLogs().At(0).LogRecords().Len(); recordIndex++ {
		record := got.ScopeLogs().At(0).LogRecords().At(recordIndex)
		assertRedacted(t, record.Attributes())
		body, _ := json.Marshal(record.Body().AsRaw())
		if strings.Contains(string(body), credential) {
			t.Fatalf("body leaked: %s", body)
		}
	}
	encoded, _ := got.ScopeLogs().At(0).LogRecords().At(0).Attributes().Get("gen_ai.input.messages")
	if !json.Valid([]byte(encoded.Str())) || len(encoded.Str()) < 8192 {
		t.Fatal("encoded conversation was truncated before conversion")
	}
}

func TestTracesRedactedWithoutChangingIdentifiers(t *testing.T) {
	sink := new(consumertest.TracesSink)
	proc, err := NewFactory().CreateTraces(context.Background(), processortest.NewNopSettings(componentType), &Config{}, sink)
	if err != nil {
		t.Fatal(err)
	}
	traces := ptrace.NewTraces()
	resource := traces.ResourceSpans().AppendEmpty()
	secretAttrs(t, resource.Resource().Attributes())
	scope := resource.ScopeSpans().AppendEmpty()
	secretAttrs(t, scope.Scope().Attributes())
	span := scope.Spans().AppendEmpty()
	span.SetTraceID(pcommon.TraceID{1, 2, 3})
	span.SetSpanID(pcommon.SpanID{4, 5, 6})
	span.SetStartTimestamp(1234)
	span.SetName("token=" + credential)
	span.Status().SetMessage("token=" + credential)
	secretAttrs(t, span.Attributes())
	event := span.Events().AppendEmpty()
	event.SetName("token=" + credential)
	secretAttrs(t, event.Attributes())
	secretAttrs(t, span.Links().AppendEmpty().Attributes())
	if err := proc.ConsumeTraces(context.Background(), traces); err != nil {
		t.Fatal(err)
	}
	got := sink.AllTraces()[0].ResourceSpans().At(0)
	assertRedacted(t, got.Resource().Attributes())
	assertRedacted(t, got.ScopeSpans().At(0).Scope().Attributes())
	s := got.ScopeSpans().At(0).Spans().At(0)
	assertRedacted(t, s.Attributes())
	assertRedacted(t, s.Events().At(0).Attributes())
	assertRedacted(t, s.Links().At(0).Attributes())
	if s.TraceID() != (pcommon.TraceID{1, 2, 3}) || s.SpanID() != (pcommon.SpanID{4, 5, 6}) || s.StartTimestamp() != 1234 {
		t.Fatal("trace identity or timestamp changed")
	}
	for _, value := range []string{s.Name(), s.Status().Message(), s.Events().At(0).Name()} {
		if strings.Contains(value, credential) {
			t.Fatal("trace text leaked")
		}
	}
}

func TestEveryMetricKindRedactsLabelsAndExemplars(t *testing.T) {
	sink := new(consumertest.MetricsSink)
	proc, err := NewFactory().CreateMetrics(context.Background(), processortest.NewNopSettings(componentType), &Config{}, sink)
	if err != nil {
		t.Fatal(err)
	}
	metrics := pmetric.NewMetrics()
	resource := metrics.ResourceMetrics().AppendEmpty()
	secretAttrs(t, resource.Resource().Attributes())
	scope := resource.ScopeMetrics().AppendEmpty()
	secretAttrs(t, scope.Scope().Attributes())
	for _, kind := range []string{"gauge", "sum", "histogram", "exponential", "summary"} {
		metric := scope.Metrics().AppendEmpty()
		metric.SetName(kind)
		metric.SetDescription("token=" + credential)
		var attrs pcommon.Map
		var exemplars pmetric.ExemplarSlice
		switch kind {
		case "gauge":
			point := metric.SetEmptyGauge().DataPoints().AppendEmpty()
			point.SetIntValue(42)
			attrs, exemplars = point.Attributes(), point.Exemplars()
		case "sum":
			point := metric.SetEmptySum().DataPoints().AppendEmpty()
			point.SetIntValue(42)
			attrs, exemplars = point.Attributes(), point.Exemplars()
		case "histogram":
			point := metric.SetEmptyHistogram().DataPoints().AppendEmpty()
			point.SetCount(42)
			attrs, exemplars = point.Attributes(), point.Exemplars()
		case "exponential":
			point := metric.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
			point.SetCount(42)
			attrs, exemplars = point.Attributes(), point.Exemplars()
		case "summary":
			point := metric.SetEmptySummary().DataPoints().AppendEmpty()
			point.SetCount(42)
			attrs = point.Attributes()
		}
		secretAttrs(t, attrs)
		if kind != "summary" {
			secretAttrs(t, exemplars.AppendEmpty().FilteredAttributes())
		}
	}
	if err := proc.ConsumeMetrics(context.Background(), metrics); err != nil {
		t.Fatal(err)
	}
	got := sink.AllMetrics()[0]
	data, err := (&pmetric.JSONMarshaler{}).MarshalMetrics(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), credential) {
		t.Fatal("metric secret reached downstream consumer")
	}
	ms := got.ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics()
	if ms.Len() != 5 || ms.At(0).Gauge().DataPoints().At(0).IntValue() != 42 || ms.At(1).Sum().DataPoints().At(0).IntValue() != 42 || ms.At(2).Histogram().DataPoints().At(0).Count() != 42 || ms.At(3).ExponentialHistogram().DataPoints().At(0).Count() != 42 || ms.At(4).Summary().DataPoints().At(0).Count() != 42 {
		t.Fatal("metric type, point count or numeric values changed")
	}
}

// With string_limit, as the CLI renders it for the splunk_hec pipelines, every string leaves
// redacted and cut at the limit, the way the JSONL writer stores a field: a 240 KB prompt does not
// reach Splunk whole. Strings under the limit and numbers are unchanged.
func TestStringLimitKeepsJSONDocumentsParseable(t *testing.T) {
	const limit = 4096
	big := strings.Repeat("p", 2*limit)
	params, _ := json.Marshal(map[string]interface{}{
		"command":  "cat <<'EOF' > notes.md\n" + big + "\nEOF",
		"api_key":  "not-a-real-key-but-named-for-one",
		"count":    json.Number("12345678901234567890"),
		"markup":   "<b>&</b>",
		"messages": []interface{}{map[string]interface{}{"role": "user", "content": "token=" + credential + " " + big}},
	})
	shortDoc := `{"a": 1}`
	cfg := &Config{StringLimit: limit}
	sink := new(consumertest.LogsSink)
	lp, err := NewFactory().CreateLogs(context.Background(), processortest.NewNopSettings(componentType), cfg, sink)
	if err != nil {
		t.Fatal(err)
	}
	logs := plog.NewLogs()
	record := logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	record.Attributes().PutStr("tool_parameters", string(params))
	record.Attributes().PutEmptyMap("nested").PutStr("arguments", string(params))
	record.Attributes().PutStr("short", shortDoc)
	record.Attributes().PutStr("authorization", string(params))
	record.Attributes().PutStr("broken", "{"+big)
	record.Body().SetStr(string(params))
	if err := lp.ConsumeLogs(context.Background(), logs); err != nil {
		t.Fatal(err)
	}
	got := sink.AllLogs()[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	nested, _ := got.Attributes().Get("nested")
	arguments, _ := nested.Map().Get("arguments")
	toolParameters, _ := got.Attributes().Get("tool_parameters")
	for name, text := range map[string]string{"tool_parameters": toolParameters.Str(), "nested.arguments": arguments.Str(), "body": got.Body().Str()} {
		decoder := json.NewDecoder(strings.NewReader(text))
		decoder.UseNumber()
		var doc map[string]interface{}
		if err := decoder.Decode(&doc); err != nil {
			t.Fatalf("%s is not JSON after the cut: %v (%.60q)", name, err, text)
		}
		command, _ := doc["command"].(string)
		if len(command) == 0 || len(command) > limit || !strings.HasSuffix(command, "...[truncated]") {
			t.Errorf("%s command is %d bytes, want cut to at most %d with the mark", name, len(command), limit)
		}
		if doc["api_key"] != "[REDACTED]" {
			t.Errorf("%s api_key = %v, want redacted", name, doc["api_key"])
		}
		if doc["count"] != json.Number("12345678901234567890") || doc["markup"] != "<b>&</b>" {
			t.Errorf("%s changed a value it had no reason to: count=%v markup=%v", name, doc["count"], doc["markup"])
		}
		if strings.Contains(text, credential) {
			t.Errorf("%s kept the credential", name)
		}
	}
	if short, _ := got.Attributes().Get("short"); short.Str() != shortDoc {
		t.Errorf("short document = %q, want it as written", short.Str())
	}
	if auth, _ := got.Attributes().Get("authorization"); auth.Str() != "[REDACTED]" {
		t.Errorf("authorization = %.40q, want redacted whole", auth.Str())
	}
	if broken, _ := got.Attributes().Get("broken"); len(broken.Str()) > limit || !strings.HasSuffix(broken.Str(), "...[truncated]") {
		t.Errorf("text that is not JSON is %d bytes, want cut as text", len(broken.Str()))
	}
}

func TestStringLimitCutsEveryString(t *testing.T) {
	const limit = 4096
	big := strings.Repeat("p", 240<<10)
	set := processortest.NewNopSettings(componentType)
	cfg := &Config{StringLimit: limit}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	lsink := new(consumertest.LogsSink)
	lp, err := NewFactory().CreateLogs(context.Background(), set, cfg, lsink)
	if err != nil {
		t.Fatal(err)
	}
	logs := plog.NewLogs()
	rl := logs.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "claude-code")
	records := rl.ScopeLogs().AppendEmpty().LogRecords()
	record := records.AppendEmpty()
	record.Attributes().PutStr("prompt", "token="+credential+" "+big)
	record.Attributes().PutEmptyMap("nested").PutStr("text", big)
	record.Attributes().PutEmptySlice("list").AppendEmpty().SetStr(big)
	record.Attributes().PutEmptyBytes("payload").FromRaw([]byte(big))
	record.Attributes().PutInt("gen_ai.usage.input_tokens", 812)
	record.Body().SetStr(big)
	records.AppendEmpty().Body().SetEmptyBytes().FromRaw([]byte(big))
	if err := lp.ConsumeLogs(context.Background(), logs); err != nil {
		t.Fatal(err)
	}
	got := lsink.AllLogs()[0].ResourceLogs().At(0)
	if v, _ := got.Resource().Attributes().Get("service.name"); v.Str() != "claude-code" {
		t.Fatalf("service.name = %q", v.Str())
	}
	gotRecord := got.ScopeLogs().At(0).LogRecords().At(0)
	raw, _ := json.Marshal(gotRecord.Attributes().AsRaw())
	if strings.Contains(string(raw), credential) {
		t.Fatalf("secret reached downstream consumer")
	}
	if n, _ := gotRecord.Attributes().Get("gen_ai.usage.input_tokens"); n.Int() != 812 {
		t.Fatal("token usage changed")
	}
	strs := map[string]int{"body": len(gotRecord.Body().Str())}
	gotRecord.Attributes().Range(func(k string, v pcommon.Value) bool {
		switch v.Type() {
		case pcommon.ValueTypeStr:
			strs[k] = len(v.Str())
		case pcommon.ValueTypeMap:
			s, _ := v.Map().Get("text")
			strs[k] = len(s.Str())
		case pcommon.ValueTypeSlice:
			strs[k] = len(v.Slice().At(0).Str())
		case pcommon.ValueTypeBytes:
			strs[k] = v.Bytes().Len()
		}
		return true
	})
	strs["bytes body"] = got.ScopeLogs().At(0).LogRecords().At(1).Body().Bytes().Len()
	for name, n := range strs {
		if n == 0 || n > limit {
			t.Errorf("%s is %d bytes, want cut to at most %d", name, n, limit)
		}
	}
	if !strings.HasSuffix(gotRecord.Body().Str(), "...[truncated]") {
		t.Errorf("body does not carry the writer's truncation mark: %.40q", gotRecord.Body().Str()[len(gotRecord.Body().Str())-40:])
	}

	tsink := new(consumertest.TracesSink)
	tp, err := NewFactory().CreateTraces(context.Background(), set, cfg, tsink)
	if err != nil {
		t.Fatal(err)
	}
	traces := ptrace.NewTraces()
	span := traces.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	span.SetName(big)
	span.Attributes().PutStr("gen_ai.prompt", big)
	if err := tp.ConsumeTraces(context.Background(), traces); err != nil {
		t.Fatal(err)
	}
	gotSpan := tsink.AllTraces()[0].ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
	if v, _ := gotSpan.Attributes().Get("gen_ai.prompt"); len(gotSpan.Name()) > limit || len(v.Str()) > limit {
		t.Errorf("span name %d bytes, attribute %d bytes, want both cut to %d", len(gotSpan.Name()), len(v.Str()), limit)
	}

	msink := new(consumertest.MetricsSink)
	mp, err := NewFactory().CreateMetrics(context.Background(), set, cfg, msink)
	if err != nil {
		t.Fatal(err)
	}
	metrics := pmetric.NewMetrics()
	metric := metrics.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
	metric.SetDescription(big)
	metric.SetEmptySum().DataPoints().AppendEmpty().Attributes().PutStr("label", big)
	if err := mp.ConsumeMetrics(context.Background(), metrics); err != nil {
		t.Fatal(err)
	}
	gotMetric := msink.AllMetrics()[0].ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0)
	if v, _ := gotMetric.Sum().DataPoints().At(0).Attributes().Get("label"); len(gotMetric.Description()) > limit || len(v.Str()) > limit {
		t.Errorf("metric description %d bytes, label %d bytes, want both cut to %d", len(gotMetric.Description()), len(v.Str()), limit)
	}

	if err := (&Config{StringLimit: -1}).Validate(); err == nil {
		t.Error("a negative string_limit was accepted")
	}
}

// keyToken has a GitHub token's shape, which RedactString recognizes wherever it is written.
var keyToken = "ghp_" + strings.Repeat("A1b2C3d4E5", 4)[:36]

// A secret written as an object key of a JSON document cut leaf by leaf is redacted, as it was
// when the document's text was redacted whole, at every depth.
func TestStringLimitRedactsSecretsInJSONKeys(t *testing.T) {
	const limit = 4096
	big := strings.Repeat("p", 2*limit)
	params, _ := json.Marshal(map[string]interface{}{
		keyToken: "top",
		"env":    map[string]interface{}{keyToken: big},
		"list":   []interface{}{map[string]interface{}{keyToken: "x"}},
	})
	sink := new(consumertest.LogsSink)
	lp, err := NewFactory().CreateLogs(context.Background(), processortest.NewNopSettings(componentType), &Config{StringLimit: limit}, sink)
	if err != nil {
		t.Fatal(err)
	}
	logs := plog.NewLogs()
	record := logs.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	record.Attributes().PutStr("tool_parameters", string(params))
	record.Body().SetStr(string(params))
	if err := lp.ConsumeLogs(context.Background(), logs); err != nil {
		t.Fatal(err)
	}
	got := sink.AllLogs()[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	attr, _ := got.Attributes().Get("tool_parameters")
	for name, text := range map[string]string{"tool_parameters": attr.Str(), "body": got.Body().Str()} {
		if strings.Contains(text, keyToken) {
			t.Errorf("%s still holds the keyToken written as a key: %.200q", name, text)
		}
		var doc map[string]interface{}
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			t.Fatalf("%s is not JSON: %v", name, err)
		}
		if len(doc) != 3 {
			t.Errorf("%s has %d keys, want 3: %v", name, len(doc), doc)
		}
	}
}

func TestRedactKeysKeepsKeysThatCollide(t *testing.T) {
	other := "ghp_" + strings.Repeat("Z9y8X7w6V5", 4)[:36]
	doc := redactKeys(map[string]interface{}{keyToken: 1, other: 2}).(map[string]interface{})
	if _, ok := doc["ghp_[REDACTED] (2)"]; len(doc) != 2 || !ok {
		t.Fatalf("redacted keys %v, want both kept", doc)
	}
	for key := range doc {
		if strings.Contains(key, keyToken) || strings.Contains(key, other) {
			t.Fatalf("key %q still holds the keyToken", key)
		}
	}
}

// Many keys that redact alike are numbered in turn, each redacted once: the work grows with the
// number of keys, not its square.
func TestRedactKeysNumbersManyCollidingKeys(t *testing.T) {
	const n = 5000
	doc := make(map[string]interface{}, n)
	for i := 0; i < n; i++ {
		doc[fmt.Sprintf("ghp_%036d", i)] = i
	}
	start := time.Now()
	out := redactKeys(doc).(map[string]interface{})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("redacting %d colliding keys took %v", n, elapsed)
	}
	if len(out) != n {
		t.Fatalf("redacted to %d keys, want %d", len(out), n)
	}
	for _, name := range []string{"ghp_[REDACTED]", "ghp_[REDACTED] (2)", fmt.Sprintf("ghp_[REDACTED] (%d)", n)} {
		if _, ok := out[name]; !ok {
			t.Errorf("missing key %q", name)
		}
	}
}
