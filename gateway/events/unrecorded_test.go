package events

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/harness"
	"github.com/asymptote-labs/agent-beacon/gateway/pipeline"
	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// An unrecorded call is one Beacon event naming who made the call, in which session, and why it
// went unrecorded. Metadata-only retention keeps why (error.type) and drops the detail, which
// quotes a decoding error.
func TestReportUnrecorded(t *testing.T) {
	u := &pipeline.UnrecordedCall{
		Call: &gateway.Call{Gateway: "envoy", ID: "req-1", Phase: gateway.PhaseResponse, Time: time.Unix(1700000000, 0), Model: "claude-sonnet-4-5",
			Client: gateway.Client{Identity: gateway.Identity{User: "mallory", Email: "mallory@example.com"}}},
		SessionID: "s1",
		Harness:   harness.Identify("claude-cli/2.1.306"),
		Why:       gateway.Unreadable,
		Detail:    "decode response: jsontext: invalid character 'x' at start of value",
	}
	for _, retention := range []string{RetentionFull, RetentionMetadata} {
		a, err := New(Config{Retention: retention, Version: "test"})
		if err != nil {
			t.Fatal(err)
		}
		recs := a.ReportUnrecorded(u)
		if len(recs) != 1 || recs[0].Kind != pipeline.KindEvent {
			t.Fatalf("%s: %d records, want one event", retention, len(recs))
		}
		line, err := json.Marshal(recs[0].Value)
		if err != nil {
			t.Fatal(err)
		}
		var e obs.Event
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatal(err)
		}
		if e.Event.Action != obs.ActionGatewayCallUnrecorded || e.Event.Kind != obs.KindBeaconSystem || e.Severity != obs.SeverityLow {
			t.Errorf("%s: event %+v severity %s", retention, e.Event, e.Severity)
		}
		if e.Error == nil || e.Error.Type != string(gateway.Unreadable) {
			t.Errorf("%s: error %+v, want type unreadable", retention, e.Error)
		}
		if e.Session == nil || e.Session.ID != "s1" || e.User.UID != "mallory" || e.Model != "claude-sonnet-4-5" ||
			e.Harness.CollectionMethod != obs.CollectionMethodGateway || e.Harness.Name == "" {
			t.Errorf("%s: session %+v user %+v model %q harness %+v", retention, e.Session, e.User, e.Model, e.Harness)
		}
		hasDetail := strings.Contains(string(line), "invalid character")
		if full := retention == RetentionFull; hasDetail != full {
			t.Errorf("%s: detail present %v, want %v: %s", retention, hasDetail, full, line)
		}
		if retention == RetentionFull && (e.Raw["gateway.call_id"] != "req-1" || !strings.HasPrefix(e.Message, "response went through envoy unrecorded: unreadable")) {
			t.Errorf("full: raw %v message %q", e.Raw, e.Message)
		}
	}
}
