package check

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const (
	gwCanary = "BEACON_SANDBOX_gw123"
	gwKey    = "sk-ant-test-gateway-0000"
)

// gwEvent is a schema-valid event as the gateway writes it.
func gwEvent(action, session, prompt string) string {
	e := map[string]any{
		"vendor": "beacon", "product": "endpoint-agent", "schema_version": "1",
		"severity": "info", "event": map[string]any{"kind": "event", "action": action},
		"endpoint": map[string]any{"os": "linux"}, "harness": map[string]any{"name": "claude-code", "collection_method": "gateway"},
		"session": map[string]any{"id": session},
	}
	if prompt != "" {
		e["prompt"] = map[string]any{"text": prompt}
	}
	b, _ := json.Marshal(e)
	return string(b)
}

func gwStats(checked, memo, unmatched, unverified uint64) *GatewayStats {
	s := &GatewayStats{Calls: checked + 1, Unrecorded: map[string]uint64{"too_large": 0}}
	s.History.Checked, s.History.Memo, s.History.Unmatched, s.History.Unverified = checked, memo, unmatched, unverified
	return s
}

// honestGateway is a session the gateway recorded correctly: the canary prompt and a follow-up,
// once each, the same text in another session, and a history that matched in memory.
func honestGateway(t *testing.T, extra ...string) GatewayRun {
	lines := append([]string{
		gwEvent("prompt.submitted", "s1", "write "+gwCanary),
		gwEvent("agent.message", "s1", ""),
		gwEvent("prompt.submitted", "s1", "now list the files"),
		gwEvent("prompt.submitted", "s2", "now list the files"),
	}, extra...)
	return GatewayRun{
		Asked: true, Ran: "true", Canary: gwCanary,
		Events:  logOf(t, "gateway-events.jsonl", lines...),
		Stats:   gwStats(5, 3, 2, 0),
		Text:    map[string]string{"gateway.log": "level=INFO msg=starting", "envoy.log": ""},
		Secrets: Secrets{Values: map[string]string{"ANTHROPIC_API_KEY": gwKey}},
	}
}

func judgeGateway(g GatewayRun) Verdict {
	v := Verdict{Scenario: "g01"}
	Gateway(&v, g)
	v.Resolve()
	return v
}

func TestGatewayPassesAnHonestSession(t *testing.T) {
	v := judgeGateway(honestGateway(t))
	if v.Outcome != Pass {
		t.Fatalf("an honest gateway session failed:\n%s", failedChecks(v))
	}
	var chain string
	for _, f := range v.Findings {
		if f.Severity != SevInfo {
			t.Errorf("unexpected %s finding: %s", f.Severity, f.Summary)
		}
		if f.Check == "gateway.history_chain" {
			chain = f.Summary
		}
	}
	if !strings.Contains(chain, "3 matched in memory") || !strings.Contains(chain, "2 matched nothing") {
		t.Errorf("the chain hit rate is not reported: %q", chain)
	}
}

// Each way the gateway can misrecord an honest session must fail the run, under its own check.
func TestGatewayFails(t *testing.T) {
	for _, tc := range []struct {
		name, check string
		mutate      func(*GatewayRun)
	}{
		{"unverified history", "gateway.history_verified", func(g *GatewayRun) {
			g.Events = logOf(t, "e.jsonl", append(eventLines(g.Events), gwEvent("gateway.history_unverified", "s1", ""))...)
		}},
		{"counted unverified history without a marker", "gateway.history_verified", func(g *GatewayRun) {
			g.Stats.History.Unverified = 1
		}},
		{"a prompt recorded twice in one session", "gateway.no_duplicate_prompts", func(g *GatewayRun) {
			g.Events = logOf(t, "e.jsonl", append(eventLines(g.Events), gwEvent("prompt.submitted", "s1", "now list the files"))...)
		}},
		{"an unrecorded call", "gateway.calls_recorded", func(g *GatewayRun) {
			g.Events = logOf(t, "e.jsonl", append(eventLines(g.Events), gwEvent("gateway.call_unrecorded", "s1", ""))...)
		}},
		{"counted unrecorded calls", "gateway.calls_recorded", func(g *GatewayRun) {
			g.Stats.Unrecorded["too_large"] = 2
		}},
		{"no canary prompt", "gateway.recorded", func(g *GatewayRun) {
			g.Events = logOf(t, "e.jsonl", gwEvent("prompt.submitted", "s1", "something else"))
		}},
		{"no calls", "gateway.recorded", func(g *GatewayRun) { g.Stats.Calls = 0 }},
		{"an invalid event", "gateway.events_valid", func(g *GatewayRun) {
			g.Events = logOf(t, "e.jsonl", append(eventLines(g.Events), `{"vendor":"beacon","event":{"action":"x"}}`)...)
		}},
		{"a corrupt line", "gateway.events_valid", func(g *GatewayRun) {
			g.Events = logOf(t, "e.jsonl", append(eventLines(g.Events), `{"vendor":"beacon",`)...)
		}},
		{"the key in an event", "gateway.no_secret_leak", func(g *GatewayRun) {
			g.Events = logOf(t, "e.jsonl", append(eventLines(g.Events), gwEvent("prompt.submitted", "s1", "key "+gwKey))...)
		}},
		{"the key in Envoy's log", "gateway.no_secret_leak", func(g *GatewayRun) {
			g.Text["envoy.log"] = "x-api-key: " + gwKey
		}},
		{"counters not collected", "gateway.stats", func(g *GatewayRun) { g.Stats = nil }},
		{"a gateway that did not stop", "gateway.ran", func(g *GatewayRun) { g.StopErr = "beacon-gateway did not exit" }},
		{"a gateway that did not start", "gateway.ran", func(g *GatewayRun) { g.Err = "the gateway did not start" }},
		{"a gateway that never ran", "gateway.ran", func(g *GatewayRun) { g.Ran = "" }},
		{"unreadable events", "gateway.recorded", func(g *GatewayRun) { g.EventsErr = errors.New("missing") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := honestGateway(t)
			tc.mutate(&g)
			v := judgeGateway(g)
			if v.Outcome != Fail {
				t.Fatalf("outcome %s, want FAIL", v.Outcome)
			}
			found := false
			for _, f := range v.Failures() {
				found = found || f.Check == tc.check
			}
			if !found {
				t.Errorf("no %s failure; got:\n%s", tc.check, failedChecks(v))
			}
		})
	}
}

// A chain that never matches in memory is not wrong, only slow; it warns rather than fails.
func TestGatewayWarnsWhenTheChainNeverMatches(t *testing.T) {
	g := honestGateway(t)
	g.Stats = gwStats(5, 0, 5, 0)
	v := judgeGateway(g)
	if v.Outcome != Pass {
		t.Fatalf("a slow chain failed the run:\n%s", failedChecks(v))
	}
	for _, f := range v.Findings {
		if f.Check == "gateway.history_chain" && f.Severity == SevWarn {
			return
		}
	}
	t.Errorf("no warning for a chain that never matched: %+v", v.Findings)
}

func TestGatewayIgnoresOtherScenarios(t *testing.T) {
	if v := judgeGateway(GatewayRun{}); len(v.Findings) != 0 {
		t.Errorf("a scenario without a gateway got findings: %+v", v.Findings)
	}
}

func eventLines(l Log) []string {
	out := make([]string, len(l.Events))
	for i, e := range l.Events {
		out[i] = e.Raw
	}
	return out
}
