package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/beacon-sandbox/check"
	"github.com/asymptote-labs/agent-beacon/beacon-sandbox/runner"
	"github.com/asymptote-labs/agent-beacon/beacon-sandbox/scenario"
)

// A saved gateway run is judged from its artifacts, and plant-unverified-history turns a passing
// gateway half into a failing one. A mutation that left it passing would mean the check never
// reads the marker.
func TestPlantUnverifiedHistoryFailsTheGatewayCheck(t *testing.T) {
	const canary = "BEACON_SANDBOX_gwmut"
	dir := t.TempDir()
	prompt := `{"vendor":"beacon","product":"endpoint-agent","schema_version":"1","severity":"info",` +
		`"event":{"kind":"event","action":"prompt.submitted"},"endpoint":{"os":"linux"},` +
		`"harness":{"name":"claude-code"},"session":{"id":"s1"},"prompt":{"text":"write ` + canary + `"}}`
	for name, body := range map[string]string{
		runner.GatewayEventsName: prompt + "\n",
		runner.GatewayStatsName:  `{"calls":3,"unrecorded":{},"history":{"checked":3,"matched_memo":1,"unmatched":2}}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sc := scenario.Scenario{ID: "g01", Gateway: &scenario.Gateway{}}
	judgeGW := func(art runner.Artifacts) check.Verdict {
		v := check.Verdict{}
		check.Gateway(&v, gatewayOf(sc, art, check.Secrets{}))
		v.Resolve()
		return v
	}
	art := runner.Artifacts{Dir: dir, Canary: canary, Meta: map[string]string{"gateway_ran": "true"}}
	if v := judgeGW(art); v.Outcome != check.Pass {
		t.Fatalf("the honest run failed before any mutation: %+v", v.Failures())
	}

	mutated, err := plantUnverifiedHistory(filepath.Join(dir, runner.GatewayEventsName))
	if err != nil {
		t.Fatal(err)
	}
	art.GatewayLog = mutated
	v := judgeGW(art)
	failed := false
	for _, f := range v.Failures() {
		failed = failed || f.Check == "gateway.history_verified"
	}
	if !failed {
		t.Fatalf("the planted marker did not fail gateway.history_verified: %+v", v.Findings)
	}

	empty := filepath.Join(dir, "empty.jsonl")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := plantUnverifiedHistory(empty); err == nil {
		t.Error("a log with no prompt to copy must refuse, not prove nothing")
	}
}
