package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func writeStatsFixture(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	archive := strings.Join([]string{
		`{"timestamp":"2026-12-01T18:00:00Z","event":{"action":"tool.completed","category":"tool"},"harness":{"name":"claude_code"},"session":{"id":"old"},"repository":"/work/old","tool":{"name":"Read"}}`,
		`{"timestamp":"2026-12-01T19:00:00Z","event":{"action":"tool.completed","category":"tool"},"message":"Agent response completed","harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"old"},"repository":"/work/old"}`,
		`{"timestamp":"2026-12-02T18:00:00Z","event":{"action":"session.commit_linked","category":"session"},"harness":{"name":"claude_code"},"session":{"id":"old"},"repository":"/work/old"}`,
	}, "\n") + "\n"
	active := strings.Join([]string{
		`not json`,
		`{"timestamp":"2026-12-08T18:00:00Z","event":{"action":"tool.failed","category":"tool"},"harness":{"name":"codex_cli"},"session":{"id":"new"},"repository":"/work/agent-beacon"}`,
		`{"timestamp":"2026-12-08T19:00:00Z","event":{"action":"token.usage","category":"metric"},"harness":{"name":"codex_cli"},"session":{"id":"new"},"repository":"/work/agent-beacon","model":"claude-sonnet-4-5","gen_ai":{"usage":{"input_tokens":100,"output_tokens":20,"cache_read":{"input_tokens":80},"cache_creation":{"input_tokens":20}}}}`,
	}, "\n") + "\n"
	if err := os.WriteFile(path+".1", []byte(archive), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(active), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runStatsCommand(t *testing.T, args ...string) (string, error) {
	t.Helper()
	testenv.SetHome(t, t.TempDir())
	statsOpts = statsOptions{userMode: true}
	if err := statsCmd.Flags().Parse(args); err != nil {
		return "", err
	}
	var out bytes.Buffer
	statsCmd.SetOut(&out)
	statsCmd.SetErr(&out)
	defer statsCmd.SetOut(nil)
	defer statsCmd.SetErr(nil)
	err := runStats(statsCmd, nil)
	return out.String(), err
}

func TestStatsJSONSchemaAndArchives(t *testing.T) {
	path := writeStatsFixture(t)
	location := time.FixedZone("test", -8*60*60)
	oldNow := statsNow
	statsNow = func() time.Time { return time.Date(2026, 12, 10, 15, 0, 0, 0, location) }
	t.Cleanup(func() { statsNow = oldNow })

	output, err := runStatsCommand(t, "--log-path", path, "--json")
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal([]byte(output), &document); err != nil {
		t.Fatalf("unmarshal report: %v\n%s", err, output)
	}
	assertJSONKeys(t, document, "comparison", "current", "generated_at", "period", "previous", "previous_period", "schema_version")
	if document["schema_version"] != "beacon.stats/v1" {
		t.Fatalf("schema version = %#v", document["schema_version"])
	}
	current := document["current"].(map[string]any)
	assertJSONKeys(t, current, "approvals_denied", "approvals_requested", "busiest_day", "by_harness", "by_repository", "cache_hit_rate", "commits_linked", "sessions", "tokens", "tool_events", "tool_failure_rate", "tool_failures", "top_repositories")
	assertJSONKeys(t, document["period"].(map[string]any), "end", "start")
	assertJSONKeys(t, current["tokens"].(map[string]any), "cache_creation_input_tokens", "cache_read_input_tokens", "effective_spend_usd", "estimated_spend_share", "estimated_spend_usd", "input_tokens", "output_tokens", "total_tokens", "unpriced_events", "unpriced_tokens")
	assertJSONKeys(t, document["comparison"].(map[string]any), "approvals_denied", "approvals_requested", "cache_hit_rate_points", "commits_linked", "effective_spend_pct", "sessions", "tokens_pct", "tool_failure_rate_points")
	harnesses := current["by_harness"].([]any)
	if len(harnesses) != 1 {
		t.Fatalf("by_harness = %#v", harnesses)
	}
	assertJSONKeys(t, harnesses[0].(map[string]any), "effective_spend_usd", "name", "sessions", "tokens", "tool_events", "tool_failure_rate", "tool_failures")
	if current["sessions"] != float64(1) || document["previous"].(map[string]any)["sessions"] != float64(1) {
		t.Fatalf("current/previous sessions = %#v / %#v", current["sessions"], document["previous"].(map[string]any)["sessions"])
	}
	if current["tool_failures"] != float64(1) {
		t.Fatalf("tool failures = %#v", current["tool_failures"])
	}
	if current["tool_events"] != float64(1) {
		t.Fatalf("tool events = %#v, payloadless Stop hook must not enter the denominator", current["tool_events"])
	}
	if document["previous"].(map[string]any)["tool_events"] != float64(1) {
		t.Fatalf("previous tool events = %#v, payloadless Stop hook must not enter the denominator", document["previous"].(map[string]any)["tool_events"])
	}
}

func TestStatsTextMarkdownAndEmptyLog(t *testing.T) {
	path := writeStatsFixture(t)
	oldNow := statsNow
	statsNow = func() time.Time { return time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { statsNow = oldNow })

	text, err := runStatsCommand(t, "--log-path", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"This week", "vs previous period", "Sessions", "estimated", "By agent", "Top repositories", "Busiest day"} {
		if !strings.Contains(text, want) {
			t.Fatalf("text missing %q:\n%s", want, text)
		}
	}
	markdown, err := runStatsCommand(t, "--log-path", path, "--markdown")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# This week", "| Metric | Current |", "## By agent", "## Top repositories"} {
		if !strings.Contains(markdown, want) {
			t.Fatalf("markdown missing %q:\n%s", want, markdown)
		}
	}

	empty := filepath.Join(t.TempDir(), "missing.jsonl")
	output, err := runStatsCommand(t, "--log-path", empty, "--json", "--day")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, `"sessions": 0`) || !strings.Contains(output, `"cache_hit_rate": null`) {
		t.Fatalf("empty report = %s", output)
	}
}

func TestStatsRejectsConflictingAndInvalidFlags(t *testing.T) {
	if _, err := runStatsCommand(t, "--day", "--week"); err == nil || !strings.Contains(err.Error(), "only one") {
		t.Fatalf("conflicting period error = %v", err)
	}
	if _, err := runStatsCommand(t, "--json", "--markdown"); err == nil || !strings.Contains(err.Error(), "only one") {
		t.Fatalf("conflicting output error = %v", err)
	}
	if _, err := runStatsCommand(t, "--since", "yesterday"); err == nil || !strings.Contains(err.Error(), "positive duration") {
		t.Fatalf("invalid duration error = %v", err)
	}
	if _, err := runStatsCommand(t, "--since", "60000d"); err == nil || !strings.Contains(err.Error(), "positive duration") {
		t.Fatalf("overflowing duration error = %v", err)
	}
}

func assertJSONKeys(t *testing.T, value map[string]any, want ...string) {
	t.Helper()
	got := make([]string, 0, len(value))
	for key := range value {
		got = append(got, key)
	}
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("JSON keys = %v, want %v", got, want)
	}
}
