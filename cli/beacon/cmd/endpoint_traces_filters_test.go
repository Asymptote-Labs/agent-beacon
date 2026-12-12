package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
)

func traceFilterFixture(t *testing.T) string {
	t.Helper()
	logPath, _, _ := traceHistoryFixture(t, false, "")
	lines := []string{
		`{"timestamp":"2026-12-01T10:00:00Z","event":{"id":"e-claude","action":"prompt.submitted","category":"prompt"},"harness":{"name":"claude_code"},"repository":"/work/repo-one","session":{"id":"session-claude"},"prompt":{"text":"filter needle from claude"}}`,
		`{"timestamp":"2026-12-03T10:00:00Z","event":{"id":"e-codex","action":"prompt.submitted","category":"prompt"},"harness":{"name":"codex_cli"},"repository":"/work/repo-two","session":{"id":"session-codex"},"prompt":{"text":"filter needle from codex"}}`,
	}
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return logPath
}

func traceFilterSummaryFixture(t *testing.T) string {
	t.Helper()
	logPath, _, _ := traceHistoryFixture(t, false, "")
	lines := []string{
		`{"timestamp":"2026-12-03T10:00:00Z","event":{"id":"e-match","action":"prompt.submitted","category":"prompt"},"harness":{"name":"codex_cli"},"repository":"/work/repo-two","session":{"id":"session-match"},"prompt":{"text":"matching needle title"}}`,
		`{"timestamp":"2026-12-04T10:00:00Z","event":{"id":"e-outside","action":"prompt.submitted","category":"prompt"},"harness":{"name":"codex_cli"},"repository":"/work/repo-other","session":{"id":"session-match"},"prompt":{"text":"outside needle title"}}`,
		`{"timestamp":"2026-12-05T10:00:00Z","event":{"id":"e-shared","action":"session.shared","category":"session"},"harness":{"name":"codex_cli"},"session":{"id":"session-match"},"raw":{"shared_url":"https://beacon.sh/s/session-match","visibility":"direct","shared_at":"2026-12-05T10:00:00Z","last_refreshed_at":"2026-12-05T10:00:00Z"}}`,
		`{"timestamp":"2026-12-03T10:00:00Z","event":{"id":"e-split-harness","action":"prompt.submitted","category":"prompt"},"harness":{"name":"codex_cli"},"repository":"/work/repo-one","session":{"id":"session-split"},"prompt":{"text":"split needle harness"}}`,
		`{"timestamp":"2026-12-03T10:01:00Z","event":{"id":"e-split-repository","action":"prompt.submitted","category":"prompt"},"harness":{"name":"claude_code"},"repository":"/work/repo-two","session":{"id":"session-split"},"prompt":{"text":"split needle repository"}}`,
	}
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return logPath
}

func traceFilterSharingFixture(t *testing.T) string {
	t.Helper()
	logPath, _, _ := traceHistoryFixture(t, false, "")
	lines := []string{
		`{"timestamp":"2026-11-30T10:00:00Z","event":{"id":"e-shared","action":"session.shared","category":"session"},"harness":{"name":"codex_cli"},"session":{"id":"session-shared"},"raw":{"shared_url":"https://beacon.sh/s/session-shared","visibility":"direct","shared_at":"2026-11-30T10:00:00Z","last_refreshed_at":"2026-11-30T10:00:00Z"}}`,
		`{"timestamp":"2026-12-03T10:00:00Z","event":{"id":"e-match","action":"prompt.submitted","category":"prompt"},"harness":{"name":"codex_cli"},"repository":"/work/repo-two","session":{"id":"session-shared"},"prompt":{"text":"sharing filter needle"}}`,
	}
	if err := os.WriteFile(logPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return logPath
}

func TestEndpointTraceListAndSearchFilters(t *testing.T) {
	logPath := traceFilterFixture(t)
	filters := []struct {
		name        string
		flag        string
		wantHarness string
	}{
		{name: "harness alias", flag: "--harness=codex", wantHarness: "codex_cli"},
		{name: "repository", flag: "--repository=repo-two", wantHarness: "codex_cli"},
		{name: "since", flag: "--since=2026-12-02T00:00:00Z", wantHarness: "codex_cli"},
		{name: "until", flag: "--until=2026-12-02T00:00:00Z", wantHarness: "claude_code"},
	}
	commands := []struct {
		name string
		args []string
	}{
		{name: "list", args: []string{"endpoint", "traces", "list"}},
		{name: "search", args: []string{"endpoint", "traces", "search", "needle"}},
	}

	for _, command := range commands {
		for _, filter := range filters {
			for _, jsonOutput := range []bool{false, true} {
				format := "plain"
				if jsonOutput {
					format = "json"
				}
				t.Run(command.name+"/"+filter.name+"/"+format, func(t *testing.T) {
					args := append([]string{}, command.args...)
					args = append(args, "--log-path="+logPath, filter.flag)
					if jsonOutput {
						args = append(args, "--json")
					}
					out, err := runBeaconCLI(t, args...)
					if err != nil {
						t.Fatalf("beacon %s: %v\n%s", strings.Join(args, " "), err, out)
					}
					if jsonOutput {
						var traces []dashboard.TraceSummaryV1
						if command.name == "list" {
							var result dashboard.TraceListResultV1
							if err := json.Unmarshal([]byte(out), &result); err != nil {
								t.Fatalf("decode list output %q: %v", out, err)
							}
							traces = result.Traces
						} else {
							var result dashboard.TraceSearchResultV1
							if err := json.Unmarshal([]byte(out), &result); err != nil {
								t.Fatalf("decode search output %q: %v", out, err)
							}
							traces = result.Traces
						}
						if len(traces) != 1 || traces[0].Harness.Name != filter.wantHarness {
							t.Fatalf("traces = %+v, want one %s trace", traces, filter.wantHarness)
						}
						return
					}
					if !strings.Contains(out, "\t"+filter.wantHarness+"\t") {
						t.Fatalf("plain output %q does not contain the %s trace", out, filter.wantHarness)
					}
					otherHarness := "claude_code"
					if filter.wantHarness == otherHarness {
						otherHarness = "codex_cli"
					}
					if strings.Contains(out, "\t"+otherHarness+"\t") {
						t.Fatalf("plain output %q also contains the filtered-out %s trace", out, otherHarness)
					}
				})
			}
		}
	}
}

func TestEndpointTraceFiltersKeepUnfilteredSharingState(t *testing.T) {
	logPath := traceFilterSharingFixture(t)
	for _, command := range []struct {
		name string
		args []string
	}{
		{name: "list state", args: []string{"endpoint", "traces", "list", "--state=stale"}},
		{name: "list visibility", args: []string{"endpoint", "traces", "list", "--visibility=direct"}},
		{name: "search", args: []string{"endpoint", "traces", "search", "needle"}},
	} {
		t.Run(command.name, func(t *testing.T) {
			args := append([]string{}, command.args...)
			args = append(args, "--log-path="+logPath, "--since=2026-12-01T00:00:00Z", "--json")
			out, err := runBeaconCLI(t, args...)
			if err != nil {
				t.Fatalf("beacon %s: %v\n%s", strings.Join(args, " "), err, out)
			}
			var traces []dashboard.TraceSummaryV1
			if command.name == "search" {
				var result dashboard.TraceSearchResultV1
				if err := json.Unmarshal([]byte(out), &result); err != nil {
					t.Fatalf("decode search output %q: %v", out, err)
				}
				traces = result.Traces
			} else {
				var result dashboard.TraceListResultV1
				if err := json.Unmarshal([]byte(out), &result); err != nil {
					t.Fatalf("decode list output %q: %v", out, err)
				}
				traces = result.Traces
			}
			if len(traces) != 1 {
				t.Fatalf("traces = %+v, want the shared trace", traces)
			}
			if sharing := traces[0].Sharing; sharing.State != "stale" || sharing.Visibility != "direct" || sharing.URL == "" {
				t.Fatalf("sharing = %+v, want the complete trace's stale direct share", sharing)
			}
		})
	}
}

func TestEndpointTraceFiltersBuildResultsFromMatchingEventsOnly(t *testing.T) {
	logPath := traceFilterSummaryFixture(t)
	filters := []string{
		"--harness=codex",
		"--repository=repo-two",
		"--since=2026-12-03T09:00:00Z",
		"--until=2026-12-03T11:00:00Z",
		"--log-path=" + logPath,
		"--json",
	}

	t.Run("list summary", func(t *testing.T) {
		args := append([]string{"endpoint", "traces", "list"}, filters...)
		out, err := runBeaconCLI(t, args...)
		if err != nil {
			t.Fatalf("beacon %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		var result dashboard.TraceListResultV1
		if err := json.Unmarshal([]byte(out), &result); err != nil {
			t.Fatalf("decode list output %q: %v", out, err)
		}
		if len(result.Traces) != 1 {
			t.Fatalf("traces = %+v, want only the trace with one event matching every filter", result.Traces)
		}
		trace := result.Traces[0]
		if !strings.HasSuffix(trace.ID, ":session-match") || trace.EventCount != 1 || trace.Title != "matching needle title" {
			t.Fatalf("trace = %+v, want a one-event matching summary", trace)
		}
		if trace.StartedAt != "2026-12-03T10:00:00Z" || trace.UpdatedAt != trace.StartedAt {
			t.Fatalf("summary times = %q to %q, want the matching event time only", trace.StartedAt, trace.UpdatedAt)
		}
		if trace.Sharing.State != "shared" || trace.Sharing.Visibility != "direct" || trace.Sharing.URL == "" {
			t.Fatalf("sharing = %+v, want sharing from the complete trace", trace.Sharing)
		}
	})

	t.Run("event search", func(t *testing.T) {
		args := append([]string{"endpoint", "traces", "search", "needle", "--result-level=event"}, filters...)
		out, err := runBeaconCLI(t, args...)
		if err != nil {
			t.Fatalf("beacon %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		var result dashboard.TraceSearchResultV1
		if err := json.Unmarshal([]byte(out), &result); err != nil {
			t.Fatalf("decode search output %q: %v", out, err)
		}
		if len(result.Events) != 1 || result.Events[0].Event.ID != "e-match" {
			t.Fatalf("events = %+v, want only e-match", result.Events)
		}
		if result.Events[0].Trace.EventCount != 1 || result.Events[0].Trace.Sharing.State != "shared" {
			t.Fatalf("event trace summary = %+v, want matching events only", result.Events[0].Trace)
		}
	})
}

func TestEndpointTraceFiltersWarnWhenHistoryFallsBackToRuntimeLog(t *testing.T) {
	_, historyPath, _ := traceHistoryFixture(t, false, "")
	if err := os.MkdirAll(filepath.Dir(historyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(historyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetErr(&stderr)
	warnFilteredTraceHistory(cmd, dashboard.TraceQuery{EventQuery: dashboard.EventQuery{Harness: "codex_cli"}})
	if got := stderr.String(); !strings.Contains(got, "runtime log only") || !strings.Contains(got, "exclude traces kept only in local history") {
		t.Fatalf("stderr = %q, want the filtered-history limitation", got)
	}
}

func TestEndpointTraceFiltersRejectInvalidRFC3339Times(t *testing.T) {
	logPath := traceFilterFixture(t)
	commands := []struct {
		name string
		args []string
	}{
		{name: "list", args: []string{"endpoint", "traces", "list"}},
		{name: "search", args: []string{"endpoint", "traces", "search", "needle"}},
	}
	for _, command := range commands {
		for _, flag := range []string{"since", "until"} {
			t.Run(command.name+"/"+flag, func(t *testing.T) {
				args := append([]string{}, command.args...)
				args = append(args, "--log-path="+logPath, "--"+flag+"=not-a-time")
				_, err := runBeaconCLI(t, args...)
				if err == nil || !strings.Contains(err.Error(), flag+" must be RFC3339") {
					t.Fatalf("error = %v, want a clear %s RFC3339 error", err, flag)
				}
			})
		}
	}
}

func TestEndpointTraceFiltersRejectReversedTimeRange(t *testing.T) {
	logPath := traceFilterFixture(t)
	commands := []struct {
		name string
		args []string
	}{
		{name: "list", args: []string{"endpoint", "traces", "list"}},
		{name: "search", args: []string{"endpoint", "traces", "search", "needle"}},
	}
	for _, command := range commands {
		t.Run(command.name, func(t *testing.T) {
			args := append([]string{}, command.args...)
			args = append(args, "--log-path="+logPath, "--since=2026-12-03T00:00:00Z", "--until=2026-12-02T00:00:00Z")
			_, err := runBeaconCLI(t, args...)
			if err == nil || !strings.Contains(err.Error(), "since must be at or before until") {
				t.Fatalf("error = %v, want a reversed-range error", err)
			}
		})
	}
}

func TestEndpointTraceTimesAreParsedBeforeHistoryOffer(t *testing.T) {
	for _, command := range []struct {
		name string
		cmd  *cobra.Command
		args []string
	}{
		{name: "list", cmd: endpointTracesListCmd},
		{name: "search", cmd: endpointTracesSearchCmd, args: []string{"needle"}},
	} {
		t.Run(command.name, func(t *testing.T) {
			_, historyPath, prompt := traceHistoryFixture(t, true, "1\n")
			previous := endpointTraceOpts
			endpointTraceOpts.since = "not-a-time"
			t.Cleanup(func() { endpointTraceOpts = previous })
			if err := command.cmd.RunE(command.cmd, command.args); err == nil || !strings.Contains(err.Error(), "since must be RFC3339") {
				t.Fatalf("error = %v, want invalid since", err)
			}
			if prompt.Len() != 0 {
				t.Fatalf("history was offered before parsing: %q", prompt.String())
			}
			if _, err := os.Stat(historyPath); !os.IsNotExist(err) {
				t.Fatalf("history was created before parsing: %v", err)
			}
		})
	}
}

func TestEndpointTraceListAndSearchRegisterLocalFilterFlags(t *testing.T) {
	for _, command := range []*cobra.Command{endpointTracesListCmd, endpointTracesSearchCmd} {
		for _, name := range []string{"harness", "repository", "since", "until"} {
			if command.LocalNonPersistentFlags().Lookup(name) == nil {
				t.Errorf("%s is missing local --%s", command.CommandPath(), name)
			}
			if command.PersistentFlags().Lookup(name) != nil || command.InheritedFlags().Lookup(name) != nil {
				t.Errorf("%s shadows a persistent or inherited --%s", command.CommandPath(), name)
			}
			if help := command.Flags().Lookup(name).Usage; !strings.Contains(help, "Filter events") || !strings.Contains(help, "runtime log only") {
				t.Errorf("%s --%s help does not explain the history limitation: %q", command.CommandPath(), name, help)
			}
		}
	}
}

func TestEndpointTracesShowHonorsExplicitZeroContext(t *testing.T) {
	logPath, _, _ := traceHistoryFixture(t, false, "")
	const fixture = `{"timestamp":"2026-12-03T10:00:00Z","event":{"id":"e1","action":"prompt.submitted","category":"prompt"},"harness":{"name":"cursor"},"session":{"id":"s1"},"prompt":{"text":"first"}}
{"timestamp":"2026-12-03T10:01:00Z","event":{"id":"e2","action":"prompt.submitted","category":"prompt"},"harness":{"name":"cursor"},"session":{"id":"s1"},"prompt":{"text":"middle"}}
{"timestamp":"2026-12-03T10:02:00Z","event":{"id":"e3","action":"prompt.submitted","category":"prompt"},"harness":{"name":"cursor"},"session":{"id":"s1"},"prompt":{"text":"last"}}
`
	if err := os.WriteFile(logPath, []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runBeaconCLI(t, "endpoint", "traces", "show", "session:cursor:s1", "--log-path="+logPath, "--json", "--around-event=2", "--before=0", "--after=0")
	if err != nil {
		t.Fatalf("traces show: %v\n%s", err, out)
	}
	var got dashboard.TraceShowResultV1
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode traces show: %v\n%s", err, out)
	}
	if got.Range.TotalEvents != 3 || len(got.Events) != 1 || got.Events[0].Number != 2 {
		t.Fatalf("got %d returned of %d total events, want only event 2: %+v", len(got.Events), got.Range.TotalEvents, got.Events)
	}
}
