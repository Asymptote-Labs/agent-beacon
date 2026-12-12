package siempack_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/cloudwatch"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/falcon"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/gcs"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/rapid7"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/s3"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/sentinel"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/siempack"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/sumo"
)

func vectorBinary(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("vector")
	if err != nil {
		t.Skip("vector is not on PATH")
	}
	return path
}

// TestReportOnceSendsEachToolCallReportOnce runs the shared fragment in Vector over a log in which
// the writer marked other capture paths' repeats, and checks that it drops exactly the marked lines.
func TestReportOnceSendsEachToolCallReportOnce(t *testing.T) {
	vector := vectorBinary(t)
	harness := `data_dir = "` + siempack.TOMLEscape(t.TempDir()) + `"

[sources.beacon_runtime]
type = "stdin"

{{REPORT_ONCE:beacon_runtime}}

[transforms.beacon_json]
type = "remap"
inputs = ["beacon_report_once", "beacon_report_compared._unmatched"]
source = '''
. = parse_json(.message) ?? {"unparsed": .message}
'''

[sinks.out]
type = "console"
inputs = ["beacon_json"]
encoding.codec = "json"
`
	config, err := siempack.ReadFile(fstest.MapFS{"vector.toml": {Data: []byte(harness)}}, "vector.toml")
	if err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(t.TempDir(), "vector.toml")
	if err := os.WriteFile(configPath, []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	lines := []string{
		// The hook's command.executed of one call is sent; the export's and the transcript's, which
		// the writer marked as its repeats, are not, whichever of the optional keys they carry.
		`{"n":"hook","event":{"id":"e1","kind":"agent_runtime","action":"command.executed","category":"command","fidelity":"observed"},"action":{"kind":"tool_call","id":"a1"}}`,
		`{"n":"export","event":{"id":"e1","kind":"agent_runtime","action":"command.executed","category":"command","fidelity":"observed","repeat":true},"action":{"kind":"tool_call","id":"a1"}}`,
		`{"n":"sync","event":{"id":"e2","kind":"agent_runtime","action":"command.executed","repeat":true},"action":{"kind":"tool_call","id":"a1"}}`,
		`{"n":"no-id","event":{"kind":"agent_runtime","action":"prompt.submitted","repeat":true}}`,
		// A capture path's own second report, and every line of a runtime with no action contract,
		// carry no mark and are sent.
		`{"n":"hook-again","event":{"id":"e1","kind":"agent_runtime","action":"command.executed"},"action":{"kind":"tool_call","id":"a1"}}`,
		`{"n":"unstamped-1","event":{"id":"e9","kind":"agent_runtime","action":"command.executed"}}`,
		`{"n":"unstamped-2","event":{"id":"e9","kind":"agent_runtime","action":"command.executed"}}`,
		// The marker's text anywhere but the line's own event block is not the mark.
		`{"n":"tool-block","event":{"id":"e3","kind":"agent_runtime","action":"tool.invoked"},"tool":{"repeat":true}}`,
		`{"n":"raw-event","event":{"id":"e4","kind":"agent_runtime","action":"tool.invoked"},"raw":{"event":{"kind":"x","action":"y","repeat":true}}}`,
		`{"n":"quoted","event":{"id":"e5","kind":"agent_runtime","action":"command.executed"},"command":{"output":"{\"repeat\":true}"}}`,
		`not json "repeat":true`,
		`not json`,
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, vector, "--quiet", "--config", configPath)
	cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("vector: %v\n%s", err, stderr.String())
	}
	var sent []string
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		var event struct{ N, Unparsed string }
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("vector printed %q: %v", line, err)
		}
		sent = append(sent, event.N+event.Unparsed)
	}
	slices.Sort(sent)
	want := []string{"hook", "hook-again", "not json", `not json "repeat":true`, "quoted", "raw-event", "tool-block",
		"unstamped-1", "unstamped-2"}
	if !slices.Equal(sent, want) {
		t.Fatalf("sent %q, want %q", sent, want)
	}
}

// TestVectorPacksForwardThroughReportOnce checks that each installed Vector pack reads its runtime
// log only through the shared fragment, and forwards both of its outputs: a pack that read the log
// beside it would send every repeat, and one that took only beacon_report_once would drop every line
// that cannot be marked.
func TestVectorPacksForwardThroughReportOnce(t *testing.T) {
	packs := []struct {
		name    string
		install func(string, string) error
	}{
		{"cloudwatch", cloudwatch.InstallPack},
		{"falcon", falcon.InstallPack},
		{"gcs", gcs.InstallPack},
		{"rapid7", rapid7.InstallPack},
		{"s3", s3.InstallPack},
		{"sentinel", sentinel.InstallPack},
		{"sumo", sumo.InstallPack},
	}
	for _, pack := range packs {
		t.Run(pack.name, func(t *testing.T) {
			var config struct {
				Transforms map[string]struct {
					Inputs []string `toml:"inputs"`
				} `toml:"transforms"`
				Sinks map[string]struct {
					Inputs []string `toml:"inputs"`
				} `toml:"sinks"`
			}
			installed := installedFile(t, pack.install, "/var/log/beacon-agent/runtime.jsonl", "vector.toml")
			if err := toml.Unmarshal([]byte(installed), &config); err != nil {
				t.Fatalf("invalid rendered TOML: %v", err)
			}
			consumers := map[string][]string{}
			for name, transform := range config.Transforms {
				for _, input := range transform.Inputs {
					consumers[input] = append(consumers[input], name)
				}
			}
			for name, sink := range config.Sinks {
				for _, input := range sink.Inputs {
					consumers[input] = append(consumers[input], name)
				}
			}
			if got := consumers["beacon_runtime"]; !slices.Equal(got, []string{"beacon_report_compared"}) {
				t.Errorf("beacon_runtime is read by %q, want only the fragment's beacon_report_compared", got)
			}
			kept, uncompared := consumers["beacon_report_once"], consumers["beacon_report_compared._unmatched"]
			if len(kept) != 1 || !slices.Equal(kept, uncompared) {
				t.Errorf("beacon_report_once goes to %q and beacon_report_compared._unmatched to %q, want both to one component", kept, uncompared)
			}
		})
	}
}
