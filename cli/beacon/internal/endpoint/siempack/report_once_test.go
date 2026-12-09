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
// two capture paths report the same phases of one call, and checks what it sends.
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
		// The hook's and the export's command.executed of one call: one is sent, though only one
		// carries the exit code -- command.executed is a finished call's either way.
		`{"n":"hook","harness":{"collection_method":"hook"},"action":{"kind":"tool_call","id":"a1"},"event":{"action":"command.executed","id":"e1"},"session":{"id":"s"}}`,
		`{"n":"export","harness":{"collection_method":"otlp"},"action":{"kind":"tool_call","id":"a1"},"event":{"action":"Command.Executed","id":"e2"},"session":{"id":"s"},"command":{"exit_code":0}}`,
		// The pre-tool hook's and the export's tool.invoked of one call: one is sent. A post-tool
		// tool.invoked carries the finished call's evidence, so it is the call's result.
		`{"n":"pre-hook","harness":{"collection_method":"hook"},"action":{"kind":"tool_call","id":"a2"},"event":{"action":"tool.invoked"},"session":{"id":"s"}}`,
		`{"n":"pre-otlp","harness":{"collection_method":"otlp"},"action":{"kind":"tool_call","id":"a2"},"event":{"action":"tool.invoked"},"session":{"id":"s"},"command":{"output":""}}`,
		`{"n":"post-hook","harness":{"collection_method":"hook"},"action":{"kind":"tool_call","id":"a2"},"event":{"action":"tool.invoked"},"session":{"id":"s"},"command":{"duration_ms":12}}`,
		// A transcript's mcp.tool_invoked is the call and a hook's carries its result: both are sent.
		`{"n":"mcp-call","harness":{"collection_method":"poll"},"action":{"kind":"tool_call","id":"a3"},"event":{"action":"mcp.tool_invoked"},"session":{"id":"s"}}`,
		`{"n":"mcp-result","harness":{"collection_method":"hook"},"action":{"kind":"tool_call","id":"a3"},"event":{"action":"mcp.tool_invoked"},"session":{"id":"s"},"gen_ai":{"tool":{"call":{"result":{"ok":true}}}}}`,
		// Another phase of the call, and each file it touched, are reports of their own.
		`{"n":"completed","action":{"kind":"tool_call","id":"a1"},"event":{"action":"tool.completed","id":"e1"},"session":{"id":"s"}}`,
		`{"n":"file-a","action":{"kind":"tool_call","id":"a1"},"event":{"action":"file.modified"},"session":{"id":"s"},"file":{"path":"/a"}}`,
		`{"n":"file-b","action":{"kind":"tool_call","id":"a1"},"event":{"action":"file.modified"},"session":{"id":"s"},"file":{"path":"/b"}}`,
		`{"n":"file-a-again","action":{"kind":"tool_call","id":"a1"},"event":{"action":"file.modified"},"session":{"id":"s"},"file":{"path":"/a"}}`,
		// The same action id in another session is another call.
		`{"n":"other-session","action":{"kind":"tool_call","id":"a1"},"event":{"action":"command.executed","id":"e1"},"session":{"id":"s2"}}`,
		// A prompt's hook and transcript reports: one is sent. Another prompt is its own.
		`{"n":"prompt-hook","harness":{"collection_method":"hook"},"action":{"kind":"prompt","id":"p1"},"event":{"action":"prompt.submitted"},"session":{"id":"s"}}`,
		`{"n":"prompt-sync","harness":{"collection_method":"poll"},"action":{"kind":"prompt","id":"p1"},"event":{"action":"prompt.submitted"},"session":{"id":"s"}}`,
		`{"n":"prompt-next","harness":{"collection_method":"hook"},"action":{"kind":"prompt","id":"p2"},"event":{"action":"prompt.submitted"},"session":{"id":"s"}}`,
		// A runtime whose call ids are reused stamps no action: every line is sent, even under one event.id.
		`{"n":"unstamped-1","event":{"action":"command.executed","id":"e9"},"session":{"id":"s"}}`,
		`{"n":"unstamped-2","event":{"action":"command.executed","id":"e9"},"session":{"id":"s"}}`,
		// Lines that report no tool call are never compared.
		`{"n":"turn-1","action":{"kind":"turn","id":"t"},"event":{"action":"turn.completed"}}`,
		`{"n":"turn-2","action":{"kind":"turn","id":"t"},"event":{"action":"turn.completed"}}`,
		`not json`,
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
	want := []string{"completed", "file-a", "file-b", "hook", "mcp-call", "mcp-result", "not json", "not json",
		"other-session", "post-hook", "pre-hook", "prompt-hook", "prompt-next", "turn-1", "turn-2", "unstamped-1", "unstamped-2"}
	if !slices.Equal(sent, want) {
		t.Fatalf("sent %q, want %q", sent, want)
	}
}

// TestVectorPacksForwardThroughReportOnce checks that each installed Vector pack reads its runtime
// log only through the shared fragment, and forwards both what the dedupe kept and what it never
// compared: a pack that read the log beside it would send every repeat, and one that took only the
// dedupe's output would drop every line that reports no tool call.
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
			if got := consumers["beacon_runtime"]; !slices.Equal(got, []string{"beacon_report"}) {
				t.Errorf("beacon_runtime is read by %q, want only the fragment's beacon_report", got)
			}
			kept, uncompared := consumers["beacon_report_once"], consumers["beacon_report_compared._unmatched"]
			if len(kept) != 1 || !slices.Equal(kept, uncompared) {
				t.Errorf("beacon_report_once goes to %q and beacon_report_compared._unmatched to %q, want both to one component", kept, uncompared)
			}
		})
	}
}
