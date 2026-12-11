package asymptoteobserve

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScreenEndpointLineDropsDuplicates(t *testing.T) {
	for _, tc := range []struct {
		name                string
		existing, candidate string
		want                bool
	}{
		{
			name:      "MCP call across harnesses",
			existing:  `{"timestamp":"2026-06-18T21:11:24Z","event":{"action":"mcp.tool_invoked"},"harness":{"name":"cursor"},"session":{"id":"s1","working_directory":"/repo"},"mcp":{"server":"clickhouse","tool":"execute_sql"},"message":"Tool execution observed"}`,
			candidate: `{"timestamp":"2026-06-18T21:11:25Z","event":{"action":"mcp.tool_invoked"},"harness":{"name":"claude"},"session":{"id":"s1","working_directory":"/repo"},"tool":{"name":"MCP:execute_sql"},"mcp":{"server":"clickhouse","tool":"execute_sql"},"message":"Tool execution observed"}`,
			want:      true,
		},
		{
			name:      "separate calls outside the window",
			existing:  `{"timestamp":"2026-06-18T21:11:19Z","event":{"action":"mcp.tool_invoked"},"harness":{"name":"cursor"},"session":{"id":"s1"},"mcp":{"server":"clickhouse","tool":"execute_sql"}}`,
			candidate: `{"timestamp":"2026-06-18T21:11:24Z","event":{"action":"mcp.tool_invoked"},"harness":{"name":"claude"},"session":{"id":"s1"},"mcp":{"server":"clickhouse","tool":"execute_sql"}}`,
		},
		{
			name:      "same harness without call IDs",
			existing:  `{"timestamp":"2026-06-18T21:11:24Z","event":{"action":"mcp.tool_invoked"},"harness":{"name":"cursor"},"session":{"id":"s1"},"mcp":{"server":"clickhouse","tool":"execute_sql"}}`,
			candidate: `{"timestamp":"2026-06-18T21:11:25Z","event":{"action":"mcp.tool_invoked"},"harness":{"name":"cursor"},"session":{"id":"s1"},"mcp":{"server":"clickhouse","tool":"execute_sql"}}`,
		},
		{
			name:      "same harness, different call IDs",
			existing:  `{"timestamp":"2026-06-18T21:11:24Z","event":{"action":"tool.completed"},"harness":{"name":"opencode"},"session":{"id":"s1"},"tool":{"name":"webfetch"},"gen_ai":{"tool":{"name":"webfetch","call":{"id":"call_1"}}},"message":"opencode tool completed"}`,
			candidate: `{"timestamp":"2026-06-18T21:11:25Z","event":{"action":"tool.completed"},"harness":{"name":"opencode"},"session":{"id":"s1"},"tool":{"name":"webfetch"},"gen_ai":{"tool":{"name":"webfetch","call":{"id":"call_2"}}},"message":"opencode tool completed"}`,
		},
		{
			name:      "call ID differences across harnesses are ignored",
			existing:  `{"timestamp":"2026-06-18T21:11:24Z","event":{"action":"tool.invoked"},"harness":{"name":"opencode"},"session":{"id":"s1"},"tool":{"name":"read","path":"/repo/a.go"},"gen_ai":{"tool":{"name":"read","call":{"id":"opencode_1"}}},"message":"Tool execution observed"}`,
			candidate: `{"timestamp":"2026-06-18T21:11:25Z","event":{"action":"tool.invoked"},"harness":{"name":"otel"},"session":{"id":"s1"},"tool":{"name":"read","path":"/repo/a.go"},"gen_ai":{"tool":{"name":"read","call":{"id":"span_9"}}},"message":"Tool execution observed"}`,
			want:      true,
		},
		{
			name:      "no session",
			existing:  `{"timestamp":"2026-06-18T21:11:24Z","event":{"action":"mcp.tool_invoked"},"harness":{"name":"cursor"},"mcp":{"tool":"list_tables"}}`,
			candidate: `{"timestamp":"2026-06-18T21:11:25Z","event":{"action":"mcp.tool_invoked"},"harness":{"name":"claude"},"mcp":{"tool":"list_tables"}}`,
		},
		{
			name:      "tool completion within its own window",
			existing:  `{"timestamp":"2026-06-18T21:11:25Z","event":{"action":"tool.completed"},"harness":{"name":"cursor"},"session":{"id":"s1"},"model":"gpt-5.5-medium","message":"Agent response completed"}`,
			candidate: `{"timestamp":"2026-06-18T21:11:34Z","event":{"action":"tool.completed"},"harness":{"name":"claude"},"session":{"id":"s1"},"model":"gpt-5.5-medium","message":"Agent response completed"}`,
			want:      true,
		},
		// One runtime's capture paths each report what they saw of a call, and every report is kept:
		// the action layer merges the hook's output with the export's duration, and readers that list
		// lines skip the repeat (PhaseProjector).
		{
			name:      "one runtime's hook and export of one call are both kept",
			existing:  `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"command.executed"},"harness":{"name":"claude_code","collection_method":"hook"},"session":{"id":"s1","working_directory":"/repo"},"command":{"command":"echo hi"},"tool":{"name":"Bash","command":"echo hi"},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}},"message":"Shell command executed"}`,
			candidate: `{"timestamp":"2026-08-21T18:00:07Z","event":{"action":"command.executed"},"harness":{"name":"claude_code","collection_method":"otlp"},"session":{"id":"s1","working_directory":"/repo"},"command":{"command":"echo hi"},"tool":{"name":"Bash","command":"echo hi"},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}},"message":"Shell command executed"}`,
		},
		// The same report sent again -- a sync re-run, a backfill replaying what its path wrote --
		// is written once.
		{
			name:      "the same report sent again",
			existing:  `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"command.executed"},"harness":{"name":"claude_code","collection_method":"poll"},"session":{"id":"s1","working_directory":"/repo"},"command":{"command":"echo hi"},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}}}`,
			candidate: `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"command.executed"},"harness":{"name":"claude_code","collection_method":"poll"},"session":{"id":"s1","working_directory":"/repo"},"command":{"command":"echo hi"},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}}}`,
			want:      true,
		},
		// Two installations reporting one call -- Cursor running a Claude Code hook -- are one call
		// recorded twice, and an equal call ID settles it whatever the gap between the writes.
		{
			name:      "two installations collapse on call ID",
			existing:  `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"command.executed"},"harness":{"name":"cursor"},"session":{"id":"s1","working_directory":"/repo"},"command":{"command":"echo hi"},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}}}`,
			candidate: `{"timestamp":"2026-08-21T18:00:07Z","event":{"action":"command.executed"},"harness":{"name":"claude_code"},"session":{"id":"s1","working_directory":"/repo"},"command":{"command":"echo hi"},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}}}`,
			want:      true,
		},
		// A Claude Code Write reaches one installation as file.operation "modify" and another as
		// "create". While the target included the operation, every Write stayed in the log twice.
		{
			name:      "a Write described two ways",
			existing:  `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"file.modified"},"harness":{"name":"cursor"},"session":{"id":"s1","working_directory":"/repo"},"file":{"path":"/repo/notes.md","operation":"modify"},"tool":{"name":"Write","path":"/repo/notes.md"},"gen_ai":{"tool":{"call":{"id":"toolu_w"}}}}`,
			candidate: `{"timestamp":"2026-08-21T18:00:07Z","event":{"action":"file.modified"},"harness":{"name":"claude_code"},"session":{"id":"s1","working_directory":"/repo"},"file":{"path":"/repo/notes.md","operation":"create"},"tool":{"name":"Write","path":"/repo/notes.md"},"gen_ai":{"tool":{"call":{"id":"toolu_w"}}}}`,
			want:      true,
		},
		// Two edits to different files in one MultiEdit share a call ID; the path separates them,
		// so dropping the operation from the target must not have taken the path with it.
		{
			name:      "edits to different files under one call ID",
			existing:  `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"file.modified"},"harness":{"name":"cursor"},"session":{"id":"s1","working_directory":"/repo"},"file":{"path":"/repo/a.go","operation":"modify"},"gen_ai":{"tool":{"call":{"id":"toolu_m"}}}}`,
			candidate: `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"file.modified"},"harness":{"name":"claude_code"},"session":{"id":"s1","working_directory":"/repo"},"file":{"path":"/repo/b.go","operation":"modify"},"gen_ai":{"tool":{"call":{"id":"toolu_m"}}}}`,
		},
		// "__" is ordinary text in a command or a path, not an MCP separator.
		{
			name:      "underscores in commands",
			existing:  `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"command.executed"},"harness":{"name":"claude_code"},"session":{"id":"s1","working_directory":"/repo"},"command":{"command":"echo a__b"}}`,
			candidate: `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"command.executed"},"harness":{"name":"cursor"},"session":{"id":"s1","working_directory":"/repo"},"command":{"command":"echo a:b"}}`,
		},
		{
			name:      "underscores in paths",
			existing:  `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"file.modified"},"harness":{"name":"claude_code"},"session":{"id":"s1","working_directory":"/repo"},"file":{"path":"/repo/x__y.py"}}`,
			candidate: `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"file.modified"},"harness":{"name":"cursor"},"session":{"id":"s1","working_directory":"/repo"},"file":{"path":"/repo/x:y.py"}}`,
		},
		// Case folding is deliberately kept: the two capture paths of one call can spell the same
		// directory with different case.
		{
			name:      "command case folded",
			existing:  `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"command.executed"},"harness":{"name":"claude_code"},"session":{"id":"s1","working_directory":"/repo"},"command":{"command":"Printf A"}}`,
			candidate: `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"command.executed"},"harness":{"name":"cursor"},"session":{"id":"s1","working_directory":"/repo"},"command":{"command":"printf a"}}`,
			want:      true,
		},
		// One call reported by two installations, one recording the working directory and the
		// other only the repository: the session scopes the key, so the workspace splits nothing.
		{
			name:      "one call, workspace recorded differently",
			existing:  `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"command.executed"},"harness":{"name":"claude_code"},"session":{"id":"s1","working_directory":"/Users/dev/repo"},"command":{"command":"ls"},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}}}`,
			candidate: `{"timestamp":"2026-08-21T18:00:30Z","event":{"action":"command.executed"},"harness":{"name":"cursor"},"session":{"id":"s1"},"repository":"repo","command":{"command":"ls"},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}}}`,
			want:      true,
		},
		// A reused id with no uid names whichever call the runtime is on, so two installations'
		// reports of it half a minute apart are not settled as one call.
		{
			name:      "reused call id across harnesses",
			existing:  `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"file.read"},"harness":{"name":"hermes"},"session":{"id":"s1"},"file":{"path":"a.go"},"gen_ai":{"tool":{"call":{"id":"read_12"}}}}`,
			candidate: `{"timestamp":"2026-08-21T18:00:30Z","event":{"action":"file.read"},"harness":{"name":"kimi_code"},"session":{"id":"s1"},"file":{"path":"a.go"},"gen_ai":{"tool":{"call":{"id":"read_12"}}}}`,
		},
		// A runtime with no key contract -- VS Code Copilot running a Claude Code hook -- names
		// the call it reports by its id as written, so an equal id settles it as one call however
		// far apart the two installations write, as between two runtimes that have contracts.
		{
			name:      "a runtime with no key contract collapses on call ID",
			existing:  `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"command.executed"},"harness":{"name":"vscode_copilot"},"session":{"id":"s1"},"command":{"command":"echo hi"},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}}}`,
			candidate: `{"timestamp":"2026-08-21T18:00:07Z","event":{"action":"command.executed"},"harness":{"name":"claude_code"},"session":{"id":"s1"},"command":{"command":"echo hi"},"gen_ai":{"tool":{"call":{"id":"toolu_1"}}}}`,
			want:      true,
		},
		// The other installation's runtime reuses its ids, so its side names no one call.
		{
			name:      "a runtime with no key contract against a reused call id",
			existing:  `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"file.read"},"harness":{"name":"windsurf"},"session":{"id":"s1"},"file":{"path":"a.go"},"gen_ai":{"tool":{"call":{"id":"read_12"}}}}`,
			candidate: `{"timestamp":"2026-08-21T18:00:30Z","event":{"action":"file.read"},"harness":{"name":"hermes"},"session":{"id":"s1"},"file":{"path":"a.go"},"gen_ai":{"tool":{"call":{"id":"read_12"}}}}`,
		},
		// The same report sent again under a reused id is still the same report: path, instant
		// and id all agree. An older install's plain devin is Devin CLI.
		{
			name:      "reused call id sent again",
			existing:  `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"file.read"},"harness":{"name":"devin","collection_method":"hook"},"session":{"id":"s1"},"file":{"path":"a.go"},"gen_ai":{"tool":{"call":{"id":"read_12"}}}}`,
			candidate: `{"timestamp":"2026-08-21T18:00:01Z","event":{"action":"file.read"},"harness":{"name":"devin-cli","collection_method":"hook"},"session":{"id":"s1"},"file":{"path":"a.go"},"gen_ai":{"tool":{"call":{"id":"read_12"}}}}`,
			want:      true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "runtime.jsonl")
			if err := os.WriteFile(path, []byte(tc.existing+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, written := ScreenEndpointLine(path, []byte(tc.candidate), EndpointDuplicateWindow); written == tc.want {
				t.Fatalf("ScreenEndpointLine wrote the line: %v, want a duplicate: %v", written, tc.want)
			}
		})
	}
}

// The alias rules still have to apply where they came from, or an MCP call reported as
// "mcp__server__tool" by the hook stops matching the collector's separate server and tool fields.
func TestDedupeTargetStillAliasesMCPNames(t *testing.T) {
	hook := map[string]interface{}{
		"mcp":  map[string]interface{}{"server": "clickhouse"},
		"tool": map[string]interface{}{"name": "mcp__clickhouse__execute_sql"},
	}
	collector := map[string]interface{}{
		"mcp": map[string]interface{}{"server": "clickhouse", "tool": "clickhouse:execute_sql"},
	}
	hookEvent, collectorEvent := identityEvent(hook), identityEvent(collector)
	if hookTarget, collectorTarget := eventDedupeTarget("mcp.tool_invoked", &hookEvent), eventDedupeTarget("mcp.tool_invoked", &collectorEvent); hookTarget != collectorTarget {
		t.Fatalf("MCP targets diverged: hook %q, collector %q", hookTarget, collectorTarget)
	}
}
