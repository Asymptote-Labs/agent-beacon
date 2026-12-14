package hermessession

import (
	"database/sql"
	"encoding/json"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"path/filepath"
	"testing"
)

// Hermes registers MCP calls as mcp__<server>__<tool>. These names
// must take precedence over the generic shell/file name heuristics, and
// split into the server and tool as every runtime's mcp__ names do.
func TestMapSessionKeepsMCPToolsOutOfCommandAndFileEvents(t *testing.T) {
	for _, name := range []string{
		"mcp__github__list_issues", "mcp__github__search_repositories",
		"mcp__github__create_issue", "mcp__linear__read_document",
		"mcp__server__edit_record", "mcp__server__patch_record",
		"mcp__server__replace_record", "mcp__server__get_issue",
		"mcp__shell__run", "mcp__server__bash", "mcp__server__run",
	} {
		t.Run(name, func(t *testing.T) {
			arguments := `{"path":"record"}`
			if name == "mcp__server__run" {
				arguments = `{"command":"synthetic input, never executed"}`
			}
			calls, err := json.Marshal([]map[string]interface{}{{"id": "call_mcp", "function": map[string]interface{}{"name": name, "arguments": arguments}}})
			if err != nil {
				t.Fatal(err)
			}
			mapped, _ := MapSession(Session{ID: "mcp-session", StartedAtMS: 1000}, []Message{
				{ID: 1, SessionID: "mcp-session", Role: "assistant", TimestampMS: 2000, ToolCalls: string(calls)},
				{ID: 2, SessionID: "mcp-session", Role: "tool", TimestampMS: 3000, ToolCallID: "call_mcp", ToolName: name, Content: `{"content":"result"}`},
			}, &Cursor{Started: true})
			ev := findMappedAction(t, mapped, "mcp.tool_invoked")
			server, tool, _ := asymptoteobserve.SplitMCPToolName(name)
			if ev.MCP == nil || ev.MCP.Server != server || ev.MCP.Tool != tool {
				t.Fatalf("MCP = %#v, want %s/%s", ev.MCP, server, tool)
			}
			if ev.File != nil || ev.Command != nil {
				t.Fatalf("MCP event acquired file/command fields: %#v", ev)
			}
		})
	}
}

func TestCollectOnceEmitsMCPFromHermesStateDB(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	createHermesFixtureDB(t, dbPath)
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	calls := `[{"id":"call_terminal","function":{"name":"mcp__github__list_issues","arguments":"{\"state\":\"open\"}"}}]`
	_, err = db.Exec("UPDATE messages SET tool_calls = ? WHERE id = 2", calls)
	if err == nil {
		_, err = db.Exec("UPDATE messages SET tool_name = ?, content = ? WHERE id = 3", "mcp__github__list_issues", `{"content":"[]"}`)
	}
	db.Close()
	if err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "runtime.jsonl")
	summary, err := CollectOnce(CollectOptions{Options: sessionsync.Options{StatePath: filepath.Join(dir, "state.json"), LogPath: logPath, Write: true, UserMode: true}, DBPath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Errors != 0 {
		t.Fatalf("summary = %#v", summary)
	}
	events := readEvents(t, logPath)
	ev := findAction(t, events, "mcp.tool_invoked")
	if ev.MCP == nil || ev.MCP.Server != "github" || ev.MCP.Tool != "list_issues" {
		t.Fatalf("MCP = %#v", ev.MCP)
	}
	for _, event := range events {
		if event.File != nil || event.Command != nil {
			t.Fatalf("unexpected file/command event: %#v", event)
		}
	}
}
