package cursorsession

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The agent engine writes each line with its content one level down, beside the role, and lists
// tool calls as tool_use content blocks. Lines of that shape used to yield no records at all.
func TestReadTranscriptReadsNestedMessages(t *testing.T) {
	lines := []string{
		`{"role":"user","message":{"content":[{"type":"text","text":"<user_query>\nRun ls\n</user_query>"}]}}`,
		`{"role":"assistant","message":{"content":[{"type":"text","text":"Listing."},{"type":"tool_use","id":"call-1","name":"Shell","input":{"command":"ls -la"}},{"type":"tool_use","id":"call-2","name":"Read","input":{"path":"/tmp/x/README.md"}}]}}`,
		`{"role":"tool","message":{"content":[{"type":"text","text":"{\"tool_call_id\":\"call-1\",\"tool_name\":\"Shell\",\"tool_result\":\"total 0\"}"}]}}`,
	}
	path := filepath.Join(t.TempDir(), "t.jsonl")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	records, err := (&Store{}).readTranscript(TraceRef{Kind: SourceTranscript, SourcePath: path, UpdatedAtUnixMS: 42})
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, r := range records {
		types = append(types, r.Type)
	}
	if got, want := strings.Join(types, ","), "user_message,agent_text,tool_call,tool_call,tool_result"; got != want {
		t.Fatalf("record types = %s, want %s", got, want)
	}
	if records[0].Content != "Run ls" || records[0].TimestampMS != 42 {
		t.Fatalf("prompt = %+v", records[0])
	}
	if records[2].ToolName != "Shell" || records[2].Args["command"] != "ls -la" || records[3].Args["path"] != "/tmp/x/README.md" {
		t.Fatalf("tool calls = %+v / %+v", records[2], records[3])
	}
	result := records[4]
	if result.CallID != "call-1" || result.ToolName != "Shell" || result.Output != "total 0" || result.Args["command"] != "ls -la" {
		t.Fatalf("tool result = %+v", result)
	}

	mapped := MapTrace(TraceRef{ID: "t", Kind: SourceTranscript, SourcePath: path}, records, MapOptions{})
	if len(mapped) != 5 || mapped[0].Event.Event.Action != "prompt.submitted" || mapped[4].Event.Event.Action != "command.executed" {
		t.Fatalf("mapped %d events: %+v", len(mapped), mapped)
	}
}
