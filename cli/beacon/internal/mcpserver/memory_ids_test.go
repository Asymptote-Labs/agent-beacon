package mcpserver

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// A search or context result for five memories with full-length bodies is longer than the runtime
// log keeps of a tool result, so the later summaries' IDs are cut off when the call is recorded.
// The leading ids list keeps every returned ID in the recorded result, so `beacon memory show`
// counts a retrieval of each (issue #1664).
func TestMCPMemoryResultIDsSurviveTheLoggedResultCut(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "endpoint", "logs", "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		t.Fatal(err)
	}
	store := learning.Open(learning.PathForRuntimeLog(logPath))
	project := asymptoteobserve.LearningProjectV1{ID: "project-1"}
	body := strings.Repeat("Rebuild the hooks binary before the CLI tests. ", 30)[:1200]
	for i := range 5 {
		id := fmt.Sprintf("memory_%032x", i+1)
		if err := store.PutMemory(asymptoteobserve.LearningMemoryV1{
			ID: id, CandidateID: "candidate-" + id, Project: project, Kind: asymptoteobserve.LearningMemoryKindWorkflow,
			Title: fmt.Sprintf("Long lesson %d", i+1), Body: body,
		}); err != nil {
			t.Fatal(err)
		}
	}
	server := New(Options{LogPath: logPath})
	for _, call := range []callToolParams{
		{Name: "search_memory", Arguments: map[string]interface{}{"project_id": "project-1", "limit": float64(5)}},
		{Name: "get_memory_context", Arguments: map[string]interface{}{"project_id": "project-1"}},
	} {
		t.Run(call.Name, func(t *testing.T) {
			result, err := server.callTool(t.Context(), call)
			if err != nil || result.IsError || len(result.Content) != 1 {
				t.Fatalf("%s = %#v, %v", call.Name, result, err)
			}
			text := result.Content[0].Text
			var decoded struct {
				IDs      []string        `json:"ids"`
				Memories []memorySummary `json:"memories"`
				Context  []memorySummary `json:"context"`
			}
			if err := json.Unmarshal([]byte(text), &decoded); err != nil {
				t.Fatal(err)
			}
			summaries := append(decoded.Memories, decoded.Context...)
			if len(summaries) != 5 || len(decoded.IDs) != 5 {
				t.Fatalf("ids %v, %d summaries; want 5 of each", decoded.IDs, len(summaries))
			}
			for i, summary := range summaries {
				if decoded.IDs[i] != summary.ID {
					t.Fatalf("ids = %v, want the summaries' IDs in order", decoded.IDs)
				}
			}
			// The case this guards: the last summary's own ID lies past what the log keeps.
			last := summaries[4].ID
			if at := strings.LastIndex(text, `"id":"`+last+`"`); at < asymptoteobserve.DefaultStringLimit {
				t.Fatalf("the last summary's ID is at byte %d, inside the %d bytes the log keeps; the test no longer exercises the cut", at, asymptoteobserve.DefaultStringLimit)
			}

			// Record the call as a hook writes it, through the sanitizer every log writer applies.
			event := asymptoteobserve.NewEvent(asymptoteobserve.NewEventOptions{Action: asymptoteobserve.ActionMCPToolInvoked, Harness: asymptoteobserve.HarnessInfo{Name: "claude_code", CollectionMethod: asymptoteobserve.CollectionMethodHook}})
			event.Session = &asymptoteobserve.SessionInfo{ID: "s1"}
			event.MCP = &asymptoteobserve.MCPInfo{Server: "beacon", Tool: call.Name}
			event.GenAI = &asymptoteobserve.GenAIInfo{Tool: &asymptoteobserve.GenAIToolInfo{Name: "mcp__beacon__" + call.Name, Call: &asymptoteobserve.GenAIToolCallInfo{
				ID: "toolu_1", Result: []interface{}{map[string]interface{}{"type": "text", "text": text}},
			}}}
			recorded := asymptoteobserve.SanitizeEvent(event, asymptoteobserve.DefaultMaxEventBytes)
			kept, _ := json.Marshal(recorded.GenAI.Tool.Call.Result)
			if !strings.Contains(string(kept), "...[truncated]") {
				t.Fatalf("the recorded result was not cut (%d bytes); the test no longer exercises the cut", len(kept))
			}
			for _, id := range decoded.IDs {
				retrieval, err := learning.CountMemoryRetrievals([]string{id}, func(fn func(asymptoteobserve.Event) error) error { return fn(recorded) })
				if err != nil || retrieval.Sessions != 1 {
					t.Errorf("%s: retrieval = %#v, %v; want one session", id, retrieval, err)
				}
			}
		})
	}
}
