package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// memory show reports how many sessions read the memory through the MCP memory tools and when the
// last one did, read from the runtime log (issue #1664).
func TestMemoryShowReportsRetrievals(t *testing.T) {
	logPath, projectPath := writeMemoryCommandFixture(t)
	resetMemoryOpts(t)
	memoryOpts.userMode = true
	memoryOpts.logPath = logPath
	memoryOpts.projectPath = projectPath
	project, err := learning.ResolveProject(projectPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, memory := range []asymptoteobserve.LearningMemoryV1{
		{ID: "memory_aa01", CandidateID: "candidate_aa01", Project: project, Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Build hooks before CLI tests", Body: "Run make build-hooks-current first."},
		{ID: "memory_bb02", CandidateID: "candidate_bb02", Project: project, Kind: asymptoteobserve.LearningMemoryKindGotcha, Title: "Never read", Body: "Nobody fetched this one."},
	} {
		if err := memoryStore().PutMemory(memory); err != nil {
			t.Fatal(err)
		}
	}

	mcpResult := func(id, at, session, tool string, result interface{}) schema.Event {
		return schema.Event{
			Timestamp:     at,
			Vendor:        schema.Vendor,
			Product:       schema.Product,
			SchemaVersion: schema.SchemaVersion,
			Event:         schema.EventInfo{ID: id, Kind: "agent_runtime", Action: asymptoteobserve.ActionMCPToolInvoked, Category: "mcp"},
			Severity:      schema.SeverityInfo,
			Endpoint:      schema.EndpointInfo{OS: "darwin"},
			Harness:       schema.HarnessInfo{Name: "claude_code", CollectionMethod: asymptoteobserve.CollectionMethodHook},
			Session:       &schema.SessionInfo{ID: session, WorkingDirectory: projectPath},
			MCP:           &schema.MCPInfo{Server: "beacon", Tool: tool},
			GenAI:         &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{Name: "mcp__beacon__" + tool, Call: &schema.GenAIToolCallInfo{Result: result}}},
		}
	}
	file, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []schema.Event{
		mcpResult("r1", "2026-12-01T10:00:00Z", "c1", "search_memory", map[string]interface{}{"memories": []interface{}{map[string]interface{}{"id": "memory_aa01"}}, "returned": 1}),
		mcpResult("r2", "2026-12-01T10:01:00Z", "c1", "get_memory", map[string]interface{}{"id": "memory_aa01", "title": "Build hooks before CLI tests"}),
		mcpResult("r3", "2026-12-04T16:30:00Z", "c2", "get_memory", map[string]interface{}{"id": "memory_aa01", "title": "Build hooks before CLI tests"}),
	} {
		line, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(append(line, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	// A line that does not parse, though it names the memory, is skipped as every reader skips it.
	if _, err := file.WriteString(`{"event":{"action":"mcp.tool_invoked"},"gen_ai":{"tool":{"call":{"result":"memory_aa01"` + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	// Reading only the lines that name an ID counts what decoding every line counts.
	for _, ids := range [][]string{{"memory_aa01"}, {"memory_bb02"}, {"memory_aa01", "memory_bb02"}} {
		filtered, err := learning.CountMemoryRetrievals(ids, memoryLinesNaming(logPath, ids))
		if err != nil {
			t.Fatal(err)
		}
		full, err := learning.CountMemoryRetrievals(ids, func(fn func(asymptoteobserve.Event) error) error {
			_, err := dashboard.StreamEventsWithDiagnostics(t.Context(), logPath, fn)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if filtered != full {
			t.Fatalf("%v: filtered read = %#v, full read = %#v", ids, filtered, full)
		}
	}

	show := func(id string, jsonOutput bool) string {
		t.Helper()
		memoryOpts.jsonOutput = jsonOutput
		var out, errOut bytes.Buffer
		cmd := &cobra.Command{}
		cmd.SetOut(&out)
		cmd.SetErr(&errOut)
		if err := runMemoryShow(cmd, []string{id}); err != nil {
			t.Fatalf("show %s: %v", id, err)
		}
		if errOut.Len() != 0 {
			t.Fatalf("show %s wrote to stderr: %q", id, errOut.String())
		}
		return out.String()
	}

	var shown learning.ReviewedMemory
	if err := json.Unmarshal([]byte(show("memory_aa01", true)), &shown); err != nil {
		t.Fatal(err)
	}
	if want := (learning.MemoryRetrieval{Sessions: 2, LastRetrievedAt: "2026-12-04T16:30:00Z"}); shown.Retrieval == nil || *shown.Retrieval != want {
		t.Fatalf("retrieval = %#v, want %#v", shown.Retrieval, want)
	}
	if text := show("memory_aa01", false); !strings.Contains(text, "Retrieved through MCP in 2 sessions, last 2026-12-04T16:30:00Z\n") {
		t.Fatalf("text = %q", text)
	}

	// A memory no session read still reports its count, as zero, so "never retrieved" is stated
	// rather than left for the reader to infer from a missing field.
	if out := show("memory_bb02", true); !strings.Contains(out, `"retrieval":{"sessions":0}`) {
		t.Fatalf("json = %q", out)
	}
	if text := show("memory_bb02", false); !strings.Contains(text, "Retrieved through MCP in no sessions\n") {
		t.Fatalf("text = %q", text)
	}
}
