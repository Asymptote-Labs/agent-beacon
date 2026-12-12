package mcpserver

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/learning"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestServeStdioListsAndCallsTools(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeTestLog(t, path, testEvent("2026-05-13T01:00:00Z", "cursor", "prompt.submitted", "prompt"))
	server := New(Options{LogPath: path})
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search_activity","arguments":{"harness":"cursor","limit":5}}}`,
		"",
	}, "\n")
	var output bytes.Buffer
	if err := server.ServeStdio(t.Context(), strings.NewReader(input), &output); err != nil {
		t.Fatalf("ServeStdio returned error: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("response lines = %d, want 2; output=%s", len(lines), output.String())
	}
	var list map[string]interface{}
	if err := json.Unmarshal([]byte(lines[0]), &list); err != nil {
		t.Fatalf("decode tools/list: %v", err)
	}
	if !strings.Contains(lines[0], "search_activity") {
		t.Fatalf("tools/list missing search_activity: %s", lines[0])
	}
	if !strings.Contains(lines[1], "prompt.submitted") {
		t.Fatalf("tools/call missing event result: %s", lines[1])
	}
}

// summarize_activity counts failed tool events, so search_activity must be able to list them: an
// agent told "1 failed" has to be able to ask which.
func TestSearchActivityListsWhatTheSummaryCountsAsFailed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	failed := testEvent("2026-05-13T01:00:01Z", "cursor", "tool.failed", "tool")
	failed.Session = &schema.SessionInfo{ID: "s1"}
	failed.Tool = &schema.ToolInfo{Name: "Bash"}
	writeTestLog(t, path, testEvent("2026-05-13T01:00:00Z", "cursor", "prompt.submitted", "prompt"), failed)
	input := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_activity","arguments":{"outcome":"failed"}}}` + "\n"
	var output bytes.Buffer
	if err := New(Options{LogPath: path}).ServeStdio(t.Context(), strings.NewReader(input), &output); err != nil {
		t.Fatalf("ServeStdio returned error: %v", err)
	}
	if !strings.Contains(output.String(), `\"total_matched\": 1`) && !strings.Contains(output.String(), `\"total_matched\":1`) {
		t.Fatalf("outcome=failed did not narrow the search to the failed call: %s", output.String())
	}
	if strings.Contains(output.String(), "prompt.submitted") {
		t.Fatalf("outcome=failed listed the prompt: %s", output.String())
	}
}

func TestHTTPHandlerHealthAndMCP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	writeTestLog(t, path, testEvent("2026-05-13T01:00:00Z", "cursor", "prompt.submitted", "prompt"))
	handler := New(Options{LogPath: path}).HTTPHandler()

	health := httptest.NewRecorder()
	handler.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/health", nil))
	if health.Code != http.StatusOK {
		t.Fatalf("health status = %d, want 200", health.Code)
	}

	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"summarize_activity","arguments":{}}}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("mcp status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "total_events") {
		t.Fatalf("mcp response missing summary: %s", rec.Body.String())
	}
}

func TestExpectedToolsRegistered(t *testing.T) {
	server := New(Options{LogPath: "runtime.jsonl"})
	if err := server.HasExpectedTools(); err != nil {
		t.Fatalf("HasExpectedTools returned error: %v", err)
	}
	if got := strings.Join(server.ToolNames(), ","); got != "search_activity,summarize_activity,get_activity_event,list_activity_filters,search_memory,get_memory,get_memory_context,intel_lookup,intel_get_artifact,intel_check,intel_check_installed" {
		t.Fatalf("ToolNames = %s", got)
	}
}

func TestMCPMemoryToolsSearchGetAndContext(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "endpoint", "logs", "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(logPath), 0755); err != nil {
		t.Fatal(err)
	}
	store := learning.Open(learning.PathForRuntimeLog(logPath))
	memory := asymptoteobserve.LearningMemoryV1{
		ID:          "memory-1",
		CandidateID: "candidate-1",
		Kind:        asymptoteobserve.LearningMemoryKindDebuggingPattern,
		Title:       "Retry package smoke after transient network failure",
		Body:        "If package smoke fails with ECONNRESET, inspect the error and rerun once before changing code.",
		Project:     asymptoteobserve.LearningProjectV1{ID: "project-1"},
		Tags:        []string{"beacon", "cursor"},
	}
	if err := store.PutMemory(memory); err != nil {
		t.Fatal(err)
	}
	server := New(Options{LogPath: logPath})
	search, err := server.callTool(t.Context(), callToolParams{Name: "search_memory", Arguments: map[string]interface{}{"project_id": "project-1", "q": "ECONNRESET"}})
	if err != nil {
		t.Fatalf("search_memory: %v", err)
	}
	if !strings.Contains(search.Content[0].Text, "memory-1") {
		t.Fatalf("search_memory missing memory: %s", search.Content[0].Text)
	}
	get, err := server.callTool(t.Context(), callToolParams{Name: "get_memory", Arguments: map[string]interface{}{"id": "memory-1", "project_id": "project-1"}})
	if err != nil {
		t.Fatalf("get_memory: %v", err)
	}
	if !strings.Contains(get.Content[0].Text, "Retry package smoke") {
		t.Fatalf("get_memory missing body: %s", get.Content[0].Text)
	}
	context, err := server.callTool(t.Context(), callToolParams{Name: "get_memory_context", Arguments: map[string]interface{}{"project_id": "project-1", "task": "package smoke retry"}})
	if err != nil {
		t.Fatalf("get_memory_context: %v", err)
	}
	if !strings.Contains(context.Content[0].Text, "memory-1") {
		t.Fatalf("get_memory_context missing memory: %s", context.Content[0].Text)
	}
	// A kind no memory can have is an error naming the kinds, not an empty result an agent would
	// read as "no memory".
	badKind, err := server.callTool(t.Context(), callToolParams{Name: "search_memory", Arguments: map[string]interface{}{"project_id": "project-1", "kind": "anecdote"}})
	if err != nil || !badKind.IsError || !strings.Contains(badKind.Content[0].Text, "kind must be one of workflow") {
		t.Fatalf("search_memory kind=anecdote = %#v, %v; want an error naming the kinds", badKind, err)
	}
}

func TestGetMemoryContextRanksAFullTaskSentenceAndExcludesSuperseded(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "endpoint", "logs", "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		t.Fatal(err)
	}
	store := learning.Open(learning.PathForRuntimeLog(logPath))
	project := asymptoteobserve.LearningProjectV1{ID: "project-1"}
	for _, memory := range []asymptoteobserve.LearningMemoryV1{
		{
			ID: "memory-relevant", CandidateID: "candidate-relevant", Project: project,
			Kind:  asymptoteobserve.LearningMemoryKindDebuggingPattern,
			Title: "Fix the flaky dashboard e2e test", Body: "Stabilize the dashboard fixture before rerunning the e2e test.",
		},
		{
			ID: "memory-weak", CandidateID: "candidate-weak", Project: project,
			Kind:  asymptoteobserve.LearningMemoryKindConvention,
			Title: "Dashboard colors", Body: "Keep dashboard colors consistent.",
		},
		{
			ID: "memory-superseded", CandidateID: "candidate-superseded", Project: project,
			Kind:  asymptoteobserve.LearningMemoryKindDebuggingPattern,
			Title: "Fix the flaky dashboard e2e test", Body: "Obsolete advice for the flaky dashboard e2e test.",
			SupersededBy: "memory-relevant",
		},
	} {
		if err := store.PutMemory(memory); err != nil {
			t.Fatal(err)
		}
	}
	result, err := New(Options{LogPath: logPath}).callTool(t.Context(), callToolParams{
		Name: "get_memory_context",
		Arguments: map[string]interface{}{
			"project_id": "project-1",
			"task":       "fix the flaky dashboard e2e test",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	text := result.Content[0].Text
	relevant, weak := strings.Index(text, "memory-relevant"), strings.Index(text, "memory-weak")
	if relevant < 0 || weak < 0 || relevant > weak {
		t.Fatalf("context is not relevance ordered: %s", text)
	}
	if strings.Contains(text, "memory-superseded") {
		t.Fatalf("context includes superseded memory: %s", text)
	}
}

func TestMemoryToolsExposeMatchAndTreatZeroByteStoreAsEmpty(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "endpoint", "logs", "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		t.Fatal(err)
	}
	path := learning.PathForRuntimeLog(logPath)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	server := New(Options{LogPath: logPath})
	for _, name := range []string{"search_memory", "get_memory_context"} {
		properties := server.tools[name].InputSchema["properties"].(map[string]interface{})
		if _, ok := properties["match"]; !ok {
			t.Fatalf("%s schema has no match property: %#v", name, properties)
		}
		result, err := server.callTool(t.Context(), callToolParams{Name: name, Arguments: map[string]interface{}{
			"project_id": "project", "q": "dashboard", "match": "all",
		}})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !strings.Contains(result.Content[0].Text, `"returned":0`) {
			t.Fatalf("%s result = %s", name, result.Content[0].Text)
		}
	}
	if info, err := os.Stat(path); err != nil || info.Size() != 0 {
		t.Fatalf("MCP reads changed zero-byte store: size=%d err=%v", info.Size(), err)
	}
}

// get_memory must not return a memory from another project (#1669). Two projects in one store:
// project A's memory is visible to A but looks like "not found" to project B.
func TestGetMemoryIsProjectScoped(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "endpoint", "logs", "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(logPath), 0755); err != nil {
		t.Fatal(err)
	}
	store := learning.Open(learning.PathForRuntimeLog(logPath))
	pathA := filepath.Join(t.TempDir(), "repo-a")
	pathB := filepath.Join(t.TempDir(), "repo-b")
	memA := asymptoteobserve.LearningMemoryV1{
		ID:          "memory-proj-a",
		CandidateID: "candidate-a",
		Kind:        asymptoteobserve.LearningMemoryKindDebuggingPattern,
		Title:       "Project A tip",
		Body:        "Secret tip for project A only.",
		Project:     asymptoteobserve.LearningProjectV1{ID: "project-a", Path: pathA},
	}
	memB := asymptoteobserve.LearningMemoryV1{
		ID:          "memory-proj-b",
		CandidateID: "candidate-b",
		Kind:        asymptoteobserve.LearningMemoryKindDebuggingPattern,
		Title:       "Project B tip",
		Body:        "Secret tip for project B only.",
		Project:     asymptoteobserve.LearningProjectV1{ID: "project-b", Path: pathB},
	}
	for _, m := range []asymptoteobserve.LearningMemoryV1{memA, memB} {
		if err := store.PutMemory(m); err != nil {
			t.Fatal(err)
		}
	}
	server := New(Options{LogPath: logPath})

	// Project A can fetch its own memory.
	got, err := server.callTool(t.Context(), callToolParams{Name: "get_memory", Arguments: map[string]interface{}{"id": "memory-proj-a", "project_id": "project-a"}})
	if err != nil || got.IsError {
		t.Fatalf("get_memory project-a own memory: err=%v result=%#v", err, got)
	}
	if !strings.Contains(got.Content[0].Text, "Project A tip") {
		t.Fatalf("get_memory project-a: unexpected body: %s", got.Content[0].Text)
	}

	// Project B cannot see project A's memory: it looks like not found.
	cross, err := server.callTool(t.Context(), callToolParams{Name: "get_memory", Arguments: map[string]interface{}{"id": "memory-proj-a", "project_id": "project-b"}})
	if err != nil || !cross.IsError || !strings.Contains(cross.Content[0].Text, "memory not found") {
		t.Fatalf("get_memory cross-project = %#v, %v; want memory not found", cross, err)
	}

	// A path alone is resolved to the project that holds it, as search_memory resolves it.
	for _, path := range []string{pathA, filepath.Join(pathA, "sub", "dir")} {
		got, err := server.callTool(t.Context(), callToolParams{Name: "get_memory", Arguments: map[string]interface{}{"id": "memory-proj-a", "project": path}})
		if err != nil || got.IsError || !strings.Contains(got.Content[0].Text, "Project A tip") {
			t.Fatalf("get_memory project=%s = %#v, %v; want project A's memory", path, got, err)
		}
	}
	for _, path := range []string{pathB, filepath.Join(t.TempDir(), "unknown")} {
		cross, err := server.callTool(t.Context(), callToolParams{Name: "get_memory", Arguments: map[string]interface{}{"id": "memory-proj-a", "project": path}})
		if err != nil || !cross.IsError || !strings.Contains(cross.Content[0].Text, "memory not found") {
			t.Fatalf("get_memory project=%s = %#v, %v; want memory not found", path, cross, err)
		}
	}
}

// get_memory treats a retired memory like a superseded one: it is not returned, so a retired lesson
// is not handed back to an agent (#1670).
func TestGetMemoryExcludesRetired(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "endpoint", "logs", "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(logPath), 0755); err != nil {
		t.Fatal(err)
	}
	store := learning.Open(learning.PathForRuntimeLog(logPath))
	path := filepath.Join(t.TempDir(), "repo")
	if err := store.PutMemory(asymptoteobserve.LearningMemoryV1{
		ID:            "memory-retired",
		CandidateID:   "candidate-r",
		Kind:          asymptoteobserve.LearningMemoryKindDebuggingPattern,
		Title:         "Retired tip",
		Body:          "No longer current.",
		Project:       asymptoteobserve.LearningProjectV1{ID: "project-r", Path: path},
		RetiredAt:     "2026-01-01T00:00:00Z",
		RetiredReason: "obsolete",
	}); err != nil {
		t.Fatal(err)
	}
	server := New(Options{LogPath: logPath})
	got, err := server.callTool(t.Context(), callToolParams{Name: "get_memory", Arguments: map[string]interface{}{"id": "memory-retired", "project_id": "project-r"}})
	if err != nil || !got.IsError || !strings.Contains(got.Content[0].Text, "memory not found") {
		t.Fatalf("get_memory retired = %#v, %v; want memory not found", got, err)
	}
}

// An agent's memory tools only read: on an endpoint that never used memory they answer empty and
// do not create the store (#1358).
func TestMCPMemoryToolsDoNotCreateTheStore(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "endpoint", "logs", "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		t.Fatal(err)
	}
	server := New(Options{LogPath: logPath})
	for _, call := range []callToolParams{
		{Name: "search_memory", Arguments: map[string]interface{}{"project": t.TempDir(), "q": "anything"}},
		{Name: "get_memory_context", Arguments: map[string]interface{}{"project_id": "project-1", "task": "anything"}},
	} {
		result, err := server.callTool(t.Context(), call)
		if err != nil || result.IsError {
			t.Fatalf("%s = %#v, %v", call.Name, result, err)
		}
	}
	get, err := server.callTool(t.Context(), callToolParams{Name: "get_memory", Arguments: map[string]interface{}{"id": "memory-1"}})
	if err != nil || !get.IsError || !strings.Contains(get.Content[0].Text, "memory not found") {
		t.Fatalf("get_memory on a missing store = %#v, %v; want memory not found", get, err)
	}
	if _, err := os.Stat(learning.PathForRuntimeLog(logPath)); !os.IsNotExist(err) {
		t.Fatalf("the memory tools created the memory store (stat err = %v)", err)
	}
}

// Regression (1ebdfc47, aba38e81, #961): a text query must be matched against every approved
// memory, not only the newest page of rows. Over the stdio protocol an agent's search_memory (q)
// and get_memory_context (task) both find an older memory from another harness behind more newer,
// unrelated memories than the store's default page holds.
func TestMCPMemoryToolsFindAnOlderMatchBehindNewerMemories(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "endpoint", "logs", "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		t.Fatal(err)
	}
	store := learning.Open(learning.PathForRuntimeLog(logPath))
	project := asymptoteobserve.LearningProjectV1{ID: "project-1"}
	put := func(memory asymptoteobserve.LearningMemoryV1, updatedAt string) {
		t.Helper()
		memory.Project = project
		if err := store.PutMemory(memory); err != nil {
			t.Fatal(err)
		}
		setStoredMemoryUpdatedAt(t, store.Path(), memory.ID, updatedAt)
	}
	put(asymptoteobserve.LearningMemoryV1{
		ID: "memory-older-match", CandidateID: "candidate-claude", Kind: asymptoteobserve.LearningMemoryKindDebuggingPattern,
		Title: "Claude Code trace: retry package smoke", Body: "Rerun the unique-needle smoke once before changing code.",
		Evidence: []asymptoteobserve.LearningEvidenceV1{{TraceID: "session:claude_code:s1"}},
	}, "2026-01-01T00:00:00Z")
	for i := range 60 {
		id := fmt.Sprintf("memory-newer-%02d", i)
		put(asymptoteobserve.LearningMemoryV1{
			ID: id, CandidateID: "candidate-" + id, Kind: asymptoteobserve.LearningMemoryKindConvention,
			Title: "Newer unrelated memory", Body: "Use the ordinary local workflow.",
		}, fmt.Sprintf("2026-01-02T00:%02d:00Z", i))
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_memory","arguments":{"project_id":"project-1","q":"unique-needle"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_memory_context","arguments":{"project_id":"project-1","task":"unique-needle smoke"}}}`,
		"",
	}, "\n")
	var output bytes.Buffer
	if err := New(Options{LogPath: logPath}).ServeStdio(t.Context(), strings.NewReader(input), &output); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("response lines = %d, want 2:\n%s", len(lines), output.String())
	}
	for i, field := range []string{"memories", "context"} {
		var response struct {
			Result toolResult `json:"result"`
		}
		if err := json.Unmarshal([]byte(lines[i]), &response); err != nil || len(response.Result.Content) != 1 {
			t.Fatalf("response %d: %v\n%s", i+1, err, lines[i])
		}
		var result map[string]json.RawMessage
		var got []memorySummary
		if err := json.Unmarshal([]byte(response.Result.Content[0].Text), &result); err != nil || json.Unmarshal(result[field], &got) != nil {
			t.Fatalf("response %d content: %v\n%s", i+1, err, response.Result.Content[0].Text)
		}
		if len(got) != 1 || got[0].ID != "memory-older-match" {
			t.Fatalf("response %d %s = %+v, want only memory-older-match", i+1, field, got)
		}
	}
}

func setStoredMemoryUpdatedAt(t *testing.T, dbPath, id, updatedAt string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(dbPath)+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE memories SET updated_at = ? WHERE id = ?`, updatedAt, id); err != nil {
		t.Fatal(err)
	}
}

func writeTestLog(t *testing.T, path string, events ...schema.Event) {
	t.Helper()
	var data []byte
	for _, event := range events {
		line, err := json.Marshal(event)
		if err != nil {
			t.Fatalf("marshal event: %v", err)
		}
		data = append(data, line...)
		data = append(data, '\n')
	}
	if err := os.WriteFile(path, data, 0644); err != nil {
		t.Fatalf("write log: %v", err)
	}
}

func testEvent(ts, harness, action, category string) schema.Event {
	return schema.Event{
		Timestamp:     ts,
		Vendor:        schema.Vendor,
		Product:       schema.Product,
		SchemaVersion: schema.SchemaVersion,
		Event:         schema.EventInfo{Kind: "agent_runtime", Action: action, Category: category},
		Severity:      schema.SeverityInfo,
		Endpoint:      schema.EndpointInfo{OS: "darwin"},
		Harness:       schema.HarnessInfo{Name: harness},
		Message:       action,
	}
}

// After an edit the MCP memory tools see only the latest version: search and context return it,
// and get_memory answers the earlier version as not found, as it does a superseded memory (#1672).
func TestMCPMemoryToolsReturnOnlyTheLatestVersion(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "endpoint", "logs", "runtime.jsonl")
	if err := os.MkdirAll(filepath.Dir(logPath), 0755); err != nil {
		t.Fatal(err)
	}
	store := learning.Open(learning.PathForRuntimeLog(logPath))
	if err := store.PutMemory(asymptoteobserve.LearningMemoryV1{
		ID:          "memory-v1",
		CandidateID: "candidate-1",
		Kind:        asymptoteobserve.LearningMemoryKindDebuggingPattern,
		Title:       "Retry package smoke after a transient failure",
		Body:        "If package smoke fails with ECONNRESET, rerun once.",
		Project:     asymptoteobserve.LearningProjectV1{ID: "project-1"},
	}); err != nil {
		t.Fatal(err)
	}
	latest, err := learning.EditMemory(store, "memory-v1", "", learning.ApprovalEdits{Body: "If package smoke fails with ECONNRESET, rerun once and check the proxy."})
	if err != nil {
		t.Fatal(err)
	}
	server := New(Options{LogPath: logPath})
	search, err := server.callTool(t.Context(), callToolParams{Name: "search_memory", Arguments: map[string]interface{}{"project_id": "project-1", "q": "ECONNRESET"}})
	if err != nil || search.IsError {
		t.Fatalf("search_memory: %#v, %v", search, err)
	}
	if text := search.Content[0].Text; !strings.Contains(text, latest.ID) || strings.Contains(text, `"memory-v1"`) {
		t.Fatalf("search_memory returned other than the latest version: %s", text)
	}
	context, err := server.callTool(t.Context(), callToolParams{Name: "get_memory_context", Arguments: map[string]interface{}{"project_id": "project-1", "task": "package smoke ECONNRESET"}})
	if err != nil || context.IsError || !strings.Contains(context.Content[0].Text, "check the proxy") {
		t.Fatalf("get_memory_context: %#v, %v", context, err)
	}
	old, err := server.callTool(t.Context(), callToolParams{Name: "get_memory", Arguments: map[string]interface{}{"id": "memory-v1", "project_id": "project-1"}})
	if err != nil || !old.IsError || !strings.Contains(old.Content[0].Text, "memory not found") {
		t.Fatalf("get_memory of the earlier version = %#v, %v; want memory not found", old, err)
	}
	got, err := server.callTool(t.Context(), callToolParams{Name: "get_memory", Arguments: map[string]interface{}{"id": latest.ID, "project_id": "project-1"}})
	if err != nil || got.IsError || !strings.Contains(got.Content[0].Text, "check the proxy") {
		t.Fatalf("get_memory of the latest version = %#v, %v", got, err)
	}
}
