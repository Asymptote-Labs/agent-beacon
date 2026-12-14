package cursorsession

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

// Cursor 3.33 (Grok Build's desktop app) writes fullConversationHeadersOnly empty and pages the
// headers into composerConvHeaders keys described by headerLog. Read as before, every such composer
// looked empty and a sync found no sessions at all. A chunk past chunkCount and headers past count
// are leftovers of an earlier generation and are not read.
func TestCollectComposerWithChunkedConversationHeaders(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.vscdb")
	writeCursorDB(t, dbPath, map[string]string{
		"composerData:c-333": `{
			"_v":18,
			"composerId":"c-333",
			"name":"Folder contents and README summary",
			"createdAt":1796751307286,
			"lastUpdatedAt":1796751310334,
			"fullConversationHeadersOnly":[],
			"headerLog":{"chunkSize":256,"chunkCount":1,"count":3,"generation":"g2"},
			"modelConfig":{"modelName":"grok-4.7"},
			"workspaceIdentifier":{"id":"d36e","uri":{"$mid":1,"fsPath":"/work/grok-beacon-test"}}
		}`,
		"composerConvHeaders:c-333:000000": `[
			{"bubbleId":"u1","type":1},
			{"bubbleId":"u1/t:call-1","type":2},
			{"bubbleId":"u1/s:7","type":2},
			{"bubbleId":"stale-past-count","type":2}
		]`,
		"composerConvHeaders:c-333:000001": `[{"bubbleId":"stale-chunk","type":2}]`,
		"bubbleId:c-333:u1":                `{"_v":3,"type":1,"text":"Run ls -la","createdAt":"2026-12-08T17:35:10.433Z"}`,
		"bubbleId:c-333:u1/t:call-1":       `{"_v":3,"type":2,"createdAt":"2026-12-08T17:35:13.927Z","toolFormerData":{"name":"run_terminal_command_v2","params":"{\"command\":\"ls -la\"}","result":"total 8","status":"completed"}}`,
		"bubbleId:c-333:u1/s:7":            `{"_v":3,"type":2,"text":"The folder holds a README.","createdAt":"2026-12-08T17:35:17.128Z"}`,
		"bubbleId:c-333:stale-past-count":  `{"_v":3,"type":2,"text":"stale","createdAt":"2026-12-08T17:35:18Z"}`,
		"bubbleId:c-333:stale-chunk":       `{"_v":3,"type":2,"text":"stale","createdAt":"2026-12-08T17:35:19Z"}`,
	})

	// The desktop app also writes the chat as an agent transcript under the same id; a cursor-agent
	// CLI chat has a transcript only.
	projects := t.TempDir()
	line := `{"role":"user","message":{"content":[{"type":"text","text":"<user_query>\nRun ls -la\n</user_query>"}]}}` + "\n"
	for _, id := range []string{"c-333", "cli-1"} {
		dir := filepath.Join(projects, "work-grok-beacon-test", "agent-transcripts", id)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, id+".jsonl"), []byte(line), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	var out bytes.Buffer
	summary, err := CollectOnce(CollectOptions{
		Options:      sessionsync.Options{Print: true, Out: &out},
		GlobalDBPath: dbPath,
		ProjectsDir:  projects,
	})
	if err != nil {
		t.Fatalf("CollectOnce() error = %v", err)
	}
	if summary.Traces != 2 {
		t.Fatalf("traces = %d, want 2: the composer once, its transcript twin not at all, and the CLI chat", summary.Traces)
	}
	var composer []map[string]interface{}
	for _, event := range decodeEvents(t, out.String()) {
		if nested(event, "session")["id"] == "c-333" {
			composer = append(composer, event)
		}
	}
	if got := strings.Join(eventActions(composer), ","); got != "prompt.submitted,tool.invoked,command.executed,agent.message" {
		t.Fatalf("c-333 actions = %s\n%s", got, out.String())
	}
	if strings.Contains(out.String(), "stale") {
		t.Fatalf("read a header past headerLog's chunkCount or count:\n%s", out.String())
	}
	if got := nested(composer[0], "session")["working_directory"]; got != "/work/grok-beacon-test" {
		t.Fatalf("working_directory = %v, want the composer's workspaceIdentifier folder", got)
	}
}

// Whether a desktop chat's transcript is a twin depends on its composerData key existing, not on
// its headers being readable this sweep: Cursor writes the composer before its header chunks, and
// a transcript collected in that window was recorded again once the headers landed. Status lists
// what sync collects, so it leaves the twin out too; List, which a handoff pairs itself, keeps it.
func TestTranscriptTwinOfComposerWithoutHeadersYet(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.vscdb")
	writeCursorDB(t, dbPath, map[string]string{
		"composerData:c-new": `{"composerId":"c-new","fullConversationHeadersOnly":[],"headerLog":{"chunkCount":1,"count":2}}`,
	})
	projects := t.TempDir()
	dir := filepath.Join(projects, "work", "agent-transcripts", "c-new")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	line := `{"role":"user","message":{"content":[{"type":"text","text":"<user_query>\nhi\n</user_query>"}]}}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "c-new.jsonl"), []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(dbPath, projects)
	if err != nil {
		t.Fatal(err)
	}
	refs, err := store.ListCollected()
	if err != nil {
		t.Fatalf("ListCollected() error = %v", err)
	}
	if len(refs) != 0 {
		t.Fatalf("ListCollected() = %+v, want the transcript twin left out", refs)
	}
	all, err := store.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(all) != 1 || all[0].Kind != SourceTranscript {
		t.Fatalf("List() = %+v, want the transcript kept for handoff", all)
	}
	var out bytes.Buffer
	summary, err := CollectOnce(CollectOptions{Options: sessionsync.Options{Print: true, Out: &out}, GlobalDBPath: dbPath, ProjectsDir: projects})
	if err != nil {
		t.Fatalf("CollectOnce() error = %v", err)
	}
	if summary.Traces != 0 || out.Len() != 0 {
		t.Fatalf("traces = %d, out = %q; want the transcript twin not collected", summary.Traces, out.String())
	}
}

// A headerLog or workspaceIdentifier in a shape this reader does not know only turns off paging
// or the workspace lookup; the composer and its inline headers are still read.
func TestComposerWithUnknownHeaderLogAndWorkspaceShapes(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.vscdb")
	writeCursorDB(t, dbPath, map[string]string{
		"composerData:c-odd": `{"composerId":"c-odd","fullConversationHeadersOnly":[{"bubbleId":"u1","type":1}],"headerLog":"v2","workspaceIdentifier":["x"]}`,
		"bubbleId:c-odd:u1":  `{"type":1,"text":"hi","createdAt":"2026-12-08T17:35:10.433Z"}`,
	})
	store, err := NewStore(dbPath, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	refs, err := store.List()
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(refs) != 1 || refs[0].ID != "c-odd" {
		t.Fatalf("List() = %+v, want c-odd", refs)
	}
}

// A failed read of the paged headers is an error, not a composer with no conversation.
func TestConversationHeadersQueryErrorSurfaces(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "state.vscdb"))
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	composer := composerData{HeaderLog: []byte(`{"chunkCount":1,"count":1}`)}
	if _, err := conversationHeaders(db, "c-1", composer); err == nil {
		t.Fatal("conversationHeaders() on a closed database: error = nil, want the query error")
	}
}

// A transcript is a twin only of a composer that is listed or still pending. A composer this
// reader can never list (too short, a field of an unknown type, no header source it knows) keeps
// its transcript, or the chat would be recorded from neither store.
func TestTranscriptOfUnlistableComposerIsKept(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.vscdb")
	writeCursorDB(t, dbPath, map[string]string{
		"composerData:c-short":  `{}`,
		"composerData:c-badtyp": `{"composerId":"c-badtyp","name":5,"fullConversationHeadersOnly":[]}`,
		"composerData:c-nohdr":  `{"composerId":"c-nohdr","fullConversationHeadersOnly":[]}`,
		"composerData:c-oddlog": `{"composerId":"c-oddlog","fullConversationHeadersOnly":[],"headerLog":"v2"}`,
		"composerData:c-nolog":  `{"composerId":"c-nolog","fullConversationHeadersOnly":[],"headerLog":{"chunkCount":0,"count":0}}`,
	})
	ids := []string{"c-short", "c-badtyp", "c-nohdr", "c-oddlog", "c-nolog"}
	projects := t.TempDir()
	for _, id := range ids {
		writeTranscript(t, filepath.Join(projects, "work", "agent-transcripts", id), id)
	}
	store, err := NewStore(dbPath, projects)
	if err != nil {
		t.Fatal(err)
	}
	refs, err := store.ListCollected()
	if err != nil {
		t.Fatalf("ListCollected() error = %v", err)
	}
	got := map[string]SourceKind{}
	for _, ref := range refs {
		got[ref.ID] = ref.Kind
	}
	for _, id := range ids {
		if got[id] != SourceTranscript {
			t.Errorf("%s: kind = %q, want its transcript kept", id, got[id])
		}
	}
}

// Cursor 3.33 writes a desktop subagent to both stores too. It is collected once, from its
// composer, which carries the parent link only the subagent transcript knows.
func TestSubagentTranscriptTwinOfListedComposer(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state.vscdb")
	writeCursorDB(t, dbPath, map[string]string{
		"composerData:sub-1": `{"composerId":"sub-1","fullConversationHeadersOnly":[{"bubbleId":"u1","type":1}]}`,
		"bubbleId:sub-1:u1":  `{"type":1,"text":"read the csv","createdAt":"2026-12-08T17:35:10.433Z"}`,
	})
	projects := t.TempDir()
	writeTranscript(t, filepath.Join(projects, "work", "agent-transcripts", "parent-1", "subagents"), "sub-1")
	store, err := NewStore(dbPath, projects)
	if err != nil {
		t.Fatal(err)
	}
	refs, err := store.ListCollected()
	if err != nil {
		t.Fatalf("ListCollected() error = %v", err)
	}
	if len(refs) != 1 {
		t.Fatalf("ListCollected() = %+v, want the subagent once", refs)
	}
	if ref := refs[0]; ref.Kind != SourceGlobalStorage || ref.RelationshipType != "subagent" || ref.RelatedTo != "parent-1" {
		t.Fatalf("ListCollected()[0] = %+v, want the composer linked to parent-1 as a subagent", ref)
	}
}

func writeTranscript(t *testing.T, dir, id string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	line := `{"role":"user","message":{"content":[{"type":"text","text":"<user_query>\nhi\n</user_query>"}]}}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, id+".jsonl"), []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
}
