package codexsession

import (
	"path/filepath"
	"strings"
	"testing"
)

// subagentMetaLine writes a subagent thread's session_meta as Codex 0.172.0 does: source is an
// object naming the thread that spawned it, not a plain name like "cli".
func subagentMetaLine(sessionID, parentID, cwd string) string {
	return `{"timestamp":"2026-09-19T22:00:00.000Z","type":"session_meta","payload":{"session_id":` + quote(parentID) +
		`,"id":` + quote(sessionID) + `,"forked_from_id":` + quote(parentID) + `,"parent_thread_id":` + quote(parentID) +
		`,"timestamp":"2026-09-19T22:00:00.000Z","cwd":` + quote(cwd) + `,"originator":"codex_exec","cli_version":"0.172.0",` +
		`"source":{"subagent":{"thread_spawn":{"parent_thread_id":` + quote(parentID) + `,"depth":1,"agent_path":"/root/worker","agent_nickname":"Hubble","agent_role":null}}},` +
		`"thread_source":"subagent","agent_nickname":"Hubble","model_provider":"openai"}}`
}

// A subagent's session_meta is read like any other: its session, workspace and session.started
// event are not lost because source is an object.
func TestSubagentSessionMetaIsDecoded(t *testing.T) {
	records := decodeFixture(t, []string{
		subagentMetaLine("child-1", "parent-1", "/tmp/repo"),
		turnContextLine("turn-1", "gpt-6-astra"),
		messageLine("user", "msg-user", "check the tests"),
	})
	meta := records[0].Entry.SessionMeta
	if meta == nil {
		t.Fatal("session_meta not decoded")
	}
	if meta.Source.Name != "subagent" || meta.Source.ParentThreadID != "parent-1" {
		t.Fatalf("source = %+v, want subagent of parent-1", meta.Source)
	}
	mapped := MapSession(SessionRef{ID: "child-1", Path: "/tmp/child.jsonl"}, records, MapOptions{})
	started := findAction(t, mapped, "session.started")
	if got := started.Raw["codex_session"].(map[string]interface{})["source"]; got != "subagent" {
		t.Fatalf("raw source = %#v, want \"subagent\"", got)
	}
}

// Codex writes source as a name, an object holding a name, or an object holding a spawn record.
// None of these, nor a shape Codex may write later, makes the session_meta line unreadable.
func TestSessionSourceShapes(t *testing.T) {
	cases := []struct {
		source, name, parent string
	}{
		{`"cli"`, "cli", ""},
		{`{"subagent":"review"}`, "subagent", ""},
		{`{"subagent":{"thread_spawn":{"parent_thread_id":"p-9","depth":2}}}`, "subagent", "p-9"},
		{`{"subagent":{"other":"memory_consolidation"}}`, "subagent", ""},
		{`{"custom":"x"}`, "custom", ""},
		{`null`, "", ""},
		{`42`, "", ""},
		{`["cli"]`, "", ""},
	}
	for _, tc := range cases {
		line := strings.Replace(sessionMetaLine("s-1", "/tmp/repo"), `"source":"cli"`, `"source":`+tc.source, 1)
		records := decodeFixture(t, []string{line})
		meta := records[0].Entry.SessionMeta
		if meta == nil || meta.CWD != "/tmp/repo" {
			t.Fatalf("source %s: session_meta = %+v", tc.source, meta)
		}
		if meta.Source.Name != tc.name || meta.Source.ParentThreadID != tc.parent {
			t.Errorf("source %s: got %+v, want name %q parent %q", tc.source, meta.Source, tc.name, tc.parent)
		}
	}
}

// List reads a subagent rollout's id and workspace from its session_meta, and says which thread
// spawned it.
func TestListReadsSubagentRollout(t *testing.T) {
	codexDir := filepath.Join(t.TempDir(), ".codex")
	dir := filepath.Join(codexDir, "sessions", "2026", "09", "19")
	writeFile(t, filepath.Join(dir, "rollout-2026-09-19T20-00-00-parent-1.jsonl"), sessionMetaLine("parent-1", "/tmp/repo")+"\n")
	writeFile(t, filepath.Join(dir, "rollout-2026-09-19T20-01-00-child-1.jsonl"), subagentMetaLine("child-1", "parent-1", "/tmp/repo")+"\n")

	store, err := NewStore(codexDir)
	if err != nil {
		t.Fatal(err)
	}
	refs, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]SessionRef{}
	for _, ref := range refs {
		byID[ref.ID] = ref
	}
	child, ok := byID["child-1"]
	if !ok || child.Workspace != "/tmp/repo" || !child.Subagent || child.ParentThreadID != "parent-1" {
		t.Fatalf("child ref = %+v (all: %+v)", child, refs)
	}
	if parent := byID["parent-1"]; parent.Subagent || parent.ParentThreadID != "" {
		t.Fatalf("parent ref has a parent: %+v", parent)
	}
}

// Each of Codex's signs of a non-root thread is enough on its own, and a fork a person made, which
// names the thread it was forked from and nothing else, stays a session of its own.
func TestSubagentClassification(t *testing.T) {
	cases := []struct {
		name, payload, parent string
		subagent              bool
	}{
		{"cli", `"source":"cli"`, "", false},
		{"fork", `"source":"cli","forked_from_id":"p-1"`, "", false},
		{"top-level parent only", `"source":"exec","parent_thread_id":"p-1"`, "p-1", true},
		{"thread_source only", `"source":"exec","thread_source":"subagent"`, "", true},
		{"spawn", `"source":{"subagent":{"thread_spawn":{"parent_thread_id":"p-2","depth":1}}}`, "p-2", true},
		{"review", `"source":{"subagent":"review"}`, "", true},
		{"guardian", `"source":{"internal":"guardian"}`, "", true},
		{"memory consolidation", `"source":{"internal":"memory_consolidation"},"thread_source":"memory_consolidation"`, "", true},
		{"user thread_source", `"source":"vscode","thread_source":"user"`, "", false},
	}
	for _, tc := range cases {
		line := strings.Replace(sessionMetaLine("s-1", "/tmp/repo"), `"source":"cli"`, tc.payload, 1)
		meta := decodeFixture(t, []string{line})[0].Entry.SessionMeta
		parent, ok := meta.Subagent()
		if ok != tc.subagent || parent != tc.parent {
			t.Errorf("%s: Subagent() = %q, %v; want %q, %v", tc.name, parent, ok, tc.parent, tc.subagent)
		}
	}
}
