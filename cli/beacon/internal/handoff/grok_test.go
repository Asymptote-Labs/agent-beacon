package handoff

import (
	"net/url"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/groksession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

var grokUpdated = time.Date(2026, 9, 24, 11, 0, 0, 0, time.UTC)

const (
	grokSessionID  = "0199a3c4-5e6f-7a8b-9c0d-1e2f3a4b5c6d"
	grokSubagentID = "0199a3c4-7777-7a8b-9c0d-1e2f3a4b5c6d"
	grokLongID     = "0199a3c4-8888-7a8b-9c0d-1e2f3a4b5c6d"
)

// grokFixture lays down a Grok sessions directory in the layout Grok writes: one directory per
// session, named by its id, under a directory named for the URL-encoded working directory.
func grokFixture(t *testing.T) (StoreDirs, string) {
	t.Helper()
	testenv.SetHome(t, t.TempDir())
	isolateRuntimeEnv(t)
	root := filepath.Join(t.TempDir(), "sessions")
	dirs := StoreDirs{HarnessGrok: root}

	main := writeGrokSession(t, root, url.PathEscape("/work/api"), grokSessionID, grokUpdated, map[string]interface{}{
		"generated_title": "Tidy the\nrouter", "head_branch": "feat/grok", "current_model_id": "grok-build",
	}, "/work/api", "tidy the router")
	// A subagent is a child session in the same tree, marked by its session kind.
	writeGrokSession(t, root, url.PathEscape("/work/api"), grokSubagentID, grokUpdated.Add(time.Minute), map[string]interface{}{
		"generated_title": "Read the tests", "session_kind": "subagent",
	}, "/work/api", "read the tests")
	// A working directory too long for one directory name is grouped under a slug; the session's
	// prompt_context.json still records it. With no title yet, the first prompt stands in.
	writeGrokSession(t, root, "work-deep-3f9a1c", grokLongID, grokUpdated.Add(-time.Hour), map[string]interface{}{
		"current_model_id": "grok-build",
	}, "/work/"+strings.Repeat("deep/", 60), "  plot the\nlatency  ")
	return dirs, main
}

func writeGrokSession(t *testing.T, root, group, id string, updated time.Time, summary map[string]interface{}, cwd, prompt string) string {
	t.Helper()
	dir := filepath.Join(root, group, id)
	summary["created_at"] = updated.Add(-time.Minute).Format(time.RFC3339Nano)
	summary["updated_at"] = updated.Format(time.RFC3339Nano)
	writeFixture(t, filepath.Join(dir, "summary.json"), mustJSON(t, summary))
	writeFixture(t, filepath.Join(dir, "prompt_context.json"), mustJSON(t, map[string]interface{}{"working_directory": cwd, "os_name": "linux"}))
	writeFixture(t, filepath.Join(dir, "events.jsonl"),
		jsonLine(t, map[string]interface{}{"ts": updated.Add(-time.Minute).Format(time.RFC3339Nano), "type": "turn_started", "session_id": id, "turn_number": 0}))
	writeFixture(t, filepath.Join(dir, "chat_history.jsonl"),
		jsonLine(t, map[string]interface{}{"type": "user", "content": "<system reminder>", "synthetic_reason": "reminder"})+
			jsonLine(t, map[string]interface{}{"type": "user", "content": []interface{}{map[string]interface{}{"type": "text", "text": prompt}}})+
			jsonLine(t, map[string]interface{}{"type": "assistant", "content": "Done."}))
	setModTime(t, dir, updated.Add(-time.Hour))
	return dir
}

func TestListReadsGrokSessions(t *testing.T) {
	dirs, main := grokFixture(t)
	sessions, err := List(DefaultSources(dirs), Filter{Harness: HarnessGrok, IncludeSubagents: true})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	byID := map[string]Session{}
	for _, s := range sessions {
		byID[s.ID] = s
	}
	want := Session{Harness: HarnessGrok, ID: grokSessionID, Title: "Tidy the router", Directory: "/work/api", Branch: "feat/grok", SourcePath: main, UpdatedAt: grokUpdated}
	if got := byID[grokSessionID]; !reflect.DeepEqual(got, want) {
		t.Fatalf("grok session = %+v\nwant %+v", got, want)
	}
	if sub := byID[grokSubagentID]; !sub.Subagent {
		t.Fatalf("grok subagent = %+v, want a subagent", sub)
	}
	long := byID[grokLongID]
	if long.Directory != "/work/"+strings.Repeat("deep/", 60) || long.Title != "plot the latency" {
		t.Fatalf("long-path session = %+v", long)
	}

	top, err := List(DefaultSources(dirs), Filter{Harness: HarnessGrok})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(sessionKeys(top), ","); got != "grok/"+grokSessionID+",grok/"+grokLongID {
		t.Fatalf("top-level sessions = %s, want newest first without the subagent", got)
	}
}

func TestGrokSessionBuildsABrief(t *testing.T) {
	dirs, _ := grokFixture(t)
	sources := DefaultSources(dirs)
	// A unique prefix finds the session too.
	session, err := Find(sources, HarnessGrok, grokSessionID[:12])
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if session.ID != grokSessionID {
		t.Fatalf("Find = %s", session.ID)
	}
	events, err := Events(sources, session)
	if err != nil {
		t.Fatalf("Events: %v", err)
	}
	brief := BuildBrief(session, events, FromSessionStore, time.Now())
	if brief.Prompts != 1 || brief.FirstRequest != "tidy the router" || brief.LastMessage != "Done." || brief.Branch != "feat/grok" {
		t.Fatalf("brief prompts=%d first=%q last=%q branch=%q", brief.Prompts, brief.FirstRequest, brief.LastMessage, brief.Branch)
	}
	if !strings.Contains(brief.Render(), "Grok Build") {
		t.Fatalf("the brief should name Grok Build:\n%s", brief.Render())
	}
}

func TestPlanResumeReopensAGrokSessionByItsID(t *testing.T) {
	session := resumableSession(t, HarnessGrok, grokSessionID)
	plan, err := PlanResume(session, PlanOptions{LookPath: installed("grok")})
	if err != nil {
		t.Fatalf("PlanResume: %v", err)
	}
	// Grok resolves the id under the directory it runs in, so the plan runs in the session's own.
	want := []string{"--permission-mode", "default", "--resume", grokSessionID}
	if plan.Mode != ModeNative || plan.Executable != "/bin/grok" || plan.Dir != session.Directory || !reflect.DeepEqual(plan.Args, want) {
		t.Fatalf("plan = %+v", plan)
	}

	brief := filepath.Join(t.TempDir(), "brief.md")
	for _, tc := range []struct {
		name   string
		edit   func(*Session)
		opts   func(*PlanOptions)
		reason string
	}{
		{"subagent", func(s *Session) { s.Subagent = true }, nil, ReasonNotResumable},
		{"gone", func(s *Session) { s.SourcePath = filepath.Join(t.TempDir(), "missing") }, nil, ReasonSessionGone},
		{"cwd override", nil, func(o *PlanOptions) { o.Dir = t.TempDir() }, ReasonOtherDirectory},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := session
			if tc.edit != nil {
				tc.edit(&s)
			}
			opts := PlanOptions{BriefPath: brief, LookPath: installed("grok")}
			if tc.opts != nil {
				tc.opts(&opts)
			}
			plan, err := PlanResume(s, opts)
			if err != nil {
				t.Fatalf("PlanResume: %v", err)
			}
			want := []string{"--permission-mode", "default", NewSessionPrompt(s, brief)}
			if plan.Mode != ModeNewSession || plan.Reason != tc.reason || !reflect.DeepEqual(plan.Args, want) {
				t.Fatalf("plan = %+v", plan)
			}
		})
	}
}

func TestParseHarnessAcceptsGrokNames(t *testing.T) {
	for _, name := range []string{"grok", "grok-build", "GROK"} {
		if got, err := ParseHarness(name); err != nil || got != HarnessGrok {
			t.Fatalf("ParseHarness(%q) = %q, %v", name, got, err)
		}
	}
	// Grok Bot is a different product and is not a runtime handoff can read.
	if _, err := ParseHarness("grok_bot"); err == nil {
		t.Fatal("grok_bot must not resolve to Grok Build")
	}
	// A Grok session continued elsewhere is named in the new session's marker.
	if prompt := NewSessionPrompt(Session{Harness: HarnessGrok, ID: grokSessionID}, "/tmp/b.md"); !strings.HasSuffix(prompt, "[beacon-handoff from=grok session="+grokSessionID+"]") {
		t.Fatalf("prompt %q does not end with the Grok marker", prompt)
	}
}

// A child session whose summary names only its kind and branch is still a subagent.
func TestListKeepsAGrokSummaryThatOnlyNamesItsKind(t *testing.T) {
	dirs, _ := grokFixture(t)
	childID := "0199a3c4-9999-7a8b-9c0d-1e2f3a4b5c6d"
	writeGrokSession(t, dirs[HarnessGrok], url.PathEscape("/work/api"), childID, grokUpdated, map[string]interface{}{
		"session_kind": "subagent", "head_branch": "feat/child",
	}, "/work/api", "inspect the logs")
	sessions, err := List(DefaultSources(dirs), Filter{Harness: HarnessGrok, IncludeSubagents: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sessions {
		if s.ID == childID {
			if !s.Subagent || s.Branch != "feat/child" || s.Title != "inspect the logs" {
				t.Fatalf("child = %+v, want a subagent on feat/child titled by its first prompt", s)
			}
			return
		}
	}
	t.Fatalf("child session not listed: %v", sessionKeys(sessions))
}

// `beacon share` maps a Grok session itself, and shared events are upserted by id, so it must use
// the sync's count of chat file rewrites: with none, a compacted session's first prompt took the id
// of the earlier version's first prompt already on beacon.sh, and replaced it (#1419 review).
func TestGrokEventsTakeTheSyncsChatRewriteCount(t *testing.T) {
	dirs, _ := grokFixture(t)
	source := &grokSource{dir: dirs[HarnessGrok]}
	sessions, err := source.List()
	if err != nil {
		t.Fatal(err)
	}
	var session Session
	for _, s := range sessions {
		if s.ID == grokSessionID {
			session = s
		}
	}
	ids := func() []string {
		events, err := source.Events(session)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, ev := range events {
			out = append(out, ev.Event.ID)
		}
		return out
	}
	before := ids()
	state := &groksession.State{Version: groksession.StateVersion, Sessions: map[string]*groksession.Cursor{grokSessionID: {ChatRewrites: 1}}}
	if err := state.Save(groksession.CursorFile.Path(true)); err != nil {
		t.Fatal(err)
	}
	after := ids()
	if len(before) == 0 || len(before) != len(after) {
		t.Fatalf("events before %d, after %d", len(before), len(after))
	}
	changed := 0
	for i := range before {
		if before[i] != after[i] {
			changed++
		}
	}
	if changed == 0 {
		t.Fatalf("no event id changed with the sync's chat_rewrites set: share would reuse the earlier version's ids")
	}
}

// A Grok 1.x session shared before Beacon read updates.jsonl names its events by
// chat_history.jsonl's lines. Events now reads updates.jsonl, so AlternateEvents reads the session
// the old way, under exactly the ids the trace on beacon.sh holds.
func TestGrokAlternateEventsKeepTheChatHistoryIDs(t *testing.T) {
	dirs, main := grokFixture(t)
	source := &grokSource{dir: dirs[HarnessGrok]}
	sessions, err := source.List()
	if err != nil {
		t.Fatal(err)
	}
	var session Session
	for _, s := range sessions {
		if s.ID == grokSessionID {
			session = s
		}
	}
	ids := func(events []schema.Event, err error) map[string]bool {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, ev := range events {
			if ev.Event.ID != "" {
				out[ev.Event.ID] = true
			}
		}
		return out
	}
	shared := ids(source.Events(session))
	if _, ok, err := source.AlternateEvents(session); ok || err != nil {
		t.Fatalf("a session with only chat_history.jsonl has an alternate: %v %v", ok, err)
	}

	writeFixture(t, filepath.Join(main, "updates.jsonl"),
		`{"timestamp":1790247540,"timestamp_us":1790247540000000,"method":"session/update","params":{"update":{"sessionUpdate":"user_message_chunk","content":{"type":"text","text":"tidy the router"}},"_meta":{"eventId":"u-1"}}}`+"\n"+
			`{"timestamp":1790247541,"timestamp_us":1790247541000000,"method":"session/update","params":{"update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"Done."}},"_meta":{"eventId":"u-2"}}}`+"\n"+
			`{"timestamp":1790247542,"timestamp_us":1790247542000000,"method":"_x.ai/session/update","params":{"update":{"sessionUpdate":"turn_completed","stop_reason":"end_turn"},"_meta":{"eventId":"u-3"}}}`+"\n")
	for id := range ids(source.Events(session)) {
		if shared[id] {
			t.Fatalf("Events still names %s by chat_history.jsonl", id)
		}
	}
	events, ok, err := source.AlternateEvents(session)
	if !ok {
		t.Fatal("no alternate for a session with both files")
	}
	alternate := ids(events, err)
	if len(shared) == 0 || !reflect.DeepEqual(alternate, shared) {
		t.Fatalf("alternate ids %v, want the shared trace's %v", alternate, shared)
	}
}

// A brief of a Grok 1.x session still being written -- or one Grok was killed in, written less than
// a day ago -- carries its last reply and the rows of its unfinished turn. `beacon share` (Events)
// still holds them back as the sync does, so the ids it publishes are the ones a later read gives.
func TestAGrokBriefOfALiveSessionHasItsLastReplyAndOpenTurn(t *testing.T) {
	dirs, main := grokFixture(t)
	source := &grokSource{dir: dirs[HarnessGrok]}
	now := time.Now().UTC()
	stamp := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339Nano) }
	us := func(d time.Duration) int64 { return now.Add(d).UnixMicro() }
	writeFixture(t, filepath.Join(main, "events.jsonl"),
		jsonLine(t, map[string]interface{}{"ts": stamp(-time.Minute), "type": "turn_started", "session_id": grokSessionID, "turn_number": 0})+
			jsonLine(t, map[string]interface{}{"ts": stamp(-30 * time.Second), "type": "tool_completed", "tool_name": "run_terminal_command", "outcome": "cancelled", "tool_call_id": "call-cut"}))
	updates := filepath.Join(main, "updates.jsonl")
	writeFixture(t, updates,
		jsonLine(t, map[string]interface{}{"timestamp_us": us(-time.Minute), "method": "session/update", "params": map[string]interface{}{"update": map[string]interface{}{"sessionUpdate": "user_message_chunk", "content": map[string]interface{}{"type": "text", "text": "tidy the router"}}}})+
			jsonLine(t, map[string]interface{}{"timestamp_us": us(-20 * time.Second), "method": "session/update", "params": map[string]interface{}{"update": map[string]interface{}{"sessionUpdate": "agent_message_chunk", "content": map[string]interface{}{"type": "text", "text": "Half of the "}}}})+
			jsonLine(t, map[string]interface{}{"timestamp_us": us(-10 * time.Second), "method": "session/update", "params": map[string]interface{}{"update": map[string]interface{}{"sessionUpdate": "agent_message_chunk", "content": map[string]interface{}{"type": "text", "text": "router is tidy."}}}}))
	setModTime(t, updates, now)
	setModTime(t, main, now)
	sessions, err := source.List()
	if err != nil {
		t.Fatal(err)
	}
	var session Session
	for _, s := range sessions {
		if s.ID == grokSessionID {
			session = s
		}
	}
	actions := func(events []schema.Event, err error) map[string]int {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]int{}
		for _, ev := range events {
			out[ev.Event.Action]++
		}
		return out
	}
	if shared := actions(source.Events(session)); shared["agent.message"] != 0 || shared["tool.failed"] != 0 {
		t.Fatalf("share read %v: the streaming reply and open turn were not held back", shared)
	}
	events, err := BriefEvents([]Source{source}, session)
	if got := actions(events, err); got["agent.message"] != 1 || got["tool.failed"] != 1 {
		t.Fatalf("brief read %v, want the last reply and the cancelled call", got)
	}
	if brief := BuildBrief(session, events, FromSessionStore, now); brief.LastMessage != "Half of the router is tidy." || brief.ToolFailures != 1 {
		t.Fatalf("brief last message %q, %d tool failures", brief.LastMessage, brief.ToolFailures)
	}
}
