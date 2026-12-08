package groksession

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/cursorsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
)

const (
	agentHostSessionID = "40e6c55b-1e51-4b95-8020-5b7929c06532"
	agentHostWorkspace = "/private/var/folders/_b/T/grok-beacon-test"
	agentHostTurn1     = "bcafac04-8e55-4ca3-8a44-fc8e0d0d3441"
	agentHostTurn2     = "5f0d3a1e-2b6c-4d7e-9f80-a1b2c3d4e5f6"
)

// The lines Grok Build 2.x wrote for one real turn: a prompt in Cursor's <timestamp>/<user_query>
// wrappers, an assistant line with text and two tool_use blocks, and the closing message.
var agentHostTurn1Lines = []string{
	`{"role":"user","message":{"content":[{"type":"text","text":"<timestamp>Tuesday, Dec 8, 2026, 12:41 PM (UTC-5)</timestamp>\n<user_query>\nRun the shell command ` + "`ls -la`" + ` in this folder, then read README.md.\n</user_query>"}]}}`,
	`{"role":"assistant","message":{"content":[{"type":"text","text":"I'll list the folder and read the README."},{"type":"tool_use","id":"call-172c-0\nfc_89ab_0","name":"Shell","input":{"command":"ls -la","description":"List files"}},{"type":"tool_use","id":"call-172c-1\nfc_89ab_1","name":"Read","input":{"path":"` + agentHostWorkspace + `/README.md"}}]}}`,
	`{"role":"assistant","message":{"content":[{"type":"text","text":"The folder contains README.md and app.py."}]}}`,
}

var agentHostTurn2Lines = []string{
	`{"role":"user","message":{"content":[{"type":"text","text":"<timestamp>Tuesday, Dec 8, 2026, 12:43 PM (UTC-5)</timestamp>\n<user_query>\nNow say hi.\n</user_query>"}]}}`,
	`{"role":"assistant","message":{"content":[{"type":"text","text":"hi"}]}}`,
}

func agentHostTurnJSON(number int, id, endedAt string, input, output, cached, reasoning int64) map[string]interface{} {
	return map[string]interface{}{
		"turnNumber": number, "endedAt": endedAt, "turnId": id,
		"inputTokens": input, "outputTokens": output, "cachedReadTokens": cached, "cacheCreationTokens": 0,
		"reasoningTokens": reasoning, "totalTokens": input + output, "modelCalls": 2, "turnCount": 1,
		"primaryModelId": "grok-4.7",
	}
}

// writeAgentHostSession lays out one session the way Grok Build 2.x does: meta.json under
// sessions/<id>, the transcript under projects/<slug>/agent-transcripts/<id>/<id>.jsonl.
func writeAgentHostSession(t *testing.T, root, id, workspace string, updatedAtMS int64, lines []string, turns ...map[string]interface{}) (sessionDir, transcript string) {
	t.Helper()
	sessionDir = filepath.Join(root, "sessions", id)
	if err := os.MkdirAll(sessionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	meta, _ := json.Marshal(map[string]interface{}{
		"schemaVersion": 1, "sessionId": id, "origin": "host-native",
		"createdAtMs": int64(1796751675271), "updatedAtMs": updatedAtMS,
		"title": "List directory and summarize README.md", "isArchived": false,
		"workspacePaths": []string{workspace},
	})
	writeFile(t, filepath.Join(sessionDir, "meta.json"), string(meta))
	if len(turns) > 0 {
		writeAgentHostUsage(t, sessionDir, id, turns...)
	}
	if lines == nil {
		return sessionDir, ""
	}
	slug := strings.ReplaceAll(strings.Trim(workspace, "/"), "/", "-")
	dir := filepath.Join(root, "projects", slug, "agent-transcripts", id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	transcript = filepath.Join(dir, id+".jsonl")
	writeFile(t, transcript, strings.Join(lines, "\n")+"\n")
	return sessionDir, transcript
}

func writeAgentHostUsage(t *testing.T, sessionDir, id string, turns ...map[string]interface{}) {
	t.Helper()
	usage, _ := json.Marshal(map[string]interface{}{"sessionId": id, "updatedAt": time.Now().UTC().Format(time.RFC3339Nano), "turns": turns})
	writeFile(t, filepath.Join(sessionDir, "usage.json"), string(usage))
}

func readLogEvents(t *testing.T, path string) []schema.Event {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		t.Fatalf("read %s: %v", path, err)
	}
	var out []schema.Event
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev schema.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("unmarshal runtime line: %v", err)
		}
		out = append(out, ev)
	}
	return out
}

func eventsByAction(events []schema.Event) map[string][]schema.Event {
	out := map[string][]schema.Event{}
	for _, ev := range events {
		out[ev.Event.Action] = append(out[ev.Event.Action], ev)
	}
	return out
}

func TestAgentHostStoreListsSessionsAndFindsTheirTranscripts(t *testing.T) {
	root := t.TempDir()
	_, transcript := writeAgentHostSession(t, root, agentHostSessionID, agentHostWorkspace, 1796751686232, agentHostTurn1Lines)
	writeAgentHostSession(t, root, "c441d905-dca2-4e71-b150-a6620ac2d5c8", "/tmp/other", 1796751608355, nil)
	// A cloud agent's transcript has no session directory beside it and is not a session here.
	bc := filepath.Join(root, "projects", "tmp-other", "agent-transcripts", "bc-33d4", "bc-33d4.jsonl")
	if err := os.MkdirAll(filepath.Dir(bc), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, bc, agentHostTurn1Lines[0]+"\n")
	// Neither is a session directory without meta.json.
	if err := os.MkdirAll(filepath.Join(root, "sessions", "no-meta"), 0o755); err != nil {
		t.Fatal(err)
	}

	refs, err := NewAgentHostStore(root).List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(refs) != 2 {
		t.Fatalf("refs = %+v, want the two sessions with meta.json", refs)
	}
	byID := map[string]AgentHostRef{}
	for _, ref := range refs {
		byID[ref.ID] = ref
	}
	ref := byID[agentHostSessionID]
	if ref.Workspace != agentHostWorkspace || ref.TranscriptPath != transcript || ref.Meta.Title == "" {
		t.Fatalf("ref = %+v, want workspace %q and transcript %q", ref, agentHostWorkspace, transcript)
	}
	if other := byID["c441d905-dca2-4e71-b150-a6620ac2d5c8"]; other.TranscriptPath != "" || other.Workspace != "/tmp/other" {
		t.Fatalf("session without a transcript = %+v", other)
	}
}

func TestMapAgentHostSessionMapsTheTranscriptUnderGrok(t *testing.T) {
	root := t.TempDir()
	writeAgentHostSession(t, root, agentHostSessionID, agentHostWorkspace, 1796751686232, agentHostTurn1Lines,
		agentHostTurnJSON(1, agentHostTurn1, "2026-12-08T17:41:26.179312+00:00", 58481, 226, 36736, 68))
	store := NewAgentHostStore(root)
	refs, err := store.List()
	if err != nil || len(refs) != 1 {
		t.Fatalf("List = %d refs, %v", len(refs), err)
	}
	data, err := store.Read(refs[0])
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	mapped := MapAgentHost(data, AgentHostMapOptions{})
	var events []schema.Event
	for _, item := range mapped {
		events = append(events, item.Event)
	}
	for _, ev := range events {
		if ev.Harness.Name != "grok" || ev.Harness.CollectionMethod != schema.CollectionMethodPoll {
			t.Fatalf("%s harness = %+v, want grok/poll", ev.Event.Action, ev.Harness)
		}
		if ev.Session == nil || ev.Session.ID != agentHostSessionID || ev.Session.WorkingDirectory != agentHostWorkspace {
			t.Fatalf("%s session = %+v", ev.Event.Action, ev.Session)
		}
	}
	by := eventsByAction(events)
	if len(by["session.started"]) != 1 {
		t.Fatalf("session.started = %d, want 1", len(by["session.started"]))
	}

	prompts := by["prompt.submitted"]
	if len(prompts) != 1 {
		t.Fatalf("prompt.submitted = %d, want 1", len(prompts))
	}
	prompt := prompts[0]
	if want := "Run the shell command `ls -la` in this folder, then read README.md."; prompt.Prompt.Text != want {
		t.Fatalf("prompt text = %q, want %q with the wrappers removed", prompt.Prompt.Text, want)
	}
	if prompt.Prompt.ID != agentHostTurn1 {
		t.Fatalf("prompt id = %q, want the turn id %q", prompt.Prompt.ID, agentHostTurn1)
	}
	// 12:41 PM at UTC-5 is 17:41Z; the session was created at 17:41:15, and a prompt cannot precede it.
	if prompt.Timestamp != "2026-12-08T17:41:15.271000000Z" {
		t.Fatalf("prompt timestamp = %q", prompt.Timestamp)
	}

	if got := len(by["agent.message"]); got != 2 {
		t.Fatalf("agent.message = %d, want 2", got)
	}
	tools := by["tool.invoked"]
	if len(tools) != 2 {
		t.Fatalf("tool.invoked = %d, want 2", len(tools))
	}
	if tools[0].Tool.Name != "Shell" || tools[0].Tool.Command != "ls -la" {
		t.Fatalf("shell tool = %+v", tools[0].Tool)
	}
	if tools[1].Tool.Name != "Read" || tools[1].Tool.Path != agentHostWorkspace+"/README.md" {
		t.Fatalf("read tool = %+v", tools[1].Tool)
	}
	if tools[0].Timestamp != "2026-12-08T17:41:26.179000000Z" {
		t.Fatalf("tool timestamp = %q, want the end of its turn", tools[0].Timestamp)
	}
	raw, _ := tools[0].Raw["grok"].(map[string]interface{})
	if raw["source"] != agentHostSource {
		t.Fatalf("raw = %#v, want a grok entry naming the agent_host source", tools[0].Raw)
	}

	usage := by["token.usage"]
	if len(usage) != 1 {
		t.Fatalf("token.usage = %d, want 1", len(usage))
	}
	u := usage[0]
	if u.Prompt == nil || u.Prompt.ID != agentHostTurn1 || u.Model != "grok-4.7" {
		t.Fatalf("token.usage prompt/model = %+v / %q", u.Prompt, u.Model)
	}
	got := u.GenAI.Usage
	if *got.InputTokens != 58481-36736 || *got.CacheRead.InputTokens != 36736 || *got.CacheCreation.InputTokens != 0 || *got.OutputTokens != 226 || *got.Reasoning.OutputTokens != 68 {
		t.Fatalf("usage = in %d, cache read %d, cache write %d, out %d, reasoning %d", *got.InputTokens, *got.CacheRead.InputTokens, *got.CacheCreation.InputTokens, *got.OutputTokens, *got.Reasoning.OutputTokens)
	}

	// The ids are stable across reads and are not the ones Cursor's own sync gives the same file.
	again := MapAgentHost(data, AgentHostMapOptions{})
	ids := map[string]bool{}
	for i, item := range mapped {
		if item.Event.Event.ID == "" || again[i].Event.Event.ID != item.Event.Event.ID {
			t.Fatalf("event %d (%s) id %q is not stable (%q)", i, item.Event.Event.Action, item.Event.Event.ID, again[i].Event.Event.ID)
		}
		if ids[item.Event.Event.ID] {
			t.Fatalf("event id %q used twice", item.Event.Event.ID)
		}
		ids[item.Event.Event.ID] = true
	}
	cursorRef := cursorsession.TraceRef{ID: agentHostSessionID, Kind: cursorsession.SourceTranscript, SourcePath: refs[0].TranscriptPath}
	for _, item := range cursorsession.MapTrace(cursorRef, data.Records, cursorsession.MapOptions{}) {
		if ids[item.Event.Event.ID] {
			t.Fatalf("Cursor's mapping of the same record has the Grok event id %q", item.Event.Event.ID)
		}
	}
}

func TestCollectOnceAgentHostIsIncremental(t *testing.T) {
	root := t.TempDir()
	sessionDir, transcript := writeAgentHostSession(t, root, agentHostSessionID, agentHostWorkspace, 1796751686232, agentHostTurn1Lines,
		agentHostTurnJSON(1, agentHostTurn1, "2026-12-08T17:41:26.179312+00:00", 58481, 226, 36736, 68))
	statePath := filepath.Join(t.TempDir(), "state.json")
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	opts := CollectOptions{SessionsDir: filepath.Join(root, "no-legacy"), AgentHostDir: root, StatePath: statePath, LogPath: logPath, Write: true, UserMode: true}

	first, err := CollectOnce(opts)
	if err != nil {
		t.Fatalf("first sweep: %v", err)
	}
	// session.started, prompt, two messages, two tool calls, one token.usage
	if first.Sessions != 1 || first.EventsEmitted != 7 {
		t.Fatalf("first sweep = %+v, want 1 session and 7 events", first)
	}

	// Nothing changed: nothing new, even though usage.json is read again.
	second, err := CollectOnce(opts)
	if err != nil || second.EventsEmitted != 0 {
		t.Fatalf("unchanged re-sweep = %+v, %v, want no events", second, err)
	}
	// usage.json rewritten with the same turn (Grok rewrites it whole): the turn is not counted again.
	writeAgentHostUsage(t, sessionDir, agentHostSessionID, agentHostTurnJSON(1, agentHostTurn1, "2026-12-08T17:41:26.179312+00:00", 58481, 226, 36736, 68))
	setModTime(t, filepath.Join(sessionDir, "usage.json"), 10*time.Second)
	third, err := CollectOnce(opts)
	if err != nil || third.EventsEmitted != 0 {
		t.Fatalf("re-sweep after usage.json was rewritten = %+v, %v, want no events", third, err)
	}

	// A second turn: the transcript grows and usage.json gains the turn.
	for _, line := range agentHostTurn2Lines {
		appendLine(t, transcript, line)
	}
	writeAgentHostUsage(t, sessionDir, agentHostSessionID,
		agentHostTurnJSON(1, agentHostTurn1, "2026-12-08T17:41:26.179312+00:00", 58481, 226, 36736, 68),
		agentHostTurnJSON(2, agentHostTurn2, "2026-12-08T17:43:10.000000+00:00", 60000, 10, 58000, 4))
	setModTime(t, transcript, 20*time.Second)
	setModTime(t, filepath.Join(sessionDir, "usage.json"), 20*time.Second)
	fourth, err := CollectOnce(opts)
	if err != nil {
		t.Fatalf("sweep after growth: %v", err)
	}
	if fourth.EventsEmitted != 3 {
		t.Fatalf("sweep after growth emitted %d events, want the new prompt, message and token.usage", fourth.EventsEmitted)
	}

	events := readLogEvents(t, logPath)
	by := eventsByAction(events)
	if len(by["session.started"]) != 1 || len(by["prompt.submitted"]) != 2 || len(by["agent.message"]) != 3 || len(by["tool.invoked"]) != 2 {
		t.Fatalf("log actions = %v", logActions(t, logPath))
	}
	usage := by["token.usage"]
	if len(usage) != 2 || usage[0].Prompt.ID != agentHostTurn1 || usage[1].Prompt.ID != agentHostTurn2 {
		t.Fatalf("token.usage = %d events, want one per turn", len(usage))
	}
	if prompt := by["prompt.submitted"][1]; prompt.Prompt.Text != "Now say hi." || prompt.Prompt.ID != agentHostTurn2 {
		t.Fatalf("second prompt = %+v", prompt.Prompt)
	}
	seen := map[string]bool{}
	for _, ev := range events {
		if seen[ev.Event.ID] {
			t.Fatalf("event id %s written twice", ev.Event.ID)
		}
		seen[ev.Event.ID] = true
	}

	state, err := LoadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	cursor := state.AgentHost[agentHostSessionID]
	if cursor == nil || !cursor.Started || cursor.Events != 10 || len(cursor.UsageTurns) != 2 || cursor.TranscriptOrder == 0 {
		t.Fatalf("cursor = %+v", cursor)
	}
}

// A sweep a budget stops partway through leaves the cursor past only what was written, and the next
// sweep writes the rest without repeating any of it.
func TestCollectOnceAgentHostBudgetResumesWithoutDuplicates(t *testing.T) {
	root := t.TempDir()
	writeAgentHostSession(t, root, agentHostSessionID, agentHostWorkspace, 1796751686232, agentHostTurn1Lines,
		agentHostTurnJSON(1, agentHostTurn1, "2026-12-08T17:41:26.179312+00:00", 58481, 226, 36736, 68))
	probe := writer.NewBudget(1 << 30)
	probeOpts := CollectOptions{SessionsDir: filepath.Join(root, "no-legacy"), AgentHostDir: root, StatePath: filepath.Join(t.TempDir(), "state.json"), LogPath: filepath.Join(t.TempDir(), "probe.jsonl"), Write: true, UserMode: true, Budget: probe}
	if _, err := CollectOnce(probeOpts); err != nil {
		t.Fatal(err)
	}

	statePath := filepath.Join(t.TempDir(), "state.json")
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	opts := CollectOptions{SessionsDir: filepath.Join(root, "no-legacy"), AgentHostDir: root, StatePath: statePath, LogPath: logPath, Write: true, UserMode: true, Budget: writer.NewBudget(probe.Used() / 2)}
	if _, err := CollectOnce(opts); !errors.Is(err, writer.ErrBudgetSpent) {
		t.Fatalf("err = %v, want ErrBudgetSpent", err)
	}
	partial := len(readLogEvents(t, logPath))
	if partial == 0 || partial >= 7 {
		t.Fatalf("budgeted sweep wrote %d events, want some but not all of 7", partial)
	}
	opts.Budget = nil
	if _, err := CollectOnce(opts); err != nil {
		t.Fatalf("resumed sweep: %v", err)
	}
	events := readLogEvents(t, logPath)
	seen := map[string]bool{}
	for _, ev := range events {
		if seen[ev.Event.ID] {
			t.Fatalf("event %s (%s) written twice", ev.Event.ID, ev.Event.Action)
		}
		seen[ev.Event.ID] = true
	}
	if len(seen) != 7 {
		t.Fatalf("after resuming the log holds %d distinct events, want 7", len(seen))
	}
}

func TestCollectOnceAgentHostRespectsSince(t *testing.T) {
	root := t.TempDir()
	writeAgentHostSession(t, root, "old-session", "/tmp/old", 1000, nil)
	writeAgentHostSession(t, root, agentHostSessionID, agentHostWorkspace, 1796751686232, agentHostTurn1Lines)
	// The transcript's and usage.json's write times count as updates too; keep the old session old.
	old := time.UnixMilli(1000)
	for _, path := range []string{filepath.Join(root, "sessions", "old-session", "meta.json")} {
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	statePath := filepath.Join(t.TempDir(), "state.json")
	opts := CollectOptions{SessionsDir: filepath.Join(root, "no-legacy"), AgentHostDir: root, StatePath: statePath, LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), Write: true, UserMode: true, Since: time.UnixMilli(1796751000000)}
	summary, err := CollectOnce(opts)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Sessions != 1 {
		t.Fatalf("sessions = %d, want only the one updated since the cutoff", summary.Sessions)
	}
	state, err := LoadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if state.AgentHost["old-session"] != nil {
		t.Fatal("the session older than Since was given a cursor")
	}
}

// Both layouts are read in one sweep, and progress counts sessions from both.
func TestCollectOnceReadsBothLayouts(t *testing.T) {
	legacy := t.TempDir()
	writeFixtureSession(t, legacy, "/tmp/grok project", "session-1")
	root := t.TempDir()
	writeAgentHostSession(t, root, agentHostSessionID, agentHostWorkspace, 1796751686232, agentHostTurn1Lines)
	statePath := filepath.Join(t.TempDir(), "state.json")
	opts := CollectOptions{SessionsDir: legacy, AgentHostDir: root, StatePath: statePath, LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), Write: true, UserMode: true}
	if collected, total, err := Progress(legacy, root, statePath); err != nil || collected != 0 || total != 2 {
		t.Fatalf("Progress before the sweep = %d/%d, %v", collected, total, err)
	}
	summary, err := CollectOnce(opts)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Sessions != 2 || summary.SessionsChanged != 2 {
		t.Fatalf("summary = %+v, want both sessions collected", summary)
	}
	if collected, total, err := Progress(legacy, root, statePath); err != nil || collected != 2 || total != 2 {
		t.Fatalf("Progress after the sweep = %d/%d, %v", collected, total, err)
	}
}

// setModTime puts path's modification time ahead of now, as Grok writing it later would: the
// collector skips a session whose files have not been written since its last sweep.
func setModTime(t *testing.T, path string, ahead time.Duration) {
	t.Helper()
	next := time.Now().Add(ahead)
	if err := os.Chtimes(path, next, next); err != nil {
		t.Fatalf("chtimes %s: %v", path, err)
	}
}
