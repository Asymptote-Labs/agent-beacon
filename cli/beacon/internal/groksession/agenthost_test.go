package groksession

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/cursorsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
)

const (
	agentHostSessionID   = "40e6c55b-1e51-4b95-8020-5b7929c06532"
	agentHostWorkspace   = "/private/var/folders/_b/T/grok-beacon-test"
	agentHostTurn1       = "bcafac04-8e55-4ca3-8a44-fc8e0d0d3441"
	agentHostTurn2       = "5f0d3a1e-2b6c-4d7e-9f80-a1b2c3d4e5f6"
	agentHostQuitTurn    = "2478d9ec-2ae3-47b1-bf6e-cf81c7726834"
	agentHostCompactTurn = "4e14869a-3db5-4a95-85a2-5cd06d90d636"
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
	mapped, _ := MapAgentHost(data, AgentHostMapOptions{})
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

	// Every event of the turn carries its id, not only the prompt that began it.
	for _, item := range mapped {
		if item.SourceKind == SourceTranscript && (item.Event.Prompt == nil || item.Event.Prompt.ID != agentHostTurn1) {
			t.Fatalf("%s prompt = %+v, want the turn id %q", item.Event.Event.Action, item.Event.Prompt, agentHostTurn1)
		}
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
	if *got.InputTokens != 58481-36736 || *got.CacheRead.InputTokens != 36736 || got.CacheCreation != nil || *got.OutputTokens != 226 || *got.Reasoning.OutputTokens != 68 {
		t.Fatalf("usage = %+v, want in %d, cache read 36736, no cache write, out 226, reasoning 68", got, 58481-36736)
	}

	// The ids are stable across reads and are not the ones Cursor's own sync gives the same file.
	again, _ := MapAgentHost(data, AgentHostMapOptions{})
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
	opts := CollectOptions{Options: sessionsync.Options{StatePath: statePath, LogPath: logPath, Write: true, UserMode: true}, SessionsDir: filepath.Join(root, "no-legacy"), AgentHostDir: root}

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
	probeOpts := CollectOptions{Options: sessionsync.Options{StatePath: filepath.Join(t.TempDir(), "state.json"), LogPath: filepath.Join(t.TempDir(), "probe.jsonl"), Write: true, UserMode: true, Budget: probe}, SessionsDir: filepath.Join(root, "no-legacy"), AgentHostDir: root}
	if _, err := CollectOnce(probeOpts); err != nil {
		t.Fatal(err)
	}

	statePath := filepath.Join(t.TempDir(), "state.json")
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	opts := CollectOptions{Options: sessionsync.Options{StatePath: statePath, LogPath: logPath, Write: true, UserMode: true, Budget: writer.NewBudget(probe.Used() / 2)}, SessionsDir: filepath.Join(root, "no-legacy"), AgentHostDir: root}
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
	opts := CollectOptions{Options: sessionsync.Options{StatePath: statePath, LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), Write: true, UserMode: true, Since: time.UnixMilli(1796751000000)}, SessionsDir: filepath.Join(root, "no-legacy"), AgentHostDir: root}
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
	writeAgentHostSession(t, root, agentHostSessionID, agentHostWorkspace, 1796751686232, agentHostTurn1Lines,
		agentHostTurnJSON(1, agentHostTurn1, "2026-12-08T17:41:26.179312+00:00", 58481, 226, 36736, 68))
	statePath := filepath.Join(t.TempDir(), "state.json")
	opts := CollectOptions{Options: sessionsync.Options{StatePath: statePath, LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), Write: true, UserMode: true}, SessionsDir: legacy, AgentHostDir: root}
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

// A turn usage.json does not have yet is still running: its records are held back, the cursor stays
// below them and the session is read again, and once the turn ends they are written once, with its
// id and end time.
func TestCollectOnceAgentHostHoldsARunningTurn(t *testing.T) {
	root := t.TempDir()
	turn1 := agentHostTurnJSON(1, agentHostTurn1, "2026-12-08T17:41:26.179312+00:00", 58481, 226, 36736, 68)
	sessionDir, transcript := writeAgentHostSession(t, root, agentHostSessionID, agentHostWorkspace, 1796751686232, append(append([]string{}, agentHostTurn1Lines...), agentHostTurn2Lines...), turn1)
	statePath := filepath.Join(t.TempDir(), "state.json")
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	opts := CollectOptions{Options: sessionsync.Options{StatePath: statePath, LogPath: logPath, Write: true, UserMode: true}, SessionsDir: filepath.Join(root, "no-legacy"), AgentHostDir: root}

	first, err := CollectOnce(opts)
	if err != nil || first.EventsEmitted != 7 {
		t.Fatalf("first sweep = %+v, %v, want session.started, turn 1's five events and its token.usage", first, err)
	}
	// Nothing changed, and the running turn is still held back.
	if again, err := CollectOnce(opts); err != nil || again.EventsEmitted != 0 {
		t.Fatalf("re-sweep while the turn runs = %+v, %v, want no events", again, err)
	}
	state, err := LoadState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if cursor := state.AgentHost[agentHostSessionID]; cursor == nil || cursor.UpdatedAtMS != 0 || cursor.TranscriptOrder != 5 {
		t.Fatalf("cursor while the turn runs = %+v, want it below the held prompt and the session left to read again", cursor)
	}
	if collected, total, err := Progress(filepath.Join(root, "no-legacy"), root, statePath); err != nil || collected != 0 || total != 1 {
		t.Fatalf("Progress while the turn runs = %d/%d, %v", collected, total, err)
	}

	writeAgentHostUsage(t, sessionDir, agentHostSessionID, turn1,
		agentHostTurnJSON(2, agentHostTurn2, "2026-12-08T17:43:10.000000+00:00", 60000, 10, 58000, 4))
	setModTime(t, filepath.Join(sessionDir, "usage.json"), 10*time.Second)
	setModTime(t, transcript, 10*time.Second)
	ended, err := CollectOnce(opts)
	if err != nil || ended.EventsEmitted != 3 {
		t.Fatalf("sweep after the turn ended = %+v, %v, want its prompt, message and token.usage", ended, err)
	}
	by := eventsByAction(readLogEvents(t, logPath))
	if len(by["prompt.submitted"]) != 2 || len(by["agent.message"]) != 3 {
		t.Fatalf("log actions = %v", logActions(t, logPath))
	}
	prompt := by["prompt.submitted"][1]
	reply := by["agent.message"][2]
	if prompt.Prompt.ID != agentHostTurn2 || reply.Prompt == nil || reply.Prompt.ID != agentHostTurn2 {
		t.Fatalf("turn 2 prompt id = %q, reply prompt = %+v, want %q", prompt.Prompt.ID, reply.Prompt, agentHostTurn2)
	}
	if reply.Timestamp != "2026-12-08T17:43:10.000000000Z" {
		t.Fatalf("turn 2 reply timestamp = %q, want the end of its turn", reply.Timestamp)
	}
	if collected, _, err := Progress(filepath.Join(root, "no-legacy"), root, statePath); err != nil || collected != 1 {
		t.Fatalf("Progress after the turn ended = %d, %v", collected, err)
	}
}

// What MapAgentHost holds back, and when it stops: a running turn and an unreadable usage.json hold
// records until the session has gone unwritten for pendingTurnSettle.
func TestMapAgentHostHoldsRecordsUntilTheirTurnIsKnown(t *testing.T) {
	lines := append(append([]string{}, agentHostTurn1Lines...), agentHostTurn2Lines...)
	// A follow-up queued while turn 1 ran, begun in the minute turn 1 ended.
	queued := append(append([]string{}, agentHostTurn1Lines...),
		`{"role":"user","message":{"content":[{"type":"text","text":"<timestamp>Tuesday, Dec 8, 2026, 12:41 PM (UTC-5)</timestamp>\n<user_query>\nAnd the tests?\n</user_query>"}]}}`,
		`{"role":"assistant","message":{"content":[{"type":"text","text":"They pass."}]}}`)
	turn1 := agentHostTurnJSON(1, agentHostTurn1, "2026-12-08T17:41:26.179312+00:00", 58481, 226, 36736, 68)
	turn2 := agentHostTurnJSON(2, agentHostTurn2, "2026-12-08T17:43:10.000000+00:00", 60000, 10, 58000, 4)
	queuedTurn2 := agentHostTurnJSON(2, agentHostTurn2, "2026-12-08T17:41:40.000000+00:00", 60000, 10, 58000, 4)
	// A follow-up typed at 12:42 while turn 1 ran on until 17:44:30, stamped when it was typed.
	typed := append(append([]string{}, agentHostTurn1Lines...),
		`{"role":"user","message":{"content":[{"type":"text","text":"<timestamp>Tuesday, Dec 8, 2026, 12:42 PM (UTC-5)</timestamp>\n<user_query>\nAnd the tests?\n</user_query>"}]}}`,
		`{"role":"assistant","message":{"content":[{"type":"text","text":"They pass."}]}}`)
	longTurn1 := agentHostTurnJSON(1, agentHostTurn1, "2026-12-08T17:44:30.000000+00:00", 58481, 226, 36736, 68)
	typedTurn2 := agentHostTurnJSON(2, agentHostTurn2, "2026-12-08T17:45:00.000000+00:00", 60000, 10, 58000, 4)
	// Grok quit turn 1 (a 12:38 prompt and a reply, records 1-2) and the session went on with the
	// two turns of lines, prompts at records 3 and 8.
	afterQuit := append(append([]string{
		`{"role":"user","message":{"content":[{"type":"text","text":"<timestamp>Tuesday, Dec 8, 2026, 12:38 PM (UTC-5)</timestamp>\n<user_query>\nRun the slow build.\n</user_query>"}]}}`,
		`{"role":"assistant","message":{"content":[{"type":"text","text":"Starting the build."}]}}`,
	}, agentHostTurn1Lines...), agentHostTurn2Lines...)
	lateTurn1 := agentHostTurnJSON(1, agentHostTurn1, "2026-12-08T17:42:30.000000+00:00", 58481, 226, 36736, 68)
	lateTurn2 := agentHostTurnJSON(2, agentHostTurn2, "2026-12-08T17:43:10.000000+00:00", 60000, 10, 58000, 4)
	// Turn 1's three lines are five records (its assistant line holds text and two tool calls).
	const turn2Prompt = 6
	// The second prompt's turn, numbered 1 because the turn ahead of it ended without an entry.
	turn2Alone := func(endedAt string) map[string]interface{} {
		return agentHostTurnJSON(1, agentHostTurn2, endedAt, 60000, 10, 58000, 4)
	}
	// Turn 1's prompt, repeated by a /compact turn that ran after it (the one record of its line).
	compacted := append(append([]string{}, agentHostTurn1Lines...), agentHostTurn1Lines[0])
	compactTurn := agentHostTurnJSON(2, agentHostCompactTurn, "2026-12-08T17:42:00.000000+00:00", 0, 0, 0, 0)
	// The turns session.sqlite lists, by the prompt that began each.
	const (
		prompt1   = "Run the shell command `ls -la` in this folder, then read README.md."
		prompt2   = "Now say hi."
		followUp  = "And the tests?"
		slowBuild = "Run the slow build."
	)
	listed1 := fixtureTurn{id: agentHostTurn1, prompt: prompt1, ended: true}
	listed2 := fixtureTurn{id: agentHostTurn2, prompt: prompt2, ended: true}
	running2 := fixtureTurn{id: agentHostTurn2, prompt: prompt2}
	followUpEnded := fixtureTurn{id: agentHostTurn2, prompt: followUp, ended: true}
	followUpRunning := fixtureTurn{id: agentHostTurn2, prompt: followUp}
	quit := fixtureTurn{id: agentHostQuitTurn, prompt: slowBuild}
	cases := []struct {
		name       string
		lines      []string // the transcript, when not lines
		turns      []map[string]interface{}
		usage      string        // written over usage.json when set
		store      []fixtureTurn // the turns session.sqlite lists; nil writes no store
		metaStore  []fixtureTurn // an older root meta.json still names, with store
		busy       bool          // the store's manifest names a root not in it yet
		age        time.Duration
		heldFrom   int
		promptIDs  []string
		tokenUsage int
	}{
		{name: "both turns ended", turns: []map[string]interface{}{turn1, turn2}, store: []fixtureTurn{listed1, listed2}, age: time.Minute, promptIDs: []string{agentHostTurn1, agentHostTurn2}, tokenUsage: 2},
		{name: "second turn running", turns: []map[string]interface{}{turn1}, store: []fixtureTurn{listed1, running2}, age: time.Minute, heldFrom: turn2Prompt, promptIDs: []string{agentHostTurn1}, tokenUsage: 1},
		{name: "second turn running, no session.sqlite", turns: []map[string]interface{}{turn1}, age: time.Minute, heldFrom: turn2Prompt, promptIDs: []string{agentHostTurn1}, tokenUsage: 1},
		// Still running once the session settles: the store names its turn, so it keeps its id.
		{name: "second turn never ended", turns: []map[string]interface{}{turn1}, store: []fixtureTurn{listed1, running2}, age: pendingTurnSettle, promptIDs: []string{agentHostTurn1, agentHostTurn2}, tokenUsage: 1},
		// Sweeps that read the session as turn 2 begins or ends, while what they read disagrees:
		// meta.json, read when the session was listed, names the root from before turn 2 began; the
		// store does not list turn 2 yet though the transcript holds its prompt; the store records
		// turn 2's end, which usage.json, read a moment earlier, does not have yet.
		{name: "meta.json read before turn 2 began", turns: []map[string]interface{}{turn1}, store: []fixtureTurn{listed1, running2}, metaStore: []fixtureTurn{listed1}, age: time.Minute, heldFrom: turn2Prompt, promptIDs: []string{agentHostTurn1}, tokenUsage: 1},
		{name: "store not listing turn 2 yet", turns: []map[string]interface{}{turn1}, store: []fixtureTurn{listed1}, age: time.Minute, heldFrom: turn2Prompt, promptIDs: []string{agentHostTurn1}, tokenUsage: 1},
		{name: "turn 2 ended after usage.json was read", turns: []map[string]interface{}{turn1}, store: []fixtureTurn{listed1, listed2}, age: time.Minute, promptIDs: []string{agentHostTurn1, agentHostTurn2}, tokenUsage: 1},
		// A follow-up queued in the minute turn 1 ended, or typed (and stamped) while turn 1 ran on,
		// fits turn 1 by its time. The store pairs each prompt with its own turn by its text, so the
		// follow-up never takes turn 1's id: it waits while its turn runs or is not listed yet.
		{name: "queued follow-up running", lines: queued, turns: []map[string]interface{}{turn1}, store: []fixtureTurn{listed1, followUpRunning}, age: time.Minute, heldFrom: turn2Prompt, promptIDs: []string{agentHostTurn1}, tokenUsage: 1},
		{name: "queued follow-up not listed yet", lines: queued, turns: []map[string]interface{}{turn1}, store: []fixtureTurn{listed1}, age: time.Minute, heldFrom: turn2Prompt, promptIDs: []string{agentHostTurn1}, tokenUsage: 1},
		{name: "queued follow-up ended", lines: queued, turns: []map[string]interface{}{turn1, queuedTurn2}, store: []fixtureTurn{listed1, followUpEnded}, age: time.Minute, promptIDs: []string{agentHostTurn1, agentHostTurn2}, tokenUsage: 2},
		// Without session.sqlite the queued prompt waits, and the one ahead goes without an id
		// rather than with a guessed one.
		{name: "queued follow-up running, no session.sqlite", lines: queued, turns: []map[string]interface{}{turn1}, age: time.Minute, heldFrom: turn2Prompt, promptIDs: []string{""}, tokenUsage: 1},
		{name: "typed follow-up running", lines: typed, turns: []map[string]interface{}{longTurn1}, store: []fixtureTurn{listed1, followUpRunning}, age: time.Minute, heldFrom: turn2Prompt, promptIDs: []string{agentHostTurn1}, tokenUsage: 1},
		{name: "typed follow-up not listed yet", lines: typed, turns: []map[string]interface{}{longTurn1}, store: []fixtureTurn{listed1}, age: time.Minute, heldFrom: turn2Prompt, promptIDs: []string{agentHostTurn1}, tokenUsage: 1},
		{name: "typed follow-up ended", lines: typed, turns: []map[string]interface{}{longTurn1, typedTurn2}, store: []fixtureTurn{listed1, followUpEnded}, age: time.Minute, promptIDs: []string{agentHostTurn1, agentHostTurn2}, tokenUsage: 2},
		// Grok quit turn 1: the store still lists it, so its prompt keeps the turn's id, and turn 2
		// keeps its own; nothing waits, and turn 1's records keep their own times.
		{name: "first turn quit", turns: []map[string]interface{}{turn2Alone("2026-12-08T17:43:10.000000+00:00")}, store: []fixtureTurn{{id: agentHostTurn1, prompt: prompt1}, listed2}, age: time.Minute, promptIDs: []string{agentHostTurn1, agentHostTurn2}, tokenUsage: 1},
		// Without the store, turn 2 ended at 17:44:30, a minute after the 17:43 prompt began, so it
		// cannot be the 17:41 prompt's: it keeps its own prompt rather than shifting onto turn 1's.
		{name: "first turn quit, no session.sqlite", turns: []map[string]interface{}{turn2Alone("2026-12-08T17:44:30.000000+00:00")}, age: time.Minute, promptIDs: []string{"", agentHostTurn2}, tokenUsage: 1},
		// After a quit turn the session goes on: the turns after it are written as they end, and only
		// the running one waits.
		{name: "after a quit turn, later turns ended", lines: afterQuit, turns: []map[string]interface{}{lateTurn1, lateTurn2}, store: []fixtureTurn{quit, listed1, listed2}, age: time.Minute, promptIDs: []string{agentHostQuitTurn, agentHostTurn1, agentHostTurn2}, tokenUsage: 2},
		{name: "after a quit turn, a later turn running", lines: afterQuit, turns: []map[string]interface{}{lateTurn1}, store: []fixtureTurn{quit, listed1, running2}, age: time.Minute, heldFrom: 8, promptIDs: []string{agentHostQuitTurn, agentHostTurn1}, tokenUsage: 1},
		// A /compact turn repeats the prompt ahead of it and records its end in that prompt's turn.
		{name: "compact turn ended", lines: compacted, turns: []map[string]interface{}{turn1, compactTurn}, store: []fixtureTurn{{id: agentHostTurn1, prompt: prompt1, ended: true, endedID: agentHostCompactTurn}}, age: time.Minute, promptIDs: []string{agentHostTurn1, agentHostCompactTurn}, tokenUsage: 1},
		{name: "compact turn running", lines: compacted, turns: []map[string]interface{}{turn1}, store: []fixtureTurn{listed1}, age: time.Minute, heldFrom: turn2Prompt, promptIDs: []string{agentHostTurn1}, tokenUsage: 1},
		{name: "usage.json unreadable", usage: `{"turns": [`, store: []fixtureTurn{listed1, listed2}, age: time.Minute, heldFrom: 1},
		{name: "usage.json unreadable and settled", usage: `{"turns": [`, store: []fixtureTurn{listed1, listed2}, age: pendingTurnSettle, promptIDs: []string{agentHostTurn1, agentHostTurn2}},
		// session.sqlite there but not readable now (its root not in it yet, as mid-write): every
		// record waits for a sweep that can read it, and once settled the turns are paired by time.
		{name: "session.sqlite busy", turns: []map[string]interface{}{turn1, turn2}, store: []fixtureTurn{listed1, listed2}, busy: true, age: time.Minute, heldFrom: 1, tokenUsage: 2},
		{name: "session.sqlite busy and settled", turns: []map[string]interface{}{turn1, turn2}, store: []fixtureTurn{listed1, listed2}, busy: true, age: pendingTurnSettle, promptIDs: []string{agentHostTurn1, agentHostTurn2}, tokenUsage: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			transcriptLines := lines
			if tc.lines != nil {
				transcriptLines = tc.lines
			}
			sessionDir, transcript := writeAgentHostSession(t, root, agentHostSessionID, agentHostWorkspace, 1796751686232, transcriptLines, tc.turns...)
			if tc.usage != "" {
				writeFile(t, filepath.Join(sessionDir, "usage.json"), tc.usage)
			}
			if tc.store != nil {
				writeAgentHostTurnStore(t, sessionDir, tc.store, tc.metaStore)
			}
			if tc.busy {
				db, err := sql.Open("sqlite", filepath.Join(sessionDir, "session.sqlite"))
				if err != nil {
					t.Fatal(err)
				}
				if _, err := db.Exec(`UPDATE ItemTable SET value = '{"latestRootBlobIdHex":"` + strings.Repeat("cd", 32) + `"}'`); err != nil {
					t.Fatal(err)
				}
				db.Close()
			}
			// The session was last written days later than any of its turns.
			lastWrite := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
			for _, path := range []string{transcript, filepath.Join(sessionDir, "usage.json")} {
				if err := os.Chtimes(path, lastWrite, lastWrite); err != nil && !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
			}
			store := NewAgentHostStore(root)
			refs, err := store.List()
			if err != nil || len(refs) != 1 {
				t.Fatalf("List = %d refs, %v", len(refs), err)
			}
			data, err := store.Read(refs[0])
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			if data.UsageUnreadable != (tc.usage != "") {
				t.Fatalf("UsageUnreadable = %v", data.UsageUnreadable)
			}
			mapped, heldFrom := MapAgentHost(data, AgentHostMapOptions{Now: time.UnixMilli(refs[0].ModTimeUnixMS).Add(tc.age)})
			if heldFrom != tc.heldFrom {
				t.Fatalf("heldFrom = %d, want %d", heldFrom, tc.heldFrom)
			}
			for _, item := range mapped {
				if item.SourceKind == SourceTranscript && !strings.HasPrefix(item.Event.Timestamp, "2026-12-08T17:4") {
					t.Fatalf("record %d (%s) timestamp = %q, want the time of its turn or of the record before it", item.SourceLine, item.Event.Event.Action, item.Event.Timestamp)
				}
			}
			var promptIDs []string
			usage := 0
			for _, item := range mapped {
				if tc.heldFrom > 0 && item.SourceKind == SourceTranscript && item.SourceLine >= tc.heldFrom {
					t.Fatalf("held record %d mapped to %s", item.SourceLine, item.Event.Event.Action)
				}
				switch item.Event.Event.Action {
				case "prompt.submitted":
					promptIDs = append(promptIDs, item.Event.Prompt.ID)
				case "token.usage":
					usage++
				}
			}
			if strings.Join(promptIDs, ",") != strings.Join(tc.promptIDs, ",") || usage != tc.tokenUsage {
				t.Fatalf("prompt ids = %q, token.usage = %d; want %q, %d", promptIDs, usage, tc.promptIDs, tc.tokenUsage)
			}
		})
	}
}

// A usage.json that cannot be read does not cost the session: session.started is written, the
// transcript waits for the turns, and the next sweep reads usage.json again even if nothing changed.
func TestCollectOnceAgentHostRetriesAnUnreadableUsage(t *testing.T) {
	root := t.TempDir()
	sessionDir, _ := writeAgentHostSession(t, root, agentHostSessionID, agentHostWorkspace, 1796751686232, agentHostTurn1Lines)
	writeFile(t, filepath.Join(sessionDir, "usage.json"), `{"sessionId": "`+agentHostSessionID+`", "turns": [{"turnNumber": "one"}]}`)
	statePath := filepath.Join(t.TempDir(), "state.json")
	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	opts := CollectOptions{Options: sessionsync.Options{StatePath: statePath, LogPath: logPath, Write: true, UserMode: true}, SessionsDir: filepath.Join(root, "no-legacy"), AgentHostDir: root}

	first, err := CollectOnce(opts)
	if err != nil || first.Errors != 0 || first.EventsEmitted != 1 {
		t.Fatalf("sweep with an unreadable usage.json = %+v, %v, want session.started and no error", first, err)
	}
	// Fixed without its write time moving, as when a sweep caught Grok mid-write.
	info, err := os.Stat(filepath.Join(sessionDir, "usage.json"))
	if err != nil {
		t.Fatal(err)
	}
	writeAgentHostUsage(t, sessionDir, agentHostSessionID, agentHostTurnJSON(1, agentHostTurn1, "2026-12-08T17:41:26.179312+00:00", 58481, 226, 36736, 68))
	if err := os.Chtimes(filepath.Join(sessionDir, "usage.json"), info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	second, err := CollectOnce(opts)
	if err != nil || second.EventsEmitted != 6 {
		t.Fatalf("sweep once usage.json reads = %+v, %v, want the turn's five events and its token.usage", second, err)
	}
	for _, ev := range readLogEvents(t, logPath)[1:] {
		if ev.Prompt == nil || ev.Prompt.ID != agentHostTurn1 {
			t.Fatalf("%s prompt = %+v, want %q", ev.Event.Action, ev.Prompt, agentHostTurn1)
		}
	}
}

// A subagent is a session of its own: its transcript under its parent's subagents/ directory, its
// turns in its parent's usage.json under "usage:<subagent id>:…" ids. Neither the subagent's turns
// nor the subagent types the engine writes into the parent's transcript shift the parent's prompts
// off their turns, and each turn's token usage is written once, by the parent whose usage.json
// holds it, whether or not the subagent could be read as a session when it was.
func TestCollectOnceAgentHostReadsSubagents(t *testing.T) {
	const (
		subagentID  = "40901141-7438-4e39-8eb2-f455dfff1f52"
		subagentRun = "usage:" + subagentID + ":71:0:1796758971933"
		orphanRun   = "usage:0b0b0b0b-no-session:12:0:1796758971000"
	)
	root := t.TempDir()
	injected := `{"role":"user","message":{"content":[{"type":"text","text":"<available_subagent_types>\nAvailable subagent_types and a quick description of what they do:\n- generalPurpose: General-purpose agent.\n</available_subagent_types>"}]}}`
	parentLines := append(append(append([]string{}, agentHostTurn1Lines...), injected), agentHostTurn2Lines...)
	writeAgentHostSession(t, root, agentHostSessionID, agentHostWorkspace, 1796751686232, parentLines,
		agentHostTurnJSON(1, subagentRun, "2026-12-08T17:41:20.000000+00:00", 29510, 128, 17792, 40),
		agentHostTurnJSON(1, orphanRun, "2026-12-08T17:41:21.000000+00:00", 100, 1, 0, 0),
		agentHostTurnJSON(1, agentHostTurn1, "2026-12-08T17:41:26.179312+00:00", 58481, 226, 36736, 68),
		agentHostTurnJSON(2, agentHostTurn2, "2026-12-08T17:43:10.000000+00:00", 60000, 10, 58000, 4))
	// The subagent's meta.json is caught mid-write on the first sweep, so it is not a session yet.
	subagentDir := filepath.Join(root, "sessions", subagentID)
	if err := os.MkdirAll(subagentDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(subagentDir, "meta.json"), `{"sessionId": "`)
	subagentsDir := filepath.Join(root, "projects", strings.ReplaceAll(strings.Trim(agentHostWorkspace, "/"), "/", "-"), "agent-transcripts", agentHostSessionID, "subagents")
	subagentLines := []string{
		`{"role":"user","message":{"content":[{"type":"text","text":"<timestamp>Tuesday, Dec 8, 2026, 12:41 PM (UTC-5)</timestamp>\n<user_query>\nRun wc -l README.md.\n</user_query>"}]}}`,
		`{"role":"assistant","message":{"content":[{"type":"tool_use","id":"call-9f1-0\nfc_9f1_0","name":"Shell","input":{"command":"wc -l README.md"}}]}}`,
		`{"role":"assistant","message":{"content":[{"type":"text","text":"1 README.md"}]}}`,
	}
	nested := filepath.Join(subagentsDir, subagentID, subagentID+".jsonl")
	if err := os.MkdirAll(filepath.Dir(nested), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, nested, strings.Join(subagentLines, "\n")+"\n")
	// The flat copy Grok also writes is the same transcript without its tool call ids; it is not
	// read a second time.
	writeFile(t, filepath.Join(subagentsDir, subagentID+".jsonl"), strings.Join(subagentLines, "\n")+"\n")

	logPath := filepath.Join(t.TempDir(), "runtime.jsonl")
	opts := CollectOptions{Options: sessionsync.Options{StatePath: filepath.Join(t.TempDir(), "state.json"), LogPath: logPath, Write: true, UserMode: true}, SessionsDir: filepath.Join(root, "no-legacy"), AgentHostDir: root}
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	writeAgentHostSession(t, root, subagentID, agentHostWorkspace, 1796751680000, nil)
	refs, err := NewAgentHostStore(root).List()
	if err != nil || len(refs) != 2 {
		t.Fatalf("List = %+v, %v, want the parent and its subagent", refs, err)
	}
	for _, ref := range refs {
		if ref.ID == subagentID && (ref.ParentID != agentHostSessionID || ref.TranscriptPath != nested) {
			t.Fatalf("subagent ref = %+v, want parent %q and transcript %q", ref, agentHostSessionID, nested)
		}
		if ref.ID == agentHostSessionID && ref.ParentID != "" {
			t.Fatalf("parent ref = %+v", ref)
		}
	}
	if _, err := CollectOnce(opts); err != nil {
		t.Fatal(err)
	}
	type key struct{ session, action string }
	ids := map[key][]string{}
	for _, ev := range readLogEvents(t, logPath) {
		id := ""
		if ev.Prompt != nil {
			id = ev.Prompt.ID
		}
		k := key{ev.Session.ID, ev.Event.Action}
		ids[k] = append(ids[k], id)
	}
	want := map[key][]string{
		{agentHostSessionID, "session.started"}:  {""},
		{agentHostSessionID, "prompt.submitted"}: {agentHostTurn1, agentHostTurn2},
		{agentHostSessionID, "agent.message"}:    {agentHostTurn1, agentHostTurn1, agentHostTurn2},
		{agentHostSessionID, "tool.invoked"}:     {agentHostTurn1, agentHostTurn1},
		{agentHostSessionID, "token.usage"}:      {agentHostTurn1, agentHostTurn2},
		{subagentID, "session.started"}:          {""},
		{subagentID, "prompt.submitted"}:         {subagentRun},
		{subagentID, "tool.invoked"}:             {subagentRun},
		{subagentID, "agent.message"}:            {subagentRun},
		{subagentID, "token.usage"}:              {subagentRun},
		// A subagent Beacon never reads as a session still has its spend counted, under its id.
		{"0b0b0b0b-no-session", "token.usage"}: {orphanRun},
	}
	for k, v := range ids {
		if strings.Join(v, ",") != strings.Join(want[k], ",") {
			t.Errorf("%s %s prompt ids = %q, want %q", k.session, k.action, v, want[k])
		}
	}
	for k, v := range want {
		if _, ok := ids[k]; !ok {
			t.Errorf("%s %s missing, want prompt ids %q", k.session, k.action, v)
		}
	}
}

func TestMatchTurnsPlacesEachTurnOnItsPrompt(t *testing.T) {
	at := func(hhmm string) int64 {
		ts, err := time.Parse(time.RFC3339, "2026-12-08T"+hhmm+":00Z")
		if err != nil {
			t.Fatal(err)
		}
		return ts.UnixMilli()
	}
	end := func(hhmmss string) int64 {
		ts, err := time.Parse(time.RFC3339, "2026-12-08T"+hhmmss+"Z")
		if err != nil {
			t.Fatal(err)
		}
		return ts.UnixMilli()
	}
	cases := []struct {
		name     string
		promptAt []int64
		endedAt  []int64
		want     []int
	}{
		{name: "one turn per prompt", promptAt: []int64{at("10:00"), at("10:05")}, endedAt: []int64{end("10:01:00"), end("10:06:00")}, want: []int{0, 1}},
		{name: "first turn lost", promptAt: []int64{at("10:00"), at("10:05"), at("10:08")}, endedAt: []int64{end("10:06:00"), end("10:09:00")}, want: []int{-1, 0, 1}},
		{name: "middle turn lost", promptAt: []int64{at("10:00"), at("10:05"), at("10:08")}, endedAt: []int64{end("10:01:00"), end("10:09:00")}, want: []int{0, -1, 1}},
		{name: "last turn lost", promptAt: []int64{at("10:00"), at("10:05"), at("10:08")}, endedAt: []int64{end("10:01:00"), end("10:06:00")}, want: []int{0, 1, -1}},
		// What Grok 2.0.15 wrote when its first turn was killed and the session resumed with two
		// quick prompts: the minutes cannot tell which prompt lost its turn.
		{name: "too close to place", promptAt: []int64{at("22:38"), at("22:39"), at("22:39")}, endedAt: []int64{end("22:39:15"), end("22:39:19")}, want: []int{-1, -1, -1}},
		{name: "prompts without times", promptAt: []int64{0, 0, 0}, endedAt: []int64{end("10:01:00"), end("10:06:00")}, want: []int{-1, -1, -1}},
		{name: "more turns than prompts", promptAt: []int64{at("10:00")}, endedAt: []int64{end("10:01:00"), end("10:06:00")}, want: []int{-1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := matchTurns(tc.promptAt, tc.endedAt); !slices.Equal(got, tc.want) {
				t.Fatalf("matchTurns = %v, want %v", got, tc.want)
			}
		})
	}
}

// fixtureTurn is one turn in a session.sqlite fixture: its id, the prompt that began it, and
// whether its end is recorded, naming endedID (its own id when empty).
type fixtureTurn struct {
	id      string
	prompt  string
	ended   bool
	endedID string
}

// writeAgentHostTurnStore writes the session.sqlite Grok Build 2.x keeps beside meta.json, as
// readTurnStore reads it: a root blob listing the turns' blobs in order, each naming its prompt's
// blob, the root named by the store's manifest. meta.json's latestRootBlobIdHex names the root of
// metaTurns when given (an older root, as when meta.json was read before the store moved on), and
// the manifest's otherwise. A nil manifest writes no manifest row.
func writeAgentHostTurnStore(t *testing.T, sessionDir string, manifest, metaTurns []fixtureTurn) {
	t.Helper()
	blobs := map[string][]byte{}
	put := func(blob []byte) []byte {
		sum := sha256.Sum256(blob)
		blobs[hex.EncodeToString(sum[:])] = blob
		return sum[:]
	}
	rootOf := func(turns []fixtureTurn) string {
		var root []byte
		for _, ft := range turns {
			var prompt []byte
			prompt = protowire.AppendTag(prompt, 1, protowire.BytesType)
			prompt = protowire.AppendString(prompt, ft.prompt)
			prompt = protowire.AppendTag(prompt, 2, protowire.BytesType)
			prompt = protowire.AppendString(prompt, "bubble-"+ft.id)
			var turn []byte
			turn = protowire.AppendTag(turn, 1, protowire.BytesType)
			turn = protowire.AppendBytes(turn, put(prompt))
			turn = protowire.AppendTag(turn, 3, protowire.BytesType)
			turn = protowire.AppendString(turn, ft.id)
			turn = protowire.AppendTag(turn, 5, protowire.VarintType)
			turn = protowire.AppendVarint(turn, 15)
			if ft.ended {
				endedID := ft.endedID
				if endedID == "" {
					endedID = ft.id
				}
				var end []byte
				end = protowire.AppendTag(end, 1, protowire.BytesType)
				end = protowire.AppendString(end, endedID)
				end = protowire.AppendTag(end, 2, protowire.VarintType)
				end = protowire.AppendVarint(end, 2)
				end = protowire.AppendTag(end, 4, protowire.VarintType)
				end = protowire.AppendVarint(end, 1796751800000)
				turn = protowire.AppendTag(turn, 17, protowire.BytesType)
				turn = protowire.AppendBytes(turn, end)
			}
			var blob []byte
			blob = protowire.AppendTag(blob, 1, protowire.BytesType)
			blob = protowire.AppendBytes(blob, turn)
			root = protowire.AppendTag(root, 8, protowire.BytesType)
			root = protowire.AppendBytes(root, put(blob))
		}
		root = protowire.AppendTag(root, 26, protowire.VarintType)
		root = protowire.AppendVarint(root, 1796751675271)
		return hex.EncodeToString(put(root))
	}
	manifestRoot, metaRoot := "", ""
	if manifest != nil {
		manifestRoot = rootOf(manifest)
		metaRoot = manifestRoot
	}
	if metaTurns != nil {
		metaRoot = rootOf(metaTurns)
	}

	db, err := sql.Open("sqlite", filepath.Join(sessionDir, "session.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB); CREATE TABLE cursorDiskKV (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)`); err != nil {
		t.Fatal(err)
	}
	for id, blob := range blobs {
		if _, err := db.Exec(`INSERT INTO cursorDiskKV (key, value) VALUES (?, ?)`, "agentKv:blob:"+id, blob); err != nil {
			t.Fatal(err)
		}
	}
	if manifestRoot != "" {
		manifestJSON, _ := json.Marshal(map[string]interface{}{"manifestVersion": 1, "sessionId": agentHostSessionID, "latestRootBlobIdHex": manifestRoot})
		if _, err := db.Exec(`INSERT INTO ItemTable (key, value) VALUES (?, ?)`, "agentHost:sessionManifest", manifestJSON); err != nil {
			t.Fatal(err)
		}
	}
	metaPath := filepath.Join(sessionDir, "meta.json")
	var meta map[string]interface{}
	data, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		t.Fatal(err)
	}
	meta["latestRootBlobIdHex"] = metaRoot
	data, _ = json.Marshal(meta)
	writeFile(t, metaPath, string(data))
}

func TestReadTurnStoreListsTheTurnsAndTheirPrompts(t *testing.T) {
	first := fixtureTurn{id: agentHostTurn1, prompt: "Run the build.", ended: true}
	running := fixtureTurn{id: agentHostTurn2, prompt: "Now say hi."}
	compacted := fixtureTurn{id: agentHostTurn1, prompt: "Run the build.", ended: true, endedID: agentHostCompactTurn}
	exec := func(statement string) func(*testing.T, string) {
		return func(t *testing.T, sessionDir string) {
			db, err := sql.Open("sqlite", filepath.Join(sessionDir, "session.sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec(statement); err != nil {
				t.Fatal(err)
			}
		}
	}
	cases := []struct {
		name      string
		manifest  []fixtureTurn
		metaTurns []fixtureTurn
		metaRoot  string                                // written over meta.json's root when set
		then      func(t *testing.T, sessionDir string) // run after the store is written
		want      []listedTurn
		state     storeState
	}{
		{name: "ended and running turns", manifest: []fixtureTurn{first, running}, state: storeListed, want: []listedTurn{
			{id: agentHostTurn1, prompt: "Run the build.", ended: true, endedID: agentHostTurn1, endedMS: 1796751800000},
			{id: agentHostTurn2, prompt: "Now say hi."},
		}},
		{name: "end record naming a /compact turn", manifest: []fixtureTurn{compacted}, state: storeListed, want: []listedTurn{
			{id: agentHostTurn1, prompt: "Run the build.", ended: true, endedID: agentHostCompactTurn, endedMS: 1796751800000},
		}},
		// meta.json, read when the session was listed, still names the root from before turn 2 began;
		// the store's manifest, read with its blobs, names the current one.
		{name: "meta.json older than the store", manifest: []fixtureTurn{first, running}, metaTurns: []fixtureTurn{first}, state: storeListed, want: []listedTurn{
			{id: agentHostTurn1, prompt: "Run the build.", ended: true, endedID: agentHostTurn1, endedMS: 1796751800000},
			{id: agentHostTurn2, prompt: "Now say hi."},
		}},
		{name: "no manifest: meta.json's root", metaTurns: []fixtureTurn{running}, state: storeListed, want: []listedTurn{{id: agentHostTurn2, prompt: "Now say hi."}}},
		// Not there, or not the store readTurnStore reads: paired by time, as no later sweep changes.
		{name: "no session.sqlite", state: storeNone},
		{name: "no manifest, root not a blob id", metaTurns: []fixtureTurn{first}, metaRoot: "not-a-blob", state: storeNone},
		{name: "no tables", manifest: []fixtureTurn{first}, then: exec(`DROP TABLE cursorDiskKV`), state: storeNone},
		{name: "blob that does not parse", manifest: []fixtureTurn{first}, then: exec(`UPDATE cursorDiskKV SET value = x'0aff' WHERE length(value) > 40 AND length(value) < 200`), state: storeNone},
		// There, but not readable as it stands: a later sweep reads it.
		{name: "root not in the store yet", metaTurns: []fixtureTurn{first}, metaRoot: strings.Repeat("ab", 32), state: storeBusy},
		{name: "manifest naming a root not in the store yet", manifest: []fixtureTurn{first}, then: exec(`UPDATE ItemTable SET value = '{"latestRootBlobIdHex":"` + strings.Repeat("cd", 32) + `"}'`), state: storeBusy},
		{name: "not a database just now", manifest: []fixtureTurn{first}, then: func(t *testing.T, sessionDir string) {
			writeFile(t, filepath.Join(sessionDir, "session.sqlite"), "half-written")
		}, state: storeBusy},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			sessionDir, _ := writeAgentHostSession(t, root, agentHostSessionID, agentHostWorkspace, 1796751686232, nil)
			if tc.manifest != nil || tc.metaTurns != nil {
				writeAgentHostTurnStore(t, sessionDir, tc.manifest, tc.metaTurns)
			}
			if tc.metaRoot != "" {
				writeFile(t, filepath.Join(sessionDir, "meta.json"), `{"sessionId": "`+agentHostSessionID+`", "latestRootBlobIdHex": "`+tc.metaRoot+`"}`)
			}
			if tc.then != nil {
				tc.then(t, sessionDir)
			}
			got, state := readTurnStore(sessionDir)
			if state != tc.state || !slices.Equal(got, tc.want) {
				t.Fatalf("readTurnStore = %+v, %d; want %+v, %d", got, state, tc.want, tc.state)
			}
		})
	}
}

// pairWithStore aligns prompts with the turns the store lists, /compact turns included, preferring
// exact text, then pairing a prompt whose text differs, and leaving a prompt without a turn last.
func TestPairWithStoreAlignsPromptsWithTurns(t *testing.T) {
	const turn3 = "7c1d2e3f-4a5b-4c6d-8e7f-90a1b2c3d4e5"
	l1 := listedTurn{id: agentHostTurn1, prompt: "P1", ended: true, endedID: agentHostTurn1}
	l1Compacted := listedTurn{id: agentHostTurn1, prompt: "P1", ended: true, endedID: agentHostCompactTurn}
	l2 := listedTurn{id: agentHostTurn2, prompt: "P2", ended: true, endedID: agentHostTurn2}
	l1Again := listedTurn{id: agentHostQuitTurn, prompt: "P1", ended: true, endedID: agentHostQuitTurn}
	queuedRunning := listedTurn{id: agentHostTurn2, prompt: "Q"}
	cont := func(id, endedID string) listedTurn {
		return listedTurn{id: id, prompt: "continue", ended: true, endedID: endedID}
	}
	cases := []struct {
		name     string
		prompts  []string
		listed   []listedTurn
		wantIDs  []string
		wantWait []bool
	}{
		{name: "text", prompts: []string{"P1", "P2"}, listed: []listedTurn{l1, l2}, wantIDs: []string{agentHostTurn1, agentHostTurn2}, wantWait: []bool{false, false}},
		{name: "/compact repeat", prompts: []string{"P1", "P1"}, listed: []listedTurn{l1Compacted}, wantIDs: []string{agentHostTurn1, agentHostCompactTurn}, wantWait: []bool{false, false}},
		// The /compact turn has written no end record yet: its repeat waits.
		{name: "/compact repeat running", prompts: []string{"P1", "P1"}, listed: []listedTurn{l1}, wantIDs: []string{agentHostTurn1, ""}, wantWait: []bool{false, true}},
		// The same prompt sent twice is two listed turns.
		{name: "prompt sent twice", prompts: []string{"P1", "P1"}, listed: []listedTurn{l1, l1Again}, wantIDs: []string{agentHostTurn1, agentHostQuitTurn}, wantWait: []bool{false, false}},
		// "continue", its /compact repeat, then "continue" sent again: each takes its own turn.
		{name: "/compact repeat, then the same prompt again", prompts: []string{"continue", "continue", "continue"}, listed: []listedTurn{cont(agentHostTurn1, agentHostCompactTurn), cont(agentHostTurn2, agentHostTurn2)}, wantIDs: []string{agentHostTurn1, agentHostCompactTurn, agentHostTurn2}, wantWait: []bool{false, false, false}},
		// Written one way to the transcript and another to the store.
		{name: "mismatched text, /compact repeat", prompts: []string{"P1'", "P1'"}, listed: []listedTurn{l1Compacted}, wantIDs: []string{agentHostTurn1, agentHostCompactTurn}, wantWait: []bool{false, false}},
		{name: "mismatched text, as many prompts as turns", prompts: []string{"P1'", "P2"}, listed: []listedTurn{l1, l2}, wantIDs: []string{agentHostTurn1, agentHostTurn2}, wantWait: []bool{false, false}},
		{name: "mismatched text, newest not listed yet", prompts: []string{"P1'", "P2", "P3"}, listed: []listedTurn{l1, l2}, wantIDs: []string{agentHostTurn1, agentHostTurn2, ""}, wantWait: []bool{false, false, true}},
		// The newer prompt is not listed yet: it waits, and the older keeps turn 1.
		{name: "mismatched text, next prompt not listed yet", prompts: []string{"P1'", "P2"}, listed: []listedTurn{l1}, wantIDs: []string{agentHostTurn1, ""}, wantWait: []bool{false, true}},
		{name: "mismatched text, then a prompt typed twice", prompts: []string{"X'", "continue", "continue"}, listed: []listedTurn{{id: agentHostTurn1, prompt: "X", ended: true, endedID: agentHostTurn1}, cont(agentHostTurn2, agentHostTurn2), cont(turn3, turn3)}, wantIDs: []string{agentHostTurn1, agentHostTurn2, turn3}, wantWait: []bool{false, false, false}},
		// A queued or typed follow-up: not listed yet, then listed and running.
		{name: "follow-up not listed yet", prompts: []string{"P1", "Q"}, listed: []listedTurn{l1}, wantIDs: []string{agentHostTurn1, ""}, wantWait: []bool{false, true}},
		{name: "follow-up running", prompts: []string{"P1", "Q"}, listed: []listedTurn{l1, queuedRunning}, wantIDs: []string{agentHostTurn1, agentHostTurn2}, wantWait: []bool{false, true}},
		// A prompt with no turn ahead of listed ones never had one, and holds nothing back.
		{name: "prompt without a turn between listed ones", prompts: []string{"P1", "X", "P2"}, listed: []listedTurn{l1, l2}, wantIDs: []string{agentHostTurn1, "", agentHostTurn2}, wantWait: []bool{false, false, false}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := pairWithStore(tc.prompts, tc.listed, nil)
			for i, p := range plan {
				if p.id != tc.wantIDs[i] || p.wait != tc.wantWait[i] {
					t.Fatalf("prompt %d = %+v, want id %q, wait %v", i, p, tc.wantIDs[i], tc.wantWait[i])
				}
			}
		})
	}
}

// A session too long to align is left to pairing by time rather than to an outsized table.
func TestPairWithStoreLeavesOversizedSessionsToTime(t *testing.T) {
	prompts := make([]string, 2001)
	listed := make([]listedTurn, 2000)
	for i := range prompts {
		prompts[i] = "prompt"
	}
	for i := range listed {
		listed[i] = listedTurn{id: "turn", prompt: "prompt", ended: true, endedID: "turn"}
	}
	if plan := pairWithStore(prompts, listed, nil); plan != nil {
		t.Fatalf("pairWithStore paired %d prompts by %d turns, want nil past alignCells", len(prompts), len(listed))
	}
	if plan := pairWithStore(prompts[:2000], listed, nil); len(plan) != 2000 || plan[1999].id != "turn" {
		t.Fatalf("pairWithStore at alignCells = %d prompts, want all aligned", len(plan))
	}
}
