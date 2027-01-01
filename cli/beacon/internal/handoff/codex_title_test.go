package handoff

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Codex names a thread in session_index.jsonl only when it is renamed or titled. Its resume
// picker labels every other thread with a preview from the start of the rollout: the first user
// message (or goal objective). `codex exec` threads are never named, so without the preview they
// listed with no title at all, and -q could not find them by what was asked.
func TestCodexThreadWithoutANameIsTitledByItsPreview(t *testing.T) {
	f, sources := fixtureSources(t)
	meta := func(id string) map[string]interface{} {
		return map[string]interface{}{
			"timestamp": "2026-09-21T09:00:00.000Z", "type": "session_meta",
			"payload": map[string]interface{}{"id": id, "cwd": "/work/web", "originator": "codex_exec", "source": "exec", "thread_source": "user"},
		}
	}
	userItem := func(content ...interface{}) map[string]interface{} {
		return map[string]interface{}{"type": "event_msg", "payload": map[string]interface{}{
			"type": "item_completed", "thread_id": "t", "turn_id": "u",
			"item": map[string]interface{}{"type": "UserMessage", "id": "m", "content": content},
		}}
	}
	text := func(s string) map[string]interface{} {
		return map[string]interface{}{"type": "text", "text": s, "text_elements": []interface{}{}}
	}
	developer := map[string]interface{}{"type": "response_item", "payload": map[string]interface{}{
		"type": "message", "role": "developer", "content": []interface{}{map[string]interface{}{"type": "input_text", "text": "<permissions instructions>"}},
	}}
	write := func(id string, lines ...map[string]interface{}) {
		path := filepath.Join(f.dirs[HarnessCodex], "sessions", "2026", "09", "21", "rollout-2026-09-21T09-00-00-"+id+".jsonl")
		var b strings.Builder
		for _, line := range lines {
			b.WriteString(jsonLine(t, line))
		}
		writeFixture(t, path, b.String())
		setModTime(t, path, codexUpdated.Add(time.Minute))
	}

	write("codex-exec-1", meta("codex-exec-1"), developer, userItem(text("Review branch fix/login\nin the api repo")))
	write("codex-legacy-1", meta("codex-legacy-1"), map[string]interface{}{"type": "event_msg", "payload": map[string]interface{}{
		"type": "user_message", "message": "## My request for Codex:\nbump the go toolchain", "images": []interface{}{},
	}})
	write("codex-image-1", meta("codex-image-1"), userItem(map[string]interface{}{"type": "local_image", "path": "/tmp/shot.png"}))
	write("codex-goal-1", meta("codex-goal-1"), map[string]interface{}{"type": "event_msg", "payload": map[string]interface{}{
		"type": "thread_goal_updated", "thread_id": "t", "goal": map[string]interface{}{"threadId": "t", "objective": " ship the release ", "status": "active", "tokensUsed": 0, "timeUsedSeconds": 0},
	}}, userItem(text("start with the changelog")))
	write("01a2baa6-2a41-7e81-a8ca-98a50fc89b34", map[string]interface{}{"type": "session_meta", "payload": map[string]interface{}{
		"id": "01a2baa6-2a41-7e81-a8ca-98a50fc89b34", "cwd": "/work/web", "source": map[string]interface{}{"subagent": map[string]interface{}{"other": "guardian"}},
	}}, userItem(text("large synthetic approval prompt")))
	late := []map[string]interface{}{meta("codex-late-1")}
	for i := 0; i < 50; i++ {
		late = append(late, developer)
	}
	write("codex-late-1", append(late, userItem(text("asked after a long preamble")))...)

	sessions, err := ListWithLog(sources, "", Filter{Harness: HarnessCodex, IncludeSubagents: true})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"codex-thread-1":                       "Fix the login form",
		"codex-exec-1":                         "Review branch fix/login in the api repo",
		"codex-legacy-1":                       "bump the go toolchain",
		"codex-image-1":                        "[Image]",
		"codex-goal-1":                         "ship the release",
		"01a2baa6-2a41-7e81-a8ca-98a50fc89b34": "Approval review",
		"codex-late-1":                         "asked after a long preamble",
	}
	got := map[string]string{}
	for _, s := range sessions {
		got[s.ID] = s.Title
	}
	for id, title := range want {
		if got[id] != title {
			t.Errorf("%s title = %q, want %q", id, got[id], title)
		}
	}

	found, err := List(sources, Filter{Harness: HarnessCodex, Query: "toolchain"})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].ID != "codex-legacy-1" || found[0].Title != "bump the go toolchain" {
		t.Errorf("-q toolchain = %+v, want codex-legacy-1", found)
	}

	session, err := Find(sources, HarnessCodex, "codex-exec-1")
	if err != nil {
		t.Fatal(err)
	}
	if session.Title != "Review branch fix/login in the api repo" {
		t.Errorf("Find title = %q", session.Title)
	}
}

// The first prompt can sit behind megabytes of inline images, so a listing reads it only for the
// sessions it returns: with --limit, a thread past the limit is never opened.
func TestCodexPreviewIsReadOnlyForReturnedSessions(t *testing.T) {
	f, sources := fixtureSources(t)
	newer := filepath.Join(f.dirs[HarnessCodex], "sessions", "2026", "09", "22", "rollout-2026-09-22T09-00-00-codex-newer-1.jsonl")
	writeFixture(t, newer, jsonLine(t, map[string]interface{}{
		"type": "session_meta", "payload": map[string]interface{}{"id": "codex-newer-1", "cwd": "/work/web"},
	})+jsonLine(t, map[string]interface{}{"type": "event_msg", "payload": map[string]interface{}{"type": "user_message", "message": "newest prompt"}}))
	setModTime(t, newer, codexUpdated.Add(time.Hour))
	older := filepath.Join(f.dirs[HarnessCodex], "sessions", "2026", "09", "19", "rollout-2026-09-19T09-00-00-codex-older-1.jsonl")
	writeFixture(t, older, jsonLine(t, map[string]interface{}{
		"type": "session_meta", "payload": map[string]interface{}{"id": "codex-older-1", "cwd": "/work/web"},
	}))
	setModTime(t, older, codexUpdated.Add(-48*time.Hour))

	var read []string
	sources = append([]Source(nil), sources...)
	for i, source := range sources {
		if source.Harness() == HarnessCodex {
			sources[i] = countingSource{Source: source, read: &read}
		}
	}
	sessions, err := ListWithLog(sources, "", Filter{Harness: HarnessCodex, Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 || sessions[0].Title != "newest prompt" {
		t.Fatalf("sessions = %+v", sessions)
	}
	if len(read) != 1 || read[0] != "codex-newer-1" {
		t.Fatalf("previews read for %v, want only codex-newer-1", read)
	}
}

// countingSource records which sessions' deferred titles are read.
type countingSource struct {
	Source
	read *[]string
}

func (c countingSource) List() ([]Session, error) {
	sessions, err := c.Source.List()
	for i := range sessions {
		if next := sessions[i].readTitle; next != nil {
			id := sessions[i].ID
			sessions[i].readTitle = func() string { *c.read = append(*c.read, id); return next() }
		}
	}
	return sessions, err
}

// A preview is the thread's first prompt, which can hold a secret and run to any length; the title
// made from it is redacted and cut before a brief, a listing or a share title shows it.
func TestCodexPreviewTitleIsRedactedAndCut(t *testing.T) {
	f, sources := fixtureSources(t)
	write := func(id, prompt string) {
		path := filepath.Join(f.dirs[HarnessCodex], "sessions", "2026", "09", "21", "rollout-2026-09-21T09-00-00-"+id+".jsonl")
		writeFixture(t, path, jsonLine(t, map[string]interface{}{
			"type": "session_meta", "payload": map[string]interface{}{"id": id, "cwd": "/work/web"},
		})+jsonLine(t, map[string]interface{}{"type": "event_msg", "payload": map[string]interface{}{"type": "user_message", "message": prompt}}))
		setModTime(t, path, codexUpdated.Add(time.Minute))
	}
	write("codex-secret-1", "deploy with token=hunter2hunter2 tonight")
	write("codex-long-1", strings.Repeat("word ", 400))

	for id, check := range map[string]func(string) bool{
		"codex-secret-1": func(title string) bool {
			return !strings.Contains(title, "hunter2") && strings.Contains(title, "[REDACTED]") && strings.HasPrefix(title, "deploy with")
		},
		"codex-long-1": func(title string) bool {
			return strings.HasSuffix(title, " […]") && len([]rune(title)) <= briefTitleRunes+len([]rune(" […]"))
		},
	} {
		session, err := Find(sources, HarnessCodex, id)
		if err != nil {
			t.Fatal(err)
		}
		if !check(session.Title) {
			t.Errorf("%s title = %q", id, session.Title)
		}
		if out := BuildBrief(session, nil, FromSessionStore, codexUpdated).Render(); strings.Contains(out, "hunter2") {
			t.Errorf("%s brief shows the secret:\n%s", id, out)
		}
	}
}

// A caller that never shows the sessions it lists (share's check for a newer session in the
// directory) asks for no titles, so no rollout is opened for them.
func TestCodexPreviewIsNotReadWhenTitlesAreSkipped(t *testing.T) {
	_, sources := fixtureSources(t)
	var read []string
	sources = append([]Source(nil), sources...)
	for i, source := range sources {
		if source.Harness() == HarnessCodex {
			sources[i] = countingSource{Source: source, read: &read}
		}
	}
	if _, err := ListWithLog(sources, "", Filter{Harness: HarnessCodex, SkipTitles: true}); err != nil {
		t.Fatal(err)
	}
	if len(read) != 0 {
		t.Fatalf("previews read for %v with SkipTitles", read)
	}
}
