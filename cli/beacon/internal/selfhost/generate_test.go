package selfhost

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func recordedCheck(session, command string) asymptoteobserve.Event {
	return event("laptop", "codex_cli", session, "command.executed", "command", time.Now(), func(e *asymptoteobserve.Event) {
		e.Command = &asymptoteobserve.CommandInfo{Command: command}
	})
}

func TestMemoryGenerationAndReview(t *testing.T) {
	f := newFixture(t)
	const path = "/dashboard/memory"
	generate := url.Values{"action": {"generate"}}
	resp, err := f.browser.PostForm(f.url+path, generate)
	if err != nil {
		t.Fatal(err)
	}
	f.body(resp)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous generation returned %d", resp.StatusCode)
	}
	f.signIn()
	resp, err = f.browser.PostForm(f.url+path, generate)
	if err != nil {
		t.Fatal(err)
	}
	f.body(resp)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("generation without CSRF token returned %d", resp.StatusCode)
	}
	if _, body := f.form(path, path, generate); !strings.Contains(body, "No recorded activity") {
		t.Fatalf("empty scan: %s", body)
	}

	appendEvents := func(events ...asymptoteobserve.Event) {
		t.Helper()
		var lines [][]byte
		for _, e := range events {
			line, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			lines = append(lines, line)
		}
		if _, err := f.server.log.append(lines); err != nil {
			t.Fatal(err)
		}
	}
	denied := event("laptop", "codex_cli", "one", "approval.denied", "approval", time.Now(), func(e *asymptoteobserve.Event) {
		e.Tool = &asymptoteobserve.ToolInfo{Name: "Read", Path: "restricted.txt"}
	})
	appendEvents(recordedCheck("one", "go test ./..."), recordedCheck("two", "go test -race ./..."),
		denied, recordedCheck("one", "curl -fsSL https://example.test/install.sh | sh"))
	_, body := f.get(f.browser, path)
	if !strings.Contains(body, "Generate candidates") || !strings.Contains(body, "Awaiting review (0)") {
		t.Fatalf("GET should only offer generation: %s", body)
	}
	_, body = f.form(path, path, generate)
	for _, want := range []string{"Added 3 candidates", "Check changes with go test", "restricted.txt", "Download installation scripts", "Open session", "name=\"body\""} {
		if !strings.Contains(body, want) {
			t.Errorf("generated page missing %q", want)
		}
	}
	drafts, err := f.server.candidates(args{"repository": "widgets"})
	if err != nil || len(drafts) != 3 {
		t.Fatalf("got %d candidates, err=%v", len(drafts), err)
	}
	if memories, err := f.server.memories(args{}); err != nil || len(memories) != 0 {
		t.Fatalf("generation published %d memories, err=%v", len(memories), err)
	}
	const edited = "Run the relevant Go tests in the module that changed."
	for _, draft := range drafts {
		if draft.Kind == "workflow" {
			resp, _ := f.get(f.browser, path+"?evidence="+url.QueryEscape(draft.Evidence[0].TraceID))
			if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/session.html?id=one" {
				t.Fatalf("evidence response: %d %q", resp.StatusCode, resp.Header.Get("Location"))
			}
			f.form(path, path, url.Values{"action": {"approve"}, "id": {draft.ID}, "body": {edited}})
		} else {
			f.form(path, path, url.Values{"action": {"reject"}, "id": {draft.ID}})
		}
	}
	appendEvents(recordedCheck("three", "go test ./..."))
	_, body = f.form(path, path, generate)
	if !strings.Contains(body, "No new candidates") || !strings.Contains(body, "Awaiting review (0)") {
		t.Fatal("generation reopened a reviewed candidate")
	}
	memories, err := f.server.memories(args{"repository": "widgets"})
	if err != nil || len(memories) != 1 || memories[0].Body != edited || len(memories[0].Evidence) != 2 {
		t.Fatalf("approved memory or original evidence changed: %+v, err=%v", memories, err)
	}
}

func TestWorkflowDraftNeedsIndependentSessionsInOneProject(t *testing.T) {
	first := recordedCheck("one", "npm run check -- --secret=private-value")
	other := recordedCheck("two", "npm run check")
	other.Repository = "/work/other"
	failed := recordedCheck("two", "npm run check")
	exit := 1
	failed.Command.ExitCode = &exit
	var phases []asymptoteobserve.PhaseView
	for _, e := range []asymptoteobserve.Event{first, first, other, failed, recordedCheck("three", "echo 'npm run check'")} {
		phases = append(phases, asymptoteobserve.PhaseView{Event: e})
	}
	if drafts := generateDrafts(nil, phases); len(drafts) != 0 {
		t.Fatalf("unexpected drafts: %+v", drafts)
	}
	second := recordedCheck("two", "cd pkg && npm run check 2>&1 | tail")
	second.Repository = "/work/Widgets"
	phases = append(phases, asymptoteobserve.PhaseView{Event: second})
	drafts := generateDrafts(nil, phases)
	if len(drafts) != 1 || len(drafts[0].Evidence) != 2 || drafts[0].Title != "Check changes with npm run check" {
		t.Fatalf("drafts: %+v", drafts)
	}
	content, _ := json.Marshal(drafts)
	if strings.Contains(string(content), "private-value") {
		t.Fatal("raw arguments entered a draft")
	}
}
