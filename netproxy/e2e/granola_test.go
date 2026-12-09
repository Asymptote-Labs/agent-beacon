package e2e

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter/granola"
	"github.com/asymptote-labs/agent-beacon/netproxy/emit"
	"github.com/asymptote-labs/agent-beacon/netproxy/internal/granolafake"
	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// A question asked in Granola about a meeting, through the real proxy against a fake
// stream.api.granola.ai, becomes events that name the meeting and carry the question and answer,
// and nothing of the transcript, summary, notes or profiles the request also holds. The app gets
// the answer stream unchanged, and the server the request unchanged.
func TestAGranolaQuestionBecomesBeaconEvents(t *testing.T) {
	const program = "/Applications/Granola.app/Contents/Frameworks/Granola Helper.app/Contents/MacOS/Granola Helper"
	turn := granolafake.Turn{
		Thread: "thread-e2e", AnswerID: "answer-e2e", Question: "What did we decide about the launch date?", Model: "fake-model",
		DocumentID: "283bd143-0000-4000-8000-0000000e2e02", Title: "Launch review",
		Date: "Wednesday, December 9, 2026", Time: "10:00 AM (America/New_York)",
		Participants: "Pat Lee <pat@example.com>, Sam Roe <sam@example.com>",
		Reasoning:    "Reading the decisions.", Answer: "The launch moves to the 15th.", AnswerModel: "fake-model",
	}
	srv := &granolafake.Server{}
	srv.Add(turn)
	var out lockedBuffer
	events := emit.New(emit.Config{Out: &out})
	adapter := granola.New(granola.Config{Sink: events})
	e := newEnvWithTap(t, openTap(adapter.Open), granola.Host)
	e.upstream(srv, granola.Host)
	e.setApp(program)
	app := e.client(false, e.proxyCA)

	req, _ := http.NewRequest(http.MethodPost, "https://"+granola.Host+granola.ChatPath, bytes.NewReader(granolafake.Request(turn)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer not-a-real-granola-token")
	resp, err := app.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(got) != granolafake.Stream(turn) {
		t.Fatalf("the app received a different answer stream: %d bytes", len(got))
	}
	if len(srv.Bodies) != 1 || !bytes.Equal(srv.Bodies[0], granolafake.Request(turn)) {
		t.Fatal("the server did not receive the request unchanged")
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		out.mu.Lock()
		done := strings.Contains(out.b.String(), "agent.response.completed")
		out.mu.Unlock()
		if done || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	events.Close()
	out.mu.Lock()
	log := out.b.String()
	out.mu.Unlock()
	if strings.Contains(log, granolafake.Never) || strings.Contains(log, "not-a-real-granola-token") {
		t.Fatal("something that must never be recorded reached the events")
	}
	var actions []string
	sc := bufio.NewScanner(strings.NewReader(log))
	for sc.Scan() {
		var ev obs.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		actions = append(actions, ev.Event.Action)
		if ev.Harness.Name != "granola" || ev.Harness.CollectionMethod != "proxy" || ev.Harness.ExecutablePath != program {
			t.Errorf("%s: harness %+v", ev.Event.Action, ev.Harness)
		}
		if ev.Session == nil || ev.Session.ID != "thread-e2e" || ev.Prompt == nil || ev.Prompt.ID != "answer-e2e" || ev.User.UID != "501" {
			t.Errorf("%s: session %+v prompt %+v user %+v", ev.Event.Action, ev.Session, ev.Prompt, ev.User)
		}
		m := ev.Meeting
		if m == nil || m.ID != turn.DocumentID || m.Title != "Launch review" || m.Start != "Wednesday, December 9, 2026 10:00 AM (America/New_York)" ||
			strings.Join(m.Participants, "|") != "Pat Lee <pat@example.com>|Sam Roe <sam@example.com>" {
			t.Errorf("%s: meeting %+v", ev.Event.Action, m)
		}
		switch ev.Event.Action {
		case "prompt.submitted":
			if ev.Prompt.Text != turn.Question {
				t.Errorf("prompt %q", ev.Prompt.Text)
			}
		case "agent.response.completed":
			b, _ := json.Marshal(ev.GenAI.Output)
			if !strings.Contains(string(b), turn.Answer) {
				t.Errorf("answer %s", b)
			}
		}
	}
	if strings.Join(actions, ",") != "prompt.submitted,agent.reasoning,agent.response.completed" {
		t.Fatalf("events %v", actions)
	}
}
