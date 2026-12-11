package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter/grok"
	"github.com/asymptote-labs/agent-beacon/netproxy/emit"
	"github.com/asymptote-labs/agent-beacon/netproxy/internal/grokfake"
)

// A question asked on grok.com in a browser, through the real proxy against a fake site, becomes
// the events of its turn. Cookies and Never-marked fields never appear in the log.
func TestAGrokQuestionBecomesBeaconEvents(t *testing.T) {
	const browser = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
	turn := grokfake.Turn{
		Conversation: "thread-e2e", AnswerID: "answer-e2e", PromptID: "prompt-e2e",
		Question: "Which planet has the most moons?", Mode: "fast", Model: "grok-4",
		Answer: "Saturn, with well over a hundred known moons.", Thinking: "counting moons",
	}
	srv := &grokfake.Server{}
	srv.Add(turn)
	var out lockedBuffer
	events := emit.New(emit.Config{Out: &out})
	adapter := grok.New(grok.Config{Sink: events})
	e := newEnvWithTap(t, openTap(adapter.Open), grok.Host)
	e.upstream(srv, grok.Host)
	e.setApp(browser)
	app := e.client(true, e.proxyCA)

	req, _ := http.NewRequest(http.MethodPost, "https://"+grok.Host+grokfake.NewPath, bytes.NewReader(grokfake.Request(turn)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "sso="+grokfake.Never)
	resp, err := app.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(got) != grokfake.Stream(turn) {
		t.Fatalf("the browser received a different stream: %d bytes", len(got))
	}
	if len(srv.Bodies) != 1 || !bytes.Equal(srv.Bodies[0], grokfake.Request(turn)) {
		t.Fatal("the site did not receive the request unchanged")
	}

	evs := eventsOnce(t, &out, events, "agent.message")
	var actions []string
	for _, ev := range evs {
		b, _ := json.Marshal(ev)
		if bytes.Contains(b, []byte(grokfake.Never)) || bytes.Contains(b, []byte("sso="+grokfake.Never)) {
			t.Fatalf("%s carries something that must never be recorded: %s", ev.Event.Action, b)
		}
		actions = append(actions, ev.Event.Action)
		if ev.Harness.Name != "grok_web" || ev.Harness.CollectionMethod != "proxy" || ev.Harness.ExecutablePath != browser {
			t.Errorf("%s: harness %+v", ev.Event.Action, ev.Harness)
		}
		if ev.GenAI == nil || ev.GenAI.Provider == nil || ev.GenAI.Provider.Name != "xai" {
			t.Errorf("%s: gen_ai %+v", ev.Event.Action, ev.GenAI)
		}
		switch ev.Event.Action {
		case "prompt.submitted":
			if ev.Prompt.Text != turn.Question || ev.Session == nil || ev.Session.ID != turn.Conversation {
				t.Errorf("prompt %+v session %+v", ev.Prompt, ev.Session)
			}
		case "agent.message":
			if b, _ := json.Marshal(ev.GenAI.Output); !strings.Contains(string(b), turn.Answer) || ev.GenAI.Response.Model != turn.Model {
				t.Errorf("answer %s model %+v", b, ev.GenAI.Response)
			}
		}
	}
	if strings.Join(actions, ",") != "prompt.submitted,agent.reasoning,agent.message" {
		t.Fatalf("events %v", actions)
	}
}

func TestGrokBotDesktopHarness(t *testing.T) {
	const desk = "/Applications/Grok Bot.app/Contents/MacOS/Grok Bot"
	turn := grokfake.Turn{
		Conversation: "desk-thread", AnswerID: "desk-ans", PromptID: "desk-p",
		Question: "hi", Mode: "auto", Model: "grok-4", Answer: "hello",
	}
	srv := &grokfake.Server{}
	srv.Add(turn)
	var out lockedBuffer
	events := emit.New(emit.Config{Out: &out})
	adapter := grok.New(grok.Config{Sink: events})
	e := newEnvWithTap(t, openTap(adapter.Open), grok.Host)
	e.upstream(srv, grok.Host)
	e.setApp(desk)
	app := e.client(true, e.proxyCA)

	req, _ := http.NewRequest(http.MethodPost, "https://"+grok.Host+grokfake.NewPath, bytes.NewReader(grokfake.Request(turn)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	evs := eventsOnce(t, &out, events, "agent.message")
	for _, ev := range evs {
		if ev.Harness.Name != "grok_desktop" {
			t.Fatalf("harness %q", ev.Harness.Name)
		}
	}
}
