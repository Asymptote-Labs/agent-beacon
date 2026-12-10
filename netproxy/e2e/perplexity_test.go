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

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter/perplexity"
	"github.com/asymptote-labs/agent-beacon/netproxy/emit"
	"github.com/asymptote-labs/agent-beacon/netproxy/internal/perplexityfake"
	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// eventsOnce waits until the log holds want, closes the writer and returns the events it wrote.
func eventsOnce(t *testing.T, out *lockedBuffer, events *emit.Writer, want string) []obs.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		out.mu.Lock()
		done := strings.Count(out.b.String(), want) > 0
		out.mu.Unlock()
		if done || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	events.Close()
	out.mu.Lock()
	defer out.mu.Unlock()
	var evs []obs.Event
	sc := bufio.NewScanner(strings.NewReader(out.b.String()))
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		var ev obs.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		evs = append(evs, ev)
	}
	return evs
}

// A question asked on www.perplexity.ai in a browser, through the real proxy against a fake site,
// becomes the events of its turn, the search included, and nothing of the thread's token, ids,
// location, history or attachments. The browser gets the stream unchanged, the site the request.
func TestAPerplexityQuestionBecomesBeaconEvents(t *testing.T) {
	const browser = "/Applications/Comet.app/Contents/Frameworks/Comet Framework.framework/Helpers/Comet Helper.app/Contents/MacOS/Comet Helper"
	turn := perplexityfake.Turn{
		Thread: "thread-e2e", AnswerID: "answer-e2e", FrontendID: "front-e2e",
		Question: "Which planet has the most moons?", Model: "turbo", Answered: "fake-model",
		Queries: []string{"planet most moons 2026"}, Answer: "Saturn, with well over a hundred known moons.",
	}
	srv := &perplexityfake.Server{}
	srv.Add(turn)
	var out lockedBuffer
	events := emit.New(emit.Config{Out: &out})
	adapter := perplexity.New(perplexity.Config{Sink: events})
	e := newEnvWithTap(t, openTap(adapter.Open), perplexity.Host)
	e.upstream(srv, perplexity.Host)
	e.setApp(browser)
	app := e.client(true, e.proxyCA)

	req, _ := http.NewRequest(http.MethodPost, "https://"+perplexity.Host+perplexity.AskPath, bytes.NewReader(perplexityfake.Request(turn)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cookie", "__Secure-next-auth.session-token=not-a-real-perplexity-session")
	resp, err := app.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(got) != perplexityfake.Stream(turn) {
		t.Fatalf("the browser received a different stream: %d bytes", len(got))
	}
	if len(srv.Bodies) != 1 || !bytes.Equal(srv.Bodies[0], perplexityfake.Request(turn)) {
		t.Fatal("the site did not receive the request unchanged")
	}

	evs := eventsOnce(t, &out, events, "agent.response.completed")
	var actions []string
	for _, ev := range evs {
		b, _ := json.Marshal(ev)
		if bytes.Contains(b, []byte(perplexityfake.Never)) || bytes.Contains(b, []byte("not-a-real-perplexity-session")) {
			t.Fatalf("%s carries something that must never be recorded: %s", ev.Event.Action, b)
		}
		actions = append(actions, ev.Event.Action)
		if ev.Harness.Name != "perplexity_web" || ev.Harness.CollectionMethod != "proxy" || ev.Harness.ExecutablePath != browser {
			t.Errorf("%s: harness %+v", ev.Event.Action, ev.Harness)
		}
		if ev.Session == nil || ev.Session.ID != "thread-e2e" || ev.Prompt == nil || ev.Prompt.ID != "answer-e2e" || ev.User.UID != "501" {
			t.Errorf("%s: session %+v prompt %+v user %+v", ev.Event.Action, ev.Session, ev.Prompt, ev.User)
		}
		if ev.GenAI == nil || ev.GenAI.Provider == nil || ev.GenAI.Provider.Name != "perplexity" {
			t.Errorf("%s: gen_ai %+v", ev.Event.Action, ev.GenAI)
		}
		switch ev.Event.Action {
		case "prompt.submitted":
			if ev.Prompt.Text != turn.Question {
				t.Errorf("prompt %q", ev.Prompt.Text)
			}
		case "tool.invoked":
			if ev.Tool == nil || ev.Tool.Name != "web_search" || ev.GenAI.Tool.Call.Arguments != `{"queries":["planet most moons 2026"]}` {
				t.Errorf("tool %+v %+v", ev.Tool, ev.GenAI.Tool)
			}
		case "agent.response.completed":
			if b, _ := json.Marshal(ev.GenAI.Output); !strings.Contains(string(b), turn.Answer) || ev.GenAI.Response.Model != "fake-model" {
				t.Errorf("answer %s model %+v", b, ev.GenAI.Response)
			}
		}
	}
	if strings.Join(actions, ",") != "prompt.submitted,tool.invoked,agent.response.completed" {
		t.Fatalf("events %v", actions)
	}
}
