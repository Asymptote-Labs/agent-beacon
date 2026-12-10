package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter/gemini"
	"github.com/asymptote-labs/agent-beacon/netproxy/emit"
	"github.com/asymptote-labs/agent-beacon/netproxy/internal/geminifake"
)

// A Gemini turn in a browser, through the real proxy against a fake gemini.google.com and its
// WebChannel host, becomes the events of its turn: the prompt from one uplink request, paired by
// the channel with the answer a separate downlink streamed. The second turn takes the StreamGenerate
// path. Nothing of the anti-abuse token, model header or location reaches an event.
func TestAGeminiTurnBecomesBeaconEvents(t *testing.T) {
	const browser = "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
	first := geminifake.Turn{
		Conversation: "c_e2e0001", Response: "r_e2e0001", Candidate: "rc_e2e0001",
		Prompt: "Suggest a name for a grey cat.", Answer: "How about Pewter? It suits a grey coat. 🐈", Model: "fake model",
	}
	second := geminifake.Turn{
		Conversation: "c_e2e0001", Continues: true, Response: "r_e2e0002", Candidate: "rc_e2e0002",
		Prompt: "Another one?", Answer: "Smoky.", Model: "fake model",
	}
	srv := &geminifake.Server{}
	srv.Add(first)
	srv.Add(second)
	var out lockedBuffer
	events := emit.New(emit.Config{Out: &out})
	adapter := gemini.New(gemini.Config{Sink: events})
	e := newEnvWithTap(t, openTap(adapter.Open), gemini.Host, gemini.ChannelHost)
	e.upstream(srv, gemini.Host, gemini.ChannelHost)
	e.setApp(browser)
	app := e.client(true, e.proxyCA)

	channel := "https://" + gemini.ChannelHost + gemini.ChannelPath + "?VER=8&gsessionid=gs-e2e&SID=sid-e2e"
	post := func(url, body string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded;charset=utf-8")
		resp, err := app.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	// The downlink opens first and waits; the uplinks configure the turn and send the prompt.
	down := make(chan []byte, 1)
	go func() {
		resp, err := app.Get(channel + "&RID=rpc&CI=0&TYPE=xmlhttp")
		if err != nil {
			down <- nil
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		down <- b
	}()
	post(channel+"&RID=2&AID=0", geminifake.ConfigBody(first))
	post(channel+"&RID=3&AID=0", geminifake.PromptBody(first))
	if got := <-down; string(got) != geminifake.Downlink(first) {
		t.Fatalf("the browser received a different downlink: %d bytes", len(got))
	}
	post(channel+"&RID=4&AID=9", geminifake.AckBody())

	req, _ := http.NewRequest(http.MethodPost, "https://"+gemini.Host+gemini.GeneratePath+"?bl=x&rt=c", strings.NewReader(geminifake.GenerateBody(second)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded;charset=utf-8")
	resp, err := app.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(got) != geminifake.Generate(second) {
		t.Fatalf("the browser received a different StreamGenerate answer: %d bytes", len(got))
	}

	evs := eventsOnce(t, &out, events, `"r_e2e0002"`)
	var actions, turns []string
	for _, ev := range evs {
		b, _ := json.Marshal(ev)
		if bytes.Contains(b, []byte(geminifake.Never)) || bytes.Contains(b, []byte(geminifake.ModelHeader)) {
			t.Fatalf("%s carries something that must never be recorded: %s", ev.Event.Action, b)
		}
		actions = append(actions, ev.Event.Action)
		turns = append(turns, ev.Prompt.ID)
		if ev.Harness.Name != "gemini_web" || ev.Harness.CollectionMethod != "proxy" || ev.Harness.ExecutablePath != browser || ev.User.UID != "501" {
			t.Errorf("%s: harness %+v user %+v", ev.Event.Action, ev.Harness, ev.User)
		}
		if ev.Session == nil || ev.Session.ID != "c_e2e0001" || ev.GenAI.Provider.Name != "gcp.gemini" {
			t.Errorf("%s: session %+v provider %+v", ev.Event.Action, ev.Session, ev.GenAI.Provider)
		}
		switch ev.Event.Action {
		case "prompt.submitted":
			if ev.Prompt.Text != first.Prompt && ev.Prompt.Text != second.Prompt {
				t.Errorf("prompt %q", ev.Prompt.Text)
			}
		case "agent.response.completed":
			b, _ := json.Marshal(ev.GenAI.Output)
			if !strings.Contains(string(b), "Pewter") && !strings.Contains(string(b), "Smoky") || ev.GenAI.Response.Model != "fake model" {
				t.Errorf("answer %s model %+v", b, ev.GenAI.Response)
			}
		}
	}
	if strings.Join(actions, ",") != "prompt.submitted,agent.response.completed,prompt.submitted,agent.response.completed" ||
		strings.Join(turns, ",") != "r_e2e0001,r_e2e0001,r_e2e0002,r_e2e0002" {
		t.Fatalf("events %v turns %v", actions, turns)
	}
}
