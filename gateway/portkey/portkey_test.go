package portkey

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/harness"
	"github.com/asymptote-labs/agent-beacon/gateway/internal/gatewaytest"
	"github.com/asymptote-labs/agent-beacon/gateway/llm"
	"github.com/asymptote-labs/agent-beacon/gateway/llm/codec"
)

type fakeHandler struct {
	verdict gateway.Verdict
	calls   []*gateway.Call
}

func (f *fakeHandler) Admit(context.Context, int64, int64) (func(), gateway.Verdict, bool) {
	return func() {}, gateway.Verdict{}, true
}

func (f *fakeHandler) Handle(_ context.Context, c *gateway.Call) gateway.Verdict {
	f.calls = append(f.calls, c)
	return f.verdict
}

func (f *fakeHandler) Unrecorded(*gateway.Call, gateway.Unrecorded, string) {}

const (
	chatRequest  = `{"model":"gpt-4o","messages":[{"role":"user","content":"list files"}],"stream":false}`
	chatResponse = `{"id":"chatcmpl-1","object":"chat.completion","model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"Bash","arguments":"{\"command\":\"ls\"}"}}]},"finish_reason":"tool_calls"}]}`
)

// payload builds a webhook body the way Portkey's webhook plugin does: the span context spread
// at top level, request headers removed, eventType added.
func payload(event, requestType, req, resp string, streaming bool) string {
	return `{"request":{"json":` + req + `,"text":"list files","isStreamingRequest":` + boolJSON(streaming) +
		`,"isTransformed":false},"response":{"json":` + resp + `,"text":"","statusCode":200,"isTransformed":false},` +
		`"provider":"openai","requestType":"` + requestType + `",` +
		`"metadata":{"_user":"alice","team":"red","session_id":"s-1","tier":3},"eventType":"` + event + `"}`
}

func boolJSON(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func post(t *testing.T, cfg Config, h gateway.Handler, auth, body string) (int, string) {
	t.Helper()
	a, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a.(*adapter).handler(h))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/portkey/webhook", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, strings.TrimSpace(string(b))
}

func TestWebhookCalls(t *testing.T) {
	identity := gateway.Identity{User: "alice", Team: "red", Key: "3"}
	cfg := Config{IdentityMetadata: IdentityMetadata{User: "_user", Team: "team", Key: "tier"}}
	tests := []struct {
		name     string
		body     string
		phase    gateway.Phase
		protocol llm.Protocol
		wantBody string
	}{
		{"chat request", payload("beforeRequestHook", "chatComplete", chatRequest, `{}`, false),
			gateway.PhaseRequest, llm.OpenAIChat, chatRequest},
		{"chat response", payload("afterRequestHook", "chatComplete", chatRequest, chatResponse, false),
			gateway.PhaseResponse, llm.OpenAIChat, chatResponse},
		{"anthropic messages request", payload("beforeRequestHook", "messages", chatRequest, `{}`, false),
			gateway.PhaseRequest, llm.AnthropicMessages, chatRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &fakeHandler{}
			status, body := post(t, cfg, h, "", tt.body)
			if status != http.StatusOK || body != `{"verdict":true}` {
				t.Fatalf("reply = %d %s, want 200 {\"verdict\":true}", status, body)
			}
			if len(h.calls) != 1 {
				t.Fatalf("Handle called %d times, want 1", len(h.calls))
			}
			c := h.calls[0]
			if c.Gateway != "portkey" || c.Phase != tt.phase || c.Protocol != tt.protocol ||
				!c.Enforce || !c.Normalized || c.Request != nil || c.Response != nil {
				t.Errorf("call = %+v", c)
			}
			if string(c.Body) != tt.wantBody {
				t.Errorf("Body = %s, want %s", c.Body, tt.wantBody)
			}
			if c.Client.Identity != identity || c.Client.Session != "s-1" || len(c.Client.Headers) != 0 {
				t.Errorf("client = %+v", c.Client)
			}
			// The reply's call names the model the request asked for, and carries the request;
			// the request's model is read from its body by the pipeline.
			if want := map[gateway.Phase]string{gateway.PhaseRequest: "", gateway.PhaseResponse: "gpt-4o"}[tt.phase]; c.Model != want {
				t.Errorf("Model = %q, want %q", c.Model, want)
			}
			if want := map[gateway.Phase]string{gateway.PhaseRequest: "", gateway.PhaseResponse: chatRequest}[tt.phase]; string(c.RequestBody) != want {
				t.Errorf("RequestBody = %s, want %s", c.RequestBody, want)
			}
			if c.ID != callID([]byte(chatRequest)) {
				t.Errorf("ID = %q, want hash of request.json", c.ID)
			}
		})
	}
}

// The call id covers the whole body: a change anywhere in a long request.json, before the stretch
// at its end the second CRC covers as well as in it, gives another id, and the same bytes the
// same one.
func TestCallIDCoversWholeBody(t *testing.T) {
	body := []byte(strings.Repeat("x", 3*callTail))
	id := callID(body)
	if callID(bytes.Clone(body)) != id {
		t.Fatal("equal bodies, different ids")
	}
	for _, at := range []int{0, callTail, len(body) - callTail, len(body) - 1} {
		changed := bytes.Clone(body)
		changed[at] = 'y'
		if callID(changed) == id {
			t.Errorf("a change at byte %d of %d kept the id", at, len(body))
		}
	}
}

// A request-phase call hands on the messages of request.json as the walk of the payload split
// them, for the codec to take rather than walk again: decoding with them is decoding without.
func TestRequestCarriesSplitMessages(t *testing.T) {
	req := `{"model":"gpt-4o","messages":[{"role":"system","content":"s"}, {"role":"user","content":"list files"} ],"stream":false}`
	h := &fakeHandler{}
	post(t, Config{}, h, "", payload("beforeRequestHook", "chatComplete", req, `null`, false))
	if len(h.calls) != 1 {
		t.Fatalf("%d calls", len(h.calls))
	}
	c := h.calls[0]
	if len(c.BodyMessages) != 2 || string(c.BodyMessages[1]) != `{"role":"user","content":"list files"}` {
		t.Fatalf("split %q", c.BodyMessages)
	}
	for i, e := range c.BodyMessages {
		if at := cap(c.Body) - cap(e); at < 0 || at+len(e) > len(c.Body) || &c.Body[at] != &e[0] {
			t.Fatalf("message %d is not a slice of the body", i)
		}
	}
	want, werr := codec.SkimRequest(c.Protocol, c.Body)
	got, gerr := codec.SkimSplitRequest(c.Protocol, c.Body, c.BodyMessages)
	if werr != nil || gerr != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("skimmed with the split %+v (%v), without %+v (%v)", got, gerr, want, werr)
	}
}

// Through a real pipeline, a decider that blocks a marker denies a request or reply that carries
// it, with its reason and rule in the data Portkey reports to the client.
func TestBlockRenderedThroughPipeline(t *testing.T) {
	p := gatewaytest.Pipeline(t, gatewaytest.Marker{Text: "MARKER-7f3"})
	marked := strings.Replace(chatRequest, "list files", "MARKER-7f3", 1)
	markedReply := strings.Replace(chatResponse, `\"ls\"`, `\"echo MARKER-7f3\"`, 1)
	for _, tc := range []struct{ name, body, want string }{
		{"clean request", payload("beforeRequestHook", "chatComplete", chatRequest, `{}`, false), `{"verdict":true}`},
		{"marked request", payload("beforeRequestHook", "chatComplete", marked, `{}`, false),
			`{"verdict":false,"data":{"reason":"` + gatewaytest.Reason + `","rules":["test-marker"]}}`},
		{"marked reply", payload("afterRequestHook", "chatComplete", chatRequest, markedReply, false),
			`{"verdict":false,"data":{"reason":"` + gatewaytest.Reason + `","rules":["test-marker"]}}`},
	} {
		if status, body := post(t, Config{}, p, "", tc.body); status != http.StatusOK || body != tc.want {
			t.Errorf("%s: %d %s, want %s", tc.name, status, body, tc.want)
		}
	}
}

func TestBothPhasesShareID(t *testing.T) {
	h := &fakeHandler{}
	post(t, Config{}, h, "", payload("beforeRequestHook", "chatComplete", chatRequest, `{}`, false))
	post(t, Config{}, h, "", payload("afterRequestHook", "chatComplete", chatRequest, chatResponse, false))
	other := strings.Replace(chatRequest, "list files", "rm files", 1)
	post(t, Config{}, h, "", payload("beforeRequestHook", "chatComplete", other, `{}`, false))
	if len(h.calls) != 3 {
		t.Fatalf("Handle called %d times, want 3", len(h.calls))
	}
	if h.calls[0].ID != h.calls[1].ID {
		t.Errorf("request ID %q != response ID %q", h.calls[0].ID, h.calls[1].ID)
	}
	if h.calls[0].ID == h.calls[2].ID {
		t.Errorf("different requests share ID %q", h.calls[0].ID)
	}
	if h.calls[0].Client.Identity.User != "alice" {
		t.Errorf("default identity user = %q, want alice from _user", h.calls[0].Client.Identity.User)
	}
}

func TestVerdictReply(t *testing.T) {
	tests := []struct {
		name    string
		verdict gateway.Verdict
		want    string
	}{
		{"allow", gateway.Verdict{Action: gateway.Allow}, `{"verdict":true}`},
		{"block", gateway.Verdict{Action: gateway.Block, Reason: "curl piped to shell", Rules: []string{"BCN-001"}},
			`{"verdict":false,"data":{"reason":"curl piped to shell","rules":["BCN-001"]}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &fakeHandler{verdict: tt.verdict}
			status, body := post(t, Config{}, h, "", payload("afterRequestHook", "chatComplete", chatRequest, chatResponse, false))
			if status != http.StatusOK || body != tt.want {
				t.Errorf("reply = %d %s, want 200 %s", status, body, tt.want)
			}
		})
	}
}

func TestSkippedWithoutHandle(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"completion", payload("beforeRequestHook", "complete", `{"model":"gpt-3.5-turbo-instruct","prompt":"hi"}`, `{}`, false)},
		{"embedding", payload("beforeRequestHook", "embed", `{"model":"text-embedding-3-small","input":"hi"}`, `{}`, false)},
		{"streamed response", payload("afterRequestHook", "chatComplete", chatRequest, `null`, true)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &fakeHandler{verdict: gateway.Verdict{Action: gateway.Block}}
			status, body := post(t, Config{}, h, "", tt.body)
			if status != http.StatusOK || body != `{"verdict":true}` {
				t.Errorf("reply = %d %s, want 200 {\"verdict\":true}", status, body)
			}
			if len(h.calls) != 0 {
				t.Errorf("Handle called %d times, want 0", len(h.calls))
			}
		})
	}
}

func TestToken(t *testing.T) {
	tests := []struct {
		name   string
		auth   string
		status int
		calls  int
	}{
		{"match", "Bearer s3cret", http.StatusOK, 1},
		{"mismatch", "Bearer wrong", http.StatusUnauthorized, 0},
		{"missing", "", http.StatusUnauthorized, 0},
		{"not bearer", "s3cret", http.StatusUnauthorized, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &fakeHandler{}
			status, _ := post(t, Config{Token: "s3cret"}, h, tt.auth, payload("beforeRequestHook", "chatComplete", chatRequest, `{}`, false))
			if status != tt.status || len(h.calls) != tt.calls {
				t.Errorf("status %d, %d calls; want %d, %d", status, len(h.calls), tt.status, tt.calls)
			}
		})
	}
}

func TestMalformedPayload(t *testing.T) {
	h := &fakeHandler{}
	status, _ := post(t, Config{}, h, "", `{"request":`)
	if status != http.StatusBadRequest || len(h.calls) != 0 {
		t.Errorf("status %d, %d calls; want 400, 0", status, len(h.calls))
	}
}

// The webhook cannot tell metadata a client set from metadata pinned on its Portkey API key or
// workspace, so an identity the operator has not declared pinned is warned about at startup, on
// loopback too: clients reach Portkey, not the webhook. Pinned or not, it is read the same way.
func TestIdentityPinnedWarning(t *testing.T) {
	tests := []struct {
		name string
		cfg  Config
		warn bool
	}{
		{"default on loopback", Config{}, true},
		{"mapped beyond loopback", Config{Addr: "0.0.0.0:4022", Token: "t", IdentityMetadata: IdentityMetadata{User: "_user", Team: "team"}}, true},
		{"pinned", Config{IdentityPinned: true}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			a, err := New(tt.cfg, slog.New(slog.NewTextHandler(&logs, nil)))
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(logs.String(), "identity_pinned"); got != tt.warn {
				t.Errorf("warned = %v, want %v; log:\n%s", got, tt.warn, logs.String())
			}
			if tt.warn && (!strings.Contains(logs.String(), "metadata_keys=") || !strings.Contains(logs.String(), "[_user")) {
				t.Errorf("warning does not name the keys; log:\n%s", logs.String())
			}
			h := &fakeHandler{}
			srv := httptest.NewServer(a.(*adapter).handler(h))
			defer srv.Close()
			req, _ := http.NewRequest(http.MethodPost, srv.URL+"/portkey/webhook", strings.NewReader(payload("beforeRequestHook", "chatComplete", chatRequest, `{}`, false)))
			req.Header.Set("Authorization", "Bearer "+tt.cfg.Token)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if len(h.calls) != 1 || h.calls[0].Client.Identity.User != "alice" {
				t.Fatalf("calls = %d, want one with user alice", len(h.calls))
			}
		})
	}
}

// Portkey removes the client's headers from the payload, so the agent is named by a metadata key,
// read as a User-Agent is: by default _agent, or the key agent_metadata names.
func TestAgentFromMetadata(t *testing.T) {
	withAgent := func(md string) string {
		return strings.Replace(payload("beforeRequestHook", "messages", chatRequest, `{}`, false),
			`"metadata":{`, `"metadata":{`+md, 1)
	}
	tests := []struct {
		name        string
		cfg         Config
		body        string
		wantName    string
		wantVersion string
	}{
		{"claude code user agent", Config{}, withAgent(`"_agent":"claude-cli/2.1.306 (external, cli)",`), "claude_code", "2.1.306"},
		{"canonical name", Config{}, withAgent(`"_agent":"codex_cli/0.50.0",`), "codex_cli", "0.50.0"},
		{"configured key", Config{AgentMetadata: "agent"}, withAgent(`"agent":"gemini-cli/0.9.0","_agent":"claude-cli/1",`), "gemini_cli", "0.9.0"},
		{"none", Config{}, payload("beforeRequestHook", "messages", chatRequest, `{}`, false), "unknown", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &fakeHandler{}
			post(t, tt.cfg, h, "", tt.body)
			if len(h.calls) != 1 {
				t.Fatalf("Handle called %d times, want 1", len(h.calls))
			}
			got := harness.Identify(h.calls[0].Client.UserAgent)
			if got.Name != tt.wantName || got.Version != tt.wantVersion {
				t.Errorf("harness = %+v from %q, want %s %s", got, h.calls[0].Client.UserAgent, tt.wantName, tt.wantVersion)
			}
		})
	}
}

// A streamed request's reply never reaches the gateway through Portkey's webhook, so the call
// says so: the pipeline then cannot take the client's copy of that reply as unrecorded.
func TestStreamedRequestReplyUnseen(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		h := &fakeHandler{}
		status, _ := post(t, Config{}, h, "", payload("beforeRequestHook", "chatComplete", chatRequest, `{}`, streaming))
		if status != http.StatusOK || len(h.calls) != 1 {
			t.Fatalf("streaming=%v: status %d, %d calls", streaming, status, len(h.calls))
		}
		if h.calls[0].ReplyUnseen != streaming {
			t.Errorf("streaming=%v: ReplyUnseen = %v", streaming, h.calls[0].ReplyUnseen)
		}
	}
}
