package litellm

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/internal/gatewaytest"
)

// A callout refused at admission, or whose payload does not decode, goes through unanalyzed and
// is reported as such. Before its payload is read it names only the gateway; once read, the call
// it describes.
func TestUnrecordedCallouts(t *testing.T) {
	refused := &fakeHandler{refuse: &gateway.Verdict{Action: gateway.Allow}}
	post(t, refused, requestPayload)
	if len(refused.unrecorded) != 1 || refused.unrecorded[0].why != gateway.Overloaded || refused.unrecorded[0].call.Gateway != "litellm" {
		t.Errorf("refused callout reported %+v, want one overloaded call of gateway litellm", refused.unrecorded)
	}

	bad := &fakeHandler{}
	a, _ := New(Config{}, nil)
	for _, payload := range []string{`{"input_type":`, `{"input_type":"sideways","litellm_call_id":"c9"}`} {
		rec := httptest.NewRecorder()
		a.(*adapter).guardrail(rec, httptest.NewRequest(http.MethodPost, Path, bytes.NewBufferString(payload)), bad)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("payload %q answered %d, want 400", payload, rec.Code)
		}
	}
	if len(bad.unrecorded) != 2 || len(bad.calls) != 0 {
		t.Fatalf("bad payloads: %d unrecorded, %d handled; want 2 and 0", len(bad.unrecorded), len(bad.calls))
	}
	for _, u := range bad.unrecorded {
		if u.why != gateway.Unreadable {
			t.Errorf("bad payload reported %s, want unreadable", u.why)
		}
	}
}

// The events of callouts that go unrecorded are written per caller, through the real pipeline.
// A callout refused before its payload is read names no caller, as LiteLLM, not the client, is
// the peer: one client's stream of them, past what one caller is allowed, does not silence
// another client's. A payload read but not decoded names its caller as far as it decoded, and
// that caller keeps its own allowance once the stream has taken all the unnamed calls may.
func TestUnrecordedCallersApart(t *testing.T) {
	p := gatewaytest.NewUnrecorded(t)
	a, _ := New(Config{}, nil)
	send := func(h gateway.Handler, payload string, declared int64) {
		r := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(payload))
		if declared > 0 {
			r.ContentLength = declared
		}
		a.(*adapter).guardrail(httptest.NewRecorder(), r, h)
	}
	// One client's callouts refused for want of body budget, twice one caller's burst of 1,000,
	// then another client's callout over the size limit.
	const flood = 2000
	for range flood {
		send(p.Refusing(), requestPayload, 0)
	}
	send(p, "{}", maxBody+1)
	if st := p.Stats(); st.UnrecordedUnwritten != 0 {
		t.Fatalf("%d of %d unnamed callouts not written, want all: they are not one caller", st.UnrecordedUnwritten, flood+1)
	}
	// The stream goes on until the unnamed calls have taken all they may.
	for p.Stats().UnrecordedUnwritten < 100 {
		send(p.Refusing(), requestPayload, 0)
	}
	const carol = `{"request_data":{"user_api_key_user_id":"carol"},"litellm_call_id":"c1","input_type":`
	for range 3 {
		send(p, carol, 0)
	}
	if users := p.Users(); users["carol"] != 3 || users[""] < flood+1 {
		t.Errorf("unrecorded-call events by user %v, want carol's 3 and at least %d naming none", users, flood+1)
	}
}
