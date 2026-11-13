package litellm

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/asymptote-labs/agent-beacon/gateway"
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
