package envoy

import (
	"strings"
	"testing"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"

	"github.com/asymptote-labs/agent-beacon/gateway"
)

// A body refused at admission, or over max_body, goes through unanalyzed and is reported as such,
// with what the headers said about its call: who made it and its request id.
func TestUnrecordedCalls(t *testing.T) {
	headers := reqHeaders(":method", "POST", ":path", "/v1/messages", "content-length", "27", "x-request-id", "r1", "x-user-id", "mallory")
	cfg := Config{IdentityHeaders: IdentityHeaders{User: "x-user-id"}, MaxBody: 64}

	refused := &budget{refuse: &gateway.Verdict{Action: gateway.Allow}}
	exchangeWith(t, cfg, refused, []*extprocv3.ProcessingRequest{headers, reqBody(`{"model":"m","messages":[]}`)})

	large := &budget{}
	exchangeWith(t, cfg, large, []*extprocv3.ProcessingRequest{
		reqHeaders(":method", "POST", ":path", "/v1/messages", "x-request-id", "r2", "x-user-id", "mallory"),
		reqBody(`{"model":"m","messages":[{"role":"user","content":"` + strings.Repeat("a", 100) + `"}]}`),
	})

	for _, tc := range []struct {
		name string
		h    *budget
		id   string
		why  gateway.Unrecorded
	}{
		{"refused", refused, "r1", gateway.Overloaded},
		{"over max_body", large, "r2", gateway.TooLarge},
	} {
		if len(tc.h.unrecorded) != 1 || len(tc.h.calls) != 0 {
			t.Errorf("%s: %d unrecorded, %d analyzed; want 1 and 0", tc.name, len(tc.h.unrecorded), len(tc.h.calls))
			continue
		}
		u := tc.h.unrecorded[0]
		if u.why != tc.why || u.call.ID != tc.id || u.call.Phase != gateway.PhaseRequest || u.call.Client.Identity.User != "mallory" || u.call.Body != nil {
			t.Errorf("%s: reported %v %+v, want %s for %s by mallory, without its body", tc.name, u.why, u.call, tc.why, tc.id)
		}
	}

	// Calls that are not model calls are not analyzed by design, and are not reported.
	other := &budget{}
	exchangeWith(t, cfg, other, []*extprocv3.ProcessingRequest{reqHeaders(":method", "GET", ":path", "/v1/models")})
	if len(other.unrecorded) != 0 {
		t.Errorf("a GET /v1/models was reported unrecorded: %+v", other.unrecorded)
	}
}
