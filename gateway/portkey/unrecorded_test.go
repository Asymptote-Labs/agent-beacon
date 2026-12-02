package portkey

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/internal/gatewaytest"
)

// The events of webhooks that go unrecorded are written per caller, through the real pipeline. A
// webhook refused before its payload is read names no caller, as Portkey, not the client, is the
// peer: one client's stream of them, past what one caller is allowed, does not silence another
// client's. A payload read but not decoded names its caller as far as it decoded, and that caller
// keeps its own allowance once the stream has taken all the unnamed calls may.
func TestUnrecordedCallersApart(t *testing.T) {
	p := gatewaytest.NewUnrecorded(t)
	a, err := New(Config{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	send := func(h gateway.Handler, body string, declared int64) {
		r := httptest.NewRequest(http.MethodPost, "/portkey/webhook", strings.NewReader(body))
		if declared > 0 {
			r.ContentLength = declared
		}
		a.(*adapter).handler(h).ServeHTTP(httptest.NewRecorder(), r)
	}
	refused := payload("beforeRequestHook", "chatComplete", chatRequest, "null", false)
	unnamed, caller := p.UnnamedAllowance(), p.CallerAllowance()
	if unnamed <= caller {
		t.Fatalf("calls naming no caller are written %d records, one caller %d: they are one caller", unnamed, caller)
	}
	// One client's webhooks refused for want of body budget, past one caller's allowance, then
	// another client's webhook over the size limit: all that the unnamed calls may write.
	for range unnamed - 1 {
		send(p.Refusing(), refused, 0)
	}
	send(p, "{}", maxBody+1)
	if st := p.Stats(); st.UnrecordedUnwritten != 0 {
		t.Fatalf("%d of %d unnamed webhooks not written, want all: they are not one caller", st.UnrecordedUnwritten, unnamed)
	}
	// The stream goes on past what the unnamed calls may write.
	send(p.Refusing(), refused, 0)
	if st := p.Stats(); st.UnrecordedUnwritten != 1 {
		t.Fatalf("%d unnamed webhooks past their allowance not written, want 1", st.UnrecordedUnwritten)
	}
	const carol = `{"metadata":{"_user":"carol","session_id":"s-9"},"eventType":"beforeRequestHook","request":`
	for range 3 {
		send(p, carol, 0)
	}
	if users := p.Users(); users["carol"] != 3 || users[""] != unnamed {
		t.Errorf("unrecorded-call events by user %v, want carol's 3 and %d naming none", users, unnamed)
	}
}
