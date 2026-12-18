// Command browsersmoke serves only synthetic chat pages inside the disposable
// Linux package test. Its certificate is trusted only by the test daemon.
package main

import (
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/ca"
	"github.com/asymptote-labs/agent-beacon/netproxy/internal/chatgptfake"
)

func post(path, content string, body []byte) string {
	return fmt.Sprintf("post(%q,%q,%q);", path, content, base64.StdEncoding.EncodeToString(body))
}

func page(script string, upstream http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			upstream.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		// Run synchronously so --dump-dom sees completion without a sleep.
		fmt.Fprintf(w, `<!doctype html><body>waiting<script>
function post(path,type,body) {
  const x = new XMLHttpRequest();
  x.open("POST",path,false);
  x.setRequestHeader("Content-Type",type);
  x.send(Uint8Array.from(atob(body), c => c.charCodeAt(0)));
  if (x.status !== 200) throw new Error(x.status);
}
%s
document.body.textContent="chat-finished";
</script>`, script)
	})
}

func main() {
	a, err := ca.New("Smoke upstream", time.Hour, []string{"claude.ai", "chatgpt.com"})
	if err != nil {
		log.Fatal(err)
	}
	g := chatgptfake.Turn{Conversation: "linux-chatgpt", UserMessageID: "gp", AnswerID: "gr", Prompt: "synthetic question", Model: "test", Answer: "synthetic answer"}
	gs := &chatgptfake.Server{}
	gs.Add(g, 0)
	mux := http.NewServeMux()
	const completion = "/api/organizations/test/chat_conversations/linux-claude/completion"
	mux.Handle("claude.ai/", page(post(completion, "application/json", []byte(`{"prompt":"synthetic question"}`)), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != completion {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, `data: {"type":"message_start","message":{"uuid":"cr","parent_uuid":"cp","model":"test"}}

data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"synthetic answer"}}

data: {"type":"message_stop"}

`)
	})))
	mux.Handle("chatgpt.com/", page(post("/backend-api/f/conversation", "application/json", chatgptfake.SendRequest(g)), gs))
	s := http.Server{Addr: "192.0.2.123:443", Handler: mux, TLSConfig: &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) { return a.Leaf(h.ServerName) }}}
	if err := os.WriteFile("/run/smoke-upstream.pem", a.CertPEM(), 0644); err != nil {
		log.Fatal(err)
	}
	log.Fatal(s.ListenAndServeTLS("", ""))
}
