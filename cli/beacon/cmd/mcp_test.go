package cmd

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/mcpserver"
)

func TestMCPDoctorRejectsNonLoopbackHTTP(t *testing.T) {
	oldTransport := mcpOpts.transport
	oldAddr := mcpOpts.addr
	t.Cleanup(func() {
		mcpOpts.transport = oldTransport
		mcpOpts.addr = oldAddr
	})
	mcpOpts.transport = "http"
	mcpOpts.addr = "0.0.0.0:8766"
	if err := runMCPDoctor(mcpDoctorCmd, nil); err == nil {
		t.Fatal("runMCPDoctor accepted non-loopback HTTP address")
	}
}

func TestMCPHTTPHandlerRequiresBearerToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "runtime.jsonl")
	token, generated, err := mcpHTTPToken("", func(string) string { return "" })
	if err != nil || !generated || len(token) < mcpserver.MinHTTPTokenLength {
		t.Fatalf("mcpHTTPToken = %q, %v, %v", token, generated, err)
	}
	handler := mcpHTTPHandler(mcpserver.New(mcpserver.Options{LogPath: path}), token)
	call := func(auth string) int {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8766/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	if got := call(""); got != http.StatusUnauthorized {
		t.Fatalf("request without a token: status %d, want 401", got)
	}
	if got := call("Bearer " + token); got != http.StatusOK {
		t.Fatalf("request with the token: status %d, want 200", got)
	}
}

func TestMCPHTTPTokenFromEnv(t *testing.T) {
	env := map[string]string{"GOOD": strings.Repeat("a", 64), "SHORT": "abc"}
	getenv := func(k string) string { return env[k] }
	if token, generated, err := mcpHTTPToken("GOOD", getenv); err != nil || generated || token != env["GOOD"] {
		t.Fatalf("GOOD: %q, %v, %v", token, generated, err)
	}
	for _, name := range []string{"SHORT", "MISSING"} {
		if _, _, err := mcpHTTPToken(name, getenv); err == nil {
			t.Fatalf("%s: accepted", name)
		} else if strings.Contains(err.Error(), env[name]) && env[name] != "" {
			t.Fatalf("%s: error repeats the value: %v", name, err)
		}
	}
	first, _, _ := mcpHTTPToken("", getenv)
	second, _, _ := mcpHTTPToken("", getenv)
	if first == second {
		t.Fatal("generated tokens repeat across runs")
	}
}
