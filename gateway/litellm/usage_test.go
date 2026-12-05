package litellm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/llm"
	"github.com/asymptote-labs/agent-beacon/gateway/store"
)

func TestUsageBatchMatchesTheObservedCall(t *testing.T) {
	st := store.NewMemory(10000)
	write, _ := NewWithStore(Config{UsageCallback: true}, nil, st)
	read, _ := NewWithStore(Config{UsageCallback: true}, nil, st)
	h := &fakeHandler{}
	for _, caller := range []struct{ id, user, session string }{
		{"first", "alice", "shared"}, {"second", "alice", "shared"}, {"first", "bob", "other"},
	} {
		c := &gateway.Call{ID: caller.id, Model: "requested", Client: gateway.Client{
			Identity: gateway.Identity{User: caller.user}, Headers: map[string]string{"session_id": caller.session},
		}}
		if err := write.(*adapter).rememberCall(context.Background(), c, caller.user); err != nil {
			t.Fatal(err)
		}
	}
	batch := `[
	  {"status":"success","litellm_call_id":"second","id":"provider-2","model":"actual","prompt_tokens":14,"completion_tokens":2,"metadata":{"user_api_key_hash":"alice","usage_object":{"prompt_tokens_details":{"cached_tokens":6}}}},
	  {"status":"success","litellm_call_id":"first","prompt_tokens":5,"completion_tokens":1,"metadata":{"user_api_key_hash":"bob"}},
	  {"status":"failure","litellm_call_id":"first","prompt_tokens":32,"metadata":{"user_api_key_hash":"alice"}},
	  {"status":"success","id":"first","prompt_tokens":10,"metadata":{"user_api_key_hash":"alice"}},
	  {"status":"success","litellm_call_id":"first","prompt_tokens":7,"metadata":{"user_api_key_hash":"stranger"}},
	  {"status":"success","litellm_call_id":"first","prompt_tokens":3,"completion_tokens":4,"metadata":{"user_api_key_hash":"alice"}}
	]`
	for range 2 {
		w := httptest.NewRecorder()
		read.(*adapter).usage(w, httptest.NewRequest(http.MethodPost, usagePath, strings.NewReader(batch)), h)
		if w.Code != http.StatusNoContent {
			t.Fatalf("status %d: %s", w.Code, w.Body)
		}
	}
	if len(h.calls) != 3 {
		t.Fatalf("got %d usage calls after replay, want 3", len(h.calls))
	}
	for i, want := range []struct {
		id, user, session string
		usage             llm.Usage
	}{
		{"second", "alice", "shared", llm.Usage{InputTokens: 14, OutputTokens: 2, CacheRead: 6}},
		{"first", "bob", "other", llm.Usage{InputTokens: 5, OutputTokens: 1}},
		{"first", "alice", "shared", llm.Usage{InputTokens: 3, OutputTokens: 4}},
	} {
		c := h.calls[i]
		if c.ID != want.id || c.Enforce || c.Client.Identity.User != want.user || c.Client.Headers["session_id"] != want.session || c.Response.Usage != want.usage {
			t.Errorf("call[%d] = %+v, response = %+v", i, c, c.Response)
		}
	}
}
