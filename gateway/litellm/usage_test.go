package litellm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/llm"
	"github.com/asymptote-labs/agent-beacon/gateway/llm/codec"
	"github.com/asymptote-labs/agent-beacon/gateway/store"
)

func rememberForTest(t *testing.T, a gateway.Adapter, c *gateway.Call, keyHash string, named bool) {
	t.Helper()
	entry, err := a.(*adapter).callEntry(c, keyHash, named)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.(*adapter).usageStore.Set(context.Background(), entry); err != nil {
		t.Fatal(err)
	}
}

func postUsage(t *testing.T, a gateway.Adapter, h gateway.Handler, batch string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	a.(*adapter).usage(w, httptest.NewRequest(http.MethodPost, usagePath, strings.NewReader(batch)), h)
	return w
}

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
		rememberForTest(t, write, c, caller.user, true)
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
		if w := postUsage(t, read, h, batch); w.Code != http.StatusNoContent {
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
		{"second", "alice", "shared", llm.Usage{InputTokens: 14, OutputTokens: 2, CacheRead: 6, CacheReported: true}},
		{"first", "bob", "other", llm.Usage{InputTokens: 5, OutputTokens: 1}},
		{"first", "alice", "shared", llm.Usage{InputTokens: 3, OutputTokens: 4}},
	} {
		c := h.calls[i]
		if c.ID != want.id || c.Enforce || c.Client.Identity.User != want.user || c.Client.Headers["session_id"] != want.session || c.Response.Usage != want.usage {
			t.Errorf("call[%d] = %+v, response = %+v", i, c, c.Response)
		}
	}
}

// LiteLLM counts Anthropic's cache writes inside prompt_tokens, under either of its names for
// them; the recorded input leaves them out.
func TestUsageCacheWritesAreNotInput(t *testing.T) {
	a, _ := NewWithStore(Config{UsageCallback: true}, nil, store.NewMemory(10000))
	h := &fakeHandler{}
	for _, id := range []string{"write", "creation", "top-level"} {
		rememberForTest(t, a, &gateway.Call{ID: id, Client: gateway.Client{Identity: gateway.Identity{User: "u"}}}, "k", true)
	}
	batch := `[
	  {"status":"success","litellm_call_id":"write","prompt_tokens":100,"completion_tokens":5,"metadata":{"user_api_key_hash":"k","usage_object":{"prompt_tokens_details":{"cached_tokens":30,"cache_write_tokens":50,"cache_creation_tokens":50}}}},
	  {"status":"success","litellm_call_id":"creation","prompt_tokens":100,"completion_tokens":5,"metadata":{"user_api_key_hash":"k","usage_object":{"prompt_tokens_details":{"cached_tokens":30,"cache_creation_tokens":50}}}},
	  {"status":"success","litellm_call_id":"top-level","prompt_tokens":100,"completion_tokens":5,"metadata":{"user_api_key_hash":"k","usage_object":{"cache_creation_input_tokens":50,"prompt_tokens_details":{"cached_tokens":30}}}}
	]`
	if w := postUsage(t, a, h, batch); w.Code != http.StatusNoContent {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	want := llm.Usage{InputTokens: 50, OutputTokens: 5, CacheRead: 30, CacheWrite: 50, CacheReported: true}
	if len(h.calls) != 3 {
		t.Fatalf("got %d calls, want 3", len(h.calls))
	}
	for _, c := range h.calls {
		if c.Response.Usage != want {
			t.Errorf("%s: usage = %+v, want %+v", c.ID, c.Response.Usage, want)
		}
	}
}

// A record whose upstream reported no cached_tokens states no cache accounting, so the call is not
// read as one that reused nothing; a stated zero is kept.
func TestUsageWithoutCacheAccounting(t *testing.T) {
	a, _ := NewWithStore(Config{UsageCallback: true}, nil, store.NewMemory(10000))
	h := &fakeHandler{}
	for _, id := range []string{"absent", "empty", "zero"} {
		rememberForTest(t, a, &gateway.Call{ID: id, Client: gateway.Client{Identity: gateway.Identity{User: "u"}}}, "k", true)
	}
	batch := `[
	  {"status":"success","litellm_call_id":"absent","prompt_tokens":100,"completion_tokens":5,"metadata":{"user_api_key_hash":"k","usage_object":{}}},
	  {"status":"success","litellm_call_id":"empty","prompt_tokens":100,"completion_tokens":5,"metadata":{"user_api_key_hash":"k","usage_object":{"prompt_tokens_details":{}}}},
	  {"status":"success","litellm_call_id":"zero","prompt_tokens":100,"completion_tokens":5,"metadata":{"user_api_key_hash":"k","usage_object":{"prompt_tokens_details":{"cached_tokens":0}}}}
	]`
	if w := postUsage(t, a, h, batch); w.Code != http.StatusNoContent {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	want := map[string]llm.Usage{
		"absent": {InputTokens: 100, OutputTokens: 5},
		"empty":  {InputTokens: 100, OutputTokens: 5},
		"zero":   {InputTokens: 100, OutputTokens: 5, CacheReported: true},
	}
	if len(h.calls) != 3 {
		t.Fatalf("got %d calls, want 3", len(h.calls))
	}
	for _, c := range h.calls {
		if c.Response.Usage != want[c.ID] {
			t.Errorf("%s: usage = %+v, want %+v", c.ID, c.Response.Usage, want[c.ID])
		}
	}
}

// A batch is read a record at a time: its size is not bounded, one record's is.
func TestUsageBatchIsBoundedPerRecord(t *testing.T) {
	old := maxUsageRecord
	maxUsageRecord = 1 << 10
	defer func() { maxUsageRecord = old }()
	a, _ := NewWithStore(Config{UsageCallback: true}, nil, store.NewMemory(1000))
	h := &fakeHandler{}
	rememberForTest(t, a, &gateway.Call{ID: "call", Client: gateway.Client{Identity: gateway.Identity{User: "u"}}}, "k", true)
	record := `{"status":"success","litellm_call_id":"call","prompt_tokens":3,"metadata":{"user_api_key_hash":"k"},"messages":"` + strings.Repeat("x", 900) + `"}`
	batch := "[" + strings.Repeat(record+",", 64) + record + "]"
	if w := postUsage(t, a, h, batch); w.Code != http.StatusNoContent {
		t.Fatalf("batch of %d bytes: status %d: %s", len(batch), w.Code, w.Body)
	}
	if len(h.calls) != 1 {
		t.Fatalf("got %d calls, want 1", len(h.calls))
	}
	big := `[{"status":"success","messages":"` + strings.Repeat("x", 2<<10) + `"}]`
	if w := postUsage(t, a, h, big); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized record: status %d, want 413", w.Code)
	}
	for _, bad := range []string{`{}`, `[{"status":1}]`, `[{}`} {
		if w := postUsage(t, a, h, bad); w.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", bad, w.Code)
		}
	}
}

type refusingReporter struct {
	fakeHandler
	refuse bool
}

func (r *refusingReporter) Report(ctx context.Context, c *gateway.Call) bool {
	if r.refuse {
		return false
	}
	r.Handle(ctx, c)
	return true
}

// A pipeline with no room records nothing for a usage report and asks for it again, and the
// report is recorded when it comes back.
func TestUsageOverloadedIsRetried(t *testing.T) {
	a, _ := NewWithStore(Config{UsageCallback: true}, nil, store.NewMemory(10000))
	rememberForTest(t, a, &gateway.Call{ID: "call", Client: gateway.Client{Identity: gateway.Identity{User: "u"}}}, "k", true)
	batch := `[{"status":"success","litellm_call_id":"call","prompt_tokens":3,"metadata":{"user_api_key_hash":"k"}}]`
	h := &refusingReporter{refuse: true}
	if w := postUsage(t, a, h, batch); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", w.Code)
	}
	if len(h.calls) != 0 || len(h.unrecorded) != 0 {
		t.Fatalf("refused report recorded something: %d calls, %d unrecorded", len(h.calls), len(h.unrecorded))
	}
	h.refuse = false
	if w := postUsage(t, a, h, batch); w.Code != http.StatusNoContent {
		t.Fatalf("retry: status %d", w.Code)
	}
	if len(h.calls) != 1 {
		t.Fatalf("retry recorded %d calls, want 1", len(h.calls))
	}
}

// A request without a trace id leaves the root of its conversation with the usage report, which
// reads back as the request's own root, so the pipeline names the same session.
func TestUsageCarriesTheRootOfAnUnnamedRequest(t *testing.T) {
	body := []byte(`{"model":"m","messages":[{"role":"system","content":"be brief"},{"role":"user","content":"hello"},{"role":"assistant","content":"hi"},{"role":"user","content":"more"}]}`)
	a, _ := NewWithStore(Config{UsageCallback: true}, nil, store.NewMemory(10000))
	c := &gateway.Call{ID: "call", Body: body, Client: gateway.Client{Identity: gateway.Identity{User: "u"}}}
	rememberForTest(t, a, c, "k", false)
	h := &fakeHandler{}
	batch := `[{"status":"success","litellm_call_id":"call","prompt_tokens":3,"metadata":{"user_api_key_hash":"k"}}]`
	if w := postUsage(t, a, h, batch); w.Code != http.StatusNoContent || len(h.calls) != 1 {
		t.Fatalf("status %d, %d calls", w.Code, len(h.calls))
	}
	got, err := codec.ReadRoot(llm.OpenAIChat, h.calls[0].RequestBody)
	if err != nil {
		t.Fatalf("%v: %s", err, h.calls[0].RequestBody)
	}
	want, _ := codec.ReadRoot(llm.OpenAIChat, body)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("root = %+v, want %+v", got, want)
	}

	rememberForTest(t, a, &gateway.Call{ID: "named", Body: body}, "k", true)
	h.calls = nil
	batch = strings.ReplaceAll(batch, `"call"`, `"named"`)
	if postUsage(t, a, h, batch); len(h.calls) != 1 || h.calls[0].RequestBody != nil {
		t.Errorf("a request with a trace id carries a root: %+v", h.calls)
	}
}
