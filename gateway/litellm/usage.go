package litellm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/internal/jsonscan"
	"github.com/asymptote-labs/agent-beacon/gateway/llm"
	"github.com/asymptote-labs/agent-beacon/gateway/llm/codec"
	"github.com/asymptote-labs/agent-beacon/gateway/store"
)

const usagePath = "/litellm/usage"
const usageTTL = time.Hour

// maxUsageRecord bounds one standard log record of a usage batch. A record carries one call's
// messages and reply, which the guardrail accepted up to maxBody. The batch itself is not
// bounded: records are decoded one at a time, so a flush of many calls costs one record's memory.
var maxUsageRecord int64 = maxBody

// rememberTimeout bounds the correlation write, which runs after the guardrail has answered.
const rememberTimeout = 5 * time.Second

var (
	errRecordTooLarge = errors.New("LiteLLM standard log record too large")
	errOverloaded     = errors.New("pipeline overloaded")
)

// usageLog is the subset of a LiteLLM StandardLoggingPayload that a delayed usage report needs.
// prompt_tokens counts every input token, cache reads and cache writes included, as OpenAI counts
// them; LiteLLM's Anthropic mapping adds both to Anthropic's input_tokens.
type usageLog struct {
	CallID     string `json:"litellm_call_id"`
	Status     string `json:"status"`
	ProviderID string `json:"id"`
	Model      string `json:"model"`
	Input      int64  `json:"prompt_tokens"`
	Output     int64  `json:"completion_tokens"`
	Metadata   struct {
		KeyHash string `json:"user_api_key_hash"`
		Usage   struct {
			CacheCreationInput int64 `json:"cache_creation_input_tokens"`
			Details            *struct {
				Cached *int64 `json:"cached_tokens"`
				// LiteLLM names cache writes cache_write_tokens and mirrors them to
				// cache_creation_tokens; releases before the mirror wrote only the latter.
				Written  int64 `json:"cache_write_tokens"`
				Creation int64 `json:"cache_creation_tokens"`
			} `json:"prompt_tokens_details"`
		} `json:"usage_object"`
	} `json:"metadata"`
}

// cacheWrites is the record's cache-write count, from whichever of LiteLLM's names carries it.
func (l *usageLog) cacheWrites() int64 {
	u := l.Metadata.Usage
	if u.Details == nil {
		return u.CacheCreationInput
	}
	return max(u.Details.Written, u.Details.Creation, u.CacheCreationInput)
}

// cacheReads is the record's cache-read count, and whether the provider stated one: LiteLLM
// passes on the upstream's prompt_tokens_details, which OpenAI-compatible servers can leave out.
func (l *usageLog) cacheReads() (int64, bool) {
	if d := l.Metadata.Usage.Details; d != nil && d.Cached != nil {
		return *d.Cached, true
	}
	return 0, false
}

// callSource is what the guardrail saw of a call's request that its usage report lacks. RequestBody
// is set only for a request without a trace id: the root of its conversation (codec.ReadRoot),
// re-encoded as a Chat Completions body, so the usage lands in the session the pipeline names
// from the root as the guardrail's calls do.
type callSource struct {
	Model       string
	Client      gateway.Client
	RequestBody []byte `json:",omitempty"`
}

func (a *adapter) usageKey(id, keyHash string) string {
	fields, _ := json.Marshal([3]string{a.cfg.Name, keyHash, id})
	digest := sha256.Sum256(fields)
	return "litellm/usage/" + hex.EncodeToString(digest[:])
}

// callEntry is the store entry that joins c's usage report to it. It reads c's body, so it is
// built before Handle releases it.
func (a *adapter) callEntry(c *gateway.Call, keyHash string, named bool) (store.Entry, error) {
	source := callSource{Model: c.Model, Client: c.Client}
	if !named {
		source.RequestBody = rootBody(c.Body)
	}
	value, err := json.Marshal(source)
	if err != nil {
		return store.Entry{}, err
	}
	return store.Entry{Key: a.usageKey(c.ID, keyHash), Value: value, TTL: usageTTL}, nil
}

// remember writes the correlation entry off the verdict path: the success callback comes only
// after the model has answered, long after a store write.
func (a *adapter) remember(ctx context.Context, entry store.Entry) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rememberTimeout)
	defer cancel()
	if err := a.usageStore.Set(ctx, entry); err != nil {
		a.log.Warn("could not correlate LiteLLM token usage", "error", err)
	}
}

// rootBody is a Chat Completions body holding only the root of body's conversation, its system
// messages and first other message as written, which reads back as the same root
// (codec.ReadRoot); nil when body has no such message. Each element is read as a body of its own,
// as far as the first that holds another message, so its cost does not grow with the history.
func rootBody(body []byte) []byte {
	at, ok := jsonscan.MemberStart(body, "messages", nil)
	if !ok || body[at] != '[' {
		return nil
	}
	out := []byte(`{"messages":[`)
	found := false
	_ = jsonscan.Elements(body, at, func(elem []byte) bool {
		one := append(append([]byte(`{"messages":[`), elem...), "]}"...)
		root, err := codec.ReadRoot(llm.OpenAIChat, one)
		if err != nil {
			return false
		}
		if root.First == nil && len(root.System) == 0 {
			return true
		}
		if len(out) > len(`{"messages":[`) {
			out = append(out, ',')
		}
		out = append(out, elem...)
		found = root.First != nil
		return !found
	})
	if !found {
		return nil
	}
	return append(out, "]}"...)
}

// recordLimit fails a read once the record being decoded has taken more than limit bytes: the
// decoder reads only to finish the value it is on, so what it has read past its offset is that
// record.
type recordLimit struct {
	r     io.Reader
	dec   *json.Decoder
	read  int64
	limit int64
}

func (l *recordLimit) Read(p []byte) (int, error) {
	room := l.limit - (l.read - l.dec.InputOffset())
	if room < 0 {
		return 0, errRecordTooLarge
	}
	if int64(len(p)) > room+1 {
		p = p[:room+1]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	return n, err
}

func (a *adapter) usage(w http.ResponseWriter, r *http.Request, h gateway.Handler) {
	limit := &recordLimit{r: r.Body, limit: maxUsageRecord}
	decoder := json.NewDecoder(limit)
	limit.dec = decoder
	if opening, err := decoder.Token(); err != nil || opening != json.Delim('[') {
		http.Error(w, "expected an array of LiteLLM standard log records", http.StatusBadRequest)
		return
	}
	for decoder.More() {
		var report usageLog
		if err := decoder.Decode(&report); err != nil {
			if errors.Is(err, errRecordTooLarge) {
				a.log.Warn("LiteLLM standard log record too large", "limit", maxUsageRecord)
				http.Error(w, "usage record too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "invalid LiteLLM standard log record", http.StatusBadRequest)
			return
		}
		switch err := a.recordUsage(r.Context(), report, h); {
		case errors.Is(err, errOverloaded):
			http.Error(w, "overloaded", http.StatusServiceUnavailable)
			return
		case err != nil:
			a.log.Warn("could not record LiteLLM token usage", "error", err)
			http.Error(w, "usage store unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	if _, err := decoder.Token(); err != nil {
		http.Error(w, "invalid LiteLLM standard log batch", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *adapter) recordUsage(ctx context.Context, report usageLog, h gateway.Handler) error {
	written := report.cacheWrites()
	cached, stated := report.cacheReads()
	if report.Status != "success" || report.CallID == "" || report.Input < 0 || report.Output < 0 ||
		cached < 0 || written < 0 || cached+written > report.Input {
		return nil
	}
	// The Chat Completions protocol counts cache reads inside the input, and the events take them
	// out; cache writes are taken out here, so input, reads and writes stay disjoint.
	usage := llm.Usage{InputTokens: report.Input - written, OutputTokens: report.Output, CacheRead: cached, CacheWrite: written, CacheReported: stated || written > 0}
	if usage.Empty() {
		return nil
	}
	key := a.usageKey(report.CallID, report.Metadata.KeyHash)
	match, err := a.usageStore.Get(ctx, key)
	if err != nil || len(match[0]) == 0 {
		return err
	}
	var source callSource
	if err := json.Unmarshal(match[0], &source); err != nil {
		return err
	}
	reported := key + "/reported"
	added, err := a.usageStore.Add(ctx, store.Entry{Key: reported, Value: []byte{1}, TTL: usageTTL})
	if err != nil || !added[0] {
		return err
	}
	c := &gateway.Call{
		Gateway: a.cfg.Name, ID: report.CallID, Phase: gateway.PhaseResponse, Normalized: true,
		Client: source.Client, Model: source.Model, Protocol: llm.OpenAIChat, RequestBody: source.RequestBody,
		Response: &llm.Response{ID: report.ProviderID, Model: report.Model, Usage: usage},
	}
	if reporter, ok := h.(gateway.Reporter); ok {
		if !reporter.Report(ctx, c) {
			// Nothing was recorded: forget the report, so LiteLLM's retry records it.
			if err := a.usageStore.Delete(context.WithoutCancel(ctx), reported); err != nil {
				a.log.Warn("could not release LiteLLM usage report", "error", err)
			}
			return errOverloaded
		}
		return nil
	}
	h.Handle(ctx, c)
	return nil
}
