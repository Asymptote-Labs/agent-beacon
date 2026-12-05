package litellm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/llm"
	"github.com/asymptote-labs/agent-beacon/gateway/store"
)

const usagePath = "/litellm/usage"
const usageTTL = time.Hour

// usageLog is the subset of a LiteLLM StandardLoggingPayload that a delayed usage report needs.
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
			Details struct {
				Cached  int64 `json:"cached_tokens"`
				Written int64 `json:"cache_write_tokens"`
			} `json:"prompt_tokens_details"`
		} `json:"usage_object"`
	} `json:"metadata"`
}

type callSource struct {
	Model  string
	Client gateway.Client
}

func (a *adapter) usageKey(id, keyHash string) string {
	fields, _ := json.Marshal([3]string{a.cfg.Name, keyHash, id})
	digest := sha256.Sum256(fields)
	return "litellm/usage/" + hex.EncodeToString(digest[:])
}

func (a *adapter) rememberCall(ctx context.Context, c *gateway.Call, keyHash string) error {
	value, err := json.Marshal(callSource{Model: c.Model, Client: c.Client})
	if err != nil {
		return err
	}
	return a.usageStore.Set(ctx, store.Entry{Key: a.usageKey(c.ID, keyHash), Value: value, TTL: usageTTL})
}

func (a *adapter) usage(w http.ResponseWriter, r *http.Request, h gateway.Handler) {
	var res gateway.Reservation
	defer res.Release()
	body, free, err := gateway.ReadBody(r, maxBody, h, &res)
	if err != nil {
		switch {
		case errors.Is(err, gateway.ErrRefused):
			http.Error(w, "overloaded", http.StatusServiceUnavailable)
		case errors.Is(err, gateway.ErrTooLarge):
			http.Error(w, "usage batch too large", http.StatusRequestEntityTooLarge)
		default:
			http.Error(w, "could not read usage batch", http.StatusBadRequest)
		}
		return
	}
	defer free()
	decoder := json.NewDecoder(bytes.NewReader(body))
	if opening, err := decoder.Token(); err != nil || opening != json.Delim('[') || !json.Valid(body) {
		http.Error(w, "expected an array of LiteLLM standard log records", http.StatusBadRequest)
		return
	}
	for decoder.More() {
		var report usageLog
		if err := decoder.Decode(&report); err != nil {
			http.Error(w, "invalid LiteLLM standard log record", http.StatusBadRequest)
			return
		}
		if err := a.recordUsage(r.Context(), report, h); err != nil {
			a.log.Warn("could not record LiteLLM token usage", "error", err)
			http.Error(w, "usage store unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *adapter) recordUsage(ctx context.Context, report usageLog, h gateway.Handler) error {
	details := report.Metadata.Usage.Details
	if report.Status != "success" || report.CallID == "" || report.Input < 0 || report.Output < 0 ||
		details.Cached < 0 || details.Written < 0 || details.Cached > report.Input {
		return nil
	}
	usage := llm.Usage{InputTokens: report.Input, OutputTokens: report.Output, CacheRead: details.Cached, CacheWrite: details.Written}
	if usage == (llm.Usage{}) {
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
	added, err := a.usageStore.Add(ctx, store.Entry{Key: key + "/reported", Value: []byte{1}, TTL: usageTTL})
	if err != nil || !added[0] {
		return err
	}
	h.Handle(ctx, &gateway.Call{
		Gateway: a.cfg.Name, ID: report.CallID, Phase: gateway.PhaseResponse, Normalized: true,
		Client: source.Client, Model: source.Model, Protocol: llm.OpenAIChat,
		Response: &llm.Response{ID: report.ProviderID, Model: report.Model, Usage: usage},
	})
	return nil
}
