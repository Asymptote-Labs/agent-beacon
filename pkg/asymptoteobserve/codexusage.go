package asymptoteobserve

// CodexTokenUsage is Codex's TokenUsage as its rollout writes it (token_count's last_token_usage
// and total_token_usage, token_usage_record's turn_token_usage) and its OTLP turn span carries it
// (codex.turn.token_usage.*): input inclusive of the cached input and of the cache writes, and
// output inclusive of reasoning.
type CodexTokenUsage struct {
	InputTokens           int64 `json:"input_tokens,omitempty"`
	CachedInputTokens     int64 `json:"cached_input_tokens,omitempty"`
	CacheWriteInputTokens int64 `json:"cache_write_input_tokens,omitempty"`
	OutputTokens          int64 `json:"output_tokens,omitempty"`
	ReasoningOutputTokens int64 `json:"reasoning_output_tokens,omitempty"`
	TotalTokens           int64 `json:"total_tokens,omitempty"`
}

// CodexUsage is gen_ai.usage of Codex's counts, for the session collector, the Harness² stream and
// the OTLP exporter alike, nil when they report nothing. Codex reads its cached input and its cache
// writes from the Responses API's usage.input_tokens_details (cached_tokens, cache_write_tokens;
// openai/codex#32479), which are details of input_tokens, so its input is inclusive of both and
// both come out of it (DisjointInput); the writes are the cache-creation count. Output already
// includes reasoning, which is its breakdown.
func CodexUsage(u CodexTokenUsage) *GenAIUsageInfo {
	return NewUsage(
		DisjointInput(u.InputTokens, u.CachedInputTokens, u.CacheWriteInputTokens),
		u.OutputTokens,
		u.CachedInputTokens,
		u.CacheWriteInputTokens,
		u.ReasoningOutputTokens,
		0,
	)
}

// CodexUsageDelta is what Codex's cumulative total_token_usage grew by since previous, the total
// it reported before, for a record that carries no per-completion snapshot.
//
// Codex keeps the total as a running sum: each completion's last_token_usage is added to it
// (TokenUsageInfo::new_or_append, TokenUsage::add_assign in codex-rs/protocol), so within one count
// no field ever decreases. A total with any field below the one before is a new count -- a resumed
// thread whose process restarted its sum from zero, or fill_to_context_window resetting it to the
// window alone -- and everything in it was spent since it started, so it is taken whole.
// Differencing it field by field would floor the restarted fields at zero and lose that spend.
func CodexUsageDelta(total, previous CodexTokenUsage) CodexTokenUsage {
	if total.InputTokens < previous.InputTokens || total.CachedInputTokens < previous.CachedInputTokens ||
		total.CacheWriteInputTokens < previous.CacheWriteInputTokens || total.OutputTokens < previous.OutputTokens ||
		total.ReasoningOutputTokens < previous.ReasoningOutputTokens || total.TotalTokens < previous.TotalTokens {
		return total
	}
	return CodexTokenUsage{
		InputTokens:           total.InputTokens - previous.InputTokens,
		CachedInputTokens:     total.CachedInputTokens - previous.CachedInputTokens,
		CacheWriteInputTokens: total.CacheWriteInputTokens - previous.CacheWriteInputTokens,
		OutputTokens:          total.OutputTokens - previous.OutputTokens,
		ReasoningOutputTokens: total.ReasoningOutputTokens - previous.ReasoningOutputTokens,
		TotalTokens:           total.TotalTokens - previous.TotalTokens,
	}
}
