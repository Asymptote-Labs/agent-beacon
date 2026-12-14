package asymptoteobserve

// DisjointInput is the uncached input of a request whose source reports input inclusive of the
// cache reads and writes beside it -- Codex, Gemini, and the OpenTelemetry GenAI semconv names --
// for gen_ai.usage, which keeps uncached input, cache reads and cache writes disjoint so a total
// counts each token once (TraceUsageV1.TotalTokens).
//
// The guard is stated once: an input smaller than its own cache counts cannot contain them, so that
// record already reports uncached input (Anthropic's shape under the semconv names, a runtime that
// differs from its own documentation) and is kept as reported rather than having real tokens
// erased to zero. A negative count is a malformed record and counts as nothing.
func DisjointInput(inclusive, cacheRead, cacheWrite int64) int64 {
	inclusive = max(inclusive, 0)
	cached := max(cacheRead, 0) + max(cacheWrite, 0)
	if inclusive >= cached {
		return inclusive - cached
	}
	return inclusive
}

// NewUsage is the gen_ai.usage block of one request's counts, already disjoint (DisjointInput):
// each count is set where it is positive, and nil comes back when none is, so a writer drops a
// usage event that reports nothing rather than writing an empty block. output includes reasoning,
// which is recorded as its breakdown and never added to anything; cacheWrite is the cache-creation
// count (NewCacheCreationUsage). costUSD is the runtime's own reported cost, never derived.
func NewUsage(input, output, cacheRead, cacheWrite, reasoning int64, costUSD float64) *GenAIUsageInfo {
	usage := &GenAIUsageInfo{}
	if input > 0 {
		usage.InputTokens = &input
	}
	if output > 0 {
		usage.OutputTokens = &output
	}
	if cacheRead > 0 {
		usage.CacheRead = &GenAIUsageCacheReadInfo{InputTokens: &cacheRead}
	}
	if cacheWrite > 0 {
		usage.CacheCreation = NewCacheCreationUsage(cacheWrite, nil)
	}
	if reasoning > 0 {
		usage.Reasoning = &GenAIUsageReasoningInfo{OutputTokens: &reasoning}
	}
	if costUSD > 0 {
		usage.CostUSD = &costUSD
	}
	if *usage == (GenAIUsageInfo{}) {
		return nil
	}
	return usage
}
