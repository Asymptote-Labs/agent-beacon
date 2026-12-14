package asymptoteobserve

import (
	"encoding/json"
	"math"
	"strconv"
	"strings"
)

// PiUsage normalizes a Pi-family Usage object (Pi, Oh My Pi, Prime Agent, omo) into gen_ai.usage,
// for the live hook and the session collectors alike. It is nil when the object reports nothing.
//
// These runtimes name their fields input/output/cacheRead/cacheWrite/cacheWrite1h/reasoning and nest
// cost under `cost`. `output` already includes `reasoning`, so reasoning is a breakdown recorded
// under its own key and never added to anything; cacheWrite1h is likewise the one-hour subset of
// cacheWrite (Pi fills it only for Anthropic) and is clamped into it by NewCacheCreationUsage. The
// reported `totalTokens` is dropped: Beacon's usage shape has no total, and a redundant field that
// can disagree with its own parts is worse than an absent one.
//
// A token count is a count: a negative one is a malformed record and is left absent rather than
// recorded, so it can never subtract from a sum. Cost is runtime-reported only and never derived.
func PiUsage(usage map[string]interface{}) *GenAIUsageInfo {
	if len(usage) == 0 {
		return nil
	}
	out := &GenAIUsageInfo{}
	if value, ok := piTokenCount(usage["input"]); ok {
		out.InputTokens = &value
	}
	if value, ok := piTokenCount(usage["output"]); ok {
		out.OutputTokens = &value
	}
	if value, ok := piTokenCount(usage["cacheRead"]); ok {
		out.CacheRead = &GenAIUsageCacheReadInfo{InputTokens: &value}
	}
	if value, ok := piTokenCount(usage["cacheWrite"]); ok {
		var oneHour *int64
		if h, ok := piTokenCount(usage["cacheWrite1h"]); ok {
			oneHour = &h
		}
		out.CacheCreation = NewCacheCreationUsage(value, oneHour)
	}
	if value, ok := piTokenCount(usage["reasoning"]); ok {
		out.Reasoning = &GenAIUsageReasoningInfo{OutputTokens: &value}
	}
	if cost, _ := usage["cost"].(map[string]interface{}); cost != nil {
		if value, ok := piNumber(cost["total"]); ok {
			out.CostUSD = &value
		}
	}
	if *out == (GenAIUsageInfo{}) {
		return nil
	}
	return out
}

// piTokenCount reads a non-negative token count.
func piTokenCount(value interface{}) (int64, bool) {
	n, ok := piNumber(value)
	if !ok || n < 0 || n >= float64(math.MaxInt64) {
		return 0, false
	}
	return int64(n), true
}

// piNumber reads a number in any shape a decoded JSON value carries it: float64, json.Number, a Go
// integer from a caller-built map, or a quoted numeric.
func piNumber(value interface{}) (float64, bool) {
	switch v := value.(type) {
	case float64:
		return v, !math.IsNaN(v) && !math.IsInf(v, 0)
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case json.Number:
		n, err := v.Float64()
		return n, err == nil && !math.IsNaN(n) && !math.IsInf(n, 0)
	case string:
		n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		return n, err == nil && !math.IsNaN(n) && !math.IsInf(n, 0)
	}
	return 0, false
}
