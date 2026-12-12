package asymptoteobserve

// OpenCodeTokens are the counts OpenCode keeps on an assistant message or a step: tokens.input,
// output, reasoning, cache.read, cache.write, and total, the provider's own total where OpenCode
// copied one (0 where it did not).
type OpenCodeTokens struct {
	Input, Output, Reasoning, CacheRead, CacheWrite, Total int64
}

// OpenCodeOutputTokens is gen_ai output_tokens for OpenCode's counts, for the live hook, the session
// collector and the Harness² stream alike. gen_ai.usage counts reasoning inside output, with
// reasoning.output_tokens as the subset. OpenCode has stored output both ways: since v1.3.16 its
// getUsage (packages/opencode/src/session/session.ts) sets output to the provider's outputTokens
// minus reasoningTokens, so reasoning is added back; earlier releases, and every message in the
// legacy file store, stored outputTokens whole, which already holds reasoning.
//
// The total settles which shape a count has: OpenCode copies the provider's total, the full input
// side plus every output token, so it reaches input + cache + output + reasoning only when output
// left reasoning out; and a reasoning count above output can only mean the same. A count with no
// total is from one of two eras, which only its source can tell: a 1.x message stored before
// v1.1.57 (February 2026), when OpenCode kept no total, holds reasoning inside output; a 2.x step
// event, which carries no total, does not. legacyWithoutTotal says the source is the first --
// a stored 1.x message -- so a missing total keeps output as stored; a live event or a 2.x row
// passes false, and a missing total adds reasoning back.
func OpenCodeOutputTokens(t OpenCodeTokens, legacyWithoutTotal bool) int64 {
	if t.Reasoning <= 0 {
		return t.Output
	}
	if t.Reasoning > t.Output {
		return t.Output + t.Reasoning
	}
	if t.Total <= 0 {
		if legacyWithoutTotal {
			return t.Output
		}
		return t.Output + t.Reasoning
	}
	if t.Total >= t.Input+t.CacheRead+t.CacheWrite+t.Output+t.Reasoning {
		return t.Output + t.Reasoning
	}
	return t.Output
}

// OpenCodeUsage is gen_ai.usage of OpenCode's counts and its reported cost (NewUsage), with output
// read by OpenCodeOutputTokens. OpenCode's input excludes its cache reads and writes already, so it
// is recorded as reported. nil when nothing is reported.
func OpenCodeUsage(t OpenCodeTokens, costUSD float64, legacyWithoutTotal bool) *GenAIUsageInfo {
	return NewUsage(t.Input, OpenCodeOutputTokens(t, legacyWithoutTotal), t.CacheRead, t.CacheWrite, t.Reasoning, costUSD)
}
