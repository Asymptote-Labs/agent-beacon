package asymptoteobserve

import (
	"encoding/json"
	"math"
	"testing"
)

// Pi's Usage type carries cacheWrite1h, the subset of cacheWrite written with one-hour retention,
// which its Anthropic provider fills from usage.cache_creation.ephemeral_1h_input_tokens. Both the
// live hook and the session collectors read it through PiUsage.
func TestPiUsageCarriesTheOneHourCacheWriteSplit(t *testing.T) {
	cases := []struct {
		name    string
		usage   string
		oneHour *int64
	}{
		{
			name:    "anthropic with one-hour writes",
			usage:   `{"input":3,"output":120,"cacheRead":110000,"cacheWrite":20000,"cacheWrite1h":16000,"totalTokens":130123,"cost":{"input":0,"output":0,"cacheRead":0,"cacheWrite":0,"total":0.21}}`,
			oneHour: new(int64(16000)),
		},
		{
			// Providers other than Anthropic leave the field out.
			name:  "no split",
			usage: `{"input":3,"output":120,"cacheRead":0,"cacheWrite":500,"totalTokens":623,"cost":{"total":0.01}}`,
		},
		{
			name:    "split exceeds cacheWrite",
			usage:   `{"input":3,"output":1,"cacheRead":0,"cacheWrite":500,"cacheWrite1h":900,"totalTokens":504,"cost":{"total":0.01}}`,
			oneHour: new(int64(500)),
		},
		{
			// A negative subset is malformed, not a refund; it is left unreported.
			name:  "negative split",
			usage: `{"input":3,"output":1,"cacheWrite":500,"cacheWrite1h":-7}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var raw map[string]interface{}
			if err := json.Unmarshal([]byte(tc.usage), &raw); err != nil {
				t.Fatal(err)
			}
			usage := PiUsage(raw)
			if usage == nil || usage.CacheCreation == nil || usage.CacheCreation.InputTokens == nil {
				t.Fatalf("usage = %+v, want cache writes", usage)
			}
			got := usage.CacheCreation.Ephemeral1hInputTokens
			switch {
			case tc.oneHour == nil && got != nil:
				t.Fatalf("one-hour split = %d, want absent", *got)
			case tc.oneHour != nil && (got == nil || *got != *tc.oneHour):
				t.Fatalf("one-hour split = %v, want %d", got, *tc.oneHour)
			}
		})
	}
}

// A negative token count would subtract from every session total that sums it, so it is dropped.
func TestPiUsageDropsNegativeCounts(t *testing.T) {
	usage := PiUsage(map[string]interface{}{"input": -5.0, "output": 12.0, "cacheRead": json.Number("-1")})
	if usage == nil || usage.InputTokens != nil || usage.CacheRead != nil {
		t.Fatalf("usage = %+v, want negative counts absent", usage)
	}
	if usage.OutputTokens == nil || *usage.OutputTokens != 12 {
		t.Fatalf("output = %v, want 12", usage.OutputTokens)
	}
	if PiUsage(map[string]interface{}{"input": -1.0}) != nil {
		t.Fatal("usage with only a negative count should be nil")
	}
}

func TestPiUsageDropsNonFiniteAndOverflowingNumbers(t *testing.T) {
	usage := PiUsage(map[string]interface{}{
		"input":     float64(1 << 63),
		"output":    "Inf",
		"cacheRead": json.Number("NaN"),
		"cost":      map[string]interface{}{"total": math.Inf(1)},
	})
	if usage != nil {
		t.Fatalf("usage = %+v, want nil for non-finite and overflowing numbers", usage)
	}
}
