package opencodesession

import (
	"encoding/json"
	"math"
	"testing"
)

// OpenCode stores times and token counts as JSON numbers, which decode as float64.
// A value that does not fit in an int64 must not wrap to MinInt64: that timestamp
// is non-zero, so it wins over the fallback, and a wrapped token count sits beside
// a real one.
func TestIntFromAnyRejectsOverflowAndNonFiniteNumbers(t *testing.T) {
	var raw map[string]interface{}
	if err := json.Unmarshal([]byte(`{"completed":1e19,"input":1e19,"output":10}`), &raw); err != nil {
		t.Fatal(err)
	}
	if got := intFromAny(raw["completed"]); got != 0 {
		t.Fatalf("intFromAny(1e19) = %d, want 0", got)
	}
	if got := firstNonZero(normalizeMillis(intFromAny(raw["completed"])), 1770000000000); got != 1770000000000 {
		t.Fatalf("overflowing completed time = %d, want the fallback", got)
	}

	usage := tokenUsageFromAny(map[string]interface{}{"input": raw["input"], "output": raw["output"]})
	if usage.Input != 0 || usage.Output != 10 {
		t.Fatalf("usage = %+v, want input absent and output 10", usage)
	}
	if !hasUsage(usage) {
		t.Fatal("output 10 should still count as usage")
	}

	for _, value := range []interface{}{math.NaN(), math.Inf(1), math.Inf(-1), float64(math.MaxInt64), 10.5} {
		if got := intFromAny(value); got != 0 {
			t.Errorf("intFromAny(%v) = %d, want 0", value, got)
		}
	}
	if got := intFromAny(float64(1770000000000)); got != 1770000000000 {
		t.Fatalf("intFromAny(whole millisecond) = %d", got)
	}
}
