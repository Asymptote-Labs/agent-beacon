package jsonmap

import (
	"encoding/json"
	"math"
	"testing"
)

// An exit status is a whole number a process can report. Anything else a runtime keeps under an
// exit-code key -- a status word, a fraction, a number past 32 bits -- is absent, never truncated or
// wrapped into a plausible code.
func TestExitCodeIsOnlyAStatusAProcessCanReport(t *testing.T) {
	for _, tc := range []struct {
		value any
		want  int
		ok    bool
	}{
		{float64(0), 0, true},
		{float64(-1), -1, true},
		{float64(137), 137, true},
		{float64(math.MaxInt32), math.MaxInt32, true},
		{int(2), 2, true},
		{int64(3), 3, true},
		{json.Number("4"), 4, true},
		{" 12 ", 12, true},
		{float64(1.5), 0, false},
		{float64(1 << 32), 0, false},
		{float64(math.MinInt32 - 1), 0, false},
		{math.Inf(1), 0, false},
		{math.NaN(), 0, false},
		{int64(4294967297), 0, false},
		{json.Number("4294967297"), 0, false},
		{"4294967297", 0, false},
		{"completed", 0, false},
		{nil, 0, false},
		{true, 0, false},
	} {
		if got, ok := ExitCode(tc.value); got != tc.want || ok != tc.ok {
			t.Errorf("ExitCode(%#v) = %d, %t; want %d, %t", tc.value, got, ok, tc.want, tc.ok)
		}
	}
}
