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

// A JSON number arrives as float64. Int64 must keep a whole number that fits in an int64 and
// refuse a fraction, a non-finite value, or one that does not fit, rather than truncating or
// wrapping it into a different integer that still looks valid.
func TestInt64KeepsOnlyAWholeNumberThatFits(t *testing.T) {
	for _, tc := range []struct {
		value any
		want  int64
		ok    bool
	}{
		{float64(0), 0, true},
		{float64(10), 10, true},
		{float64(-3), -3, true},
		{float64(math.MinInt64), math.MinInt64, true},
		{int(4), 4, true},
		{int64(5), 5, true},
		{json.Number("6"), 6, true},
		{" 7 ", 7, true},
		{float64(10.5), 0, false},
		{float64(-1.5), 0, false},
		{math.NaN(), 0, false},
		{math.Inf(1), 0, false},
		{math.Inf(-1), 0, false},
		{float64(math.MaxInt64), 0, false},
		{1e19, 0, false},
		{-1e19, 0, false},
		{json.Number("10.5"), 0, false},
		{"10.5", 0, false},
		{nil, 0, false},
	} {
		if got, ok := Int64(tc.value); got != tc.want || ok != tc.ok {
			t.Errorf("Int64(%#v) = %d, %t; want %d, %t", tc.value, got, ok, tc.want, tc.ok)
		}
	}

	var decoded map[string]any
	if err := json.Unmarshal([]byte(`{"n":9223372036854775807}`), &decoded); err != nil {
		t.Fatal(err)
	}
	if got, ok := Int64(decoded["n"]); ok {
		t.Fatalf("Int64(JSON MaxInt64 as float64) = %d, true; want absent", got)
	}
	if got, ok := Count(float64(10.5)); ok {
		t.Fatalf("Count(10.5) = %d, true; want absent", got)
	}
}

// A duration can be a fraction. DurationMS floors a finite in-range value; Int64 still refuses it.
func TestDurationMSFloorsAFiniteFraction(t *testing.T) {
	for _, tc := range []struct {
		value any
		want  int64
		ok    bool
	}{
		{float64(812.4), 812, true},
		{float64(812), 812, true},
		{json.Number("812.4"), 812, true},
		{"812.4", 812, true},
		{"812", 812, true},
		{int64(812), 812, true},
		{math.NaN(), 0, false},
		{math.Inf(1), 0, false},
		{1e19, 0, false},
		{nil, 0, false},
	} {
		if got, ok := DurationMS(tc.value); got != tc.want || ok != tc.ok {
			t.Errorf("DurationMS(%#v) = %d, %t; want %d, %t", tc.value, got, ok, tc.want, tc.ok)
		}
	}
	if _, ok := Int64(float64(812.4)); ok {
		t.Fatal("Int64 accepted a fractional duration")
	}
}
