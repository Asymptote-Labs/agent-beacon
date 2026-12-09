package cmd

import (
	"testing"
	"time"
)

func TestParseTimeFlag(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		value string
		want  time.Time
	}{
		{"", time.Time{}},
		{"24h", now.Add(-24 * time.Hour)},
		{"90m", now.Add(-90 * time.Minute)},
		{"7d", now.Add(-7 * 24 * time.Hour)},
		{" 0d ", now},
		{"2026-12-01", time.Date(2026, 12, 1, 0, 0, 0, 0, time.Local)},
		{"2026-12-01T04:05:06Z", time.Date(2026, 12, 1, 4, 5, 6, 0, time.UTC)},
	} {
		got, err := parseTimeFlag("--since", tc.value, now)
		if err != nil || !got.Equal(tc.want) {
			t.Fatalf("parseTimeFlag(%q) = %s, %v; want %s", tc.value, got, err, tc.want)
		}
	}
	for _, tc := range []struct{ name, value string }{
		{"--since", "-1h"},
		{"--since", "last week"},
		{"--until", "x"},
		{"--until", "2026-13-01"},
		{"--until", "-3d"},
	} {
		_, err := parseTimeFlag(tc.name, tc.value, now)
		want := "invalid " + tc.name + " \"" + tc.value + "\": use a duration such as 24h or 7d, a date YYYY-MM-DD, or RFC3339"
		if err == nil || err.Error() != want {
			t.Fatalf("parseTimeFlag(%s, %q) error = %v; want %s", tc.name, tc.value, err, want)
		}
	}
}
