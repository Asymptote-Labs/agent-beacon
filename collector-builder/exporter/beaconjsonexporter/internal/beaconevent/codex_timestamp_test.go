package beaconevent

import (
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
)

// Codex 0.179 sends every log record with timeUnixNano 0 and when it happened only in
// event.timestamp, the millisecond its session file records too. The event is stamped with that
// time, not with when the collector received the batch; a record with neither falls back to when
// its SDK observed it, and a record's own Timestamp is kept whatever its attributes say.
func TestLogRecordTimeReadsWhenTheEventHappened(t *testing.T) {
	submitted := time.Date(2026, 12, 21, 17, 35, 32, 688_000_000, time.UTC)
	observed := submitted.Add(813 * time.Microsecond)
	for name, tc := range map[string]struct {
		timestamp, observed time.Time
		attribute           string
		want                time.Time
	}{
		"Codex 0.179: event.timestamp only": {observed: observed, attribute: "2026-12-21T17:35:32.688Z", want: submitted},
		"no event.timestamp":                {observed: observed, want: observed},
		"an unreadable event.timestamp":     {observed: observed, attribute: "yesterday", want: observed},
		"the record's own time wins":        {timestamp: submitted.Add(-time.Second), observed: observed, attribute: "2026-12-21T17:35:32.688Z", want: submitted.Add(-time.Second)},
	} {
		t.Run(name, func(t *testing.T) {
			record := codexLog("codex.user_prompt", "conv-1", "codex_exec")
			if !tc.timestamp.IsZero() {
				record.SetTimestamp(pcommon.NewTimestampFromTime(tc.timestamp))
			}
			record.SetObservedTimestamp(pcommon.NewTimestampFromTime(tc.observed))
			if tc.attribute != "" {
				record.Attributes().PutStr("event.timestamp", tc.attribute)
			}
			event := NewConverter(Options{}).EventFromLog(nil, record)
			got, err := time.Parse(time.RFC3339Nano, event.Timestamp)
			if err != nil {
				t.Fatalf("timestamp %q: %v", event.Timestamp, err)
			}
			if !got.Equal(tc.want) {
				t.Fatalf("timestamp = %s, want %s", got, tc.want)
			}
		})
	}
}
