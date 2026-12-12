package cursorsession

import "testing"

func TestCoerceTranscriptCandidatesFallsThroughEmptyMessages(t *testing.T) {
	v := map[string]interface{}{
		"messages": []interface{}{},
		"events": []interface{}{
			map[string]interface{}{"text": "hello"},
		},
	}
	records := coerceTranscriptCandidates(v)
	if len(records) != 1 {
		t.Fatalf("records = %d, want 1", len(records))
	}
	if got := records[0]["text"]; got != "hello" {
		t.Fatalf("records[0][text] = %v, want hello", got)
	}
}

func TestCoerceTranscriptCandidatesFallsThroughEmptyMessagesAndEvents(t *testing.T) {
	v := map[string]interface{}{
		"messages": []interface{}{},
		"events":   []interface{}{},
		"entries": []interface{}{
			map[string]interface{}{"text": "entry"},
		},
	}
	records := coerceTranscriptCandidates(v)
	if len(records) != 1 {
		t.Fatalf("records = %d, want 1", len(records))
	}
	if got := records[0]["text"]; got != "entry" {
		t.Fatalf("records[0][text] = %v, want entry", got)
	}
}

func TestCoerceTranscriptCandidatesFallsThroughFilteredEmpty(t *testing.T) {
	v := map[string]interface{}{
		"messages": []interface{}{42, nil},
		"events": []interface{}{
			map[string]interface{}{"text": "event"},
		},
	}
	records := coerceTranscriptCandidates(v)
	if len(records) != 1 {
		t.Fatalf("records = %d, want 1", len(records))
	}
	if got := records[0]["text"]; got != "event" {
		t.Fatalf("records[0][text] = %v, want event", got)
	}
}

func TestCoerceTranscriptCandidatesPrefersNonEmptyMessages(t *testing.T) {
	v := map[string]interface{}{
		"messages": []interface{}{
			map[string]interface{}{"text": "msg"},
		},
		"events": []interface{}{
			map[string]interface{}{"text": "evt"},
		},
	}
	records := coerceTranscriptCandidates(v)
	if len(records) != 1 {
		t.Fatalf("records = %d, want 1", len(records))
	}
	if got := records[0]["text"]; got != "msg" {
		t.Fatalf("records[0][text] = %v, want msg", got)
	}
}

func TestParseTranscriptRecordsFallsThroughEmptyMessages(t *testing.T) {
	data := []byte(`{"messages":[],"events":[{"text":"hello"}]}`)
	records := parseTranscriptRecords(data)
	if len(records) != 1 {
		t.Fatalf("records = %d, want 1", len(records))
	}
	if got := records[0]["text"]; got != "hello" {
		t.Fatalf("records[0][text] = %v, want hello", got)
	}
}
