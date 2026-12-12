package cmd

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// encodedEvent is event as its line encodes it, so an assertion reads what the log would hold.
// Whole numbers decode as int, the type a mapper reads them as.
func encodedEvent(t *testing.T, event *asymptoteobserve.Event) map[string]interface{} {
	t.Helper()
	data, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("encode event: %v", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var fields map[string]interface{}
	if err := decoder.Decode(&fields); err != nil {
		t.Fatalf("decode event: %v", err)
	}
	return wholeNumbers(fields).(map[string]interface{})
}

func wholeNumbers(value interface{}) interface{} {
	switch v := value.(type) {
	case map[string]interface{}:
		for key, item := range v {
			v[key] = wholeNumbers(item)
		}
	case []interface{}:
		for i, item := range v {
			v[i] = wholeNumbers(item)
		}
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return int(n)
		}
		f, _ := v.Float64()
		return f
	}
	return value
}

// clonePayload deep-copies a runtime payload, so a mapper that edits its input cannot change the
// payload another mapper is given.
func clonePayload(t testing.TB, payload map[string]interface{}) map[string]interface{} {
	t.Helper()
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]interface{}
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
