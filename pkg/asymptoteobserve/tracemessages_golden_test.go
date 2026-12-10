package asymptoteobserve

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// traceMessageCase is one file of testdata/tracemessages: endpoint events as Beacon writes them,
// and the conversation every dashboard derives from them. The files are the contract for a port of
// this projection to another language: a port reads events and must produce meeting and messages
// exactly, so its tests run these files too.
type traceMessageCase struct {
	Description string            `json:"description"`
	Events      []json.RawMessage `json:"events"`
	// Meeting is the trace summary's meeting.
	Meeting  *TraceMeetingV1  `json:"meeting"`
	Messages []TraceMessageV1 `json:"messages"`
}

// TestTraceMessageCases runs every case through the projection. UPDATE_GOLDEN=1 rewrites meeting
// and messages from what the code produces; review the diff.
func TestTraceMessageCases(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("testdata", "tracemessages", "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no cases: %v", err)
	}
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var c traceMessageCase
			if err := json.Unmarshal(data, &c); err != nil {
				t.Fatal(err)
			}
			if c.Description == "" || len(c.Events) == 0 {
				t.Fatal("a case needs a description and events")
			}
			var builder *TraceBuilder
			for i, line := range c.Events {
				var event Event
				if err := json.Unmarshal(line, &event); err != nil {
					t.Fatalf("event %d: %v", i+1, err)
				}
				if err := event.Validate(); err != nil {
					t.Fatalf("event %d is not a valid Beacon event: %v", i+1, err)
				}
				if builder == nil {
					builder = NewTraceBuilder("case", event)
				}
				builder.Add(event, TraceEventFromEvent(event, "", 0))
			}
			bundle := builder.Bundle(TraceProvenanceV1{Source: "test"})
			got := c
			got.Meeting = bundle.Summary.Meeting
			got.Messages = TraceMessages(bundle)

			want, err := encodeTraceMessageCase(c)
			if err != nil {
				t.Fatal(err)
			}
			have, err := encodeTraceMessageCase(got)
			if err != nil {
				t.Fatal(err)
			}
			if os.Getenv("UPDATE_GOLDEN") == "1" {
				if err := os.WriteFile(path, have, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			if !bytes.Equal(data, want) {
				t.Fatalf("%s is not in the canonical form (UPDATE_GOLDEN=1 rewrites it)", path)
			}
			if !bytes.Equal(want, have) {
				t.Fatalf("the projection differs from %s (UPDATE_GOLDEN=1 rewrites it):\n%s", path, have)
			}
		})
	}
}

// encodeTraceMessageCase writes a case with two-space indentation and each event on one line, as
// Beacon writes it to the log.
func encodeTraceMessageCase(c traceMessageCase) ([]byte, error) {
	events := make([]json.RawMessage, 0, len(c.Events))
	for _, line := range c.Events {
		var compact bytes.Buffer
		if err := json.Compact(&compact, line); err != nil {
			return nil, err
		}
		events = append(events, compact.Bytes())
	}
	var head bytes.Buffer
	enc := json.NewEncoder(&head)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(struct {
		Description string           `json:"description"`
		Meeting     *TraceMeetingV1  `json:"meeting"`
		Messages    []TraceMessageV1 `json:"messages"`
	}{c.Description, c.Meeting, c.Messages})
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.Write(bytes.TrimSuffix(head.Bytes(), []byte("\n}\n"))) // drop the closing brace
	out.WriteString(",\n  \"events\": [\n")
	for i, line := range events {
		out.WriteString("    ")
		out.Write(line)
		if i < len(events)-1 {
			out.WriteByte(',')
		}
		out.WriteByte('\n')
	}
	out.WriteString("  ]\n}\n")
	return out.Bytes(), nil
}
