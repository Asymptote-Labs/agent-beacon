package beaconevent

import (
	"encoding/json"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// LineWriter turns a converted event into the line an exporter sends. runtime.jsonl and the
// Falcon HEC payload carry the same line, so a SIEM can join what it receives to the runtime log
// and to the findings that cite an event.id: both exporters write through here rather than each
// deciding which preparation, cut, identity and order an event gets.
type LineWriter struct {
	MaxEventBytes int
	// RedactSecrets replaces credentials in every written string (the exporter's redact_secrets).
	RedactSecrets bool
	// Excerpts keeps the excerpts of the texts the writer cuts that the rules would match on; nil
	// keeps none.
	Excerpts *asymptoteobserve.Excerpter
	// Deidentifier, when set, replaces personal and business entities in retained content with
	// session-stable placeholders and marks content.retention as deidentified.
	Deidentifier *asymptoteobserve.Deidentifier
	// DeidentifierFunc, when set and Deidentifier is nil, resolves the active Deidentifier
	// dynamically (reloading when config.json / deidentify.json changes on disk).
	DeidentifierFunc func() *asymptoteobserve.Deidentifier
	// Sequence numbers the events this writer writes, in the order it walks them off the wire.
	// Nanosecond timestamps order almost everything on their own, but one metric export flushes a
	// batch of datapoints that all carry the same collection instant; the counter is what recovers
	// their emission order without falling back to where the lines landed.
	Sequence *asymptoteobserve.Sequencer
	// AgentVersion is the Beacon release the collector was built from (its build info), written as
	// endpoint.agent_version on every event that does not carry one, so a destination that shows an
	// endpoint's version reads what is running. Empty writes none.
	AgentVersion string
}

// Line is event as written: numbered, prepared (Prepare), fitted within MaxEventBytes and given
// its event.id (asymptoteobserve.FitEventLine). The line carries no trailing newline.
func (w LineWriter) Line(event Event) ([]byte, error) {
	// A runtime that numbers its own events keeps its number, which the converter promoted.
	// A writer with a nil Sequence (the Falcon HEC exporter, where exporterhelper retries a failed
	// batch by running it again) leaves unnumbered events without a per-attempt counter so retries
	// keep the same event.id.
	if event.Sequence == 0 && w.Sequence != nil {
		event.Sequence = w.Sequence.Next()
	}
	if event.Endpoint.AgentVersion == "" {
		event.Endpoint.AgentVersion = w.AgentVersion
	}
	event = w.Prepare(event)
	data, err := json.Marshal(event)
	if err != nil {
		return nil, err
	}
	var stamp func(id string) ([]byte, error)
	if event.Event.ID == "" {
		stamp = func(id string) ([]byte, error) {
			event.Event.ID = id
			return json.Marshal(event)
		}
	}
	return asymptoteobserve.FitEventLine(data, w.MaxEventBytes, stamp)
}

// Prepare is asymptoteobserve.PrepareEventForWrite with the exporter's choices: secret redaction
// as configured, and a chat app's answer (asymptoteobserve.HarnessIsChatApp) kept to
// asymptoteobserve.ChatAnswerStringLimit with its duplicate in raw dropped. A claude.ai or
// chatgpt.com answer is what its event is about, and most run past the 4 KB content limit the rest
// of gen_ai keeps; a coding agent's reply rarely needs more, and its OTLP gen_ai fields can carry
// whole message histories.
func (w LineWriter) Prepare(event Event) Event {
	deidentifier := w.Deidentifier
	if deidentifier == nil && w.DeidentifierFunc != nil {
		deidentifier = w.DeidentifierFunc()
	}
	opts := asymptoteobserve.EventSanitizeOptions{
		RedactSecrets: w.RedactSecrets,
		Excerpts:      w.Excerpts,
		Deidentifier:  deidentifier,
	}
	if event.GenAI != nil && event.GenAI.Output != nil && asymptoteobserve.HarnessIsChatApp(event.Harness.Name) {
		opts.GenAIOutputLimit = asymptoteobserve.ChatAnswerStringLimit
		event.Raw = withoutRawAnswer(event.Raw)
	}
	event.Base = asymptoteobserve.PrepareEventForWrite(event.Base, w.MaxEventBytes, opts)
	return event
}

// withoutRawAnswer is raw without the answer's copy in its attributes: the answer is in
// gen_ai.output.messages already, so the raw copy would only add its first 4 KB to the line again.
// It copies what it changes and leaves the caller's maps alone. It runs before sanitizing, so the
// field_truncated decision sees the line as it will be written.
func withoutRawAnswer(raw map[string]interface{}) map[string]interface{} {
	attrs, ok := raw["attributes"].(map[string]interface{})
	if !ok {
		return raw
	}
	if _, ok := attrs["gen_ai.output.messages"]; !ok {
		return raw
	}
	trimmed := make(map[string]interface{}, len(attrs))
	for key, value := range attrs {
		if key != "gen_ai.output.messages" {
			trimmed[key] = value
		}
	}
	out := make(map[string]interface{}, len(raw))
	for key, value := range raw {
		out[key] = value
	}
	out["attributes"] = trimmed
	return out
}
