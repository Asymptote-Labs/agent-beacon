package beaconjsonexporter

import (
	"encoding/json"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/runtimelog"
)

type jsonlWriter struct {
	path           string
	maxEventBytes  int
	rotateBytes    int64
	rotateArchives int
	redactSecrets  bool
	// excerpts keeps the excerpts of the texts the writer cuts that the rules would match on;
	// nil keeps none.
	excerpts *asymptoteobserve.Excerpter
}

func (w jsonlWriter) append(event beaconEvent) error {
	event = w.sanitize(event)
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}
	var stamp func(id string) ([]byte, error)
	if event.Event.ID == "" {
		stamp = func(id string) ([]byte, error) {
			event.Event.ID = id
			return json.Marshal(event)
		}
	}
	data, err = asymptoteobserve.FitEventLine(data, w.maxEventBytes, stamp)
	if err != nil {
		return err
	}
	return runtimelog.Append(w.path, append(data, '\n'), w.rotateBytes, w.rotateArchives)
}

// sanitize is asymptoteobserve.PrepareEventForWrite with the exporter's choices: secret redaction
// as configured (redact_secrets), and a browser chat answer kept to
// asymptoteobserve.ChatAnswerStringLimit with its duplicate in raw dropped.
func (w jsonlWriter) sanitize(event beaconEvent) beaconEvent {
	opts := asymptoteobserve.EventSanitizeOptions{RedactSecrets: w.redactSecrets, Excerpts: w.excerpts}
	if event.GenAI != nil && event.GenAI.Output != nil && browserChatHarnesses[event.Harness.Name] {
		opts.GenAIOutputLimit = asymptoteobserve.ChatAnswerStringLimit
		event.Raw = withoutRawAnswer(event.Raw)
	}
	event.Base = asymptoteobserve.PrepareEventForWrite(event.Base, w.maxEventBytes, opts)
	return event
}

// A claude.ai, chatgpt.com, perplexity.ai or gemini.google.com answer is what a browser chat event
// is about, and most run past the 4 KB content limit the rest of gen_ai keeps, so the log keeps
// asymptoteobserve.ChatAnswerStringLimit of it. A coding agent's reply rarely needs more, and its
// OTLP gen_ai fields can carry whole message histories.
var browserChatHarnesses = map[string]bool{
	asymptoteobserve.HarnessClaudeWeb: true, asymptoteobserve.HarnessChatGPTWeb: true,
	asymptoteobserve.HarnessPerplexityWeb: true, asymptoteobserve.HarnessGeminiWeb: true,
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

// In system mode the collector runs as root, while agent hooks append to the
// same runtime log as the console user, so the shared runtime files must stay
// writable by both regardless of which process creates them first. A user-mode
// collector writes a log inside its user's home, which is private (0600 in a
// 0700 directory): asymptoteobserve.RuntimeLogModes decides from the path,
// identically in all three writers.
const runtimeFileMode = asymptoteobserve.SharedRuntimeLogFileMode
