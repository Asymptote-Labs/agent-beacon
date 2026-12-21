// Package claudeotel builds the environment that sends Claude Code's OpenTelemetry export to a
// Beacon collector. `beacon ci` lays it over a CI job's environment and `beacon endpoint` writes it
// into Claude Code's settings.json, so both send every signal to the same place.
package claudeotel

import "strings"

// protocol is the one Beacon's collector endpoint speaks.
const protocol = "grpc"

var signals = []string{"LOGS", "METRICS", "TRACES"}

// MetricsTemporalityKey is the variable that chooses delta or cumulative metrics. OTLPEnv sets delta;
// an endpoint whose administrator chose cumulative replaces it.
const MetricsTemporalityKey = "OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE"

// OTLPEnv returns the variables that send Claude Code's logs, metrics and traces to endpoint.
//
// caller is the environment Claude Code would otherwise run with. Claude Code lets a per-signal
// endpoint or protocol replace the generic one, merges per-signal headers into the generic ones, and
// sends detailed beta tracing to BETA_TRACING_ENDPOINT instead of through its exporters. Any of these
// set there would send a signal past the collector, or hand the collector credentials meant for
// another one, so each that caller sets is cancelled here: Claude Code and the OpenTelemetry SDK treat
// an empty value as unset. Variables caller leaves unset are not written, so nothing new reaches
// other programs that inherit the result.
func OTLPEnv(endpoint string, caller map[string]string) map[string]string {
	env := map[string]string{
		"CLAUDE_CODE_ENABLE_TELEMETRY": "1",
		"OTEL_LOGS_EXPORTER":           "otlp",
		"OTEL_METRICS_EXPORTER":        "otlp",
		// Delta temporality keeps token usage counters per-interval so downstream
		// aggregation can sum datapoints without deduping cumulative series.
		MetricsTemporalityKey:         "delta",
		"OTEL_EXPORTER_OTLP_PROTOCOL": protocol,
		"OTEL_EXPORTER_OTLP_ENDPOINT": endpoint,
		// Tool details expose the command, file path, URL, search pattern, and MCP
		// identity/arguments needed to reconstruct agent activity from OTel events.
		"OTEL_LOG_TOOL_DETAILS": "1",
		"OTEL_LOG_USER_PROMPTS": "1",
	}
	override := func(key, value string) {
		if strings.TrimSpace(caller[key]) != "" {
			env[key] = value
		}
	}
	override("OTEL_EXPORTER_OTLP_HEADERS", "")
	for _, signal := range signals {
		override("OTEL_EXPORTER_OTLP_"+signal+"_PROTOCOL", protocol)
		override("OTEL_EXPORTER_OTLP_"+signal+"_HEADERS", "")
	}
	for _, key := range RedirectKeys() {
		override(key, "")
	}
	return env
}

// PinnedEnv returns the variables for an administrator's layer of Claude Code's settings (its
// managed settings), which a person's own settings and shell cannot override. OTLPEnv cancels only
// the routing variables the caller sets; an administrator's layer applies to people whose settings
// it cannot see, so this cancels every one of them, set or not. Claude Code and the OpenTelemetry
// SDK treat an empty value as unset, and a per-signal value set in managed settings is never
// replaced by a person's, so no signal can be sent past the collector and no other backend's
// credentials reach it.
func PinnedEnv(endpoint string) map[string]string {
	everything := map[string]string{"OTEL_EXPORTER_OTLP_HEADERS": "set"}
	for _, signal := range signals {
		everything["OTEL_EXPORTER_OTLP_"+signal+"_PROTOCOL"] = "set"
		everything["OTEL_EXPORTER_OTLP_"+signal+"_HEADERS"] = "set"
	}
	for _, key := range RedirectKeys() {
		everything[key] = "set"
	}
	return OTLPEnv(endpoint, everything)
}

// OmitContent turns off the prompt text and tool details OTLPEnv and PinnedEnv ask Claude Code to
// export (Beacon's --runtime-telemetry-content metadata). Claude Code then logs a prompt's length
// in place of its text and leaves out tool parameters; the rest of the export is unchanged.
func OmitContent(env map[string]string) {
	env["OTEL_LOG_USER_PROMPTS"] = "0"
	env["OTEL_LOG_TOOL_DETAILS"] = "0"
}

// ModelContextContentLimit is the inline content limit Beacon sets for Claude Code with
// --claude-capture-model-context. A request body lists the conversation and system prompt before
// the tools array, and Claude Code puts MCP tools after its built-in ones, so at its default limit
// the MCP tools are the first thing cut. In a one-prompt session they already start about 72 KB in;
// the first request of a session is the one that matters, since the collector lists each tool once
// per session.
const ModelContextContentLimit = "262144"

// RedirectKeys are the variables that send a Claude Code signal somewhere other than
// OTEL_EXPORTER_OTLP_ENDPOINT.
func RedirectKeys() []string {
	keys := make([]string, 0, len(signals)+1)
	for _, signal := range signals {
		keys = append(keys, "OTEL_EXPORTER_OTLP_"+signal+"_ENDPOINT")
	}
	return append(keys, "BETA_TRACING_ENDPOINT")
}

// InlineRawBodies reports whether an OTEL_LOG_RAW_API_BODIES value has Claude Code put API bodies
// inline in its log events, rather than leave them off or write them to files Beacon never reads.
func InlineRawBodies(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true":
		return true
	}
	return false
}
