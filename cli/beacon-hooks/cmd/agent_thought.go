package cmd

import (
	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

var agentThoughtCmd = &cobra.Command{
	Use:   "agent-thought",
	Short: "Record agent reasoning output for local endpoint telemetry",
	Long: `afterAgentThought hook - triggered when the agent completes a thinking block.
Records the aggregated reasoning text as local endpoint telemetry.`,
	Run: runAgentThought,
}

func init() {
	rootCmd.AddCommand(agentThoughtCmd)
}

func runAgentThought(cmd *cobra.Command, args []string) {
	input, err := readStdinJSON()
	if err != nil {
		outputJSON(hookNoopResponse())
		return
	}

	sessionID := resolveSessionID(input, platformFlag)
	logger := newHookLogger("agent-thought", platformFlag, sessionID)
	logger.Debug("Agent thought observed")

	text := getFirstStr(input, "text", "thought", "thinking")
	if text == "" {
		outputJSON(hookNoopResponse())
		return
	}

	event := sessionEvent(sessionID, input)
	setOutput(event, reasoningOutputMessages(text), text)
	if meta := thoughtMetadataFields(input); len(meta) > 0 {
		event.Raw = map[string]interface{}{platformFlag: meta}
	}
	emitEndpointEvent(logger, "agent.reasoning", "session", "info", "Agent reasoning captured", input, event)
	outputJSON(hookNoopResponse())
}

// reasoningOutputMessages wraps reasoning text in the OpenTelemetry GenAI
// output-messages shape (a single assistant message with a reasoning part), so
// hook-captured reasoning matches what semconv-native OTLP sources emit.
func reasoningOutputMessages(text string) []interface{} {
	return asymptoteobserve.ReasoningOutputMessages(text)
}

// thoughtMetadataFields extracts the non-content afterAgentThought payload
// metadata worth retaining; the reasoning text itself is excluded because it
// already lives in gen_ai.output.messages.
func thoughtMetadataFields(input map[string]interface{}) map[string]interface{} {
	meta := map[string]interface{}{}
	if duration, ok := firstToolIntAcross([]map[string]interface{}{input}, "duration_ms", "durationMs"); ok {
		meta["duration_ms"] = duration
	}
	if generationID := getFirstStr(input, "generation_id", "generationId"); generationID != "" {
		meta["generation_id"] = generationID
	}
	return meta
}
