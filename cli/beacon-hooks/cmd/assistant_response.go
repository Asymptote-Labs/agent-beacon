package cmd

import (
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// stopAssistantResponse is the agent's final reply as this platform's Stop payload reports it
// (hookPlatform.stopReply), or "" when the payload carries none: a turn that ended on a tool call,
// an interrupt, or a runtime that reports no reply at all.
func stopAssistantResponse(platform string, input map[string]interface{}) string {
	if reply := platformOf(platform).stopReply; reply != nil {
		return reply(input)
	}
	return ""
}

// emitStopAssistantResponse records the reply a Stop payload carries, if any.
//
// The shared stop command records that a turn finished. Without this, what the agent said at the
// end of it -- the half of a session prompt.submitted does not cover -- reached the log only when
// someone later ran the runtime's session sync, and never on a runtime without one.
func emitStopAssistantResponse(logger *logging.Logger, input map[string]interface{}, sessionID string) {
	emitAssistantMessage(logger, input, sessionEvent(sessionID, input), stopAssistantResponse(platformFlag, input))
}

// emitAssistantMessage writes one `agent.message` event carrying text as the assistant's reply.
//
// Every hook-side capture of a reply goes through here so they share one shape: the text in the
// OTel GenAI output-messages form with the retention marker beside it, exactly as agent-thought
// writes reasoning, under the action the session-store mappers already use for the same text. A
// reader that understands one capture path understands all of them. Empty or blank text writes
// nothing: an empty agent.message would assert the agent answered with nothing, which is different
// from the runtime not reporting an answer.
func emitAssistantMessage(logger *logging.Logger, input map[string]interface{}, event *asymptoteobserve.Event, text string) {
	message := assistantMessageEvent(event, text)
	if message.action != "" {
		emitEndpointEvent(logger, message.action, message.severity, message.message, input, message.event)
	}
}

// assistantMessageEvent shares the reply shape with stream mappers that return events for writing.
func assistantMessageEvent(event *asymptoteobserve.Event, text string) normalizedEvent {
	if strings.TrimSpace(text) == "" {
		return normalizedEvent{}
	}
	if event == nil {
		event = &asymptoteobserve.Event{}
	}
	setOutput(event, asymptoteobserve.TextOutputMessages(text), text)
	return normalizedEvent{
		action: "agent.message", severity: "info",
		message: "Agent response captured", event: event,
	}
}
