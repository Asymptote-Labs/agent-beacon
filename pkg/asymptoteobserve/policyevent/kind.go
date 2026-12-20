// Package policyevent says which Beacon events a policy rule applies to, which of them today's
// enforcement hooks send to the edge, and how an edge enforce request reads as the Event the
// telemetry hooks write for the same hook input, so one CEL rule means the same live and in
// history.
package policyevent

import (
	"strings"

	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Kind is a policy rule's event_kind (beacon-mdr policy_rules.event_kind), less "any".
type Kind string

const (
	KindPrompt   Kind = "prompt"
	KindToolCall Kind = "tool_call"
)

// EventKindAny is the event_kind of a rule that applies to prompts and tool calls alike.
const EventKindAny = "any"

// promptAction is the action every writer records a user prompt under.
const promptAction = "prompt.submitted"

// callActions are the actions that report a tool being called: the actions the action table
// (asymptoteobserve actionPhases, action.go) lists as a tool call's invocation or as its result
// phase -- the result phase being each writer's record of the call itself, with its target
// (command.executed + command.command, file.* + file.path, mcp.tool_invoked + mcp.server/tool),
// which a gateway also writes for the model's request (spec/threat-rules/SPEC.md "Requested and
// executed actions"). Completion and failure phases (tool.completed, tool.execute.after,
// tool.execution_complete, tool.result, tool.failed) report only an outcome and are excluded.
var callActions = map[string]bool{
	"tool.invoked":           true,
	"tool.started":           true,
	"tool.call":              true,
	"tool.execute.before":    true,
	"tool.execution_start":   true,
	"command.invoked":        true,
	"command.execute.before": true,
	"mcp.tool_call":          true,
	"command.executed":       true,
	"file.read":              true,
	"file.modified":          true,
	"file.created":           true,
	"file.deleted":           true,
	"mcp.tool_invoked":       true,
}

// KindOf classifies e as a prompt, a tool call, or neither ("").
func KindOf(e obs.Event) Kind {
	action := strings.ToLower(strings.TrimSpace(e.Event.Action))
	kind := KindOfAction(action)
	if kind == KindToolCall && gatewayResult(e, action) {
		return ""
	}
	return kind
}

// KindOfAction returns the kind of event an event action can be: a prompt, a tool call, or
// neither (""). An event with a tool-call action can still be neither, a gateway's record of a
// tool result (KindOf).
func KindOfAction(action string) Kind {
	action = strings.ToLower(strings.TrimSpace(action))
	switch {
	case action == promptAction:
		return KindPrompt
	case callActions[action]:
		return KindToolCall
	}
	return ""
}

// gatewayResult reports a record, read off the traffic between a runtime and its model (a gateway
// or proxy), of a tool result carried back to the model: file.read or mcp.tool_invoked without the
// call's target (SPEC.md "Requested and executed actions"). The missing target is what tells it
// from the call. Its result text is not: metadata-only forwarding drops that (StripToMetadata),
// and the record is still a result.
func gatewayResult(e obs.Event, action string) bool {
	switch strings.TrimSpace(e.Harness.CollectionMethod) {
	case obs.CollectionMethodGateway, obs.CollectionMethodProxy:
	default:
		return false
	}
	switch action {
	case "file.read":
		return e.File == nil || e.File.Path == ""
	case "mcp.tool_invoked":
		return e.MCP == nil || (e.MCP.Server == "" && e.MCP.Tool == "")
	}
	return false
}

// Applies reports whether a rule with event_kind eventKind ("prompt", "tool_call" or "any")
// applies to e. An unknown event_kind applies to nothing.
func Applies(eventKind string, e obs.Event) bool {
	kind := KindOf(e)
	if kind == "" {
		return false
	}
	if eventKind == EventKindAny {
		return true
	}
	return Kind(eventKind) == kind
}
