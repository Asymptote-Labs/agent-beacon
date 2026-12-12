package mcpaudit

import (
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

type outcome uint8

const (
	outcomeUnknown outcome = iota
	outcomeSucceeded
	outcomeFailed
	outcomeConflicting
)

// callOutcome keeps positive and negative outcome evidence independently. Hook
// pairs are weaker evidence and only resolve an otherwise unknown outcome.
type callOutcome struct {
	succeeded, failed     bool
	hookStart, hookResult time.Time
}

func (o *callOutcome) observe(event schema.Event, agent string, at time.Time) {
	action := event.Event.Action
	failed := action == "tool.failed" || (event.Error != nil && (event.Error.Type == asymptoteobserve.ToolFailedErrorType || event.Error.Type == "tool_error"))
	succeeded := false
	if event.MCP != nil && event.MCP.Success != nil {
		failed = failed || !*event.MCP.Success
		succeeded = *event.MCP.Success
	} else if action == "tool.completed" || action == "mcp.tool_invoked" {
		// A text result (Codex's rollout output, for one) says nothing about the
		// outcome; only a structured MCP result does.
		structured, resultFailed := recordedToolResult(event.GenAI)
		failed = failed || resultFailed
		succeeded = !failed && (action == "tool.completed" || structured)
	}
	o.failed = o.failed || failed
	o.succeeded = o.succeeded || succeeded

	// Claude Code hooks write tool.invoked before the call and, on success,
	// mcp.tool_invoked afterwards, even when result content is not retained.
	// A transcript's identical MCP action is a start, not a completion.
	if agent == "claude_code" && event.Harness.CollectionMethod == asymptoteobserve.CollectionMethodHook {
		switch action {
		case "tool.invoked":
			o.hookStart = earlier(o.hookStart, at)
		case "mcp.tool_invoked":
			if at.After(o.hookResult) {
				o.hookResult = at
			}
		}
	}
}

func (o callOutcome) resolve() outcome {
	switch {
	case o.succeeded && o.failed:
		return outcomeConflicting
	case o.failed:
		return outcomeFailed
	case o.succeeded:
		return outcomeSucceeded
	case !o.hookStart.IsZero() && !o.hookResult.Before(o.hookStart):
		return outcomeSucceeded
	default:
		return outcomeUnknown
	}
}

func recordedToolResult(genAI *schema.GenAIInfo) (structured, failed bool) {
	if genAI == nil || genAI.Tool == nil || genAI.Tool.Call == nil || genAI.Tool.Call.Result == nil {
		return false, false
	}
	// Only inspect MCP's structured error flag. Never infer failure from
	// prose output, nor pass result content to the report.
	if object, ok := genAI.Tool.Call.Result.(map[string]interface{}); ok {
		isError, _ := object["isError"].(bool)
		return true, isError
	}
	return false, false
}
