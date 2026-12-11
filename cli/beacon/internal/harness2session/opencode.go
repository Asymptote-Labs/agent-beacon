package harness2session

import (
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/opencodesession"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

// mapOpenCode maps OpenCode's `run --format json` stream. Each line is
//
//	{"type": <event>, "timestamp": <ms>, "sessionID": ..., "part": {...}}
//
// where the part is the message part OpenCode stores, in the shape it stores it
// (packages/opencode/src/cli/cmd/run.ts emits it as is). Only finished parts are emitted: a text or
// reasoning part once it has an end time, a tool part once it completed or failed, and a step's
// usage when the step finishes. The prompt is not in the stream -- it is an argument to
// `opencode run` -- so a rollout here has no prompt.submitted.
func (m *mapper) mapOpenCode(lines []Line) {
	for i, line := range lines {
		ts, _ := num(line.Object, "timestamp")
		if i == 0 {
			m.emitStarted(line, ts, schema.FidelityInferred)
		}
		if !m.emits(line) {
			continue
		}
		part := object(line.Object, "part")
		switch str(line.Object, "type") {
		case "text":
			m.emitText(line, ts, "agent.message", "assistant", str(part, "text"))
		case "reasoning":
			m.emitText(line, ts, "agent.reasoning", "reasoning", str(part, "text"))
		case "tool_use":
			m.emitOpenCodeTool(line, ts, part)
		case "step_finish":
			m.emitUsage(line, ts, openCodeUsage(part))
		case "error":
			errObj := object(line.Object, "error")
			m.emitError(line, ts, schema.SeverityHigh, str(errObj, "name"), asymptoteobserve.FirstNonBlank(str(object(errObj, "data"), "message"), str(errObj, "message")))
		}
	}
}

func (m *mapper) emitOpenCodeTool(line Line, ts int64, part map[string]interface{}) {
	state := object(part, "state")
	name := asymptoteobserve.FirstNonEmpty(str(part, "tool"), "unknown")
	status := str(state, "status")
	if end := positive(object(state, "time"), "end"); end > 0 {
		ts = end
	}
	args := object(state, "input")
	class := toolclass.Harness2.Classify(toolclass.Call{Name: name, Failed: status == "error"})
	ev := m.base(line, ts, class.Action, class.Severity, schema.FidelityObserved, class.Message)
	var result interface{}
	if output, ok := state["output"]; ok && output != nil {
		result = output
	}
	var callArgs interface{}
	if len(args) > 0 {
		callArgs = args
	}
	toolCall(&ev, name, asymptoteobserve.FirstNonEmpty(str(part, "callID"), str(part, "id")), callArgs, result)
	opencodesession.ApplyToolPart(&ev, class, name, args, result, object(state, "metadata"))
	if text := str(state, "error"); class.Failed && text != "" {
		ev.Raw["error_message"] = text
	}
	m.append(line, "tool."+asymptoteobserve.FirstNonEmpty(str(part, "callID"), str(part, "id")), ev)
}

// openCodeUsage reads a finished step's tokens and cost. The step carries the counts OpenCode
// stores on its message, in the stored shape, so it is read as the OpenCode session collector reads
// a stored message (asymptoteobserve.OpenCodeUsage, legacyWithoutTotal).
func openCodeUsage(part map[string]interface{}) *schema.GenAIUsageInfo {
	tokens := object(part, "tokens")
	cache := object(tokens, "cache")
	cost, _ := part["cost"].(float64)
	return asymptoteobserve.OpenCodeUsage(asymptoteobserve.OpenCodeTokens{
		Input:      positive(tokens, "input"),
		Output:     positive(tokens, "output"),
		Reasoning:  positive(tokens, "reasoning"),
		CacheRead:  positive(cache, "read"),
		CacheWrite: positive(cache, "write"),
		Total:      positive(tokens, "total"),
	}, cost, true)
}
