package cmd

import (
	"slices"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Which of a session's agents did something, and what agents tell each other.
//
// A Claude Code subagent's hooks carry the parent's session_id, so the session alone cannot say which of
// several agents working at once ran a command. The payload can: every hook that fires inside a
// subagent or an in-process teammate names it in agent_id and agent_type (measured on 2.1.358).
// The same id is agentId in the result of the Agent call that started it, which is what joins a
// subagent's events to the call, and through the call's own agent to the agent that made it.

// claudeAgent is the agent a Claude Code payload says it fired in, or nil for the main agent. A
// session started with --agent names its main agent's type and no id. The values are the ones
// session sync reads from the transcript, so both paths name one agent the same way.
func claudeAgent(input map[string]interface{}) *asymptoteobserve.GenAIAgentInfo {
	agent := asymptoteobserve.GenAIAgentInfo{ID: getFirstID(input, "agent_id"), Name: getFirstStr(input, "agent_type")}
	if agent == (asymptoteobserve.GenAIAgentInfo{}) {
		return nil
	}
	return &agent
}

// setAgent records the agent platform's payload fired in as gen_ai.agent (hookPlatform.agent),
// unless the mapper set one.
func setAgent(event *asymptoteobserve.Event, input map[string]interface{}, platform string) {
	read := platformOf(platform).agent
	if read == nil || (event.GenAI != nil && event.GenAI.Agent != nil) {
		return
	}
	agent := read(input)
	if agent == nil {
		return
	}
	genAIOf(event).Agent = agent
	// The schema has no field for the agent that started this one, which Copilot CLI names.
	if parent := getFirstID(input, "parent_agent_id", "parentAgentId"); parent != "" {
		addRaw(event, map[string]interface{}{"agent": map[string]interface{}{"parent_id": parent}})
	}
}

// subagentOf is the subagent a Codex, Copilot CLI or Qwen Code payload says it fired in, or nil for the
// main agent, whose payloads carry no agent id. Copilot CLI's SubagentStart names the agent without
// its type, and may come without an id.
func subagentOf(input map[string]interface{}) *asymptoteobserve.GenAIAgentInfo {
	agent := asymptoteobserve.GenAIAgentInfo{
		ID:   getFirstID(input, "agent_id", "agentId"),
		Name: getFirstStr(input, "agent_type", "agentType", "agent_name", "agentName"),
	}
	if agent == (asymptoteobserve.GenAIAgentInfo{}) {
		return nil
	}
	return &agent
}

// kimiAgent is the subagent a Kimi Code payload says it fired in. Every hook of an agent's own
// carries agent_id, the main agent's too, as "main"; SubagentStart and SubagentStop carry only the
// subagent's agent_name, so nothing joins them to its tool calls by id.
func kimiAgent(input map[string]interface{}) *asymptoteobserve.GenAIAgentInfo {
	agent := subagentOf(input)
	if agent == nil || agent.ID == "main" {
		return nil
	}
	return agent
}

// The tools that start an agent or carry a message between agents, as each runtime's hooks name
// them.
var (
	// Agent was Task before Claude Code 2.1; a subagent in auto mode returns its answer with
	// SubagentHandback.
	claudeAgentTools = []string{"Agent", "Task", "SendMessage", "SubagentHandback"}
	// Copilot CLI reports its task tool under Claude Code's name for it, Agent, to the hooks Beacon
	// registers; the others keep their own names.
	copilotAgentTools = []string{"Agent", "Task", "task", "write_agent", "read_agent"}
	// agent was task in earlier Qwen Code releases.
	qwenAgentTools   = []string{"agent", "task", "send_message"}
	kimiAgentTools   = []string{"Agent", "AgentSwarm"}
	cursorAgentTools = []string{"Task"}
	hermesAgentTools = []string{"delegate_task"}
)

// agentCallResultKeys are the parts of an agent call's result that say which agent it started or
// reached and how that went.
var agentCallResultKeys = []string{"agentId", "agentType", "agent_id", "agent_type", "teammate_id", "name", "team_name", "resolvedModel", "status", "success"}

// agentCalls is a hookPlatform.toolCall that keeps the calls of the named tools (keepAgentCall).
func agentCalls(tools []string) func(event *asymptoteobserve.Event, toolName string, toolInput, toolResponse map[string]interface{}) {
	return func(event *asymptoteobserve.Event, toolName string, toolInput, toolResponse map[string]interface{}) {
		if slices.Contains(tools, toolName) {
			keepAgentCall(event, toolName, toolInput, toolResponse)
		}
	}
}

// keepAgentCall keeps what a call between agents says: the task and role a subagent was
// given, the message and who it was for, and which agent the call started. Every other built-in
// tool's target has a field of its own; these have none, and without them the line says only that
// some agent was told something. The rest of the result is left out: it repeats the prompt, and the
// subagent's reply is on its subagent.stopped event.
func keepAgentCall(event *asymptoteobserve.Event, toolName string, toolInput, toolResponse map[string]interface{}) {
	result := map[string]interface{}{}
	for _, key := range agentCallResultKeys {
		if value, ok := toolResponse[key]; ok {
			result[key] = value
		}
	}
	if len(toolInput) == 0 && len(result) == 0 {
		return
	}
	call := toolCallOf(event)
	event.GenAI.Tool.Name = toolName
	if len(toolInput) > 0 {
		call.Arguments = toolInput
	}
	if len(result) > 0 {
		call.Result = result
	}
}
