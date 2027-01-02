package cmd

import (
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Which Claude Code agent did something, and what agents tell each other.
//
// A subagent's hooks carry the parent's session_id, so the session alone cannot say which of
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
	if agent := read(input); agent != nil {
		genAIOf(event).Agent = agent
	}
}

// claudeAgentTool reports whether a Claude Code tool starts an agent or carries a message between
// agents: Agent (Task before 2.1), SendMessage, and SubagentHandback, which a subagent in auto mode
// returns its answer with.
func claudeAgentTool(name string) bool {
	switch name {
	case "Agent", "Task", "SendMessage", "SubagentHandback":
		return true
	}
	return false
}

// claudeAgentResultKeys are the parts of an agent call's result that say which agent it started or
// reached and how that went.
var claudeAgentResultKeys = []string{"agentId", "agentType", "agent_id", "agent_type", "teammate_id", "name", "team_name", "resolvedModel", "status", "success"}

// applyClaudeAgentTool keeps what a call between agents says: the task and role a subagent was
// given, the message and who it was for, and which agent the call started. Every other built-in
// tool's target has a field of its own; these have none, and without them the line says only that
// some agent was told something. The rest of the result is left out: it repeats the prompt, and the
// subagent's reply is on its subagent.stopped event.
func applyClaudeAgentTool(event *asymptoteobserve.Event, toolName string, toolInput, toolResponse map[string]interface{}) {
	if !claudeAgentTool(toolName) {
		return
	}
	result := map[string]interface{}{}
	for _, key := range claudeAgentResultKeys {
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
