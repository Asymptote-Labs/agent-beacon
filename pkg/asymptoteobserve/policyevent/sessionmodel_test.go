package policyevent

import (
	"testing"

	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func TestSessionModelsReadEachEventWithTheModelInForce(t *testing.T) {
	in := func(harness, session, action, model string) obs.Event {
		e := event(harness, obs.CollectionMethodHook, action)
		if session != "" {
			e.Session = &obs.SessionInfo{ID: session}
		}
		e.Model = model
		return e
	}
	steps := []struct {
		name string
		e    obs.Event
		want string
	}{
		{"Claude Code names the model at its start", in("claude_code", "s1", "session.started", "o1[1m]"), "o1[1m]"},
		{"and not on a prompt", in("claude_code", "s1", "prompt.submitted", ""), "o1[1m]"},
		{"nor on a tool call", in("claude_code", "s1", "mcp.tool_invoked", ""), "o1[1m]"},
		{"a reply is no request", in("claude_code", "s1", "agent.message", ""), ""},
		{"a connection names no model", in("claude_code", "s1", obs.ActionNetworkConnection, ""), ""},
		{"a background call's own model", in("claude_code", "s1", "tool.invoked", "claude-haiku-4-5"), "claude-haiku-4-5"},
		{"does not change the session's", in("claude_code", "s1", "prompt.submitted", ""), "o1[1m]"},
		{"another session has its own", in("claude_code", "s2", "prompt.submitted", ""), ""},
		{"the same id from another harness is another session", in("cursor", "s1", "prompt.submitted", ""), ""},
		{"an event outside any session", in("claude_code", "", "prompt.submitted", ""), ""},
		{"Codex starts on a model", in("codex_cli", "s3", "session.started", "gpt-5"), "gpt-5"},
		{"and a prompt names another", in("codex_cli", "s3", "prompt.submitted", "o3"), "o3"},
		{"which its later calls run on", in("codex_cli", "s3", "command.executed", ""), "o3"},
		{"a resumed session starts again", in("claude_code", "s1", "session.started", "claude-opus-4-6"), "claude-opus-4-6"},
		{"on the model it resumed with", in("claude_code", "s1", "prompt.submitted", ""), "claude-opus-4-6"},
	}
	var models SessionModels
	for _, step := range steps {
		if got := models.Read(step.e).Model; got != step.want {
			t.Errorf("%s: model = %q, want %q", step.name, got, step.want)
		}
	}
}
