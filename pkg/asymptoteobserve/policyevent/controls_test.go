package policyevent

import (
	"testing"

	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

// The five golden expressions of an agent control (an allow or deny list of MCP servers, skills,
// models or harnesses), byte for byte as beacon-mdr's SQL generator writes them. The enterprise
// hooks compile what the edge serves with threatrules.CompileMatch and evaluate it on the event
// FromEnforceRequest builds from the hook's own request, so each must compile and decide here.
var controlRules = []struct {
	name      string
	eventKind string
	expr      string
}{
	{"mcp_server allow [github, linear-*]", "tool_call", `e.mcp.server != "" && !(e.mcp.server in ["github"] || e.mcp.server.startsWith("linear-"))`},
	{"model deny [gpt-4o, o1]", "session", `e.model != "" && (e.model in ["gpt-4o", "o1"])`},
	{"harness allow [claude_code, cursor]", "session", `e.harness.name != "" && !(e.harness.name in ["claude_code", "cursor"])`},
	{"skill deny [deploy, internal-*]", "any", `e.skill.name != "" && (e.skill.name in ["deploy"] || e.skill.name.startsWith("internal-"))`},
	{"model allow []", "session", `e.model != ""`},
}

func TestControlRulesDecideOnEnforceRequests(t *testing.T) {
	mcpCall := func(harness, tool string) EnforceRequest {
		return EnforceRequest{Phase: PhaseTool, Harness: harness, SessionID: "s1", ToolName: tool, ToolInput: map[string]interface{}{"q": "x"}}
	}
	skillCall := func(skill string) EnforceRequest {
		return EnforceRequest{Phase: PhaseTool, Harness: "claude", SessionID: "s1", ToolName: "Skill", ToolInput: map[string]interface{}{"skill": skill}}
	}
	typedSkill := func(skill string) EnforceRequest {
		return EnforceRequest{Phase: PhasePrompt, Harness: "claude", SessionID: "s1", Prompt: "/" + skill + " now", Skill: skill}
	}
	session := func(harness, model string) EnforceRequest {
		return EnforceRequest{Phase: PhaseSession, Harness: harness, SessionID: "s1", Model: model}
	}
	cursorMCP := EnforceRequest{Phase: PhaseTool, Harness: "cursor", ToolName: "query", ToolKind: "mcp", MCPServer: "linear-eu", MCPTool: "query"}

	// want[i] is the verdict of controlRules[i]: whether it applies (its event_kind) and matches.
	cases := []struct {
		name string
		r    EnforceRequest
		want [5]bool
	}{
		{"listed MCP server", mcpCall("claude", "mcp__github__create_issue"), [5]bool{}},
		{"prefix-listed MCP server", mcpCall("codex", "mcp__linear-us__list"), [5]bool{}},
		{"Cursor MCP server named by the request", cursorMCP, [5]bool{}},
		{"unlisted MCP server", mcpCall("claude", "mcp__slack__post"), [5]bool{0: true}},
		{"denied skill tool", skillCall("deploy"), [5]bool{3: true}},
		{"prefix-denied skill tool", skillCall("internal-release"), [5]bool{3: true}},
		{"other skill tool", skillCall("review"), [5]bool{}},
		{"typed denied skill", typedSkill("deploy"), [5]bool{3: true}},
		{"typed other skill", typedSkill("review"), [5]bool{}},
		{"plain prompt", EnforceRequest{Phase: PhasePrompt, Harness: "claude", Prompt: "deploy it"}, [5]bool{}},
		{"denied model on an allowed harness", session("claude", "gpt-4o"), [5]bool{1: true, 4: true}},
		{"other model on an allowed harness", session("cursor", "claude-sonnet-4-5"), [5]bool{4: true}},
		{"unlisted harness", session("codex", "o3"), [5]bool{2: true, 4: true}},
		{"session without a model", session("claude", ""), [5]bool{}},
	}
	evals := make([]func(obs.Event) (bool, error), len(controlRules))
	for i, rule := range controlRules {
		prog, err := threatrules.CompileMatch(rule.expr)
		if err != nil {
			t.Fatalf("%s: CompileMatch: %v", rule.name, err)
		}
		evals[i] = func(e obs.Event) (bool, error) { return threatrules.EvalMatch(prog, e) }
	}
	for _, c := range cases {
		e, err := FromEnforceRequest(c.r)
		if err != nil {
			t.Fatalf("%s: FromEnforceRequest: %v", c.name, err)
		}
		for i, rule := range controlRules {
			got := false
			if Applies(rule.eventKind, e) {
				matched, err := evals[i](e)
				if err != nil {
					t.Fatalf("%s / %s: EvalMatch: %v", c.name, rule.name, err)
				}
				got = matched
			}
			if got != c.want[i] {
				t.Errorf("%s / %s: verdict = %v, want %v", c.name, rule.name, got, c.want[i])
			}
		}
	}
}

// A session rule applies to a session's start only, and "any" (prompts and tool calls) not to it,
// so a harness or model rule never fires on every prompt of a session.
func TestSessionRequestsAreSessions(t *testing.T) {
	e, err := FromEnforceRequest(EnforceRequest{Phase: PhaseSession, Harness: "codex", SessionID: "s1", Cwd: "/repo", Model: "gpt-5", Subject: &Subject{Hostname: "h", UserName: "u"}})
	if err != nil {
		t.Fatal(err)
	}
	if e.Event.Action != "session.started" || KindOf(e) != KindSession {
		t.Fatalf("action %q kind %q, want session.started and session", e.Event.Action, KindOf(e))
	}
	if e.Model != "gpt-5" || e.Harness.Name != obs.HarnessCodexCLI || e.Session == nil || e.Session.ID != "s1" || e.User.Name != "u" || e.Endpoint.Hostname != "h" {
		t.Fatalf("session event %+v", e)
	}
	if !Applies("session", e) || Applies("any", e) || Applies("prompt", e) || Applies("tool_call", e) {
		t.Error("a session start must be decided by session rules alone")
	}
	prompt, _ := FromEnforceRequest(EnforceRequest{Phase: PhasePrompt, Harness: "codex", Prompt: "hi", Model: "gpt-5"})
	if Applies("session", prompt) {
		t.Error("a session rule applies to a prompt")
	}
	if prompt.Model != "gpt-5" {
		t.Errorf("prompt model = %q, want the request's", prompt.Model)
	}
	for kind, want := range map[string]bool{"prompt": true, "tool_call": true, "session": true, "any": true, "": false, "sessions": false} {
		if ValidEventKind(kind) != want {
			t.Errorf("ValidEventKind(%q) = %v", kind, !want)
		}
	}
}

// The skill a request names wins over the one its call loads; a call that loads none names none.
func TestFromEnforceRequestSkill(t *testing.T) {
	for name, c := range map[string]struct {
		r    EnforceRequest
		want string
	}{
		"Skill tool":           {EnforceRequest{Phase: PhaseTool, Harness: "claude", ToolName: "Skill", ToolInput: map[string]interface{}{"skill": "pdf"}}, "pdf"},
		"Skill tool as JSON":   {EnforceRequest{Phase: PhaseTool, Harness: "cursor", ToolName: "Skill", ToolInput: `{"skill":"pdf"}`}, "pdf"},
		"request names it":     {EnforceRequest{Phase: PhaseTool, Harness: "claude", ToolName: "Skill", ToolInput: map[string]interface{}{"skill": "pdf"}, Skill: "docx"}, "docx"},
		"Pi-family skill read": {EnforceRequest{Phase: PhaseTool, Harness: "omp", ToolName: "read", ToolInput: map[string]interface{}{"path": "@skill://review/notes.md"}}, "review"},
		"Bash":                 {EnforceRequest{Phase: PhaseTool, Harness: "claude", ToolName: "Bash", ToolInput: map[string]interface{}{"command": "ls", "skill": "pdf"}}, ""},
		"typed prompt":         {EnforceRequest{Phase: PhasePrompt, Harness: "claude", Prompt: "/pdf", Skill: "pdf"}, "pdf"},
	} {
		e, err := FromEnforceRequest(c.r)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := ""
		if e.Skill != nil {
			got = e.Skill.Name
		}
		if got != c.want {
			t.Errorf("%s: skill = %q, want %q", name, got, c.want)
		}
	}
}
