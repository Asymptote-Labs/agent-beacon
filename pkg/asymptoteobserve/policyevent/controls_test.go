package policyevent

import (
	"strings"
	"testing"

	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/controlset"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

// Five agent controls (allow or deny lists of MCP servers, skills, models or harnesses), each as
// the policy rule controlset.Expression writes for it, which beacon-mdr stores byte for byte. A
// backtest and `beacon rules eval --live-visible` run that rule on the event FromEnforceRequest
// builds from an enforcement request, so on it the rule must decide as the hooks and the edge
// decide live: controlset.Violation on the spellings of the value the request names.
var controlRules = []struct {
	target, listMode string
	entries          []string
}{
	{controlset.TargetMCPServer, controlset.ListAllow, []string{"github", "linear-*"}},
	{controlset.TargetModel, controlset.ListDeny, []string{"gpt-4o", "o1"}},
	{controlset.TargetHarness, controlset.ListAllow, []string{"claude_code", "cursor"}},
	{controlset.TargetSkill, controlset.ListDeny, []string{"deploy", "internal-*"}},
	{controlset.TargetModel, controlset.ListAllow, []string{}},
}

// controlValue is e's value of a control's target.
func controlValue(e obs.Event, target string) string {
	switch target {
	case controlset.TargetMCPServer:
		if e.MCP != nil {
			return e.MCP.Server
		}
	case controlset.TargetSkill:
		if e.Skill != nil {
			return e.Skill.Name
		}
	case controlset.TargetModel:
		return e.Model
	case controlset.TargetHarness:
		return e.Harness.Name
	}
	return ""
}

// listOf is a control's list as the platform matches it: an exact name, or a prefix.
func listOf(entries []string) func(string) bool {
	return func(name string) bool {
		for _, entry := range entries {
			if p, ok := strings.CutSuffix(entry, "*"); ok && strings.HasPrefix(name, p) || entry == name {
				return true
			}
		}
		return false
	}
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
	// A model or harness control's rules look at the prompts (and tool calls) of a session, which
	// carry its model, as the hooks stop a session on a blocked model at its next prompt.
	prompt := func(harness, model string) EnforceRequest {
		return EnforceRequest{Phase: PhasePrompt, Harness: harness, SessionID: "s1", Prompt: "hi", Model: model}
	}
	cursorMCP := EnforceRequest{Phase: PhaseTool, Harness: "cursor", ToolName: "query", ToolKind: "mcp", MCPServer: "linear-eu", MCPTool: "query"}

	// want[i] is the verdict of controlRules[i]: whether it applies (its event_kind) and matches.
	cases := []struct {
		name string
		r    EnforceRequest
		want [5]bool
	}{
		{"listed MCP server", mcpCall("claude", "mcp__github__create_issue"), [5]bool{}},
		{"prefix-listed MCP server on an unlisted harness", mcpCall("codex", "mcp__linear-us__list"), [5]bool{2: true}},
		{"Cursor MCP server named by the request", cursorMCP, [5]bool{}},
		{"unlisted MCP server", mcpCall("claude", "mcp__slack__post"), [5]bool{0: true}},
		{"denied skill tool", skillCall("deploy"), [5]bool{3: true}},
		{"prefix-denied skill tool", skillCall("internal-release"), [5]bool{3: true}},
		{"other skill tool", skillCall("review"), [5]bool{}},
		{"typed denied skill", typedSkill("deploy"), [5]bool{3: true}},
		{"typed other skill", typedSkill("review"), [5]bool{}},
		{"plain prompt", EnforceRequest{Phase: PhasePrompt, Harness: "claude", Prompt: "deploy it"}, [5]bool{}},
		{"denied model on an allowed harness", prompt("claude", "gpt-4o"), [5]bool{1: true, 4: true}},
		{"other model on an allowed harness", prompt("cursor", "claude-sonnet-4-5"), [5]bool{4: true}},
		{"unlisted harness", prompt("codex", "o3"), [5]bool{2: true, 4: true}},
		{"prompt without a model", prompt("claude", ""), [5]bool{}},
		{"Claude Code's context marker on a denied model", prompt("claude", "o1[1m]"), [5]bool{1: true, 4: true}},
		{"Cursor's effort on a denied model", prompt("cursor", "gpt-4o-high"), [5]bool{1: true, 4: true}},
		{"Cursor's effort and context marker", prompt("cursor", "gpt-4o-xhigh[1m]"), [5]bool{1: true, 4: true}},
		{"another harness's effort is part of the name", prompt("claude", "gpt-4o-high"), [5]bool{4: true}},
		{"a denied model's tool call", EnforceRequest{Phase: PhaseTool, Harness: "claude", SessionID: "s1", ToolName: "mcp__github__x", Model: "o1"}, [5]bool{1: true, 4: true}},
		// A session's start is where the hooks decide a model or harness, but only a session rule,
		// which looks at the whole session after the fact, sees one: no control's rule applies.
		{"a session's start", EnforceRequest{Phase: PhaseSession, Harness: "codex", SessionID: "s1", Model: "o1"}, [5]bool{}},
		{"a plugin's copy of a denied skill tool", skillCall("plugin:deploy"), [5]bool{3: true}},
		{"a nested skill denied by prefix", skillCall("apps/web:internal-release"), [5]bool{3: true}},
		{"a typed plugin skill", typedSkill("plugin:deploy"), [5]bool{3: true}},
		{"the part before a colon is not the skill", skillCall("deploy:notes"), [5]bool{}},
	}
	type rule struct {
		name       string
		eventKinds []string
		eval       func(obs.Event) (bool, error)
	}
	applies := func(kinds []string, e obs.Event) bool {
		for _, kind := range kinds {
			if Applies(kind, e) {
				return true
			}
		}
		return false
	}
	rules := make([]rule, len(controlRules))
	for i, c := range controlRules {
		expr, err := controlset.Expression(c.target, c.listMode, c.entries)
		if err != nil {
			t.Fatal(err)
		}
		prog, err := threatrules.CompileMatch(expr)
		if err != nil {
			t.Fatalf("%s: CompileMatch: %v", expr, err)
		}
		rules[i] = rule{name: expr, eventKinds: controlset.EventKinds(c.target), eval: func(e obs.Event) (bool, error) { return threatrules.EvalMatch(prog, e) }}
	}
	for _, c := range cases {
		e, err := FromEnforceRequest(c.r)
		if err != nil {
			t.Fatalf("%s: FromEnforceRequest: %v", c.name, err)
		}
		for i, rule := range rules {
			got := false
			if applies(rule.eventKinds, e) {
				matched, err := rule.eval(e)
				if err != nil {
					t.Fatalf("%s / %s: EvalMatch: %v", c.name, rule.name, err)
				}
				got = matched
				control := controlRules[i]
				spellings := controlset.Spellings(control.target, controlValue(e, control.target), e.Harness.Name == "cursor")
				if live, _ := controlset.Violation(control.target, control.listMode, spellings, listOf(control.entries)); live != got {
					t.Errorf("%s / %s: the rule says %v, the list on %q says %v", c.name, rule.name, got, spellings, live)
				}
			}
			if got != c.want[i] {
				t.Errorf("%s / %s: verdict = %v, want %v", c.name, rule.name, got, c.want[i])
			}
		}
	}
}

// A session request reads as the session's start, which only a session rule (the whole session,
// every event of it) sees: no prompt or tool-call rule decides it.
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
	if !Applies("session", e) || Applies("prompt", e) || Applies("tool_call", e) {
		t.Error("a session start must be decided by session rules alone")
	}
	prompt, _ := FromEnforceRequest(EnforceRequest{Phase: PhasePrompt, Harness: "codex", Prompt: "hi", Model: "gpt-5"})
	if !Applies("session", prompt) {
		t.Error("a session rule, on the whole session, does not apply to its prompt")
	}
	if prompt.Model != "gpt-5" {
		t.Errorf("prompt model = %q, want the request's", prompt.Model)
	}
	for kind, want := range map[string]bool{"prompt": true, "tool_call": true, "session": true, "any": false, "": false, "sessions": false} {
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
