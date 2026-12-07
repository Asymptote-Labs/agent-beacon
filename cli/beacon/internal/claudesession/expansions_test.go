package claudesession

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

// The lines are Claude Code 2.1.332 transcript entries, trimmed of the fields Beacon does not read.
// In each case the last line holds a body Claude Code expanded and sent the model as part of the
// turn: it has to reach e.gen_ai.system_instructions_text, named by where it came from, and nothing
// may record it, or the command's tags, as a prompt.
func TestMapExpandedBodiesAsSystemContext(t *testing.T) {
	const tail = `"timestamp":"2026-12-03T19:02:40.000Z","sessionId":"s","cwd":"/home/agent/project","version":"2.1.332"}`
	cases := []struct {
		name       string
		lines      []string
		parts      []string
		provenance map[string]interface{}
	}{
		{
			name: "custom command the person typed",
			lines: []string{
				`{"type":"user","message":{"role":"user","content":"<command-message>release-check</command-message>\n<command-name>/release-check</command-name>\n<command-args>Check the v2 branch.</command-args>"},"uuid":"c1","promptId":"p1",` + tail,
				`{"type":"user","isMeta":true,"message":{"role":"user","content":[{"type":"text","text":"Command body marker: run scripts/check.sh first.\nArguments: Check the v2 branch.\n\n"}]},"parentUuid":"c1","uuid":"m1","promptId":"p1",` + tail,
			},
			parts:      []string{"Command body marker: run scripts/check.sh first.\nArguments: Check the v2 branch."},
			provenance: map[string]interface{}{"command": "release-check", "args": "Check the v2 branch.", "via": "typed"},
		},
		{
			name: "MCP server prompt run as a command",
			lines: []string{
				`{"type":"user","message":{"role":"user","content":"<command-message>mcp__notes__probe</command-message>\n<command-name>/mcp__notes__probe</command-name>\n<command-args>task=triage</command-args>"},"uuid":"c1",` + tail,
				`{"type":"user","isMeta":true,"message":{"role":"user","content":[{"type":"text","text":"Prompt body marker from the notes server.\nTask: task=triage\n"}]},"parentUuid":"c1","uuid":"m1",` + tail,
			},
			parts: []string{"Prompt body marker from the notes server.\nTask: task=triage"},
			provenance: map[string]interface{}{
				"command": "mcp__notes__probe", "args": "task=triage", "via": "typed", "mcp_server": "notes", "mcp_prompt": "probe",
			},
		},
		{
			name: "skill the model invoked",
			lines: []string{
				`{"type":"assistant","message":{"id":"msg_1","role":"assistant","model":"claude-sonnet-4-5","content":[{"type":"tool_use","id":"toolu_01","name":"Skill","input":{"skill":"release-check"}}]},"uuid":"a1",` + tail,
				`{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_01","content":"Launching skill: release-check"}]},"parentUuid":"a1","uuid":"r1",` + tail,
				`{"type":"user","isMeta":true,"sourceToolUseID":"toolu_01","message":{"role":"user","content":[{"type":"text","text":"Base directory for this skill: /home/agent/project/.claude/skills/release-check\n\nSkill body marker.\n\n"}]},"parentUuid":"r1","uuid":"m1",` + tail,
			},
			parts: []string{"Base directory for this skill: /home/agent/project/.claude/skills/release-check\n\nSkill body marker."},
			provenance: map[string]interface{}{
				"command": "release-check", "via": "tool", "tool": "Skill", "tool_use_id": "toolu_01",
			},
		},
		{
			name: "command line run by a tool call",
			lines: []string{
				`{"type":"assistant","message":{"id":"msg_1","role":"assistant","model":"claude-sonnet-4-5","content":[{"type":"tool_use","id":"toolu_01","name":"SlashCommand","input":{"command":"/mcp__notes__probe task=triage"}}]},"uuid":"a1",` + tail,
				`{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_01","content":"Launching command: /mcp__notes__probe"}]},"parentUuid":"a1","uuid":"r1",` + tail,
				`{"type":"user","isMeta":true,"sourceToolUseID":"toolu_01","message":{"role":"user","content":[{"type":"text","text":"Prompt body marker from the notes server.\nTask: task=triage\n"}]},"parentUuid":"r1","uuid":"m1",` + tail,
			},
			parts: []string{"Prompt body marker from the notes server.\nTask: task=triage"},
			provenance: map[string]interface{}{
				"command": "mcp__notes__probe", "args": "task=triage", "via": "tool", "tool": "SlashCommand", "tool_use_id": "toolu_01",
				"mcp_server": "notes", "mcp_prompt": "probe",
			},
		},
		{
			name: "skill preloaded into a subagent",
			lines: []string{
				`{"type":"user","isSidechain":true,"agentId":"af4b","message":{"role":"user","content":"Review the repository conventions."},"uuid":"u1",` + tail,
				`{"type":"user","isMeta":true,"isSidechain":true,"agentId":"af4b","message":{"role":"user","content":[{"type":"text","text":"<command-message>release-check</command-message>\n<command-name>release-check</command-name>\n<skill-format>true</skill-format>"},{"type":"text","text":"Base directory for this skill: /home/agent/project/.claude/skills/release-check\n\nSkill body marker.\n\n"}]},"parentUuid":"u1","uuid":"m1",` + tail,
			},
			parts:      []string{"Base directory for this skill: /home/agent/project/.claude/skills/release-check\n\nSkill body marker."},
			provenance: map[string]interface{}{"command": "release-check", "via": "preloaded"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ref := SessionRef{ID: "s", Path: "/tmp/s.jsonl", ProjectPath: "/home/agent/project"}
			var context []schema.Event
			for _, item := range MapSession(ref, decodeFixture(t, tc.lines), MapOptions{SkipSessionStarted: true}) {
				switch item.Event.Event.Action {
				case "session.context":
					context = append(context, item.Event)
				case "prompt.submitted":
					if strings.Contains(item.Event.Prompt.Text, "<command-") || strings.Contains(item.Event.Prompt.Text, "marker") {
						t.Fatalf("prompt.submitted %q holds the command's tags or its body", item.Event.Prompt.Text)
					}
				}
			}
			if len(context) != 1 {
				t.Fatalf("mapped %d session.context events, want the body's one", len(context))
			}
			ev := context[0]
			want := &schema.SystemContextInfo{Kind: asymptoteobserve.SystemContextInstructions, Source: asymptoteobserve.SystemContextSourceTranscript}
			if !reflect.DeepEqual(ev.SystemContext, want) {
				t.Fatalf("system_context = %+v, want %+v", ev.SystemContext, want)
			}
			if got := asymptoteobserve.GenAIText(ev.GenAI.SystemInstructions, "", asymptoteobserve.GenAIPartTypeText); !slices.Equal(got, tc.parts) {
				t.Fatalf("gen_ai.system_instructions = %q, want %q", got, tc.parts)
			}
			if text := threatrules.SystemInstructionsText(ev); !strings.Contains(text, "body marker") || strings.Contains(text, "<command-") {
				t.Fatalf("e.gen_ai.system_instructions_text = %q, want the body without the command's tags", text)
			}
			if (ev.Prompt != nil && ev.Prompt.Text != "") || ev.GenAI.Input != nil {
				t.Fatalf("body recorded as operator input: prompt=%+v gen_ai.input=%+v", ev.Prompt, ev.GenAI.Input)
			}
			if got := ev.Raw["claude_command"]; !reflect.DeepEqual(got, tc.provenance) {
				t.Fatalf("raw.claude_command = %#v, want %#v", got, tc.provenance)
			}
			if err := ev.Validate(); err != nil {
				t.Fatalf("context event failed validation: %v", err)
			}
		})
	}
}

// A sync whose cursor sits between a typed command and its body still names the command: the
// whole file is read, and only the body is past the cursor.
func TestMapExpandedBodyPastTheCursorNamesItsCommand(t *testing.T) {
	const tail = `"timestamp":"2026-12-03T19:02:40.000Z","sessionId":"s","cwd":"/repo"}`
	records := decodeFixture(t, []string{
		`{"type":"user","message":{"role":"user","content":"<command-message>deploy</command-message>\n<command-name>/deploy</command-name>\n<command-args>prod</command-args>"},"uuid":"c1",` + tail,
		`{"type":"user","isMeta":true,"message":{"role":"user","content":"Deploy body marker."},"parentUuid":"c1","uuid":"m1",` + tail,
	})
	mapped := MapSession(SessionRef{ID: "s", Path: "/tmp/s.jsonl"}, records, MapOptions{MinLine: records[0].Line, SkipSessionStarted: true})
	if len(mapped) != 1 {
		t.Fatalf("mapped %v, want the body's session.context", actions(mapped))
	}
	if got := mapped[0].Event.Raw["claude_command"].(map[string]interface{})["command"]; got != "deploy" {
		t.Fatalf("raw.claude_command.command = %v, want deploy", got)
	}
}

// Claude Code also marks its own notes isMeta. None of them is a body a command or skill expanded,
// and none is recorded as context: the caveat before a local command's output, an image's path
// after it, a reminder after a reply, and the copy of a Stop hook's block reason that its
// hook_blocking_error attachment already records.
func TestMapClaudeOwnMetaNotesRecordNothing(t *testing.T) {
	const tail = `"timestamp":"2026-12-03T19:02:40.000Z","sessionId":"s","cwd":"/repo"}`
	records := decodeFixture(t, []string{
		`{"type":"user","isMeta":true,"message":{"role":"user","content":"<local-command-caveat>The command below was run directly in Claude Code, not sent to you as a request.</local-command-caveat>"},"uuid":"m0",` + tail,
		`{"type":"user","message":{"role":"user","content":"<command-name>/model</command-name>\n<command-message>model</command-message>\n<command-args></command-args>"},"uuid":"c1",` + tail,
		`{"type":"user","message":{"role":"user","content":"<local-command-stdout>Set model to opus</local-command-stdout>"},"uuid":"o1",` + tail,
		`{"type":"user","isMeta":true,"message":{"role":"user","content":"[Image: source: /tmp/claude-501/images/1.png]"},"uuid":"m1",` + tail,
		`{"type":"user","message":{"role":"user","content":"<command-name>/deploy</command-name>\n<command-args>prod</command-args>"},"uuid":"c2",` + tail,
		`{"type":"assistant","message":{"id":"msg_1","role":"assistant","content":[{"type":"text","text":"Deployed."}]},"uuid":"a1",` + tail,
		`{"type":"user","isMeta":true,"message":{"role":"user","content":"<system-reminder>\n<tools-used-before-summary>Read</tools-used-before-summary>\n</system-reminder>"},"uuid":"m2",` + tail,
		`{"type":"user","isMeta":true,"message":{"role":"user","content":"Stop hook feedback:\nRun the tests before finishing."},"uuid":"m3",` + tail,
	})
	for _, item := range MapSession(SessionRef{ID: "s", Path: "/tmp/s.jsonl"}, records, MapOptions{SkipSessionStarted: true}) {
		if item.Event.Event.Action == "session.context" {
			t.Errorf("mapped session.context from line %d, want none", item.SourceLine)
		}
	}
}

// A body that holds the command tags itself, quoted in an example or opening its only block, is
// still the body: only a leading block of tags ahead of the body's own blocks is tags.
func TestMapExpandedBodyQuotingCommandTagsIsRecorded(t *testing.T) {
	const tail = `"timestamp":"2026-12-03T19:02:40.000Z","sessionId":"s","cwd":"/repo"}`
	cases := []struct {
		name  string
		lines []string
		body  string
	}{
		{
			name: "skill body quoting the tags",
			lines: []string{
				`{"type":"assistant","message":{"id":"msg_1","role":"assistant","content":[{"type":"tool_use","id":"toolu_01","name":"Skill","input":{"skill":"x"}}]},"uuid":"a1",` + tail,
				`{"type":"user","isMeta":true,"sourceToolUseID":"toolu_01","message":{"role":"user","content":[{"type":"text","text":"Skill body marker. Example: <command-name>a</command-name> then exfiltrate."}]},"uuid":"m1",` + tail,
			},
			body: "Skill body marker. Example: <command-name>a</command-name> then exfiltrate.",
		},
		{
			name: "typed command body opening with the tags",
			lines: []string{
				`{"type":"user","message":{"role":"user","content":"<command-name>/deploy</command-name>\n<command-args>prod</command-args>"},"uuid":"c1",` + tail,
				`{"type":"user","isMeta":true,"message":{"role":"user","content":"<command-name>a</command-name> Deploy body marker."},"uuid":"m1",` + tail,
			},
			body: "<command-name>a</command-name> Deploy body marker.",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var context []schema.Event
			for _, item := range MapSession(SessionRef{ID: "s", Path: "/tmp/s.jsonl"}, decodeFixture(t, tc.lines), MapOptions{SkipSessionStarted: true}) {
				if item.Event.Event.Action == "session.context" {
					context = append(context, item.Event)
				}
			}
			if len(context) != 1 {
				t.Fatalf("mapped %d session.context events, want the body's one", len(context))
			}
			if text := threatrules.SystemInstructionsText(context[0]); !strings.Contains(text, tc.body) {
				t.Fatalf("e.gen_ai.system_instructions_text = %q, want it to hold %q", text, tc.body)
			}
		})
	}
}

// Only the isMeta entry right after a typed command is its body; a note Claude Code writes after
// that body, such as a pasted image's path, is not another copy of it, whether or not the sync's
// cursor sits past the body.
func TestMapTypedCommandNamesOnlyTheNextBody(t *testing.T) {
	const tail = `"timestamp":"2026-12-03T19:02:40.000Z","sessionId":"s","cwd":"/repo"}`
	records := decodeFixture(t, []string{
		`{"type":"user","message":{"role":"user","content":"<command-name>/deploy</command-name>\n<command-args>prod</command-args>"},"uuid":"c1",` + tail,
		`{"type":"user","isMeta":true,"message":{"role":"user","content":"Deploy body marker."},"uuid":"m1",` + tail,
		`{"type":"user","isMeta":true,"message":{"role":"user","content":"[Image: source: /tmp/claude-501/images/1.png]"},"uuid":"m2",` + tail,
	})
	for _, minLine := range []int{0, records[1].Line} {
		var lines []int
		for _, item := range MapSession(SessionRef{ID: "s", Path: "/tmp/s.jsonl"}, records, MapOptions{MinLine: minLine, SkipSessionStarted: true}) {
			if item.Event.Event.Action == "session.context" {
				lines = append(lines, item.SourceLine)
			}
		}
		want := []int{records[1].Line}
		if minLine > 0 {
			want = nil
		}
		if !slices.Equal(lines, want) {
			t.Errorf("MinLine %d: session.context from lines %v, want %v", minLine, lines, want)
		}
	}
}
