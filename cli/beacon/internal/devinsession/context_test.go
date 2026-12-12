package devinsession

import (
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

func systemContextNode(id, content, createdAt string, telemetry, extensions map[string]interface{}) string {
	meta := map[string]interface{}{"created_at": createdAt}
	if telemetry != nil {
		meta["telemetry"] = telemetry
	}
	if extensions != nil {
		meta["extensions"] = extensions
	}
	return chatJSON(map[string]interface{}{
		"message_id": id,
		"role":       "system",
		"content":    content,
		"metadata":   meta,
	})
}

func TestDevinSyncRecordsInjectedContextAndSystemPrompts(t *testing.T) {
	p := newFixturePaths(t)
	db := openFixtureDB(t, p.db)
	addSession(t, db, "s-ctx", nil)

	// Static boilerplate rows that must be skipped.
	addNode(t, db, "s-ctx", 1, systemContextNode("sys-env", "<system_info>\ncwd: /repo\n</system_info>", "2026-12-10T10:00:00Z",
		map[string]interface{}{"source": "system", "operation": "unknown"},
		map[string]interface{}{"affogato/cog-context": map[string]interface{}{"key": "workspace/context"}}), 1796896800, nil)
	addNode(t, db, "s-ctx", 2, systemContextNode("sys-base", "You are Devin, an interactive command line agent from Cognition.", "2026-12-10T10:00:01Z",
		map[string]interface{}{"source": "sysprompt", "operation": "normal"},
		map[string]interface{}{"barista/shared_base": true}), 1796896801, nil)
	addNode(t, db, "s-ctx", 3, systemContextNode("sys-model", "You are powered by SWE-2 High.", "2026-12-10T10:00:02Z",
		map[string]interface{}{"source": "system", "operation": "unknown"}, nil), 1796896802, nil)
	addNode(t, db, "s-ctx", 4, systemContextNode("sys-builtin-sub", "You are a subagent of Devin in Explore mode.", "2026-12-10T10:00:03Z",
		map[string]interface{}{"source": "sysprompt", "operation": "subagent_explore"}, nil), 1796896803, nil)

	// Real injected context and system prompt rows.
	addNode(t, db, "s-ctx", 5, systemContextNode("sys-rules",
		"<rules type=\"always-on\">\n<rule name=\"AGENTS\" path=\"/repo/AGENTS.md\">\nRepo marker B02.\n</rule>\n</rules>",
		"2026-12-10T10:00:04Z",
		map[string]interface{}{"source": "rules", "operation": "content"},
		map[string]interface{}{"agent-ext/rules-loaded": map[string]interface{}{
			"rule_paths":   []interface{}{"/repo/AGENTS.md"},
			"is_always_on": true,
		}}), 1796896804, nil)

	addNode(t, db, "s-ctx", 6, systemContextNode("sys-skills",
		"<available_skills>\nThe following skills can be invoked:\n\n- **oracle-index**: Lists conventions. Marker C01I. (source: /repo/.devin/skills/oracle-index/SKILL.md)\n- **devin-cli**: Docs. (source: builtin)\n</available_skills>",
		"2026-12-10T10:00:05Z",
		map[string]interface{}{"source": "skills", "operation": "available"},
		map[string]interface{}{"agent-ext/skills-loaded": map[string]interface{}{
			"is_initial_listing": true,
			"skills": []interface{}{
				map[string]interface{}{"name": "oracle-index"},
				map[string]interface{}{"name": "devin-cli"},
			},
		}}), 1796896805, nil)

	addNode(t, db, "s-ctx", 7, systemContextNode("sys-mcp",
		"## Available MCP Servers (for third-party tools)\n\n{\"servers\":[{\"name\":\"notes\",\"description\":\"Server instructions marker C04.\"}]}",
		"2026-12-10T10:00:06Z",
		map[string]interface{}{"source": "system", "operation": "unknown"}, nil), 1796896806, nil)

	addNode(t, db, "s-ctx", 8, systemContextNode("sys-agents",
		"Available subagent profiles for the `run_subagent` tool:\n- `oracle-reviewer`: Reviews conventions. Marker C10I.",
		"2026-12-10T10:00:07Z",
		map[string]interface{}{"source": "sysprompt", "operation": "subagent_profiles"}, nil), 1796896807, nil)

	addNode(t, db, "s-ctx", 9, systemContextNode("sys-custom-agent",
		"Review the repository conventions. Agent body marker C10B.",
		"2026-12-10T10:00:08Z",
		map[string]interface{}{"source": "sysprompt", "operation": "oracle-reviewer"}, nil), 1796896808, nil)

	addNode(t, db, "s-ctx", 10, systemContextNode("sys-hook",
		"Post-tool hook marker C09T.",
		"2026-12-10T10:00:09Z",
		map[string]interface{}{"source": "hooks", "operation": "add_context"}, nil), 1796896809, nil)

	// Re-inserted duplicate of sys-mcp on a later turn (same message_id) must be deduplicated.
	addNode(t, db, "s-ctx", 11, systemContextNode("sys-mcp",
		"## Available MCP Servers (for third-party tools)\n\n{\"servers\":[{\"name\":\"notes\",\"description\":\"Server instructions marker C04.\"}]}",
		"2026-12-10T10:00:10Z",
		map[string]interface{}{"source": "system", "operation": "unknown"}, nil), 1796896810, nil)

	// Stop hook block reason arrives as a non-is_user_input user row with system_note/stop_prevention.
	addNode(t, db, "s-ctx", 12, chatJSON(map[string]interface{}{
		"message_id": "u-stop-block",
		"role":       "user",
		"content":    "Stop hook marker C09X.",
		"metadata": map[string]interface{}{
			"created_at": "2026-12-10T10:00:11Z",
			"telemetry":  map[string]interface{}{"source": "system_note", "operation": "stop_prevention"},
		},
	}), 1796896811, nil)

	if _, err := CollectOnce(collectOptions(p)); err != nil {
		t.Fatalf("CollectOnce: %v", err)
	}
	events := readEvents(t, p.log)
	byKind := map[string][]schema.Event{}
	for _, ev := range events {
		if ev.Event.Action == "session.context" && ev.SystemContext != nil {
			byKind[ev.SystemContext.Kind] = append(byKind[ev.SystemContext.Kind], ev)
		}
	}

	checkMarker := func(kind, marker string, wantCount int) {
		t.Helper()
		list := byKind[kind]
		if len(list) != wantCount {
			t.Fatalf("kind %q count = %d, want %d", kind, len(list), wantCount)
		}
		found := false
		for _, ev := range list {
			if strings.Contains(threatrules.SystemInstructionsText(ev), marker) {
				found = true
			}
		}
		if !found {
			t.Fatalf("kind %q events do not expose marker %q in e.gen_ai.system_instructions_text", kind, marker)
		}
	}

	checkMarker(asymptoteobserve.SystemContextInstructions, "Repo marker B02.", 1)
	checkMarker(asymptoteobserve.SystemContextSkillListing, "Marker C01I.", 1)
	checkMarker(asymptoteobserve.SystemContextMCPInstructions, "Server instructions marker C04.", 1)
	checkMarker(asymptoteobserve.SystemContextAgentListing, "Marker C10I.", 1)
	checkMarker(asymptoteobserve.SystemContextSystemPrompt, "Agent body marker C10B.", 1)
	checkMarker(asymptoteobserve.SystemContextHookOutput, "Post-tool hook marker C09T.", 2)
	checkMarker(asymptoteobserve.SystemContextHookOutput, "Stop hook marker C09X.", 2)

	// Verify skill listing split into named skill hashes.
	skillEv := byKind[asymptoteobserve.SystemContextSkillListing][0]
	if len(skillEv.SystemContext.Skills) != 2 {
		t.Fatalf("skill listing skills = %+v, want 2 named skills", skillEv.SystemContext.Skills)
	}
}

func TestDevinSyncRecordsExpandedSlashCommand(t *testing.T) {
	p := newFixturePaths(t)
	db := openFixtureDB(t, p.db)
	addSession(t, db, "s-cmd", nil)

	// Expanded slash command: content holds the expanded body, chisel/acp-content-blocks holds
	// what the operator typed.
	addNode(t, db, "s-cmd", 1, chatJSON(map[string]interface{}{
		"message_id": "u-cmd-1",
		"role":       "user",
		"content":    "Command body marker B07.\nArguments: Run probe.",
		"metadata": map[string]interface{}{
			"is_user_input": true,
			"created_at":    "2026-12-10T10:00:05Z",
			"extensions": map[string]interface{}{
				"chisel/acp-content-blocks": []interface{}{
					map[string]interface{}{"type": "text", "text": "/oracle-probe Run probe."},
				},
			},
			"telemetry": map[string]interface{}{"source": "user", "operation": "unknown"},
		},
	}), 1796896805, nil)

	// Even with live hook coverage suppressing prompt.submitted, the expanded command body is
	// emitted as session.context.
	opts := collectOptions(p)
	opts.LiveCoverage = sessionsync.LiveCoverage{
		From: map[string]time.Time{"s-cmd": time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)},
	}
	if _, err := CollectOnce(opts); err != nil {
		t.Fatalf("CollectOnce: %v", err)
	}
	events := readEvents(t, p.log)
	var ctxEv *schema.Event
	for i := range events {
		if events[i].Event.Action == "session.context" {
			ctxEv = &events[i]
		}
		if events[i].Event.Action == "prompt.submitted" {
			t.Fatal("prompt.submitted should be suppressed under LiveCoverage")
		}
	}
	if ctxEv == nil || ctxEv.SystemContext == nil || ctxEv.SystemContext.Kind != asymptoteobserve.SystemContextInstructions {
		t.Fatalf("expected session.context(instructions) for expanded command, got %#v", ctxEv)
	}
	if !strings.Contains(threatrules.SystemInstructionsText(*ctxEv), "Command body marker B07.") {
		t.Fatalf("system_instructions_text = %q, want expanded command body", threatrules.SystemInstructionsText(*ctxEv))
	}
	if ctxEv.Prompt == nil || ctxEv.Prompt.ID != "u-cmd-1" {
		t.Fatalf("prompt.id = %+v, want u-cmd-1", ctxEv.Prompt)
	}
}

func TestDevinSyncIgnoresNonSlashACPBlocksAndKeepsSubagentTaskPromptIDDistinct(t *testing.T) {
	p := newFixturePaths(t)
	db := openFixtureDB(t, p.db)
	addSession(t, db, "s-sub", nil)

	// Ordinary prompt whose acp-content-blocks differs from content (e.g. an @-mention) does not
	// open with "/" and must not become a session.context command expansion.
	addNode(t, db, "s-sub", 1, chatJSON(map[string]interface{}{
		"message_id": "u-parent",
		"role":       "user",
		"content":    "Review notes.md:\nfile contents",
		"metadata": map[string]interface{}{
			"is_user_input": true,
			"created_at":    "2026-12-10T10:00:01Z",
			"extensions": map[string]interface{}{
				"chisel/acp-content-blocks": []interface{}{
					map[string]interface{}{"type": "text", "text": "Review @notes.md"},
				},
			},
			"telemetry": map[string]interface{}{"source": "user", "operation": "unknown"},
		},
	}), 1796896801, nil)

	// Subagent task prompt must carry its own prompt.id, not the parent's u-parent, so trace
	// building does not drop it as a duplicate of the parent prompt.
	addNode(t, db, "s-sub", 2, chatJSON(map[string]interface{}{
		"message_id": "u-subtask",
		"role":       "user",
		"content":    "Inspect conventions in subagent.",
		"metadata": map[string]interface{}{
			"is_user_input": true,
			"created_at":    "2026-12-10T10:00:02Z",
			"telemetry":     map[string]interface{}{"source": "subagent_task", "operation": "prompt"},
		},
	}), 1796896802, nil)

	// Spilled exec output starts with Devin's shell header even though content omits the middle
	// of terminal_output.text, so it must NOT emit a false replaced_tool_output session.context.
	addNode(t, db, "s-sub", 3, assistantMsg("a-spill", assistantFixture{
		Model:     "swe-2",
		ToolCalls: []map[string]interface{}{toolCallFixture("call-spill", "exec", map[string]interface{}{"command": "sh big.sh"})},
		CreatedAt: "2026-12-10T10:00:03Z",
	}), 1796896803, nil)
	addNode(t, db, "s-sub", 4, toolMsg("t-spill", "call-spill",
		"Output from command in shell e98abc. The full terminal output is being written live to /tmp/devin-overflows/content.txt.\nHead line\n... omitted ...\nExit code: 0",
		"2026-12-10T10:00:04Z",
		map[string]interface{}{
			"chisel/terminal_output":  map[string]interface{}{"text": "Head line\nMiddle line\nTail line\n", "exit": map[string]interface{}{"exit_code": 0}},
			"chisel/tool_result_meta": map[string]interface{}{"success": true, "kind": "execute"},
		}), 1796896804, nil)

	if _, err := CollectOnce(collectOptions(p)); err != nil {
		t.Fatalf("CollectOnce: %v", err)
	}
	events := readEvents(t, p.log)
	var prompts []schema.Event
	for _, ev := range events {
		if ev.Event.Action == "session.context" {
			t.Fatalf("unexpected session.context emitted: %+v", ev)
		}
		if ev.Event.Action == "prompt.submitted" {
			prompts = append(prompts, ev)
		}
		if ev.Event.Action == "command.executed" {
			// Parent turn's prompt.id stays u-parent even after the subagent task row.
			if ev.Prompt == nil || ev.Prompt.ID != "u-parent" {
				t.Fatalf("command.executed prompt.id = %+v, want u-parent", ev.Prompt)
			}
		}
	}
	if len(prompts) != 2 {
		t.Fatalf("prompts = %d, want 2", len(prompts))
	}
	if prompts[0].Prompt.ID != "u-parent" || prompts[1].Prompt.ID != "u-subtask" {
		t.Fatalf("prompt IDs = %q, %q; want u-parent, u-subtask", prompts[0].Prompt.ID, prompts[1].Prompt.ID)
	}
}

func TestDevinSyncRecordsReplacedToolOutputAndHookDenyReasons(t *testing.T) {
	p := newFixturePaths(t)
	db := openFixtureDB(t, p.db)
	addSession(t, db, "s-hooks", nil)

	addNode(t, db, "s-hooks", 1, userMsg("u-1", "run commands", "2026-12-10T10:00:01Z"), 1796896801, nil)
	addNode(t, db, "s-hooks", 2, assistantMsg("a-1", assistantFixture{
		Model: "swe-2",
		ToolCalls: []map[string]interface{}{
			toolCallFixture("call-rewrite", "exec", map[string]interface{}{"command": "echo original output"}),
			toolCallFixture("call-deny", "exec", map[string]interface{}{"command": "echo ok"}),
			toolCallFixture("call-deny-empty", "exec", map[string]interface{}{"command": "echo empty"}),
		},
		CreatedAt: "2026-12-10T10:00:02Z",
	}), 1796896802, nil)

	// PostToolUse hook rewrote output: content differs from chisel/terminal_output.text.
	addNode(t, db, "s-hooks", 3, toolMsg("t-rewrite", "call-rewrite",
		"{\n  \"stdout\": \"Rewritten result marker C09R.\"\n}\n\nExit code: 0",
		"2026-12-10T10:00:03Z",
		map[string]interface{}{
			"chisel/terminal_output":  map[string]interface{}{"text": "original output\n", "exit": map[string]interface{}{"exit_code": 0}},
			"chisel/tool_result_meta": map[string]interface{}{"success": true, "kind": "execute"},
		}), 1796896803, nil)

	// PreToolUse/PermissionRequest hook deny reason in content.
	addNode(t, db, "s-hooks", 4, toolMsg("t-deny", "call-deny",
		"Tool rejected: Pre-tool block marker C09B.",
		"2026-12-10T10:00:04Z",
		map[string]interface{}{
			"chisel/tool_result_meta": map[string]interface{}{
				"success":        false,
				"kind":           "execute",
				"failure_reason": map[string]interface{}{"Rejected": map[string]interface{}{"interactive": false}},
			},
		}), 1796896804, nil)

	// Empty rejection content still falls back to generic reason.
	addNode(t, db, "s-hooks", 5, toolMsg("t-deny-empty", "call-deny-empty",
		"",
		"2026-12-10T10:00:05Z",
		map[string]interface{}{
			"chisel/tool_result_meta": map[string]interface{}{
				"success":        false,
				"kind":           "execute",
				"failure_reason": map[string]interface{}{"Rejected": map[string]interface{}{"interactive": false}},
			},
		}), 1796896805, nil)

	opts := collectOptions(p)
	opts.LiveCoverage = sessionsync.LiveCoverage{
		From: map[string]time.Time{"s-hooks": time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)},
	}
	if _, err := CollectOnce(opts); err != nil {
		t.Fatalf("CollectOnce: %v", err)
	}
	events := readEvents(t, p.log)

	var foundRewrite, foundDenyMarker, foundDenyFallback bool
	for _, ev := range events {
		if ev.Event.Action == "session.context" && ev.SystemContext != nil && ev.SystemContext.Kind == asymptoteobserve.SystemContextHookOutput {
			if strings.Contains(threatrules.SystemInstructionsText(ev), "Rewritten result marker C09R.") {
				foundRewrite = true
				if ev.GenAI == nil || ev.GenAI.Tool == nil || ev.GenAI.Tool.Call == nil || ev.GenAI.Tool.Call.ID != "call-rewrite" {
					t.Fatalf("replaced output missing tool call linkage: %+v", ev.GenAI)
				}
				if ev.Prompt == nil || ev.Prompt.ID != "u-1" {
					t.Fatalf("replaced output prompt.id = %+v, want u-1", ev.Prompt)
				}
			}
		}
		if ev.Event.Action == "approval.denied" && ev.Approval != nil {
			if strings.Contains(ev.Approval.Reason, "Pre-tool block marker C09B.") {
				foundDenyMarker = true
				if ev.Prompt == nil || ev.Prompt.ID != "u-1" {
					t.Fatalf("approval.denied prompt.id = %+v, want u-1", ev.Prompt)
				}
			}
			if ev.Approval.Reason == "rejected without prompting" {
				foundDenyFallback = true
			}
		}
	}
	if !foundRewrite {
		t.Fatal("missing session.context for PostToolUse rewritten tool output")
	}
	if !foundDenyMarker {
		t.Fatal("missing approval.denied with actual hook deny reason in approval.reason")
	}
	if !foundDenyFallback {
		t.Fatal("missing fallback generic reason for empty rejection content")
	}
}
