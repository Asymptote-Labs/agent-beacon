package cmd

import (
	"path/filepath"
	"testing"
)

const (
	grokFixtureParentSession = "cf7ee78a-69dd-4082-9984-088d9ca492dc"
	grokFixtureSubagent      = "3016fa48-796c-4e6d-b21f-52e991e5630f"
	// grokFixtureSubagentPrompt is the promptId of subagent_stop.json: the subagent's own turn.
	grokFixtureSubagentPrompt = "0aa93519-3cd5-4f26-b8d9-dca3ad331677"
)

// Grok fires SubagentStart in the parent and SubagentStop inside the subagent, under the child's
// own session. Both halves of one subagent's lifecycle are recorded in the parent session, with
// the subagent named by Grok's camelCase subagentId and subagentType.
func TestGrokSubagentLifecycleFromMeasuredPayloads(t *testing.T) {
	dir := t.TempDir()
	runHookProcessIn(t, dir, readHookFixture(t, "grok", "subagent_start.json"), "--platform", "grok", "subagent-start")
	logPath, _ := runHookProcessIn(t, dir, readHookFixture(t, "grok", "subagent_stop.json"), "--platform", "grok", "subagent-stop")

	events := endpointEvents(t, logPath)
	if len(events) != 2 {
		t.Fatalf("got %d events, want subagent.started and subagent.stopped", len(events))
	}
	for i, action := range []string{"subagent.started", "subagent.stopped"} {
		event := events[i]
		if got := leaf(event, "event", "action"); got != action {
			t.Fatalf("event %d action = %q, want %q", i, got, action)
		}
		if got := leaf(event, "harness", "name"); got != "grok" {
			t.Fatalf("%s harness.name = %q, want grok", action, got)
		}
		if got := leaf(event, "session", "id"); got != grokFixtureParentSession {
			t.Fatalf("%s session.id = %q, want the parent session %s", action, got, grokFixtureParentSession)
		}
		if got := leaf(event, "raw", "subagent", "id"); got != grokFixtureSubagent {
			t.Fatalf("%s raw.subagent.id = %q, want %s", action, got, grokFixtureSubagent)
		}
		if got := leaf(event, "raw", "subagent", "type"); got != "general-purpose" {
			t.Fatalf("%s raw.subagent.type = %q, want general-purpose", action, got)
		}
	}
	if got := leaf(events[0], "raw", "subagent", "description"); got != "count lines" {
		t.Fatalf("subagent.started raw.subagent.description = %q, want the spawn description", got)
	}
	if got := leaf(events[1], "raw", "subagent", "child_session_id"); got != grokFixtureSubagent {
		t.Fatalf("subagent.stopped raw.subagent.child_session_id = %q, want the subagent's own session", got)
	}
	// The stop's promptId is the subagent's own turn; in the parent session it is kept beside the
	// child's session instead of naming a parent turn it does not belong to.
	if got := leaf(events[1], "prompt", "id"); got != "" {
		t.Fatalf("subagent.stopped prompt.id = %q, want none in the parent session", got)
	}
	if got := leaf(events[1], "raw", "subagent", "child_prompt_id"); got != grokFixtureSubagentPrompt {
		t.Fatalf("subagent.stopped raw.subagent.child_prompt_id = %q, want %s", got, grokFixtureSubagentPrompt)
	}
}

// The parent is read from transcriptPath only when the path is a subagent transcript of the
// payload's own session. Otherwise the stop stays in the session Grok named.
func TestGrokSubagentStopWithoutParentTranscriptKeepsItsSession(t *testing.T) {
	for name, path := range map[string]string{
		"no transcript":            "",
		"parent's own transcript":  filepath.Join("/x", "agent-transcripts", grokFixtureParentSession, grokFixtureParentSession+".jsonl"),
		"another child transcript": filepath.Join("/x", "agent-transcripts", grokFixtureParentSession, "subagents", "other", "other.jsonl"),
	} {
		t.Run(name, func(t *testing.T) {
			payload := readHookFixture(t, "grok", "subagent_stop.json")
			payload["transcriptPath"], payload["transcript_path"] = path, path
			logPath, _ := runHookProcess(t, payload, "--platform", "grok", "subagent-stop")
			event := lastEndpointEvent(t, logPath)
			if got := leaf(event, "session", "id"); got != grokFixtureSubagent {
				t.Fatalf("session.id = %q, want the session Grok named, %s", got, grokFixtureSubagent)
			}
			if got := leaf(event, "raw", "subagent", "child_session_id"); got != grokFixtureSubagent {
				t.Fatalf("raw.subagent.child_session_id = %q, want %s", got, grokFixtureSubagent)
			}
			if got := leaf(event, "prompt", "id"); got != grokFixtureSubagentPrompt {
				t.Fatalf("prompt.id = %q, want the turn Grok named, %s", got, grokFixtureSubagentPrompt)
			}
		})
	}
}

func TestGrokSubagentParent(t *testing.T) {
	nested := filepath.Join("/h", "agent-transcripts", "parent", "subagents", "child", "child.jsonl")
	flat := filepath.Join("/h", "agent-transcripts", "parent", "subagents", "child.jsonl")
	for _, tc := range []struct {
		path, child, want string
	}{
		{nested, "child", "parent"},
		{flat, "child", "parent"},
		{nested, "other", ""},
		{filepath.Join("/h", "agent-transcripts", "parent", "parent.jsonl"), "parent", ""},
		{filepath.Join("/h", "subagents", "child", "child.jsonl"), "child", "h"},
		{filepath.Join("subagents", "child.jsonl"), "child", ""},
	} {
		input := map[string]interface{}{"transcriptPath": tc.path}
		if got := grokSubagentParent(input, tc.child); got != tc.want {
			t.Errorf("grokSubagentParent(%q, %q) = %q, want %q", tc.path, tc.child, got, tc.want)
		}
	}
}

// Grok fires PreCompact and PostCompact around a compaction; `/compact` sends source "manual".
func TestGrokCompactionFromMeasuredPayloads(t *testing.T) {
	for _, tc := range []struct{ fixture, command, action string }{
		{"pre_compact.json", "pre-compact", "session.compacting"},
		{"post_compact.json", "post-compact", "session.compacted"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			logPath, _ := runHookProcess(t, readHookFixture(t, "grok", tc.fixture), "--platform", "grok", tc.command)
			event := lastEndpointEvent(t, logPath)
			if got := leaf(event, "event", "action"); got != tc.action {
				t.Fatalf("event.action = %q, want %q", got, tc.action)
			}
			if got := leaf(event, "harness", "name"); got != "grok" {
				t.Fatalf("harness.name = %q, want grok", got)
			}
			if got := leaf(event, "session", "id"); got != grokFixtureParentSession {
				t.Fatalf("session.id = %q, want %s", got, grokFixtureParentSession)
			}
			if got := leaf(event, "raw", "grok", "source"); got != "manual" {
				t.Fatalf("raw.grok.source = %q, want manual", got)
			}
		})
	}
}

// Beacon's Claude Code install wires SubagentStart and SubagentStop, and Grok runs it too. With
// Beacon's Grok hooks recording both events, the Claude Code copy steps aside; without them it is
// the only record, relabelled grok and mapped the same way.
func TestClaudeSubagentHookRunByGrokStepsAsideForBeaconGrokHooks(t *testing.T) {
	for _, tc := range []struct{ event, command, fixture string }{
		{"SubagentStart", "subagent-start", "subagent_start.json"},
		{"SubagentStop", "subagent-stop", "subagent_stop.json"},
	} {
		run := subagentStartCmd.Run
		if tc.command == "subagent-stop" {
			run = subagentStopCmd.Run
		}
		t.Run(tc.event+"/with Grok hooks", func(t *testing.T) {
			logPath, grokHome := setupGrokCompatRun(t, "claude", tc.command, tc.event)
			writeGrokHookFile(t, filepath.Join(grokHome, "hooks"), map[string]string{tc.event: beaconGrokHook(tc.command)})
			runHookWithInput(t, run, readHookFixture(t, "grok", tc.fixture))
			if n := countEndpointEvents(t, logPath); n != 0 {
				t.Fatalf("Claude Code hook run by Grok wrote %d events, want 0", n)
			}
		})
		t.Run(tc.event+"/only run", func(t *testing.T) {
			logPath, _ := setupGrokCompatRun(t, "claude", tc.command, tc.event)
			runHookWithInput(t, run, readHookFixture(t, "grok", tc.fixture))
			event := lastEndpointEvent(t, logPath)
			if got := leaf(event, "harness", "name"); got != "grok" {
				t.Fatalf("harness.name = %q, want grok", got)
			}
			if got := leaf(event, "session", "id"); got != grokFixtureParentSession {
				t.Fatalf("session.id = %q, want the parent session", got)
			}
		})
	}
}
