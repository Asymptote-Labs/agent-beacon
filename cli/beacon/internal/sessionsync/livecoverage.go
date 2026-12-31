package sessionsync

import (
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// liveCoverageSkew is how far before a session's first hook event a poll event still counts as
// covered, for the clock difference between the hook process and the runtime's own timestamps.
const liveCoverageSkew = 2 * time.Second

// LiveCoverage is what a runtime's live hooks already wrote to the runtime log
// (integrations.HookCoverage). A collector whose runtime also has hooks consults it so a poll sweep
// does not record twice what the hooks already recorded.
type LiveCoverage struct {
	// From is, per session id, the earliest native hook event the hooks wrote for it.
	From map[string]time.Time
	// CompatFrom is, per session id, the earliest relabelled foreign-hook event (harness.compat_source
	// set, e.g. Devin executing Claude Code's ~/.claude/settings.json). Claude Code's SessionStart,
	// UserPromptSubmit, PostToolUse (*), and Stop hooks cover everything except PreToolUse, which
	// uses a narrowing matcher; so CompatFrom suppresses session start, prompts, and post-tool
	// actions without suppressing poll tool.invoked calls the foreign PreToolUse matcher skipped.
	CompatFrom map[string]time.Time
	// Prompts is, per session id, the content.hash of every prompt the hooks recorded. Both paths
	// hash a prompt with asymptoteobserve.ContentMarker, so the same prompt has the same hash on
	// either, in every retention mode.
	Prompts map[string]map[string]bool
	// Messages is, per session id, the content.hash of every assistant reply (`agent.message`) the
	// hooks recorded (e.g. Crush's TurnEnd hook). Matched by hash so a poll sweep suppresses only
	// the exact reply the hook already wrote while keeping intermediate replies and reasoning.
	Messages map[string]map[string]bool
}

// Suppresses reports whether a poll event with action, mapped from a record at timestampMS in
// sessionID, duplicates one the live hooks recorded. Hook payloads carry the prompt and every tool
// call as it happens, so those actions are suppressed from the session's first hook event on: every
// phase of a tool call, as the action table names them (asymptoteobserve.ToolCallAction), since the
// hooks and the poll mapper classify a call by the same rules and record it under the same action.
// What hooks cannot see -- agent messages, reasoning, token usage, context and compaction,
// approvals -- is never suppressed, and neither is anything from before the hooks started or a
// record with no timestamp, which cannot be placed after it.
//
// A runtime whose hooks can miss a prompt matches prompts with RecordedPrompt instead.
func (c LiveCoverage) Suppresses(sessionID, action string, timestampMS int64) bool {
	if timestampMS == 0 {
		return false
	}
	call, invocation := asymptoteobserve.ToolCallAction(action)
	switch action {
	case "session.started", "prompt.submitted", "session.handoff":
		call, invocation = true, false
	}
	if cutover, ok := c.From[sessionID]; ok && timestampMS >= cutover.Add(-liveCoverageSkew).UnixMilli() {
		return call
	}
	if cutover, ok := c.CompatFrom[sessionID]; ok && timestampMS >= cutover.Add(-liveCoverageSkew).UnixMilli() {
		// A foreign runtime's pre-tool hook runs under a narrowing matcher, so an invocation it
		// skipped is the poll's to record.
		return call && !invocation
	}
	return false
}

// RecordedPrompt reports whether the hooks recorded a prompt with contentHash in sessionID. It
// answers by the prompt itself rather than by time, for a runtime whose hooks record some of a
// session's prompts and not others. Identical prompts in one session share a hash, so a repeat of
// a recorded prompt counts as recorded.
func (c LiveCoverage) RecordedPrompt(sessionID, contentHash string) bool {
	return contentHash != "" && c.Prompts[sessionID][contentHash]
}

// RecordedMessage reports whether the hooks recorded an assistant reply (`agent.message`) with
// contentHash in sessionID.
func (c LiveCoverage) RecordedMessage(sessionID, contentHash string) bool {
	return contentHash != "" && c.Messages[sessionID][contentHash]
}
