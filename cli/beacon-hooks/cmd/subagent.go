package cmd

import (
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/spf13/cobra"
)

var subagentStartCmd = &cobra.Command{
	Use:   "subagent-start",
	Short: "Record subagent start telemetry",
	Run: func(cmd *cobra.Command, args []string) {
		runSubagentLifecycle("subagent.started", "Subagent started")
	},
}

var subagentStopCmd = &cobra.Command{
	Use:   "subagent-stop",
	Short: "Record subagent stop telemetry",
	Run: func(cmd *cobra.Command, args []string) {
		runSubagentLifecycle("subagent.stopped", "Subagent stopped")
	},
}

func init() {
	rootCmd.AddCommand(subagentStartCmd)
	rootCmd.AddCommand(subagentStopCmd)
}

func runSubagentLifecycle(action, message string) {
	input, err := readStdinJSON()
	if err != nil {
		outputJSON(emptyResponse)
		return
	}
	if platformFlag == "codex" {
		subcommand := "subagent-start"
		if action == "subagent.stopped" {
			subcommand = "subagent-stop"
		}
		if duplicateOfManagedCodexHook(subcommand) {
			outputJSON(emptyResponse)
			return
		}
	}
	sessionID := resolveSessionID(input, platformFlag)
	codexChildPrompt := ""
	if platformFlag == "codex" {
		// turn_id is the subagent's own turn, which names no prompt in the root thread's session.
		codexChildPrompt = asymptoteobserve.PromptIDFromEnvelope("codex", input)
		input = withoutPromptID(input)
	}
	grokChildSession, grokChildPrompt := "", ""
	if platformFlag == "grok" && action == "subagent.stopped" {
		grokChildSession = sessionID
		if parent := grokSubagentParent(input, sessionID); parent != "" {
			sessionID = parent
			// The payload's promptId is the subagent's own turn, which names no prompt in the
			// parent session, so it is kept beside the child's session rather than as prompt.id.
			grokChildPrompt = asymptoteobserve.PromptIDFromEnvelope("grok", input)
			input = withoutPromptID(input)
		}
	}
	logger := newHookLogger("subagent", platformFlag, sessionID)
	event := sessionEvent(sessionID, input)
	// The schema has no subagent block, so what the payload says of the subagent is kept under
	// raw.subagent, its empty values left out.
	raw := map[string]interface{}{}
	put := func(key string, value interface{}) {
		if value != "" && value != nil {
			raw[key] = value
		}
	}
	put("id", getFirstID(input, "subagent_id", "subagentId", "agent_id", "agentId"))
	// Copilot CLI's SubagentStart and both of Kimi Code's events name the kind of agent agent_name.
	put("type", getFirstStr(input, "subagent_type", "subagentType", "agent_type", "agentType", "agent_name", "agentName"))
	if platformFlag == "codex" {
		put("child_session_id", getFirstID(input, "agent_id"))
		put("child_prompt_id", codexChildPrompt)
	}
	if platformFlag == "cursor" {
		put("status", getFirstStr(input, "status"))
		put("summary", getFirstStr(input, "summary"))
		put("description", getFirstStr(input, "description"))
		put("task", getFirstStr(input, "task"))
		put("parent_conversation", getFirstID(input, "parent_conversation_id"))
		put("tool_call_id", getFirstID(input, "tool_call_id"))
		put("model", getFirstStr(input, "subagent_model"))
		put("duration_ms", input["duration_ms"])
		put("message_count", input["message_count"])
		put("tool_call_count", input["tool_call_count"])
	}
	if platformFlag == "hermes" {
		if extra := hermesExtra(input); extra != nil {
			// A subagent a subagent starts names both: its own id in child_subagent_id and, in
			// parent_subagent_id, the one that started it.
			put("id", firstToolString(extra, "child_subagent_id"))
			put("parent_id", firstToolString(extra, "parent_subagent_id"))
			put("child_session_id", firstToolString(extra, "child_session_id"))
			put("task", firstToolString(extra, "child_goal"))
			put("role", firstToolString(extra, "child_role"))
			put("status", firstToolString(extra, "child_status"))
			put("summary", firstToolString(extra, "child_summary"))
			put("duration_ms", extra["duration_ms"])
		}
	}
	// Muse Code names the child session on the subagent event, and the parent nowhere.
	//
	// Its SubagentStart carries `subagent_id` and `child_session_id`, and -- measured rather than
	// assumed -- the event's own `session_id` is the CHILD's, not the parent's. So session.id on a
	// Muse subagent event identifies the subagent's session, and no field in the payload recovers
	// which session spawned it. Recording child_session_id explicitly is what makes that legible
	// instead of leaving a reader to assume session.id means the parent, as it does on every other
	// runtime here.
	//
	// The gap is left as a gap. Muse's own session log nests a child under its parent's directory
	// and carries parent_session_id, so the correlation exists on disk -- but reading it is a poll
	// path, not this one, and inventing a parent id from a hook payload that does not carry one
	// would be a fabricated join key in a security log.
	if platformFlag == "muse" {
		put("child_session_id", getFirstID(input, "child_session_id", "childSessionId"))
	}
	// Grok Build names the subagent `subagentId` and its type `subagentType` (read above), and the
	// task the parent gave it as `description` on SubagentStart. Its SubagentStop fires inside the
	// subagent, with the child's own session as sessionId; session.id is moved to the parent above
	// (grokSubagentParent), and the child's session is kept here, because Grok reports what happens
	// inside the subagent, its SessionEnd included, under that session.
	if platformFlag == "grok" {
		put("child_session_id", grokChildSession)
		put("child_prompt_id", grokChildPrompt)
		put("description", getFirstStr(input, "description"))
	}
	event.Raw = map[string]interface{}{"subagent": raw}
	if read := platformOf(platformFlag).subagentReply; read != nil && action == "subagent.stopped" {
		if reply := read(input); strings.TrimSpace(reply) != "" {
			setOutput(event, asymptoteobserve.TextOutputMessages(reply), reply)
		}
	}
	emitEndpointEvent(logger, action, "info", message, input, event)
	maybeUploadCursorCloudTelemetry(logger)
	outputJSON(emptyResponse)
}

// withoutPromptID is a shallow copy of input without any of the keys a turn id is read from.
func withoutPromptID(input map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(input))
	for k, v := range input {
		out[k] = v
	}
	for _, key := range asymptoteobserve.PromptIDKeys {
		delete(out, key)
	}
	return out
}

// grokSubagentParent is the session that spawned the Grok Build subagent whose SubagentStop payload
// this is, or "" when the payload does not show it.
//
// Grok fires SubagentStop inside the subagent, so -- measured on grok 2.0.15 -- its sessionId (and
// GROK_SESSION_ID) is the subagent's own session, the same id as subagentId, and no field names the
// parent. Recorded as it comes, the start and the stop of one subagent land in two sessions: the
// start in the parent, the stop in a child session that has no session.started of its own.
//
// Unlike Muse Code's, the payload itself does carry the parent: Grok keeps a subagent's transcript
// under its parent's, and transcriptPath reads
// agent-transcripts/<parent>/subagents/<child>/<child>.jsonl. The path is read only when it names
// the payload's own session as the child, so a payload of some other shape is left in the session
// it names rather than given a parent read from the wrong directory.
func grokSubagentParent(input map[string]interface{}, childSession string) string {
	path := getFirstStr(input, "transcriptPath", "transcript_path")
	if path == "" || childSession == "" {
		return ""
	}
	if base := filepath.Base(path); strings.TrimSuffix(base, filepath.Ext(base)) != childSession {
		return ""
	}
	dir := filepath.Dir(path)
	if filepath.Base(dir) == childSession {
		dir = filepath.Dir(dir)
	}
	if filepath.Base(dir) != "subagents" {
		return ""
	}
	parent := filepath.Base(filepath.Dir(dir))
	if parent == "" || parent == "." || parent == string(filepath.Separator) || parent == childSession {
		return ""
	}
	return parent
}
