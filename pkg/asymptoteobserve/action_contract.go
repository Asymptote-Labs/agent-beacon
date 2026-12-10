package asymptoteobserve

// actionContract says which of a runtime's own identifiers name an action, on every capture path
// Beacon reads it through. It is a statement about the runtime, read from its source or binary and
// recorded with evidence in Beacon's native-key research, not a guess from field names: a field
// called turn_id or tool_use_id is trusted for one runtime and not for another.
//
// A runtime missing from actionContracts trusts nothing, so its events carry no action and are
// counted per report, as before. That is the safe direction: an action key that is not unique
// merges two real actions into one, which loses data; a missing key only fails to merge.
type actionContract struct {
	// promptIDs says prompt.id on a prompt.submitted event names that one prompt, the same on
	// every path that reports it.
	promptIDs bool
	// promptValid, when set, rejects a prompt id that does not name a prompt even though the
	// runtime put one there.
	promptValid func(promptID, session string) bool
	// calls says how far gen_ai.tool.call.id can be trusted.
	calls callIDTrust
	// excludeCall, when set, rejects a call id that names no one call: a constant the runtime
	// mints for its own checks.
	excludeCall func(callID string) bool
	// requestIDs says gen_ai.response.id names one model request, the same on every path that
	// reports it.
	requestIDs bool
}

// callIDTrust is how far a runtime's tool call ids identify a call.
type callIDTrust int

const (
	// callIDsNone: the runtime's call ids do not identify a call across paths.
	callIDsNone callIDTrust = iota
	// callIDsUnique: a call id names one call within its session.
	callIDsUnique
	// callIDsReused: a call id names one call at a time, and the runtime issues it again for a
	// later call in the same session (a model that numbers its calls read_12, ids issued per
	// agent, ids reissued after compaction). The action ID names the id; a projection of the log
	// tells the calls apart by occurrence (see Project).
	callIDsReused
)

// actionContracts is the key contract of every runtime whose identifiers Beacon trusts, keyed by
// canonical harness name. See design notes key-contract.md for the evidence behind each row.
var actionContracts = map[string]actionContract{
	// Claude Code mints a random UUID per prompt and sends the same value as hook prompt_id
	// (2.1.196+), OTLP prompt.id and transcript promptId. Its request id is api_request.request_id
	// and transcript requestId, one value in the binary. Tool use ids are global, except two
	// constants it mints for internal permission checks.
	"claude_code": {
		promptIDs:   true,
		calls:       callIDsUnique,
		excludeCall: claudeConstantCallID,
		requestIDs:  true,
	},
	// Codex call ids are unique per thread. turn_id is not a prompt id (steering adds prompts to
	// a running turn), and the rollout's response id is on no OTLP record.
	"codex_cli":     {calls: callIDsUnique},
	"codex_desktop": {calls: callIDsUnique},
	// Gemini CLI's prompt_id restarts its counter on resume.
	"gemini_cli": {calls: callIDsUnique},
	// Qwen Code seeds its prompt counter from history, and its response_id is the same on the
	// log, the span and the chat store. Its hook tool_use_id is made up by the hook layer but
	// unique per call and shared by the call's pre and post hooks, so it names the call among
	// hook reports; it never equals the OTLP call_id, so the two paths stay apart.
	"qwen_code": {promptIDs: true, calls: callIDsUnique, requestIDs: true},
	// Copilot's provider response id is the chat span's gen_ai.response.id and the store's
	// apiCallId, but no two reports of a request carry it: the store's usage line has none, and a
	// user-initiated chat span is reported as the prompt it answers.
	"copilot_cli": {calls: callIDsUnique},
	"goose":       {calls: callIDsUnique},
	// OpenCode's user message id is the prompt and its assistant message id the request, both
	// written alike by the plugin and the store. Kilo Code runs OpenCode's core: its plugin and its
	// kilo.db write the same ids the same way.
	"opencode":         {promptIDs: true, calls: callIDsUnique, requestIDs: true},
	"kilo_code":        {promptIDs: true, calls: callIDsUnique, requestIDs: true},
	"cline":            {calls: callIDsUnique},
	"pi_cli":           {calls: callIDsUnique},
	"prime_agent":      {calls: callIDsUnique},
	"openclaw_gateway": {calls: callIDsUnique},
	"antigravity_cli":  {calls: callIDsUnique},
	"deepseek_harness": {calls: callIDsUnique},
	"muse_code":        {calls: callIDsUnique},
	// Cursor's generation_id is a prompt id in the interactive CLI and the IDE; elsewhere it
	// repeats the conversation id.
	"cursor": {
		promptIDs:   true,
		promptValid: func(promptID, session string) bool { return promptID != session },
		calls:       callIDsUnique,
	},
	// Devin's hooks and OTLP share prompt_id; its models reuse call ids (read_12).
	"devin-cli": {promptIDs: true, calls: callIDsReused},
	// Grok Build's hooks carry the call's tool_use_id on both halves of the call.
	"grok": {calls: callIDsUnique},
	// Call ids that repeat within a session: per agent (Kimi), deterministic or reissued after
	// compaction (Hermes), across concurrent loops (Oh My Pi), after completion (fx).
	"kimi_code": {calls: callIDsReused},
	"hermes":    {calls: callIDsReused},
	"omp":       {calls: callIDsReused},
	"omo_senpi": {calls: callIDsReused},
	"vercel_fx": {calls: callIDsReused},
}

func claudeConstantCallID(callID string) bool {
	return callID == "toolu_plugin_check" || callID == "toolu_01AAAAAAAAAAAAAAAAAAAAAA"
}

// actionCallIDTrust is how far harness's tool call ids identify a call.
func actionCallIDTrust(harness string) callIDTrust {
	return actionContracts[actionHarness(harness)].calls
}
