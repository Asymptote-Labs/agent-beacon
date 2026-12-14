package asymptoteobserve

import (
	"encoding/json"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ToolCallIDKeys are the top-level spellings a runtime uses for the identifier it assigns to one
// tool invocation, in the order Beacon prefers them.
//
// Claude Code writes it as tool_use_id, Codex and OpenCode as call_id, Copilot as toolCallId. It
// is the one field that links a tool call to its result, an approval to the execution it
// approved, and a hook event to the OTLP event for the same action, so it is promoted to
// gen_ai.tool.call.id on every capture path from this single list. A runtime that nests its id
// below the top level (Cline's toolCall.toolCallId, Hermes's extra.tool_call_id) states where in
// its key contract row (actionContract.envelopeCallIDs), read by ToolCallIDFromEnvelope; whether
// the id names one call is the contract's too.
//
// Order matters: the canonical names come first so an explicitly mapped value always beats a
// runtime-native one, and the runtime-native names follow in no significant order because no
// payload carries two of them.
var ToolCallIDKeys = []string{
	"gen_ai.tool.call.id",
	"beacon.gen_ai.tool.call.id",
	// Gemini CLI's tool spans spell the semconv attribute with an underscore.
	"gen_ai.tool.call_id",
	"tool_use_id",
	"toolUseId",
	"tool_call_id",
	"toolCallId",
	"call_id",
	"callId",
	"callID",
	// Cursor's server-side OpenTelemetry export names a Grok Bot MCP tool call and computer-use
	// session by this key. It is the only place Beacon learns the id, because Grok Bot runs on
	// a Cursor-hosted computer and has no hook path that would carry a runtime-native spelling.
	"cursor.grok_bot.tool_call.id",
}

// PromptIDKeys are the spellings runtimes use for the identifier of one user prompt and all the
// work done for it, until the next prompt -- what a person would call a turn. They are promoted to
// prompt.id on every capture path from this single list, the way ToolCallIDKeys is promoted to
// gen_ai.tool.call.id.
//
// OpenTelemetry's GenAI conventions define no attribute for this, so the field takes Claude Code's
// name, prompt.id. The spellings and who writes them:
//
//   - prompt.id: Claude Code OTLP events.
//   - promptId: Claude Code session transcripts; Grok Build 2.x hooks (user_prompt_submit, stop),
//     where it is the turnId Grok's usage.json records for the same turn.
//   - prompt_id: Claude Code, Qwen Code and Devin hooks; Gemini CLI and Devin OTLP events.
//   - turn.id: Codex OTLP turn spans.
//   - turn_id: Codex and Muse Code hooks.
//   - generation_id: Cursor hooks (conversation_id is the session).
//   - github.copilot.interaction_id: GitHub Copilot CLI chat spans; its session store writes the
//     same value as interactionId.
//
// The list says only what a field is called. Whether a runtime's value names one prompt is its key
// contract's call (actionContracts): Codex's turn_id and Gemini CLI's prompt_id are written here but
// not trusted to identify a prompt, and Kimi Code's turn_id, a per-agent counter, is not read at
// all (PromptIDFromEnvelope). GitHub Copilot's turn ids are absent: Copilot opens a turn for each
// model call inside one prompt, so its turn id is finer than a prompt; its interaction id is the
// user message's.
//
// Canonical names come first so an explicitly mapped value always beats a runtime-native one; no
// payload carries two of the native names.
var PromptIDKeys = []string{
	"prompt.id",
	"beacon.prompt.id",
	"promptId",
	"prompt_id",
	"turn.id",
	"turn_id",
	"generation_id",
	"github.copilot.interaction_id",
}

// ToolNameKeys are the attribute spellings of the name of the tool a call ran, as the OTLP exporter
// and the gateway read it from a record's attributes: the semconv name and Beacon's prefixed copy
// first, then the generic and runtime-native spellings, in no significant order because no record
// carries two of them. Every reader of a tool's name reads this one list, so a record that names its
// tool under any of them names it on every field the name feeds (tool.name, gen_ai.tool.name, the
// MCP split).
var ToolNameKeys = []string{
	"gen_ai.tool.name",
	"beacon.gen_ai.tool.name",
	"tool.name",
	"beacon.tool.name",
	"mcp.tool.name",
	"function_name",
	"tool_name",
}

// MCPServerKeys are the attribute spellings of the MCP server a call reached: the MCP semconv name
// and Beacon's prefixed copy, then the spellings runtimes and the GenAI conventions use. The one
// list both the mcp block and the action inference read, so a server named under any of them makes
// the call an MCP call with that server.
var MCPServerKeys = []string{
	"mcp.server",
	"beacon.mcp.server",
	"mcp.server.name",
	"gen_ai.mcp.server",
	"mcp_server_name",
}

// MCPToolKeys are the attribute spellings of the MCP tool a call ran, the tool's own name without
// its server (MCPServerKeys).
var MCPToolKeys = []string{
	"mcp.tool",
	"beacon.mcp.tool",
	"mcp.tool.name",
}

// SessionIDKeys are the attribute spellings of the session (the conversation or thread) a record
// belongs to: the semconv name and Beacon's own first, then Copilot Chat's, then the generic
// conversation, thread and session spellings. Every reader of a record's session -- its
// session.id, a Codex conversation's surface, the Claude API body's context listings -- reads this
// one list, so one record is one session to all of them.
var SessionIDKeys = []string{
	"gen_ai.conversation.id",
	"beacon.session.id",
	"copilot_chat.session_id",
	"copilot_chat.chat_session_id",
	"conversation.id",
	"conversation_id",
	"thread.id",
	"thread_id",
	"session.id",
}

// promptIDFrom reads the first prompt identifier in m under PromptIDKeys (IdentifierString), less
// the spellings in skip. Every capture path reads it through its runtime's key contract
// (PromptIDFromEnvelope).
func promptIDFrom(m map[string]interface{}, skip []string) string {
	for _, key := range PromptIDKeys {
		if slices.Contains(skip, key) {
			continue
		}
		if id := IdentifierString(m[key]); id != "" {
			return id
		}
	}
	return ""
}

// ToolCallIDFrom reads the first tool call identifier at the top level of m under ToolCallIDKeys
// (IdentifierString): what an OTLP record's flat attributes carry. A hook payload, which a runtime
// may nest its id in, is read by ToolCallIDFromEnvelope.
func ToolCallIDFrom(m map[string]interface{}) string {
	for _, key := range ToolCallIDKeys {
		if id := IdentifierString(m[key]); id != "" {
			return id
		}
	}
	return ""
}

// IdentifierString is value read as an identifier: a string trimmed, an integral number in base 10,
// and "" for anything else (a fractional number, a bool, an object), which names nothing.
//
// It is the one coercion every id read takes -- prompt, call, uid, session, request -- on every
// capture path. A decoded JSON payload holds every number as a float64 and the spelling, not the
// type, says what a field names, so a runtime that writes an id as a number names the same thing
// on every path, and never as 1e+06. Whether a runtime's numbered id names one prompt or call is
// its key contract's call.
func IdentifierString(value interface{}) string {
	switch typed := value.(type) {
	case string:
		return strings.TrimSpace(typed)
	case float64:
		if typed == math.Trunc(typed) && !math.IsInf(typed, 0) && math.Abs(typed) < 1<<53 {
			return strconv.FormatInt(int64(typed), 10)
		}
	case int:
		return strconv.Itoa(typed)
	case int64:
		return strconv.FormatInt(typed, 10)
	case json.Number:
		if n, err := typed.Int64(); err == nil {
			return strconv.FormatInt(n, 10)
		}
	}
	return ""
}

// SetPromptID records the prompt an event belongs to, keeping any prompt text
// already on it. An empty id leaves the event alone.
func SetPromptID(event *Event, id string) {
	id = strings.TrimSpace(id)
	if event == nil || id == "" {
		return
	}
	if event.Prompt == nil {
		event.Prompt = &PromptInfo{}
	}
	event.Prompt.ID = id
}

// PromptID returns the prompt identifier recorded on an event.
func PromptID(event *Event) string {
	if event == nil || event.Prompt == nil {
		return ""
	}
	return strings.TrimSpace(event.Prompt.ID)
}

// eventIDNamespace is the fixed UUID namespace every Beacon event ID is derived
// under, so the same event derives the same UUID in any process and any
// release. It is an arbitrary constant, not a secret, and must never change:
// changing it renames every event ID Beacon has ever written.
var eventIDNamespace = [16]byte{
	0x1f, 0x4b, 0x2c, 0x8e, 0x6d, 0x3a, 0x5a, 0x7c,
	0x9b, 0x61, 0x3f, 0x0d, 0x5e, 0x8c, 0x2a, 0x14,
}

// EventIDForLine derives the deterministic identity of one serialized endpoint
// event whose event.id has not been set yet.
//
// Deterministic means the same event derives the same ID every time, in either
// capture path and in any later run. That is what makes an event addressable:
// re-reading a log, merging two reports of one action, or uploading a trace
// twice can all name the same event rather than guessing at it by position.
//
// Two identities are possible and the event decides which it gets:
//
//   - When the runtime named the call itself -- a tool call ID its key contract
//     trusts to name one call (oneCall), plus a resolvable target -- the ID is
//     derived from session, action, target and call alone. Timestamps and
//     content are deliberately excluded, so the hook report and the OTLP report
//     of one real action derive one ID even though they are written seconds
//     apart with different fields. An id the contract does not trust, or one
//     the runtime reuses with no uid to say which call, names no one call.
//   - Otherwise the ID is a digest of the event itself, which is unique to the
//     extent the event is. Two events that agree on every recorded byte,
//     including the timestamp, are indistinguishable in the log and get one ID;
//     a per-session sequence number would separate them, and when events carry
//     one this derivation picks it up for free.
//
// The writer does not suppress duplicates on this field. Equality under the
// content digest means "nothing recorded tells these apart", which is a weaker
// claim than "this is the same action" and not one to drop an event over. The
// call ID carries that claim, and duplicate suppression keys on it directly.
//
// line must be the event's JSON with event.id absent; passing a line that
// already carries one derives an ID for a different event than the caller
// meant, so callers marshal with the field empty and fill it afterwards.
func EventIDForLine(line []byte) string {
	var event Event
	if err := json.Unmarshal(line, &event); err != nil {
		// An event Beacon cannot parse is still an event Beacon is about to
		// write, so it gets a content identity rather than no identity.
		return eventUUID("content", string(line))
	}
	if key := callKey(event); key != "" {
		return eventUUID("call", key)
	}
	return eventUUID("content", string(line))
}

// EventID is EventIDForLine over event serialized with event.id absent, without the round trip
// where it can be avoided. EventIDForLine decodes the line back into an Event to find the action, call
// id and target, which costs more than writing the line did; most events a call-keyed identity
// names (tool calls and results) are named by session, action, target and call id alone, and those
// fields are read from the struct here, as the serialized form would present them: invalid UTF-8
// replaced by U+FFFD byte by byte, and surrounding space trimmed. Any other event is marshaled
// and digested as EventIDForLine digests it.
//
// An event that does not serialize has no line to name; it gets a call identity when it has one
// and the empty string otherwise.
func EventID(event Event) string {
	if key := callKey(event); key != "" {
		return eventUUID("call", key)
	}
	event.Event.ID = ""
	line, err := json.Marshal(event)
	if err != nil {
		return ""
	}
	return eventUUID("content", string(line))
}

// callKey is the name a call-keyed event.id hashes: the session, the action, the target the event
// acts on (with tool.argument, when it names one) and the one call the event reports (oneCall),
// read as the written line presents them. It is "" for an event that names no one call -- its
// runtime's key contract trusts no call id of it, or the id is one the runtime reuses with no uid
// to say which call -- or no target, whose event.id is a content digest.
func callKey(event Event) string {
	call := oneCall(&event)
	if call == "" {
		return ""
	}
	action := jsonFieldString(event.Event.Action)
	target := eventDedupeTarget(action, &event)
	if target == "" {
		return ""
	}
	var session string
	if event.Session != nil {
		session = jsonFieldString(event.Session.ID)
	}
	return session + "\x00" + strings.ToLower(action) + "\x00" + target + "\x00" + call
}

// withCallUID is the name of one call a call-keyed identity reads: the runtime's call id, and the
// uid that names one call among those the id names (GenAIToolCallInfo.UID), when the line carries
// one. Two calls under a reused id that agree on everything else then get identities of their own.
// A line without a call id names no call, whatever uid it carries.
func withCallUID(callID, uid string) string {
	if callID == "" || uid == "" {
		return callID
	}
	return callID + "\x00" + uid
}

// jsonFieldString is a string field as EventIDForLine reads it back from the serialized event.
// encoding/json writes each byte of invalid UTF-8 as U+FFFD, and nestedString trims.
func jsonFieldString(s string) string {
	if !utf8.ValidString(s) {
		var b strings.Builder
		b.Grow(len(s) + 8)
		for i := 0; i < len(s); {
			r, n := utf8.DecodeRuneInString(s[i:])
			if r == utf8.RuneError && n == 1 {
				b.WriteRune(utf8.RuneError)
			} else {
				b.WriteString(s[i : i+n])
			}
			i += n
		}
		s = b.String()
	}
	return strings.TrimSpace(s)
}

// eventDedupeTarget is what event acts on, keyed to the argument it was read from (withArgument):
// the target a call-keyed event.id and the writer's duplicate check both read. action is already
// trimmed.
func eventDedupeTarget(action string, event *Event) string {
	var argument string
	if event.Tool != nil {
		argument = jsonFieldString(event.Tool.Argument)
	}
	return withArgument(eventActionTarget(action, event), argument)
}

// eventActionTarget is what a tool call phase acts on, the one place it is computed.
func eventActionTarget(action string, event *Event) string {
	str := jsonFieldString
	switch strings.ToLower(action) {
	case "mcp.tool_invoked":
		var server, tool, toolName string
		if event.MCP != nil {
			server, tool = str(event.MCP.Server), str(event.MCP.Tool)
		}
		if event.Tool != nil {
			toolName = str(event.Tool.Name)
		}
		return canonicalTarget("mcp", server, FirstNonEmpty(tool, toolName, str(event.Message)))
	case "command.executed":
		var command, toolCommand string
		if event.Command != nil {
			command = str(event.Command.Command)
		}
		if event.Tool != nil {
			toolCommand = str(event.Tool.Command)
		}
		return canonicalLiteralTarget("command", command, toolCommand)
	case "file.read", "file.modified", "file.created", "file.deleted":
		// The path alone, deliberately. file.operation is the one part of a file event the two
		// capture paths describe differently for the same action: a Claude Code Write reaches the
		// hook through diffFields, which records "modify", and reaches the collector as "create".
		// Including it let one action fail to match itself. The action already separates a read
		// from a write, and within file.modified the operation only varies between two words for
		// the same event, so it discriminated nothing and disagreed often.
		var path string
		if event.File != nil {
			path = str(event.File.Path)
		}
		return canonicalLiteralTarget("file", path)
	case "tool.completed":
		return canonicalTarget("tool.completed", str(event.Model), str(event.Message))
	case "tool.invoked", "tool.failed":
		var name, path string
		if event.Tool != nil {
			name, path = str(event.Tool.Name), str(event.Tool.Path)
		}
		return canonicalTarget("tool", name, path, str(event.Message))
	}
	return ""
}

// eventUUID renders a name under eventIDNamespace as an RFC 4122 version 5 UUID (namespacedUUID).
// The kind prefix keeps the two identity modes in separate value spaces, so a content digest can
// never collide with a call identity. kind and name are streamed into the hash, not joined: name
// is a whole serialized event, and there is no reason to hold a second copy of it to hash it.
func eventUUID(kind, name string) string {
	return namespacedUUID(eventIDNamespace, kind, name)
}

// DerivedUUID is the deterministic version-5 UUID Beacon names things with, kind namespacing name:
// for an id a reader derives from what the log holds (a finding's, from its rule and evidence), so
// it is named as every Beacon id is.
func DerivedUUID(kind, name string) string {
	return eventUUID(kind, name)
}

// SessionTraceID is the trace a session's events group under when no provider trace id names one:
// session:<harness>:<session>, the harness in its canonical form (NormalizeHarnessName). It is the
// one spelling, because a writer stamps it into event.trace and every reader computes it for an
// event that carries none, and the two must name one session's events alike. A session without a
// harness keeps the empty segment (session::<session>) rather than dropping it: a session id may
// hold a colon, and without the segment session:a:b would read as session b of harness a. It is
// "" when session is blank, which names no session.
func SessionTraceID(harness, session string) string {
	session = strings.TrimSpace(session)
	if session == "" {
		return ""
	}
	return "session:" + NormalizeHarnessName(harness) + ":" + session
}

// AttachDerivedTrace fills event.trace from the stable identities Beacon already promotes.
//
// OTLP spans already arrive with a provider trace id. Hook, plugin and poll paths usually do not,
// but they do carry the runtime session id the dashboard already groups a trace by. Writing that
// grouping key into event.trace (SessionTraceID) makes the event self-describing for consumers
// that do not know Beacon's dashboard fallback rules. The span is the runtime's tool call id.
// Existing trace fields, such as OTLP trace/span ids, always win.
func AttachDerivedTrace(event *Event) {
	if event == nil || event.Session == nil {
		return
	}
	traceID := ""
	if event.Trace != nil {
		traceID = strings.TrimSpace(event.Trace.ID)
	}
	if traceID == "" {
		traceID = SessionTraceID(EventHarness(event), event.Session.ID)
	}
	if traceID == "" {
		return
	}
	if event.Trace == nil {
		event.Trace = &TraceInfo{}
	}
	if strings.TrimSpace(event.Trace.ID) == "" {
		event.Trace.ID = traceID
	}
	if strings.TrimSpace(event.Trace.SpanID) == "" {
		event.Trace.SpanID = ToolCallID(event)
	}
}

// ToolCallID returns the promoted runtime identifier for one tool invocation.
func ToolCallID(event *Event) string {
	if event == nil || event.GenAI == nil || event.GenAI.Tool == nil || event.GenAI.Tool.Call == nil {
		return ""
	}
	return strings.TrimSpace(event.GenAI.Tool.Call.ID)
}

// ToolCallUID returns what names one call, or one approval, among those a reused call id names
// (GenAIToolCallInfo.UID), as the event carries it.
func ToolCallUID(event *Event) string {
	if event == nil || event.GenAI == nil || event.GenAI.Tool == nil || event.GenAI.Tool.Call == nil {
		return ""
	}
	return strings.TrimSpace(event.GenAI.Tool.Call.UID)
}

// ContextUsedKeys and ContextLimitKeys are the names a runtime uses for how full the model's
// context was on a call, and for the window it was measured against.
//
// Promoted to gen_ai.context on every capture path from these lists, for the reason ToolCallIDKeys
// exists: a promotion list holding only a canonical name no runtime writes drops every real value
// into raw. A new runtime adds its spelling here rather than growing a branch in a mapper.
//
// Both must be present before either is promoted, which is not the usual alias-list rule and is
// deliberate. "input_tokens" is the name Qwen Code gives the context measure, and it is also the
// name half the ecosystem gives a genuine additive usage count -- so the key alone cannot say which
// it is. A reported context limit alongside it is what distinguishes a payload describing how full
// the window is from one reporting what a call spent. Without that pairing this list would quietly
// reclassify other runtimes' spend as context.
//
// The distinction matters because gen_ai.usage is additive and every report sums it, while context
// size is a level at one moment. Qwen is the case that proves it: its Stop payload's input_tokens
// is the prompt for that turn, which already contains every prior turn, so summing inflates a
// session by roughly the square of its length. The same number read as context occupancy is exact
// and useful -- 110100 of a 262144 window.
//
// Canonical names first, so an explicitly mapped value beats a runtime-native one.
var ContextUsedKeys = []string{
	"gen_ai.context.used_tokens",
	"beacon.gen_ai.context.used_tokens",
	// Qwen Code's Stop payload. Its sibling context_usage is this value divided by the limit, so
	// it is derivable and stays in raw rather than being stored twice in different units.
	"input_tokens",
	// Cursor's preCompact payload. Unambiguous on its own -- unlike input_tokens, nothing in the
	// ecosystem uses this name for an additive count -- but it still only promotes alongside a
	// limit, because the pairing rule is a property of the list rather than of any one key.
	"context_tokens",
}

// ContextLimitKeys names the context window a runtime reported for a call. A reported window beats
// the local model table in cli/beacon/internal/tokens, because it reflects the tier actually in
// force rather than the default for the model name. Its presence is also what licenses reading a
// used-token count from an ambiguous key; see ContextUsedKeys.
var ContextLimitKeys = []string{
	"gen_ai.context.limit_tokens",
	"beacon.gen_ai.context.limit_tokens",
	// Qwen Code's Stop payload.
	"context_limit",
	// Cursor's preCompact payload. Its context_usage_percent is this over the used count, so it
	// stays in raw for the reason Qwen's context_usage does.
	"context_window_size",
}
