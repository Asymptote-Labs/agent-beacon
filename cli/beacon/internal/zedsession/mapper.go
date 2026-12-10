package zedsession

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// MapOptions carries the collector's cursor into the mapper. The mapper always walks the whole
// thread, because an agent turn's prompt.id is the id of the user turn before it, so the pairing is
// rebuilt every sweep; what opts controls is which messages get emitted.
type MapOptions struct {
	// FromMessage is the first message index to emit; messages before it are walked for context
	// (to keep prompt.id current) but not emitted.
	FromMessage int
	// SkipStarted suppresses session.started once it has been written for this thread.
	SkipStarted bool
}

// MappedEvent is one event with the message it was mapped from, so the collector's cursor can
// advance a message at a time.
type MappedEvent struct {
	Event schema.Event
	// MessageIndex is the thread message this event came from, or -1 for session.started, which is
	// derived from the thread as a whole.
	MessageIndex int
}

// MapSession converts one thread into endpoint events.
func MapSession(data SessionData, opts MapOptions) []MappedEvent {
	m := &mapper{data: data, opts: opts}
	m.emitStart()
	promptID := ""
	for i, msg := range data.Thread.Messages {
		m.index = i
		switch msg.Kind {
		case MessageUser:
			if msg.User != nil {
				promptID = msg.User.ID
				m.consumeUser(*msg.User, i)
			}
		case MessageAgent:
			if msg.Agent != nil {
				m.consumeAgent(*msg.Agent, promptID, i)
			}
		}
		// Resume and Compaction turns carry no agent activity Beacon records and do not change the
		// current prompt, so they are walked past.
	}
	return m.out
}

type mapper struct {
	data  SessionData
	opts  MapOptions
	out   []MappedEvent
	index int
	// ordinals numbers the events of one kind within one turn, so the k-th reasoning or message part
	// of a turn is named the same way on every sweep. It is keyed by the turn and the kind (see
	// eventID), not by message position, so an event's id does not move when another turn's events are
	// skipped as already-emitted context.
	ordinals map[string]int
}

// nextOrdinal returns the next 1-based ordinal for a (turn, kind) key, so repeated events of the same
// kind in a turn are numbered in document order.
func (m *mapper) nextOrdinal(key string) int {
	if m.ordinals == nil {
		m.ordinals = map[string]int{}
	}
	m.ordinals[key]++
	return m.ordinals[key]
}

// emitStart writes session.started from the thread as a whole. Zed records no session-end event (a
// thread is resumable), so none is invented.
func (m *mapper) emitStart() {
	if m.opts.SkipStarted {
		return
	}
	ev := m.base("session.started", "session", "Zed Agent session started", m.startTimestamp())
	ev.Event.ID = zedEventID(m.data.Ref.ID + ":session.started")
	detail := map[string]interface{}{}
	if title := m.title(); title != "" {
		detail["title"] = title
	}
	if v := strings.TrimSpace(m.data.Thread.Version); v != "" {
		detail["thread_version"] = v
	}
	if parent := strings.TrimSpace(m.data.Ref.ParentID); parent != "" {
		detail["parent_thread_id"] = parent
	}
	if provider := strings.TrimSpace(m.data.Thread.Model.Provider); provider != "" {
		detail["model_provider"] = provider
	}
	ev.Raw = map[string]interface{}{"zed": detail}
	m.out = append(m.out, MappedEvent{Event: ev, MessageIndex: -1})
}

func (m *mapper) consumeUser(user UserMessage, index int) {
	text, mentions := promptParts(user.Content)
	if text == "" && len(mentions) == 0 {
		return
	}
	ev := m.base("prompt.submitted", "prompt", "Zed Agent prompt submitted", m.messageTimestamp())
	ev.Prompt = &schema.PromptInfo{ID: user.ID, Text: text}
	ev.GenAI = &schema.GenAIInfo{Input: &schema.GenAIInputInfo{Messages: asymptoteobserve.TextInputMessages(text)}}
	ev.Content = contentMarker(text)
	if len(mentions) > 0 {
		m.addRaw(&ev, "mentions", mentions)
	}
	m.append(ev, index, m.turnKey(user.ID, index)+":prompt")
	// token.usage is NOT emitted from the message walk. The collector emits it once per sweep, as a
	// delta since the last sweep, from the thread's cumulative_token_usage when Zed records one and
	// otherwise per user turn from request_token_usage (see emitTokenUsage). Emitting it here instead
	// would commit a partial figure under the message cursor and never revise it.
}

func (m *mapper) consumeAgent(agent AgentMessage, promptID string, index int) {
	turn := m.turnKey(promptID, index)
	for _, part := range agent.Content {
		switch part.Kind {
		case AgentThinking:
			if text := strings.TrimSpace(part.Thinking); text != "" {
				ev := m.base("agent.reasoning", "agent", "Zed Agent reasoning", m.messageTimestamp())
				m.withPrompt(&ev, promptID)
				ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.ReasoningOutputMessages(part.Thinking)}}
				ev.Content = contentMarker(part.Thinking)
				m.append(ev, index, fmt.Sprintf("%s:agent.reasoning:%d", turn, m.nextOrdinal(turn+":agent.reasoning")))
			}
		case AgentText:
			if text := strings.TrimSpace(part.Text); text != "" {
				ev := m.base("agent.message", "agent", "Zed Agent message", m.messageTimestamp())
				m.withPrompt(&ev, promptID)
				ev.GenAI = &schema.GenAIInfo{Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages(part.Text)}}
				ev.Content = contentMarker(part.Text)
				m.append(ev, index, fmt.Sprintf("%s:agent.message:%d", turn, m.nextOrdinal(turn+":agent.message")))
			}
		case AgentToolUse:
			if part.ToolUse != nil {
				var result *ToolResult
				if r, ok := agent.ToolResults[part.ToolUse.ID]; ok {
					result = &r
				}
				m.append(m.toolEvent(*part.ToolUse, result, promptID), index, m.toolCoordinate(turn, *part.ToolUse))
			}
		}
	}
}

func (m *mapper) toolEvent(tool ToolUse, result *ToolResult, promptID string) schema.Event {
	action := actionForTool(tool.Name)
	ev := m.base(action, categoryForAction(action), "Zed Agent "+toolMessage(action), m.messageTimestamp())
	m.withPrompt(&ev, promptID)
	ev.Tool = &schema.ToolInfo{Name: tool.Name}
	args := tool.Arguments()
	call := &schema.GenAIToolCallInfo{ID: tool.ID, Arguments: args}
	resultText := ""
	if result != nil {
		resultText = result.ResultText()
		if result.IsError {
			m.addRaw(&ev, "tool_error", true)
		}
	}

	switch {
	case action == "command.executed":
		command := commandLine(tool, args)
		ev.Tool.Command = command
		cmd := &schema.CommandInfo{Command: command}
		if result != nil {
			output, exitCode := parseTerminalResult(resultText)
			cmd.Output = output
			cmd.ExitCode = exitCode
			ev.Content = contentMarker(output)
			resultText = output
		}
		ev.Command = cmd
		if cwd := stringArg(args, "cd", "cwd", "working_directory"); cwd != "" && ev.Session.WorkingDirectory == "" {
			ev.Session.WorkingDirectory = cwd
		}
	case strings.HasPrefix(action, "file."):
		if path := zedToolPath(args); path != "" {
			ev.Tool.Path = path
			ev.File = &schema.FileInfo{Path: path, Operation: fileOperation(action)}
		}
	}

	call.Result = resultText
	ev.GenAI = &schema.GenAIInfo{Tool: &schema.GenAIToolInfo{Name: tool.Name, Call: call}}
	return ev
}

// base builds an event with the fields every Zed event carries.
func (m *mapper) base(action, category, message, timestamp string) schema.Event {
	ev := schema.NewEvent(schema.NewEventOptions{
		Action:   action,
		Category: category,
		Severity: schema.SeverityInfo,
		Fidelity: schema.FidelityObserved,
		Message:  message,
		Origin:   schema.OriginLocal,
		Harness: schema.HarnessInfo{
			Name:             Harness,
			CollectionMethod: schema.CollectionMethodPoll,
		},
	})
	ev.Timestamp = timestamp
	ev.Session = &schema.SessionInfo{ID: m.data.Ref.ID, WorkingDirectory: m.data.Ref.WorkingDirectory}
	ev.Model = m.data.Thread.Model.Name()
	return ev
}

// withPrompt carries prompt.id onto an event that is not itself a prompt, so an agent message, a
// tool call or token usage is joined to the user turn that drove it.
func (m *mapper) withPrompt(ev *schema.Event, promptID string) {
	if strings.TrimSpace(promptID) != "" {
		ev.Prompt = &schema.PromptInfo{ID: promptID}
	}
}

// append records an event mapped from a message unless the collector has already emitted that
// message, naming it by the turn-stable coordinate the caller built (see eventID).
func (m *mapper) append(ev schema.Event, index int, coordinate string) {
	ev.Event.ID = zedEventID(m.data.Ref.ID + ":" + coordinate)
	if index < m.opts.FromMessage {
		return
	}
	// Message order is kept explicitly, because every message event is stamped with the thread's
	// modification time rather than a per-message time, so the timestamp cannot order them.
	m.addRaw(&ev, "message_index", index)
	m.out = append(m.out, MappedEvent{Event: ev, MessageIndex: index})
}

func (m *mapper) addRaw(ev *schema.Event, key string, value interface{}) {
	if ev.Raw == nil {
		ev.Raw = map[string]interface{}{"zed": map[string]interface{}{}}
	}
	zed, ok := ev.Raw["zed"].(map[string]interface{})
	if !ok {
		zed = map[string]interface{}{}
		ev.Raw["zed"] = zed
	}
	zed[key] = value
}

// eventID: an event's id is a UUID of a coordinate the caller builds from values that stay fixed
// while a turn streams but change when the user edits the turn, so readers can dedupe the copies a
// mid-turn sweep and a later sweep both emit, yet an edited turn gets fresh ids. The coordinate is
// never built from the message's content hash: that hash changes while a turn is still streaming
// (Zed saves a partial Agent message, then rewrites it when more text or a tool result arrives), so
// keying on it made every overlapping watch or scheduled sweep re-emit the turn's agent.message,
// reasoning and tool events under new ids, double-counting commands and file activity in shares,
// traces and detections. Instead, a tool event is keyed by the tool-use id Zed assigns the call
// (stable across the result arriving, fresh when a re-run makes a new call), and every other event
// by the turn's user-message id, which Zed reassigns when the prompt is edited (turnKey). The
// content hash still drives the cursor's re-emission (commonPrefixLen), only not the ids.
//
// turnKey is the per-turn id prefix: the turn's user-message id when it has one, else the message
// index as a fallback so distinct turns never share a prefix when an id is missing.
func (m *mapper) turnKey(turnID string, index int) string {
	if strings.TrimSpace(turnID) != "" {
		return "turn:" + turnID
	}
	return "msg:" + strconv.Itoa(index)
}

// toolCoordinate names a tool event by the tool-use id Zed gave the call, so the partial copy a
// mid-turn sweep emits and the complete copy a later sweep emits share an id and dedupe. A call with
// no id (an older or malformed thread) falls back to its position within the turn.
func (m *mapper) toolCoordinate(turn string, tool ToolUse) string {
	if id := strings.TrimSpace(tool.ID); id != "" {
		return turn + ":tool:" + id
	}
	return fmt.Sprintf("%s:tool.%d", turn, m.nextOrdinal(turn+":tool"))
}

func (m *mapper) title() string {
	if t := strings.TrimSpace(m.data.Ref.Title); t != "" {
		return t
	}
	return strings.TrimSpace(m.data.Thread.Title)
}

// startTimestamp is the thread's created_at, the one time a thread's start has; it falls back to
// updated_at and then to now so session.started always carries a timestamp.
func (m *mapper) startTimestamp() string {
	if ts := normalizeTimestamp(m.data.Ref.CreatedAt); ts != "" {
		return ts
	}
	return m.messageTimestamp()
}

// messageTimestamp is the thread's updated_at: Zed records no per-message times, so every message
// event is stamped with the thread's modification time at the sweep that first reads it. Event
// times are therefore per sweep, not per action; message order is kept in raw.zed.message_index.
func (m *mapper) messageTimestamp() string {
	if ts := normalizeTimestamp(m.data.Ref.UpdatedAt); ts != "" {
		return ts
	}
	return schema.FormatTimestamp(timeNow())
}

// lastPromptID is the id of the thread's most recent user turn, which a cumulative token.usage delta
// is attributed to. Empty when the thread has no user message yet.
func lastPromptID(data SessionData) string {
	id := ""
	for _, msg := range data.Thread.Messages {
		if msg.Kind == MessageUser && msg.User != nil {
			id = msg.User.ID
		}
	}
	return id
}

// TokenUsageEvent builds the thread's token.usage event for a cumulative delta: the tokens spent
// since the collector last recorded this thread's cumulative total. It is attributed to the last
// user turn and keyed by the new cumulative total, so re-emitting the same total after a budget stop
// reuses the id (readers dedupe it) while a grown total gets a fresh id. The collector emits it only
// when the delta is non-empty.
func TokenUsageEvent(data SessionData, delta, cumulative TokenUsage, promptID string) schema.Event {
	return tokenUsageEvent(data, delta, promptID, fmt.Sprintf("token.usage:%d:%d:%d:%d",
		cumulative.InputTokens, cumulative.OutputTokens, cumulative.CacheCreationInputTokens, cumulative.CacheReadInputTokens))
}

// RequestTokenUsageEvent builds a token.usage event for one user turn's per-request usage, used when
// the thread records no cumulative total. It is attributed to that turn and keyed by the turn id and
// its current per-request total, so re-emitting an unchanged turn reuses the id while a grown turn
// (another request in its tool loop) gets a fresh one. The turn id is part of the key so two turns
// never collide.
func RequestTokenUsageEvent(data SessionData, delta, request TokenUsage, promptID string) schema.Event {
	return tokenUsageEvent(data, delta, promptID, fmt.Sprintf("token.usage:req:%s:%d:%d:%d:%d", promptID,
		request.InputTokens, request.OutputTokens, request.CacheCreationInputTokens, request.CacheReadInputTokens))
}

// tokenUsageEvent is the shared token.usage builder: the delta is the reported usage, the coordinate
// names the event so re-emitting the same total reuses the id.
func tokenUsageEvent(data SessionData, delta TokenUsage, promptID, coordinate string) schema.Event {
	m := &mapper{data: data}
	ev := m.base("token.usage", "metric", "Zed Agent token usage observed", m.messageTimestamp())
	m.withPrompt(&ev, promptID)
	ev.GenAI = &schema.GenAIInfo{Usage: mapUsage(delta)}
	ev.Event.ID = zedEventID(data.Ref.ID + ":" + coordinate)
	return ev
}

// promptParts splits a user message into its text and its mention references. Mention content is a
// reference, not the referenced file's body, so only the reference string is kept.
func promptParts(content []UserContent) (string, []string) {
	var texts, mentions []string
	for _, part := range content {
		if strings.TrimSpace(part.Text) != "" {
			texts = append(texts, part.Text)
		}
		if part.Mention != nil {
			if ref := part.Mention.Reference(); ref != "" {
				mentions = append(mentions, ref)
			}
		}
	}
	return strings.TrimSpace(strings.Join(texts, "\n")), mentions
}

// actionForTool classifies a call by Zed's built-in tool name. A tool name the set does not know --
// a context-server (MCP) tool, an LSP tool, or a built-in a later Zed adds -- is recorded as
// tool.invoked. Zed's thread store carries no marker that says a tool came from a context server,
// so an MCP call cannot be told apart from any other unknown name here and is not claimed to be one.
func actionForTool(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "terminal":
		return "command.executed"
	case "read_file":
		return "file.read"
	case "edit_file", "move_path":
		return "file.modified"
	case "write_file", "create_directory", "copy_path":
		return "file.created"
	case "delete_path":
		return "file.deleted"
	default:
		return "tool.invoked"
	}
}

func categoryForAction(action string) string {
	switch {
	case strings.HasPrefix(action, "command."):
		return "command"
	case strings.HasPrefix(action, "file."):
		return "file"
	default:
		return "tool"
	}
}

func fileOperation(action string) string {
	switch action {
	case "file.read":
		return "read"
	case "file.created":
		return "create"
	case "file.deleted":
		return "delete"
	default:
		return "modify"
	}
}

func toolMessage(action string) string {
	switch {
	case action == "command.executed":
		return "command executed"
	case strings.HasPrefix(action, "file."):
		return "file activity"
	default:
		return "tool invoked"
	}
}

// commandLine is the command a terminal call ran: its `command` argument, or a command line built
// from the tool name and arguments when the shape is unexpected.
func commandLine(tool ToolUse, args interface{}) string {
	if m, ok := args.(map[string]interface{}); ok {
		if cmd := stringArg(m, "command", "cmd"); cmd != "" {
			return cmd
		}
	}
	return asymptoteobserve.ToolCommandLine(tool.Name, args)
}

// zedToolPath is the file a file tool acted on, from the common argument keys Zed's file tools use.
func zedToolPath(args interface{}) string {
	m, ok := args.(map[string]interface{})
	if !ok {
		return ""
	}
	return stringArg(m, "path", "abs_path", "destination_path", "destination", "file_path")
}

func stringArg(args interface{}, keys ...string) string {
	m, ok := args.(map[string]interface{})
	if !ok {
		return ""
	}
	for _, key := range keys {
		if value, ok := m[key].(string); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// terminalExitPattern and terminalSuccessPattern match Zed's own terminal-tool status lines, which
// it writes as the first line of the result: `Command "<cmd>" failed with exit code N.` or `Command
// executed successfully.`. Both are anchored to the start of a line (?m) so a command whose OUTPUT
// merely contains the phrase "failed with exit code 2" (a nested build or CI log, say) is not read
// as a failure and given a fabricated exit code.
var (
	terminalExitPattern    = regexp.MustCompile(`(?m)^Command .* failed with exit code (-?\d+)`)
	terminalSuccessPattern = regexp.MustCompile(`(?m)^Command executed successfully`)
)

// parseTerminalResult reads a terminal tool's result text. Zed states a non-zero exit as
// `Command "<cmd>" failed with exit code N.` and a success as the bare output or `Command executed
// successfully.`; a timeout or an unexpected termination has its own wording and no code. So a code
// is read only when the result states one: the failure line gives N, an explicit success gives 0,
// and anything else (bare output, timeout, termination) gets no exit code rather than a guessed
// zero.
func parseTerminalResult(resultText string) (string, *int) {
	output := strings.TrimRight(strings.ReplaceAll(resultText, "\r\n", "\n"), "\r\n")
	if match := terminalExitPattern.FindStringSubmatch(resultText); match != nil {
		if code, err := strconv.Atoi(match[1]); err == nil {
			return output, &code
		}
	}
	if terminalSuccessPattern.MatchString(resultText) {
		zero := 0
		return output, &zero
	}
	return output, nil
}

// mapUsage normalizes Zed's TokenUsage into gen_ai.usage. Zed's counts are Anthropic-shaped and
// disjoint -- input_tokens already excludes the cached tokens -- so they map straight across without
// differencing, the way Beacon records any source that uses the semconv names disjointly.
func mapUsage(usage TokenUsage) *schema.GenAIUsageInfo {
	out := &schema.GenAIUsageInfo{}
	if usage.InputTokens > 0 {
		in := usage.InputTokens
		out.InputTokens = &in
	}
	if usage.OutputTokens > 0 {
		o := usage.OutputTokens
		out.OutputTokens = &o
	}
	if usage.CacheReadInputTokens > 0 {
		cr := usage.CacheReadInputTokens
		out.CacheRead = &schema.GenAIUsageCacheReadInfo{InputTokens: &cr}
	}
	if usage.CacheCreationInputTokens > 0 {
		out.CacheCreation = asymptoteobserve.NewCacheCreationUsage(usage.CacheCreationInputTokens, nil)
	}
	return out
}

func contentMarker(text string) *schema.ContentInfo {
	return asymptoteobserve.RetainedContent(text, 0)
}

func normalizeTimestamp(ts string) string {
	t, err := asymptoteobserve.ParseTimestamp(ts)
	if err != nil {
		return ""
	}
	return schema.FormatTimestamp(t)
}

// timeNow is time.Now, a seam for tests.
var timeNow = time.Now

var zedIDNamespace = [16]byte{
	0x7a, 0x65, 0x64, 0x61, 0x67, 0x6e, 0x74, 0x42,
	0x65, 0x61, 0x63, 0x6f, 0x6e, 0x55, 0x55, 0x49,
}

// zedEventID is a version 5 UUID of coordinate under zedIDNamespace, so the same thread message
// always maps to the same event id across sweeps and across machines.
func zedEventID(coordinate string) string {
	digest := sha1.New()
	digest.Write(zedIDNamespace[:])
	io.WriteString(digest, coordinate)
	var id [16]byte
	copy(id[:], digest.Sum(nil))
	id[6] = (id[6] & 0x0f) | 0x50
	id[8] = (id[8] & 0x3f) | 0x80
	out := make([]byte, 32)
	hex.Encode(out, id[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", out[0:8], out[8:12], out[12:16], out[16:20], out[20:32])
}
