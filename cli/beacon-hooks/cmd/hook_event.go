package cmd

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// The typed hook event core: what a mapper builds an endpoint event with, and the one path every
// such event takes to the logger. A mapper starts from sessionEvent (or a bare
// &asymptoteobserve.Event{}), fills the blocks its payload names, and hands the event to
// emitEndpointEvent, or returns it in normalizedEvent.event from a stream mapper.

// emitEndpointEvent writes event as one hook event of the --platform runtime: enriched from the
// runtime's payload input (enrichHookEvent), then written with the logger's base. A failed write
// is logged and never fails the hook.
func emitEndpointEvent(logger *logging.Logger, action, category, severity, message string, input map[string]interface{}, event *asymptoteobserve.Event) {
	emitEndpointEventWithFidelity(logger, action, category, severity, message, asymptoteobserve.FidelityObserved, input, event)
}

// emitInferredEndpointEvent is emitEndpointEvent for an action Beacon derived rather than read.
//
// The case that requires it: several runtimes expose a pre-tool notification but no approval hook,
// and Beacon has long turned the former into an approval.allowed event carrying
// approval.required=true. Nothing was gated -- a tool call was observed -- so recording that as a
// reported approval overstates what is known, and it is indistinguishable from Claude Code's
// PermissionRequest, which is a real operator decision. Marking it inferred leaves the action
// where downstream rules expect it while letting anything that counts approvals exclude the ones
// Beacon made up.
func emitInferredEndpointEvent(logger *logging.Logger, action, category, severity, message string, input map[string]interface{}, event *asymptoteobserve.Event) {
	emitEndpointEventWithFidelity(logger, action, category, severity, message, asymptoteobserve.FidelityInferred, input, event)
}

func emitEndpointEventWithFidelity(logger *logging.Logger, action, category, severity, message, fidelity string, input map[string]interface{}, event *asymptoteobserve.Event) {
	if event == nil {
		event = &asymptoteobserve.Event{}
	}
	seedCursorCloudRunID(input)
	enrichHookEvent(event, input, platformFlag, "")
	if err := logger.EndpointEventWithFidelity(action, category, severity, message, fidelity, event); err != nil {
		logger.Error("Failed to write endpoint event", "error", err.Error(), "action", action)
	}
}

// enrichHookEvent is the one step every hook event passes through between its mapper and the log:
// what any payload of platform's says about the event beyond what the mapper read from it.
//
//   - The whole payload under raw.<key>, for the runtimes in rawPayloadKeys.
//   - The runtime's call id and uid (setToolCallID), its prompt id (setPromptID) and the context
//     size it reported (setContextSize), each read through the runtime's key contract.
//   - The model a payload names at its top level, the working directory, repository and branch --
//     each only where the mapper set none, because a mapper that read a runtime-specific spelling
//     (OpenClaw's provider-qualified resolvedRef, a subagent's own model) knows better.
//
// platform is the runtime the payload came from: the --platform flag for a command-per-hook
// runtime, and the command's own runtime for one whose extension calls it (pi-event, cline-event,
// ...), however the binary was invoked. fallbackDir seeds branch resolution for an event with no
// working directory, such as a file edit known only by its path.
//
// It is one step rather than a list each emitter repeats because the lists drifted: the runtimes
// whose extensions call their own command wrote their events with none of it, so a Pi-family or
// opencode event never carried a prompt id or a context size its payload stated, and the file-edit
// path kept the raw payload for two runtimes and dropped it for the rest.
func enrichHookEvent(event *asymptoteobserve.Event, input map[string]interface{}, platform, fallbackDir string) {
	if key := rawPayloadKey(platform); key != "" {
		raw := make(map[string]interface{}, len(event.Raw)+1)
		for k, v := range event.Raw {
			raw[k] = v
		}
		raw[key] = input
		event.Raw = raw
	}
	setToolCallID(event, input, platform)
	setPromptID(event, input, platform)
	setContextSize(event, input)
	if event.Model == "" {
		event.Model = getFirstStr(input, "model")
	}
	setWorkspace(event, input, fallbackDir, platform)
}

// setToolCallID promotes the call ID platform's runtime carries in a hook payload's envelope --
// Claude Code's top-level tool_use_id, or the nested place the runtime's key contract names
// (asymptoteobserve.ToolCallIDFromEnvelope, shared with the OTLP path, so both capture paths
// promote the same value to the same field) -- outside tool_input, so no amount of reading the
// tool arguments would ever have found it.
//
// The platform is the caller's to name: a command-per-hook runtime is the one --platform names,
// and a runtime whose extension calls its own command (pi-event, cline-event, ...) is the one the
// command names, however the binary was invoked.
//
// The envelope is the only source of a call ID anywhere in the hook path. Tool arguments were
// once read too, which let a tool parameter that happened to be called call_id become the join
// key and shut out the runtime's real tool_use_id; a tool parameter is not weaker evidence of
// identity, it is not evidence at all.
//
// Only an event that already describes a tool action takes one (describesTool). A session
// lifecycle payload that happens to echo an ID is not a tool call, and giving it the join key of
// one would join it to work it did not do.
//
// With the call ID goes the uid that names this one call, or this approval, among those the ID
// names, where the runtime's key contract says its payload carries one
// (asymptoteobserve.ToolCallUIDFromEnvelope). A uid qualifies an ID, so a payload without an ID
// takes neither.
func setToolCallID(event *asymptoteobserve.Event, input map[string]interface{}, platform string) {
	if !describesTool(event) {
		return
	}
	callID := asymptoteobserve.ToolCallIDFromEnvelope(platform, input)
	if callID == "" {
		return
	}
	call := toolCallOf(event)
	call.ID = callID
	if uid := asymptoteobserve.ToolCallUIDFromEnvelope(platform, input, event.Approval != nil); uid != "" {
		call.UID = uid
	}
}

// describesTool reports whether event names a tool, command, file or MCP call: the events a call
// id belongs on.
func describesTool(event *asymptoteobserve.Event) bool {
	return set(event.Tool) || set(event.Command) || set(event.File) || set(event.MCP)
}

// set reports whether block is present with something in it.
func set[T any](block *T) bool {
	return block != nil && !reflect.ValueOf(block).Elem().IsZero()
}

// setPromptID records which user prompt a hook event belongs to, as prompt.id (payloadPromptID),
// on every event a payload produces -- a tool call and the file edits it caused belong to the same
// prompt -- unless the mapper set one.
func setPromptID(event *asymptoteobserve.Event, input map[string]interface{}, platform string) {
	if input == nil || (event.Prompt != nil && strings.TrimSpace(event.Prompt.ID) != "") {
		return
	}
	if id := payloadPromptID(input, platform); id != "" {
		if event.Prompt == nil {
			event.Prompt = &asymptoteobserve.PromptInfo{}
		}
		event.Prompt.ID = id
	}
}

// setContextSize promotes a runtime's reported context size into gen_ai.context.
//
// Separate from usage on purpose. gen_ai.usage is additive and every report sums it; context size
// is a level at one moment, and Qwen Code -- the first runtime to report one -- is exactly where
// summing goes wrong: its Stop payload's input_tokens is the prompt for that turn, which already
// contains every prior turn, so a session's total would grow with the square of its length. Read as
// context occupancy the same number is exact and worth having.
//
// Both halves are required before either is written. "input_tokens" is Qwen's name for the context
// measure and also the ecosystem's name for an additive usage count, so a reported limit beside it
// is what says which one this payload means. Promoting a bare input_tokens here would reclassify
// other runtimes' spend as context. Read from the shared alias lists rather than a per-runtime
// branch, so a second runtime reporting the same thing needs a spelling added and nothing else.
func setContextSize(event *asymptoteobserve.Event, input map[string]interface{}) {
	used, limit, ok := payloadContextSize(input)
	if !ok {
		return
	}
	used64, limit64 := int64(used), int64(limit)
	genAIOf(event).Context = &asymptoteobserve.GenAIContextInfo{UsedTokens: &used64, LimitTokens: &limit64}
}

// setWorkspace fills session.working_directory, repository and branch from platform's payload:
// repository and branch where the mapper set none, the working directory always. fallbackDir seeds
// branch resolution when the payload carries no working directory, such as a file edit identified
// only by its path; it is never used for repository, which must reflect the actual workspace path.
func setWorkspace(event *asymptoteobserve.Event, input map[string]interface{}, fallbackDir, platform string) {
	cwd := resolveCwd(input, platform)
	if cwd != "" {
		if event.Session == nil {
			event.Session = &asymptoteobserve.SessionInfo{}
		}
		event.Session.WorkingDirectory = cwd
		if event.Repository == "" {
			event.Repository = cwd
		}
	}
	if event.Branch != "" {
		return
	}
	branchDir := cwd
	if branchDir == "" {
		branchDir = fallbackDir
	}
	event.Branch = resolveBranch(input, branchDir)
}

// sessionEvent is a new event of the session sessionID, in the working directory the --platform
// runtime's payload names, which is also its repository.
func sessionEvent(sessionID string, input map[string]interface{}) *asymptoteobserve.Event {
	return sessionEventForPlatform(sessionID, input, platformFlag)
}

// sessionEventForPlatform is sessionEvent for a named runtime's payload rather than for whichever
// --platform the binary happened to be invoked with.
//
// A mapper that only ever handles one runtime's payloads should say which one. Reading the flag
// instead made the workspace resolution depend on the invocation: a Cline payload processed without
// --platform cline fell through to the default reader, found none of Cline's keys, and produced an
// event with no working directory, no repository and no branch.
func sessionEventForPlatform(sessionID string, input map[string]interface{}, platform string) *asymptoteobserve.Event {
	event := &asymptoteobserve.Event{}
	session := asymptoteobserve.SessionInfo{ID: sessionID}
	if cwd := resolveCwd(input, platform); cwd != "" {
		session.WorkingDirectory = cwd
		event.Repository = cwd
	}
	if session != (asymptoteobserve.SessionInfo{}) {
		event.Session = &session
	}
	return event
}

// setPrompt records prompt on event the one way every hook path does: prompt.text, the semconv
// gen_ai.input.messages a message-oriented reader looks for, and the content marker that says the
// text was retained. The marker's hash is also how a session-store sync recognizes a prompt the
// hooks already recorded, so every path has to build it from the same text.
func setPrompt(event *asymptoteobserve.Event, prompt string) {
	event.Prompt = &asymptoteobserve.PromptInfo{Text: prompt}
	genAIOf(event).Input = &asymptoteobserve.GenAIInputInfo{Messages: asymptoteobserve.TextInputMessages(prompt)}
	event.Content = retainedContent(prompt)
}

// setOutput records an agent's output on event: messages as gen_ai.output.messages and the content
// marker of text, the retained text they carry (an answer's or a reasoning's).
func setOutput(event *asymptoteobserve.Event, messages []interface{}, text string) {
	genAIOf(event).Output = &asymptoteobserve.GenAIOutputInfo{Messages: messages}
	event.Content = retainedContent(text)
}

// retainedContent is the content marker of an event that retains text: the hash of the whole
// redacted text and its original byte count, so both stay stable when the writer truncates the
// stored copy. The limit is the one the hook writer cuts retained text at, which is what
// "truncated" has to mean here.
func retainedContent(text string) *asymptoteobserve.ContentInfo {
	return asymptoteobserve.RetainedContent(text, asymptoteobserve.DefaultStringLimit)
}

// setDiff records an edit of filePath on event: the file block, with diff, its diff_hash and
// diff_bytes, and the content marker of the retained diff, all from one redaction of it, so
// diff_hash and diff_bytes always equal the marker's hash and bytes. Every diff is recorded as a
// modification. An empty path records nothing.
func setDiff(event *asymptoteobserve.Event, filePath, diff string) {
	if filePath == "" {
		return
	}
	file := &asymptoteobserve.FileInfo{Path: filePath, Operation: "modify", Language: strings.TrimPrefix(filepath.Ext(filePath), ".")}
	event.File = file
	if diff != "" {
		retainDiff(event, file, diff)
	}
}

// retainDiff puts diff, its diff_hash and its diff_bytes into file, whatever operation file
// records, and makes the diff event's content marker, all from one redaction of diff at the limit
// retainedContent uses, so diff_hash and diff_bytes always equal the marker's hash and bytes.
func retainDiff(event *asymptoteobserve.Event, file *asymptoteobserve.FileInfo, diff string) {
	var content *asymptoteobserve.ContentInfo
	content, file.DiffHash, file.DiffBytes = asymptoteobserve.RetainedDiff(diff, asymptoteobserve.DefaultStringLimit)
	file.Diff = diff
	event.Content = content
}

// genAIOf is event's gen_ai block, made when it has none.
func genAIOf(event *asymptoteobserve.Event) *asymptoteobserve.GenAIInfo {
	if event.GenAI == nil {
		event.GenAI = &asymptoteobserve.GenAIInfo{}
	}
	return event.GenAI
}

// toolCallOf is event's gen_ai.tool.call, made with the blocks above it when it has none. Writing
// one field of the call leaves the tool's name and arguments alone.
func toolCallOf(event *asymptoteobserve.Event) *asymptoteobserve.GenAIToolCallInfo {
	genAI := genAIOf(event)
	if genAI.Tool == nil {
		genAI.Tool = &asymptoteobserve.GenAIToolInfo{}
	}
	if genAI.Tool.Call == nil {
		genAI.Tool.Call = &asymptoteobserve.GenAIToolCallInfo{}
	}
	return genAI.Tool.Call
}

// commandOf is event's command block, made when it has none.
func commandOf(event *asymptoteobserve.Event) *asymptoteobserve.CommandInfo {
	if event.Command == nil {
		event.Command = &asymptoteobserve.CommandInfo{}
	}
	return event.Command
}

// addRaw merges extra into event.Raw key by key, so runtime facts the schema has no field for sit
// beside the payload already kept there.
func addRaw(event *asymptoteobserve.Event, extra map[string]interface{}) {
	if len(extra) == 0 {
		return
	}
	if event.Raw == nil {
		event.Raw = make(map[string]interface{}, len(extra))
	}
	for key, value := range extra {
		event.Raw[key] = value
	}
}

// cloneEvent deep-copies event so sibling events built from the same base -- a tool result plus
// the file mutations it caused -- cannot alias each other's blocks. The copy is event as its line
// encodes it.
func cloneEvent(event *asymptoteobserve.Event) *asymptoteobserve.Event {
	out := &asymptoteobserve.Event{}
	if data, err := json.Marshal(event); err == nil && json.Unmarshal(data, out) == nil {
		return out
	}
	copied := *event
	return &copied
}
