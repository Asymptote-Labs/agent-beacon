package cmd

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	hookdiff "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

// Amp (ampcode.com) has no hooks configuration file and no OpenTelemetry export Beacon can point at
// the local collector. Its observation surface is the plugin API (`@ampcode/plugin`): a TypeScript
// file in `~/.config/amp/plugins/` whose default export subscribes with `amp.on(...)`. So the
// integration is plugin-shaped, like Pi's: Beacon writes one plugin file that spawns
// `beacon-hooks --platform amp ... amp-event` and writes one JSON envelope per event to its stdin.
//
// The envelope is the plugin's, not Amp's: the plugin lifts the thread id to `sessionId`, the
// workspace root to `cwd`, the id of the user message that started the turn to `promptId`, and the
// tool use id to `toolUseId` -- spellings the shared readers already know -- and copies the rest of
// Amp's event beside them. agent.end is summarized in the plugin (assistant text, reasoning and
// usage per message) rather than forwarded whole, because Amp hands it every message of the turn,
// tool inputs and outputs included, which the tool events already recorded.
const ampPlatform = "amp"

var ampEventCmd = &cobra.Command{
	Use:   "amp-event",
	Short: "Record Amp plugin telemetry",
	Long:  `amp-event receives raw Beacon Amp plugin payloads and writes local endpoint telemetry.`,
	Run:   runAmpEvent,
}

func init() {
	rootCmd.AddCommand(ampEventCmd)
}

// runAmpEvent reads one envelope from stdin and writes the events it justifies. It always exits 0
// and replies {"recorded": n}: a hook that fails must not fail the run it observes, and the plugin
// never acts on the reply.
func runAmpEvent(cmd *cobra.Command, args []string) {
	outputJSON(map[string]interface{}{"recorded": recordRuntimeEnvelope(ampPlatform, ampEndpointEvents)})
}

// supportedAmpEventTypes is every Amp plugin event this mapper handles. These strings are the
// contract with the plugin's subscription list; a typo on either side produces no telemetry rather
// than an error, so both sides pin the list and a test asserts each still maps to an event.
func supportedAmpEventTypes() []string {
	return []string{"session.start", "agent.start", "tool.call", "tool.result", "agent.end"}
}

// ampEndpointEvents maps one Amp plugin envelope onto the endpoint events it justifies. An
// unrecognized type returns nothing rather than a generic event.
//
// No approval is ever produced. Amp asks the operator before some tool calls, but the plugin API
// exposes neither the question nor the answer: tool.call is the plugin's own decision point, and
// Beacon's plugin always allows. A tool the operator refused arrives as a cancelled tool.result,
// which is recorded as what it is -- a call that did not run -- and not as a denial nobody saw.
func ampEndpointEvents(input map[string]interface{}, sessionID string) []normalizedEvent {
	event := ampBaseEvent(input, sessionID)
	switch getFirstStr(input, "type") {
	case "session.start":
		// Amp fires this when a thread session starts: a new thread's first message, or opening or
		// switching to an existing thread. It has no session-end counterpart, so none is invented.
		return ampOne("session.started", "info", "session started", event)

	case "agent.start":
		prompt := getFirstStr(input, "message")
		if prompt == "" {
			return nil
		}
		setPrompt(event, prompt)
		setPromptID(event, input, ampPlatform)
		if workflow := getFirstStr(input, "changesWorkflow"); workflow != "" {
			// Ship and Push to Branch start a turn with a prompt the client wrote, not the operator.
			addRaw(event, map[string]interface{}{"amp_changes_workflow": workflow})
		}
		events := []normalizedEvent{{
			action: "prompt.submitted", severity: "info",
			message: "Prompt submitted to Amp", event: event,
		}}
		if link, ok := handoffLinkEvent(event, prompt); ok {
			events = append(events, link)
		}
		return events

	case "tool.call":
		name := getFirstStr(input, "tool")
		toolInput := firstMap(input, "input")
		tool, _ := classifiedToolEvent(toolclass.Amp, name, toolInput, nil)
		overlayEvent(event, tool)
		setToolCallID(event, input, ampPlatform)
		return ampOne("tool.invoked", "info", "tool invoked", event)

	case "tool.result":
		return ampToolResultEvents(input, event)

	case "agent.end":
		return ampAgentEndEvents(input, event)
	}
	return nil
}
func ampOne(action, severity, messageSuffix string, event *asymptoteobserve.Event) []normalizedEvent {
	return []normalizedEvent{{action: action, severity: severity, message: "Amp " + messageSuffix, event: event}}
}

// ampClassEvents wraps a tool event of class, with the class's own message.
func ampClassEvents(class toolclass.Class, event *asymptoteobserve.Event) []normalizedEvent {
	return []normalizedEvent{{action: class.Action, severity: string(class.Severity), message: class.Message, event: event}}
}

func ampBaseEvent(input map[string]interface{}, sessionID string) *asymptoteobserve.Event {
	event := sessionEventForPlatform(sessionID, input, ampPlatform)
	setWorkspace(event, input, "", ampPlatform)
	raw := input
	if getFirstStr(input, "type") == "agent.end" {
		// The summarized messages are recorded as events of their own; keeping them under raw too
		// would store every reply twice.
		raw = map[string]interface{}{"type": "agent.end", "status": input["status"], "promptId": input["promptId"]}
	}
	event.Raw = map[string]interface{}{ampPlatform: raw}
	setPromptID(event, input, ampPlatform)
	return event
}

func ampToolResultEvents(input map[string]interface{}, event *asymptoteobserve.Event) []normalizedEvent {
	name := getFirstStr(input, "tool")
	toolInput := firstMap(input, "input")
	output := input["output"]
	response := ampToolResponse(output)
	tool, class := classifiedToolEvent(toolclass.Amp, name, toolInput, response)
	overlayEvent(event, tool)
	setToolCallID(event, input, ampPlatform)

	if class.Kind == toolclass.Command {
		ampApplyShellResult(event, output)
	}

	switch getFirstStr(input, "status") {
	case "error":
		// Output and exit code are kept: a failing command's own output is what an investigation of
		// it reads. No diff, because a write that failed did not land.
		event.Error = &asymptoteobserve.ErrorInfo{Type: "tool_error"}
		class = toolclass.Amp.Of(class.Kind, true)
		applyIngestedToolResult(event, class.Action, name, response)
		return ampClassEvents(class, event)
	case "cancelled":
		// Cancelled covers both a turn the operator stopped and a call the operator refused; Amp's
		// plugin API does not say which, so neither is claimed.
		event.Error = &asymptoteobserve.ErrorInfo{Type: "tool_cancelled"}
		return ampOne("tool.failed", "info", "tool cancelled", event)
	}

	if strings.EqualFold(strings.TrimSpace(name), "apply_patch") {
		if edits := ampApplyPatchEvents(toolInput, event); len(edits) > 0 {
			return edits
		}
	}

	if writesContent(class.Kind) {
		if diff := hookdiff.FromToolResponse(name, toolInput, nil); diff != "" && event.File != nil {
			retainDiff(event, event.File, diff)
		}
	}
	// A file action with no file, or a command action with no command, is not that action.
	if class.Kind.IsFile() && event.File == nil || class.Kind == toolclass.Command && event.Command == nil {
		class = toolclass.Amp.Of(toolclass.Tool, false)
	}
	applyIngestedToolResult(event, class.Action, name, response)
	return ampClassEvents(class, event)
}

// ampToolResponse puts a tool's output in the shape every capture path records a result in. Amp
// types the output as unknown: built-in tools return a string or an object, and plugin and MCP
// tools may return content blocks.
func ampToolResponse(output interface{}) map[string]interface{} {
	switch typed := output.(type) {
	case string:
		if typed == "" {
			return nil
		}
		return contentBlockResponse([]interface{}{map[string]interface{}{"type": "text", "text": typed}})
	case []interface{}:
		return contentBlockResponse(typed)
	case map[string]interface{}:
		if len(typed) == 0 {
			return nil
		}
		return typed
	}
	return nil
}

// ampApplyShellResult records a shell tool's output as command.output and its exit code when Amp
// reports one. The output shape is not documented, so this reads the plain string Amp gives the
// model, or an object's output/stdout (with stderr appended), and an exitCode/exit_code that is a
// whole number. No exit code is ever assumed: a missing one is not exit 0.
func ampApplyShellResult(event *asymptoteobserve.Event, output interface{}) {
	if event.Command == nil {
		return
	}
	command := *event.Command
	text := ""
	switch typed := output.(type) {
	case string:
		text = typed
	case map[string]interface{}:
		text = firstToolString(typed, "output", "stdout", "result")
		if stderr := firstToolString(typed, "stderr"); stderr != "" {
			if text != "" {
				text += "\n"
			}
			text += stderr
		}
		if code, ok := ampExitCode(typed); ok {
			command.ExitCode = &code
		}
	case []interface{}:
		text = asymptoteobserve.ToolResultPlainText(typed)
	}
	if text != "" {
		command.Output = text
	}
	event.Command = &command
}
func ampExitCode(m map[string]interface{}) (int, bool) {
	for _, key := range []string{"exitCode", "exit_code"} {
		if value, ok := jsonFloat(m[key]); ok && value == float64(int(value)) {
			return int(value), true
		}
	}
	return 0, false
}

// ampApplyPatchEvents records an apply_patch call as one file event per file it touches, each with
// that file's own diff and what was done to it. Amp's patch text is the `*** Begin Patch` format,
// read by the one parser every path shares (hookdiff.ParsePatch).
func ampApplyPatchEvents(toolInput map[string]interface{}, event *asymptoteobserve.Event) []normalizedEvent {
	patch := firstToolString(toolInput, "patchText", "patch", "input")
	if patch == "" {
		return nil
	}
	cwd := ""
	if event.Session != nil {
		cwd = event.Session.WorkingDirectory
	}
	var events []normalizedEvent
	for _, section := range hookdiff.ParsePatch(patch) {
		path := asymptoteobserve.FirstNonEmpty(section.MoveTo, section.Path)
		if path == "" {
			continue
		}
		if !filepath.IsAbs(path) && cwd != "" {
			path = filepath.Join(cwd, path)
		}
		class := toolclass.Amp.Of(patchSectionKinds[section.Operation], false)
		edit := new(asymptoteobserve.CloneEvent(*event))
		edit.Content = nil
		file := &asymptoteobserve.FileInfo{
			Path:      path,
			Operation: class.Kind.FileOperation(),
			Language:  strings.TrimPrefix(filepath.Ext(path), "."),
		}
		edit.File = file
		tool := asymptoteobserve.ToolInfo{}
		if edit.Tool != nil {
			tool = *edit.Tool
		}
		tool.Path = path
		edit.Tool = &tool
		body := "*** Begin Patch\n" + strings.Join(append([]string{section.Header()}, section.Body...), "\n") + "\n*** End Patch"
		if diff := hookdiff.FromToolResponse("apply_patch", map[string]interface{}{"input": body, "file_path": path}, nil); diff != "" {
			retainDiff(edit, file, diff)
		}
		if section.MoveTo != "" {
			addRaw(edit, map[string]interface{}{"amp_moved_from": section.Path})
		}
		events = append(events, ampClassEvents(class, edit)...)
	}
	return events
}

// ampAgentEndEvents records the end of a turn: each assistant message's reasoning and token usage,
// the turn's final reply, and the turn end itself with Amp's own status word.
func ampAgentEndEvents(input map[string]interface{}, event *asymptoteobserve.Event) []normalizedEvent {
	messages, _ := input["assistant"].([]interface{})
	var events []normalizedEvent
	reply := ""
	for _, item := range messages {
		message, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		perMessage := new(asymptoteobserve.CloneEvent(*event))
		if id := ampMessageID(message["id"]); id != "" {
			// Two messages of one turn can report identical usage; their ids keep the events apart.
			addRaw(perMessage, map[string]interface{}{"amp_message_id": id})
		}
		usageInfo := firstMap(message, "usage")
		if model := getFirstStr(usageInfo, "model"); model != "" {
			perMessage.Model = model
		}
		if reasoning := getFirstStr(message, "reasoning"); reasoning != "" {
			reasoningEvent := new(asymptoteobserve.CloneEvent(*perMessage))
			setOutput(reasoningEvent, asymptoteobserve.ReasoningOutputMessages(reasoning), reasoning)
			events = append(events, ampOne("agent.reasoning", "info", "agent reasoning", reasoningEvent)...)
		}
		if usage := ampUsage(usageInfo); usage != nil {
			usageEvent := new(asymptoteobserve.CloneEvent(*perMessage))
			genAIOf(usageEvent).Usage = usage
			events = append(events, ampOne("token.usage", "info", "token usage", usageEvent)...)
		}
		if text := getFirstStr(message, "text"); strings.TrimSpace(text) != "" {
			reply = text
		}
	}
	if message := assistantMessageEvent(new(asymptoteobserve.CloneEvent(*event)), reply); message.action != "" {
		events = append(events, message)
	}
	end := asymptoteobserve.NewTurnEndEvent(asymptoteobserve.CloneEvent(*event))
	if status := strings.TrimSpace(getFirstStr(input, "status")); status != "" {
		end.Turn = &asymptoteobserve.TurnInfo{Status: status}
	}
	events = append(events, normalizedEvent{
		action: end.Event.Action, severity: string(end.Severity),
		message: end.Message, event: &end,
	})
	return events
}
func ampMessageID(value interface{}) string {
	switch typed := value.(type) {
	case string:
		return typed
	case float64:
		if typed == float64(int64(typed)) {
			return fmt.Sprintf("%d", int64(typed))
		}
	}
	return ""
}

// ampUsage maps Amp's ThreadMessageUsage onto gen_ai.usage. Amp names the counts the way
// Anthropic's API does -- inputTokens, outputTokens, cacheCreationInputTokens and
// cacheReadInputTokens -- and, as there, the cache counts are disjoint from inputTokens. A null
// cache count means the provider reported none and is left absent rather than written as zero.
func ampUsage(usage map[string]interface{}) *asymptoteobserve.GenAIUsageInfo {
	if usage == nil {
		return nil
	}
	sources := []map[string]interface{}{usage}
	count := func(value int) *int64 { return new(int64(value)) }
	out := &asymptoteobserve.GenAIUsageInfo{}
	if value, ok := firstToolIntAcross(sources, "inputTokens"); ok {
		out.InputTokens = count(value)
	}
	if value, ok := firstToolIntAcross(sources, "outputTokens"); ok {
		out.OutputTokens = count(value)
	}
	if value, ok := firstToolIntAcross(sources, "cacheReadInputTokens"); ok {
		out.CacheRead = &asymptoteobserve.GenAIUsageCacheReadInfo{InputTokens: count(value)}
	}
	if value, ok := firstToolIntAcross(sources, "cacheCreationInputTokens"); ok {
		out.CacheCreation = &asymptoteobserve.GenAIUsageCacheCreationInfo{InputTokens: count(value)}
	}
	if *out == (asymptoteobserve.GenAIUsageInfo{}) {
		return nil
	}
	return out
}
