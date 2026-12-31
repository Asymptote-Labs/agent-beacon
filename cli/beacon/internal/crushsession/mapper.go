package crushsession

import (
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// crushIDNamespace is a fixed UUIDv5 namespace for deterministic Crush poll event IDs.
var crushIDNamespace = [16]byte{
	0x6a, 0x4d, 0x2c, 0x7e, 0x8c, 0x1e, 0x4b, 0x3a,
	0x9e, 0x21, 0x3f, 0x9e, 0x7f, 0x61, 0xc2, 0xa4,
}

// costEpsilonUSD filters floating-point dust when differencing running session cost totals.
const costEpsilonUSD = 1e-9

type pendingCall struct {
	ID    string
	Name  string
	Input map[string]any
}

// MapSession maps one Crush session's messages into incremental endpoint events.
//
// It always walks all non-summary messages from the beginning so tool_result rows can pair with
// their earlier tool_call metadata, while emitting only records with RowID > opts.AfterRowID.
//
// Mid-turn hold-back: Crush writes tool result rows before setting finished_at on the assistant
// message that invoked them. If we encounter an unfinished assistant message (FinishedAtSec == 0),
// we hold back that assistant message AND every row after it unless a later user or assistant
// message proves Crush moved on (e.g. an abandoned reply followed by a resumed turn). That prevents
// a sweep during tool execution from advancing the cursor past the unfinished reply and permanently
// dropping its agent.message, agent.reasoning, and tool.invoked events.
func MapSession(data SessionData, opts MapOptions) MapResult {
	m := &mapper{
		data:  data,
		opts:  opts,
		calls: map[string]pendingCall{},
	}

	if !opts.SkipStarted {
		m.emitStart()
	}

	nonSummary := make([]Message, 0, len(data.Messages))
	for _, msg := range data.Messages {
		if msg.IsSummary {
			continue
		}
		nonSummary = append(nonSummary, msg)
	}

	var result MapResult
	for i, msg := range nonSummary {
		if msg.Role == "assistant" && msg.FinishedAtSec == 0 {
			if hasLaterTurnMessage(nonSummary, i) {
				// Abandoned/interrupted reply from an earlier turn; skip it so a resumed session
				// is never blocked forever.
				continue
			}
			result.HeldBack = true
			break
		}
		m.consumeMessage(msg)
		if msg.RowID > result.LastRowID {
			result.LastRowID = msg.RowID
		}
	}

	m.emitUsage()
	result.Events = m.out
	return result
}

// hasLaterTurnMessage reports whether any non-summary message after index i starts a new user
// prompt or assistant reply, proving Crush moved past an unfinished assistant row.
func hasLaterTurnMessage(msgs []Message, i int) bool {
	for j := i + 1; j < len(msgs); j++ {
		if msgs[j].Role == "user" || msgs[j].Role == "assistant" {
			return true
		}
	}
	return false
}

type mapper struct {
	data            SessionData
	opts            MapOptions
	out             []MappedEvent
	calls           map[string]pendingCall
	currentPromptID string
}

func (m *mapper) eventID(key string) string {
	return asymptoteobserve.NamespacedUUID(crushIDNamespace, m.data.Ref.CursorKey()+"\x00"+key)
}

func (m *mapper) baseEvent(action string, severity schema.Severity, message string, tsMS int64, model, provider string) schema.Event {
	ev := schema.NewEvent(schema.NewEventOptions{
		Action:   action,
		Severity: severity,
		Fidelity: schema.FidelityObserved,
		Message:  message,
		Origin:   schema.OriginLocal,
		Harness: schema.HarnessInfo{
			Name:             Harness,
			CollectionMethod: schema.CollectionMethodPoll,
		},
	})
	if tsMS > 0 {
		ev.Timestamp = schema.FormatTimestamp(time.UnixMilli(tsMS))
	}
	ev.Session = &schema.SessionInfo{
		ID:               m.data.Ref.ID,
		WorkingDirectory: m.data.Ref.Database.ProjectPath,
	}
	if m.data.Ref.ParentSessionID != "" {
		ev.Raw = map[string]any{"parent_session_id": m.data.Ref.ParentSessionID}
	}
	if model != "" {
		ev.Model = asymptoteobserve.NormalizeModelName(model)
	}
	if provider != "" {
		if ev.GenAI == nil {
			ev.GenAI = &schema.GenAIInfo{}
		}
		ev.GenAI.Provider = &schema.GenAIProviderInfo{Name: provider}
	}
	return ev
}

func (m *mapper) emitStart() {
	tsMS := secToMS(m.data.Ref.CreatedAtSec)
	if tsMS == 0 {
		tsMS = m.data.Ref.UpdatedAtMS()
	}
	ev := m.baseEvent("session.started", schema.SeverityInfo, "Crush session started", tsMS, "", "")
	ev.Event.ID = m.eventID("session.started")
	m.out = append(m.out, MappedEvent{
		SourceKind:  SourceSession,
		TimestampMS: tsMS,
		Event:       ev,
	})
}

func (m *mapper) appendMessageEvent(msg Message, partIdx int, suffix string, tsMS int64, userShell bool, ev schema.Event) {
	if msg.RowID <= m.opts.AfterRowID {
		return
	}
	if m.currentPromptID != "" {
		if ev.Prompt == nil {
			ev.Prompt = &schema.PromptInfo{ID: m.currentPromptID}
		} else if ev.Prompt.ID == "" {
			ev.Prompt.ID = m.currentPromptID
		}
	}
	ev.Event.ID = m.eventID(fmt.Sprintf("msg:%s:%d:%s", msg.ID, partIdx, suffix))
	m.out = append(m.out, MappedEvent{
		SourceKind:  SourceMessage,
		RowID:       msg.RowID,
		TimestampMS: tsMS,
		UserShell:   userShell,
		Event:       ev,
	})
}

func (m *mapper) consumeMessage(msg Message) {
	parts, malformed := decodeParts(msg.PartsJSON)
	if malformed || len(parts) == 0 {
		return
	}
	model := msg.ModelName
	if model == "" {
		model = msg.Model
	}
	msgTS := secToMS(msg.CreatedAtSec)

	switch msg.Role {
	case "user":
		for idx, part := range parts {
			switch part.Type {
			case "text":
				var d textPartData
				if json.Unmarshal(part.Data, &d) != nil {
					continue
				}
				text := strings.TrimSpace(d.Text)
				if text == "" {
					continue
				}
				m.currentPromptID = msg.ID
				ev := m.baseEvent("prompt.submitted", schema.SeverityInfo, "Crush prompt submitted", msgTS, model, msg.Provider)
				ev.Prompt = &schema.PromptInfo{ID: msg.ID, Text: text}
				ev.GenAI = mergeGenAI(ev.GenAI, &schema.GenAIInfo{
					Input: &schema.GenAIInputInfo{Messages: asymptoteobserve.TextInputMessages(text)},
				})
				ev.Content = asymptoteobserve.ContentMarker(text)
				m.appendMessageEvent(msg, idx, "prompt", msgTS, false, ev)
				if link, ok := asymptoteobserve.HandoffLink(ev, text); ok {
					m.appendMessageEvent(msg, idx, "handoff", msgTS, false, link)
				}
			case "shell_command":
				var d shellCommandPartData
				if json.Unmarshal(part.Data, &d) != nil {
					continue
				}
				cmd := strings.TrimSpace(d.Command)
				if cmd == "" {
					continue
				}
				sev := schema.SeverityInfo
				if d.ExitCode != nil && *d.ExitCode != 0 {
					sev = schema.SeverityMedium
				}
				ev := m.baseEvent("command.executed", sev, "Crush shell command executed", msgTS, model, msg.Provider)
				ev.Command = &schema.CommandInfo{
					Command:  cmd,
					ExitCode: d.ExitCode,
					Output:   d.Output,
				}
				m.appendMessageEvent(msg, idx, "shell_command", msgTS, true, ev)
			}
		}

	case "assistant":
		for idx, part := range parts {
			switch part.Type {
			case "reasoning":
				var d reasoningPartData
				if json.Unmarshal(part.Data, &d) != nil {
					continue
				}
				thinking := strings.TrimSpace(d.Thinking)
				if thinking == "" {
					thinking = strings.TrimSpace(d.Text)
				}
				if thinking == "" {
					continue
				}
				ev := m.baseEvent("agent.reasoning", schema.SeverityInfo, "Crush agent reasoning", msgTS, model, msg.Provider)
				ev.GenAI = mergeGenAI(ev.GenAI, &schema.GenAIInfo{
					Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.ReasoningOutputMessages(thinking)},
				})
				ev.Content = asymptoteobserve.ContentMarker(thinking)
				m.appendMessageEvent(msg, idx, "reasoning", msgTS, false, ev)

			case "text":
				var d textPartData
				if json.Unmarshal(part.Data, &d) != nil {
					continue
				}
				text := strings.TrimSpace(d.Text)
				if text == "" {
					continue
				}
				ev := m.baseEvent("agent.message", schema.SeverityInfo, "Crush agent message", msgTS, model, msg.Provider)
				ev.GenAI = mergeGenAI(ev.GenAI, &schema.GenAIInfo{
					Output: &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages(text)},
				})
				ev.Content = asymptoteobserve.ContentMarker(text)
				m.appendMessageEvent(msg, idx, "text", msgTS, false, ev)

			case "tool_call":
				var d toolCallPartData
				if json.Unmarshal(part.Data, &d) != nil {
					continue
				}
				input := decodeToolInput(d.Input)
				if d.ID != "" {
					m.calls[d.ID] = pendingCall{ID: d.ID, Name: d.Name, Input: input}
				}
				callTS := d.StartedAtMS
				if callTS <= 0 {
					callTS = msgTS
				}
				ev := m.baseEvent("tool.invoked", schema.SeverityInfo, "Crush tool invoked", callTS, model, msg.Provider)
				m.applyTool(&ev, d.Name, d.ID, input, "", false)
				m.appendMessageEvent(msg, idx, "tool_call", callTS, false, ev)
			}
		}

	case "tool":
		for idx, part := range parts {
			if part.Type != "tool_result" {
				continue
			}
			var d toolResultPartData
			if json.Unmarshal(part.Data, &d) != nil {
				continue
			}
			call := m.calls[d.ToolCallID]
			name := strings.TrimSpace(d.Name)
			if name == "" {
				name = call.Name
			}
			resTS := d.FinishedAtMS
			if resTS <= 0 {
				resTS = msgTS
			}
			action, sev := crushResultAction(name, d.IsError)
			ev := m.baseEvent(action, sev, "Crush "+action, resTS, model, msg.Provider)
			m.applyTool(&ev, name, d.ToolCallID, call.Input, d.Content, d.IsError)
			m.appendMessageEvent(msg, idx, "tool_result", resTS, false, ev)
		}
	}
}

func (m *mapper) emitUsage() {
	// Subagent cost is already rolled into the parent session in Crush; emit token.usage only on
	// top-level sessions to avoid double-counting.
	//
	// Crush overwrites sessions.prompt_tokens and sessions.completion_tokens on every request for
	// its context-occupancy meter (and folds cache-read tokens into completion_tokens), so only
	// sessions.cost is a cumulative total. Emit the cost delta only rather than fabricating token
	// deltas from overwritten context levels.
	if m.data.Ref.ParentSessionID != "" {
		return
	}
	deltaCost := m.data.Ref.Cost - m.opts.PrevCost
	if deltaCost <= costEpsilonUSD {
		return
	}

	tsMS := m.data.Ref.UpdatedAtMS()
	ev := m.baseEvent("token.usage", schema.SeverityInfo, "Crush token usage", tsMS, "", "")
	if m.currentPromptID != "" {
		ev.Prompt = &schema.PromptInfo{ID: m.currentPromptID}
	}
	v := deltaCost
	ev.GenAI = mergeGenAI(ev.GenAI, &schema.GenAIInfo{
		Usage: &schema.GenAIUsageInfo{CostUSD: &v},
	})
	ev.Event.ID = m.eventID(fmt.Sprintf("usage:%.9f", m.data.Ref.Cost))
	m.out = append(m.out, MappedEvent{
		SourceKind:  SourceUsage,
		TimestampMS: tsMS,
		Event:       ev,
	})
}

type crushToolKind int

const (
	crushKindOther crushToolKind = iota
	crushKindShell
	crushKindRead
	crushKindModify
	crushKindCreate
	crushKindMCP
)

var crushToolKinds = map[string]crushToolKind{
	"bash":               crushKindShell,
	"view":               crushKindRead,
	"edit":               crushKindModify,
	"multiedit":          crushKindModify,
	"write":              crushKindCreate,
	"download":           crushKindCreate,
	"lsp_replace_symbol": crushKindModify,
}

func crushToolKindFor(name string) crushToolKind {
	if kind, ok := crushToolKinds[strings.TrimSpace(name)]; ok {
		return kind
	}
	if _, _, ok := crushMCPName(name); ok {
		return crushKindMCP
	}
	return crushKindOther
}

func crushResultAction(name string, isError bool) (string, schema.Severity) {
	if isError {
		return "tool.failed", schema.SeverityMedium
	}
	switch crushToolKindFor(name) {
	case crushKindShell:
		return "command.executed", schema.SeverityInfo
	case crushKindRead:
		return "file.read", schema.SeverityInfo
	case crushKindModify:
		return "file.modified", schema.SeverityInfo
	case crushKindCreate:
		return "file.created", schema.SeverityInfo
	case crushKindMCP:
		return "mcp.tool_invoked", schema.SeverityInfo
	default:
		return "tool.completed", schema.SeverityInfo
	}
}

func (m *mapper) applyTool(ev *schema.Event, name, callID string, input map[string]any, output string, isError bool) {
	kind := crushToolKindFor(name)
	ev.Tool = &schema.ToolInfo{
		Name: strings.TrimSpace(name),
	}
	if callID != "" {
		ev.GenAI = mergeGenAI(ev.GenAI, &schema.GenAIInfo{
			Tool: &schema.GenAIToolInfo{
				Name: strings.TrimSpace(name),
				Call: &schema.GenAIToolCallInfo{ID: callID},
			},
		})
	}
	if isError {
		ev.Error = &schema.ErrorInfo{Type: "tool_error"}
	}

	switch kind {
	case crushKindShell:
		cmd := stringField(input, "command")
		if cmd != "" || output != "" {
			// Agent bash results in Crush carry no exit code; leave ExitCode nil, never 0.
			ev.Command = &schema.CommandInfo{
				Command: cmd,
				Output:  output,
			}
		}
	case crushKindRead, crushKindModify, crushKindCreate:
		fp := stringField(input, "file_path", "path")
		if fp != "" {
			// Resolve relative paths against the project directory so backfilled file events match
			// the live hook adapter's absolute paths.
			if !crushPathIsAbs(fp) && m.data.Ref.Database.ProjectPath != "" {
				fp = crushJoinPath(m.data.Ref.Database.ProjectPath, fp)
			}
			op := "read"
			if kind == crushKindModify {
				op = "modify"
			} else if kind == crushKindCreate {
				op = "create"
			}
			ev.File = &schema.FileInfo{Path: fp, Operation: op}
			ev.Tool.Path = fp
		}
	case crushKindMCP:
		server, tool, _ := crushMCPName(name)
		ev.MCP = &schema.MCPInfo{
			Server: server,
			Tool:   tool,
			Method: &schema.MCPMethodInfo{Name: "tools/call"},
		}
		var callInfo *schema.GenAIToolCallInfo
		if callID != "" {
			callInfo = &schema.GenAIToolCallInfo{ID: callID}
		}
		ev.GenAI = mergeGenAI(ev.GenAI, &schema.GenAIInfo{
			Tool: &schema.GenAIToolInfo{Name: tool, Call: callInfo},
		})
	}
}

// crushMCPName mirrors Crush's internal/mcpname.Parse (and beacon-hooks/cmd/crush.go).
func crushMCPName(name string) (server, tool string, ok bool) {
	name = strings.TrimSpace(name)
	if rest, found := strings.CutPrefix(name, "mcp__"); found {
		segs := strings.Split(rest, "__")
		switch {
		case len(segs) == 2 && segs[0] != "" && segs[1] != "":
			return segs[0], segs[1], true
		case len(segs) == 3 && segs[0] != "" && segs[1] != "" && isCrushHashSegment(segs[2]):
			return segs[0], segs[1], true
		}
		return "", "", false
	}
	if rest, found := strings.CutPrefix(name, "mcp_"); found && rest != "" && strings.Contains(rest, "_") && !strings.HasPrefix(rest, "_") && !strings.HasSuffix(rest, "_") {
		return "", rest, true
	}
	return "", "", false
}

func isCrushHashSegment(s string) bool {
	if len(s) != 6 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

func crushPathIsAbs(p string) bool {
	return filepath.IsAbs(p) || strings.HasPrefix(p, "/")
}

func crushJoinPath(base, rel string) string {
	if !strings.Contains(base, `\`) {
		return path.Join(base, filepath.ToSlash(rel))
	}
	return filepath.Join(base, rel)
}

func mergeGenAI(dst, src *schema.GenAIInfo) *schema.GenAIInfo {
	if src == nil {
		return dst
	}
	if dst == nil {
		return src
	}
	if src.Input != nil {
		dst.Input = src.Input
	}
	if src.Output != nil {
		dst.Output = src.Output
	}
	if src.Usage != nil {
		dst.Usage = src.Usage
	}
	if src.Tool != nil {
		dst.Tool = src.Tool
	}
	if src.Provider != nil {
		dst.Provider = src.Provider
	}
	return dst
}
