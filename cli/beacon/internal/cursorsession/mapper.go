package cursorsession

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

type MappedEvent struct {
	SourceOrder int
	Event       schema.Event
	// CompactionID is the native id of the compaction record this event reports, empty for every
	// other event. The cursor remembers it, because a compaction has no stable place in the order.
	CompactionID string
}

type MapOptions struct {
	MinOrder int
	// CompactionID is the compaction the cursor already reported.
	CompactionID string
}

// Profile names the runtime the events of a mapped trace belong to. Cursor's own traces map under
// cursorProfile; a runtime that runs Cursor's agent engine and writes the same transcripts maps
// them under its own, so its events carry its harness name, read in its words, and take ids of
// their own rather than the ones Cursor's sync would give the same records.
type Profile struct {
	// Harness is the harness.name the events carry.
	Harness string
	// Label begins each event's message ("Cursor prompt submitted").
	Label string
	// RawKey is the key of the event.raw entry that locates the source record, and prefixes the
	// error type of a session error.
	RawKey string
	// EventID turns a record's coordinate into its event id.
	EventID func(key string) string
}

var cursorProfile = Profile{Harness: Harness, Label: "Cursor", RawKey: "cursor", EventID: cursorEventID}

func MapTrace(ref TraceRef, records []Record, opts MapOptions) []MappedEvent {
	return MapTraceAs(cursorProfile, ref, records, opts)
}

// MapTraceAs maps a trace's records as MapTrace does, under p.
func MapTraceAs(p Profile, ref TraceRef, records []Record, opts MapOptions) []MappedEvent {
	var out []MappedEvent
	for _, record := range records {
		// A compaction is not positioned among the bubbles: it describes the composer as a whole
		// and is rebuilt on every read. Ordering it after the last bubble would hand its order to
		// the next bubble, which the cursor would then skip, so it is reported once by identity.
		isCompaction := record.Subtype == "compaction"
		if isCompaction {
			if record.NativeID == opts.CompactionID {
				continue
			}
		} else if record.Order <= opts.MinOrder {
			continue
		}
		ev, ok := mapRecord(p, ref, record)
		if !ok {
			continue
		}
		key := fmt.Sprintf("%s:%s:%d:%s:%s", ref.Kind, ref.ID, record.Order, record.NativeID, record.Type)
		ev.Event.ID = p.EventID(key)
		mapped := MappedEvent{SourceOrder: record.Order, Event: ev}
		if isCompaction {
			mapped.CompactionID = record.NativeID
		}
		out = append(out, mapped)
		// The link shares its prompt's record, so a sync that resumes from that record's order
		// never splits the pair.
		if link, ok := handoffLink(p, ref, record); ok {
			link.Event.ID = p.EventID(key + ":handoff")
			out = append(out, MappedEvent{SourceOrder: record.Order, Event: link})
		}
	}
	return out
}

// handoffLink is the session.handoff event for a prompt that carries the handoff marker.
func handoffLink(p Profile, ref TraceRef, record Record) (schema.Event, bool) {
	if record.Type != "user_message" {
		return schema.Event{}, false
	}
	info, ok := asymptoteobserve.ParseHandoffMarker(record.Content)
	if !ok {
		return schema.Event{}, false
	}
	link := baseEvent(p, ref, record, "session.handoff", "session", schema.SeverityInfo, schema.FidelityObserved, "Session continued from a "+info.SourceHarness+" session")
	link.Handoff = &info
	return link, true
}

func mapRecord(p Profile, ref TraceRef, record Record) (schema.Event, bool) {
	ev := baseEvent(p, ref, record, "tool.completed", "tool", schema.SeverityInfo, schema.FidelityObserved, p.Label+" session event")
	switch record.Type {
	case "user_message":
		if strings.TrimSpace(record.Content) == "" {
			return schema.Event{}, false
		}
		ev.Event.Action = "prompt.submitted"
		ev.Event.Category = "prompt"
		ev.Message = p.Label + " prompt submitted"
		ev.Prompt = &schema.PromptInfo{Text: record.Content}
		ev.Content = asymptoteobserve.RetainedContent(record.Content, asymptoteobserve.DefaultStringLimit)
		ev.GenAI = withGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
			genAI.Input = &schema.GenAIInputInfo{Messages: asymptoteobserve.TextInputMessages(record.Content)}
		})
	case "agent_text":
		if strings.TrimSpace(record.Content) == "" {
			return schema.Event{}, false
		}
		ev.Event.Action = "agent.message"
		ev.Event.Category = "session"
		ev.Message = p.Label + " agent message"
		ev.Content = asymptoteobserve.RetainedContent(record.Content, asymptoteobserve.DefaultRawStringLimit)
		ev.GenAI = withGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
			genAI.Output = &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages(record.Content)}
		})
	case "agent_thinking":
		if strings.TrimSpace(record.Content) == "" {
			return schema.Event{}, false
		}
		ev.Event.Action = "agent.reasoning"
		ev.Event.Category = "session"
		ev.Message = p.Label + " agent reasoning"
		ev.Content = asymptoteobserve.RetainedContent(record.Content, asymptoteobserve.DefaultStringLimit)
		ev.GenAI = withGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
			genAI.Output = &schema.GenAIOutputInfo{Messages: []interface{}{
				map[string]interface{}{
					"role": "assistant",
					"parts": []interface{}{
						map[string]interface{}{"type": "reasoning", "content": record.Content},
					},
				},
			}}
		})
	case "tool_call":
		ev.Event.Action = "tool.invoked"
		ev.Event.Category = "tool"
		ev.Message = p.Label + " tool invoked"
		applyTool(&ev, record)
	case "tool_result":
		action, category, message := classifyTool(p, record)
		ev.Event.Action = action
		ev.Event.Category = category
		ev.Message = message
		applyTool(&ev, record)
		if record.Status == "error" {
			ev.Error = &schema.ErrorInfo{Type: "tool_execution_failed"}
		}
		if action == "command.executed" {
			applyCommand(&ev, record)
		}
		if strings.HasPrefix(action, "file.") {
			applyFile(&ev, record)
		}
		if action == "mcp.tool_invoked" {
			ev.MCP = &schema.MCPInfo{Tool: record.ToolName}
		}
	case "error":
		ev.Event.Action = "tool.failed"
		ev.Event.Category = "tool"
		ev.Severity = schema.SeverityHigh
		ev.Message = firstNonEmpty(record.Content, p.Label+" session error")
		ev.Error = &schema.ErrorInfo{Type: p.RawKey + "_session_error"}
	case "system_event":
		ev.Event.Action = "session.compacting"
		ev.Event.Category = "session"
		ev.Message = p.Label + " compacted session history"
	default:
		return schema.Event{}, false
	}
	raw := map[string]interface{}{
		"source":      ref.Kind,
		"source_path": ref.SourcePath,
		"native_id":   record.NativeID,
		"order":       record.Order,
	}
	if record.Subtype != "" {
		raw["subtype"] = record.Subtype
	}
	if len(record.Data) > 0 {
		raw["data"] = record.Data
	}
	ev.Raw = map[string]interface{}{p.RawKey: raw}
	return ev, true
}

func baseEvent(p Profile, ref TraceRef, record Record, action, category string, severity schema.Severity, fidelity, message string) schema.Event {
	ev := schema.NewEvent(schema.NewEventOptions{
		Action:   action,
		Category: category,
		Severity: severity,
		Fidelity: fidelity,
		Message:  message,
		Origin:   schema.OriginLocal,
		Harness: schema.HarnessInfo{
			Name:             p.Harness,
			CollectionMethod: schema.CollectionMethodPoll,
		},
	})
	if record.TimestampMS > 0 {
		ev.Timestamp = schema.FormatTimestamp(time.UnixMilli(record.TimestampMS))
	} else if ref.UpdatedAtUnixMS > 0 {
		ev.Timestamp = schema.FormatTimestamp(time.UnixMilli(ref.UpdatedAtUnixMS))
	}
	ev.Session = &schema.SessionInfo{ID: ref.ID, WorkingDirectory: ref.Workspace}
	if record.Model != "" {
		ev.Model = asymptoteobserve.NormalizeModelName(record.Model)
	}
	if record.ContextUsedTokens > 0 || record.ContextLimitTokens > 0 {
		ev.GenAI = withGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
			context := &schema.GenAIContextInfo{}
			if record.ContextUsedTokens > 0 {
				context.UsedTokens = &record.ContextUsedTokens
			}
			if record.ContextLimitTokens > 0 {
				context.LimitTokens = &record.ContextLimitTokens
			}
			genAI.Context = context
		})
	}
	return ev
}

func applyTool(ev *schema.Event, record Record) {
	ev.Tool = &schema.ToolInfo{Name: record.ToolName}
	if path := pathFromArgs(record.Args); path != "" {
		ev.Tool.Path = path
	}
	if command := commandFromArgs(record.Args); command != "" {
		ev.Tool.Command = command
	}
	ev.GenAI = withGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
		genAI.Operation = &schema.GenAIOperationInfo{Name: "execute_tool"}
		genAI.Tool = &schema.GenAIToolInfo{
			Name: record.ToolName,
			Call: &schema.GenAIToolCallInfo{
				ID:        record.CallID,
				Arguments: record.Args,
			},
		}
		if record.Type == "tool_result" && strings.TrimSpace(record.Output) != "" {
			genAI.Tool.Call.Result = record.Output
		}
	})
}

func classifyTool(p Profile, record Record) (action, category, message string) {
	name := strings.ToLower(record.ToolName)
	switch {
	case strings.HasPrefix(name, "mcp_") || strings.Contains(name, "__"):
		return "mcp.tool_invoked", "mcp", p.Label + " MCP tool invoked"
	case commandFromArgs(record.Args) != "" || strings.Contains(name, "terminal") || strings.Contains(name, "command") || strings.Contains(name, "bash") || strings.Contains(name, "shell"):
		return "command.executed", "command", p.Label + " command executed"
	case pathFromArgs(record.Args) != "":
		if strings.Contains(name, "read") || strings.Contains(name, "grep") || strings.Contains(name, "search") || strings.Contains(name, "list") {
			return "file.read", "file", p.Label + " file read"
		}
		if strings.Contains(name, "write") || strings.Contains(name, "create") {
			return "file.created", "file", p.Label + " file created"
		}
		if strings.Contains(name, "edit") || strings.Contains(name, "delete") || strings.Contains(name, "apply") {
			return "file.modified", "file", p.Label + " file modified"
		}
	case record.Status == "error":
		return "tool.failed", "tool", p.Label + " tool failed"
	}
	return "tool.completed", "tool", p.Label + " tool completed"
}

func applyCommand(ev *schema.Event, record Record) {
	info := &schema.CommandInfo{Command: commandFromArgs(record.Args)}
	if strings.TrimSpace(record.Output) != "" {
		info.Output = record.Output
		ev.Content = asymptoteobserve.RetainedContent(record.Output, asymptoteobserve.DefaultStringLimit)
	}
	if record.DurationMS > 0 {
		info.DurationMS = record.DurationMS
	}
	ev.Command = info
}

func applyFile(ev *schema.Event, record Record) {
	path := pathFromArgs(record.Args)
	info := &schema.FileInfo{Path: path, Operation: fileOperation(record)}
	if path != "" {
		info.Language = strings.TrimPrefix(filepath.Ext(path), ".")
	}
	if diff := diffFromArgs(record.Args); diff != "" {
		info.Diff = diff
		ev.Content, info.DiffHash, info.DiffBytes = asymptoteobserve.RetainedDiff(diff, asymptoteobserve.DefaultStringLimit)
	}
	ev.File = info
}

func fileOperation(record Record) string {
	name := strings.ToLower(record.ToolName)
	switch {
	case strings.Contains(name, "read") || strings.Contains(name, "grep") || strings.Contains(name, "search") || strings.Contains(name, "list"):
		return "read"
	case strings.Contains(name, "write") || strings.Contains(name, "create"):
		return "create"
	default:
		return "modify"
	}
}

func pathFromArgs(args map[string]interface{}) string {
	for _, key := range []string{"path", "file_path", "filePath", "targetFile", "target_file", "target_path", "relativeWorkspacePath"} {
		if value, ok := args[key].(string); ok && strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func commandFromArgs(args map[string]interface{}) string {
	for _, key := range []string{"command", "cmd", "commandLine"} {
		if value, ok := args[key].(string); ok && strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func diffFromArgs(args map[string]interface{}) string {
	oldText, oldOK := args["old_string"].(string)
	newText, newOK := args["new_string"].(string)
	if !oldOK || !newOK {
		return ""
	}
	path := pathFromArgs(args)
	var b strings.Builder
	if path != "" {
		b.WriteString("--- a/")
		b.WriteString(path)
		b.WriteString("\n+++ b/")
		b.WriteString(path)
		b.WriteString("\n")
	}
	b.WriteString("-")
	b.WriteString(strings.ReplaceAll(oldText, "\n", "\n-"))
	b.WriteString("\n+")
	b.WriteString(strings.ReplaceAll(newText, "\n", "\n+"))
	b.WriteString("\n")
	return b.String()
}

func withGenAI(genAI *schema.GenAIInfo, edit func(*schema.GenAIInfo)) *schema.GenAIInfo {
	if genAI == nil {
		genAI = &schema.GenAIInfo{}
	}
	edit(genAI)
	return genAI
}

var cursorIDNamespace = [16]byte{
	0x50, 0x73, 0x15, 0x64, 0xc6, 0x90, 0x44, 0x0f,
	0x91, 0x4a, 0x42, 0x31, 0x77, 0xe1, 0x82, 0x9c,
}

func cursorEventID(value string) string {
	digest := sha1.New()
	digest.Write(cursorIDNamespace[:])
	io.WriteString(digest, value)
	var id [16]byte
	copy(id[:], digest.Sum(nil))
	id[6] = (id[6] & 0x0f) | 0x50
	id[8] = (id[8] & 0x3f) | 0x80
	out := make([]byte, 32)
	hex.Encode(out, id[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", out[0:8], out[8:12], out[12:16], out[16:20], out[20:32])
}

func rawJSON(v interface{}) string {
	data, _ := json.Marshal(v)
	return string(data)
}
