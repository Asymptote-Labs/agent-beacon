package cursorsession

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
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
	records = slices.Clone(records)
	for i := range records {
		if records[i].Type == "user_message" {
			records[i].Content = typedPrompt(records[i].Content)
		}
	}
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
		if record.Type != "user_message" {
			continue
		}
		if link, ok := asymptoteobserve.HandoffLink(ev, record.Content); ok {
			link.Event.ID = p.EventID(key + ":handoff")
			out = append(out, MappedEvent{SourceOrder: record.Order, Event: link})
		}
	}
	return out
}

func mapRecord(p Profile, ref TraceRef, record Record) (schema.Event, bool) {
	ev := baseEvent(p, ref, record, "tool.completed", schema.SeverityInfo, schema.FidelityObserved, p.Label+" session event")
	switch record.Type {
	case "user_message":
		if strings.TrimSpace(record.Content) == "" {
			return schema.Event{}, false
		}
		ev.Event.Action = "prompt.submitted"
		ev.Message = p.Label + " prompt submitted"
		ev.Prompt = &schema.PromptInfo{Text: record.Content}
		ev.Content = asymptoteobserve.ContentMarker(record.Content)
		ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
			genAI.Input = &schema.GenAIInputInfo{Messages: asymptoteobserve.TextInputMessages(record.Content)}
		})
	case "agent_text":
		if strings.TrimSpace(record.Content) == "" {
			return schema.Event{}, false
		}
		ev.Event.Action = "agent.message"
		ev.Message = p.Label + " agent message"
		ev.Content = asymptoteobserve.ContentMarker(record.Content)
		ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
			genAI.Output = &schema.GenAIOutputInfo{Messages: asymptoteobserve.TextOutputMessages(record.Content)}
		})
	case "agent_thinking":
		if strings.TrimSpace(record.Content) == "" {
			return schema.Event{}, false
		}
		ev.Event.Action = "agent.reasoning"
		ev.Message = p.Label + " agent reasoning"
		ev.Content = asymptoteobserve.ContentMarker(record.Content)
		ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
			genAI.Output = &schema.GenAIOutputInfo{Messages: asymptoteobserve.ReasoningOutputMessages(record.Content)}
		})
	case "tool_call":
		ev.Event.Action = "tool.invoked"
		ev.Message = p.Label + " tool invoked"
		applyTool(&ev, record)
	case "tool_result":
		class := toolclass.Cursor.As(p.Label).Classify(toolclass.Call{
			Name:    record.ToolName,
			Failed:  record.Status == "error",
			Command: commandFromArgs(record.ToolName, record.Args) != "",
			Path:    pathFromArgs(record.Args) != "",
		})
		ev.Event.Action = class.Action
		ev.Severity = class.Severity
		ev.Message = class.Message
		applyTool(&ev, record)
		if record.Status == "error" {
			ev.Error = &schema.ErrorInfo{Type: "tool_execution_failed"}
		}
		switch {
		case class.Kind == toolclass.Command:
			applyCommand(&ev, record)
		case class.Kind.IsFile():
			applyFile(&ev, record, class)
		case class.Kind == toolclass.MCP:
			ev.MCP = class.MCP(record.ToolName)
		}
	case "error":
		ev.Event.Action = "tool.failed"
		ev.Severity = schema.SeverityHigh
		ev.Message = asymptoteobserve.FirstNonBlank(record.Content, p.Label+" session error")
		ev.Error = &schema.ErrorInfo{Type: p.RawKey + "_session_error"}
	case "system_event":
		ev.Event.Action = "session.compacting"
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

func baseEvent(p Profile, ref TraceRef, record Record, action string, severity schema.Severity, fidelity, message string) schema.Event {
	ev := schema.NewEvent(schema.NewEventOptions{
		Action:   action,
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
		ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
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
	if command := commandFromArgs(record.ToolName, record.Args); command != "" {
		ev.Tool.Command = command
	}
	ev.GenAI = jsonmap.WithGenAI(ev.GenAI, func(genAI *schema.GenAIInfo) {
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

func applyCommand(ev *schema.Event, record Record) {
	info := &schema.CommandInfo{Command: commandFromArgs(record.ToolName, record.Args)}
	if strings.TrimSpace(record.Output) != "" {
		info.Output = record.Output
		ev.Content = asymptoteobserve.ContentMarker(record.Output)
	}
	if record.DurationMS > 0 {
		info.DurationMS = record.DurationMS
	}
	ev.Command = info
}

// applyFile fills a file tool's file block. A call that failed changed nothing, so it carries no
// diff.
func applyFile(ev *schema.Event, record Record, class toolclass.Class) {
	path := pathFromArgs(record.Args)
	info := &schema.FileInfo{Path: path, Operation: class.Kind.FileOperation()}
	if path != "" {
		info.Language = jsonmap.Language(path)
	}
	if text := diffFromArgs(record.Args); text != "" && !class.Failed {
		info.Diff = text
		ev.Content, info.DiffHash, info.DiffBytes = asymptoteobserve.DiffMarker(text)
	}
	ev.File = info
}

func pathFromArgs(args map[string]interface{}) string {
	return asymptoteobserve.ToolPath(args, "path", "file_path", "filePath", "targetFile", "target_file", "target_path", "relativeWorkspacePath")
}

func commandFromArgs(name string, args map[string]interface{}) string {
	return asymptoteobserve.ToolCommandLine(name, args)
}

// diffFromArgs is the diff of an old_string/new_string edit, built the way the Cursor hook builds
// its edit's diff, so both reports of one edit carry one diff.
func diffFromArgs(args map[string]interface{}) string {
	oldText, oldOK := args["old_string"].(string)
	newText, newOK := args["new_string"].(string)
	if !oldOK || !newOK {
		return ""
	}
	return diff.FromEditFragments(pathFromArgs(args), oldText, newText)
}

var cursorIDNamespace = [16]byte{
	0x50, 0x73, 0x15, 0x64, 0xc6, 0x90, 0x44, 0x0f,
	0x91, 0x4a, 0x42, 0x31, 0x77, 0xe1, 0x82, 0x9c,
}

func cursorEventID(value string) string {
	return asymptoteobserve.NamespacedUUID(cursorIDNamespace, value)
}

func rawJSON(v interface{}) string {
	data, _ := json.Marshal(v)
	return string(data)
}
