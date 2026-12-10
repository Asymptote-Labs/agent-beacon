package warpsession

import (
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

// The agent_tasks.task column holds one warp.multi_agent.v1.Task, protobuf-encoded. Warp publishes
// the schema (github.com/warpdotdev/warp-proto-apis, apis/multi_agent/v1/task.proto); Beacon reads
// it field by field with protowire rather than with generated code, because the published code is
// AGPL and because a reader that knows only the fields it maps skips every field a later Warp adds
// instead of failing on it. The field numbers below are the published ones, named as the schema
// names them.

// Task fields.
const (
	taskID           = 1
	taskDescription  = 2
	taskDependencies = 3
	taskMessages     = 5
	depParentTaskID  = 1
)

// Message fields.
const (
	msgID              = 1
	msgUserQuery       = 2
	msgAgentOutput     = 3
	msgToolCall        = 4
	msgToolCallResult  = 5
	msgTaskID          = 11
	msgRequestID       = 13
	msgTimestamp       = 14
	msgAgentReasoning  = 15
	msgSummarization   = 16
	msgModelUsed       = 25
	msgRequestMetadata = 30
)

// toolNames names each ToolCall oneof case by its schema name. A call of a case not listed here is
// still recorded, as tool.invoked under the name "tool_<field>".
var toolNames = map[protowire.Number]string{
	2:  "run_shell_command",
	3:  "search_codebase",
	4:  "server",
	5:  "read_files",
	6:  "apply_file_diffs",
	7:  "suggest_plan",
	8:  "suggest_create_plan",
	9:  "grep",
	10: "file_glob",
	11: "read_mcp_resource",
	12: "call_mcp_tool",
	13: "write_to_long_running_shell_command",
	14: "suggest_new_conversation",
	15: "file_glob_v2",
	16: "suggest_prompt",
	17: "open_code_review",
	18: "init_project",
	19: "subagent",
	20: "read_documents",
	21: "edit_documents",
	22: "create_documents",
	23: "read_shell_command_output",
	24: "use_computer",
	25: "insert_review_comments",
	26: "read_skill",
	27: "request_computer_use",
	28: "fetch_conversation",
	30: "send_message_to_agent",
	31: "transfer_shell_command_control_to_user",
	32: "ask_user_question",
	34: "upload_file_artifact",
	35: "run_agents",
	36: "wait_for_events",
	37: "start_recording",
	38: "stop_recording",
}

// Task is the part of a Warp task Beacon reads.
type Task struct {
	ID           string
	Description  string
	ParentTaskID string
	Messages     []Message
}

// MessageKind is which case of the Message oneof a message is. Kinds Beacon does not map are
// KindOther and are skipped.
type MessageKind int

const (
	KindOther MessageKind = iota
	KindUserQuery
	KindAgentOutput
	KindToolCall
	KindToolCallResult
	KindAgentReasoning
	KindSummarization
	KindModelUsed
	KindRequestMetadata
)

// Message is one message of a task.
type Message struct {
	ID        string
	TaskID    string
	RequestID string
	// Time is the message's own timestamp, zero when Warp wrote none.
	Time time.Time
	Kind MessageKind

	// Query is a user query's text, and QueryPwd the directory its input context named.
	Query    string
	QueryPwd string
	// Text is an agent output's text, a reasoning's text or a conversation summary.
	Text string

	ToolCall   *ToolCall
	ToolResult *ToolResult

	// ModelID and ModelDisplayName are a ModelUsed message's.
	ModelID          string
	ModelDisplayName string

	Metadata *RequestMetadata
}

// ToolCall is a tool call message.
type ToolCall struct {
	ID string
	// Name is the schema name of the tool, run_shell_command for instance.
	Name string
	// Command is a run_shell_command call's command line.
	Command string
	// Paths are the files a call names: read_files' files, apply_file_diffs' targets, the
	// directory a grep or glob searches.
	Paths []string
	// Edits are an apply_file_diffs call's changes, one per file.
	Edits []FileEdit
	// MCPTool, MCPServer and Args are a call_mcp_tool call's; MCPServer is the server's display
	// name when Warp recorded one, and its installation id otherwise. A read_mcp_resource call sets
	// MCPServer and Resource.
	MCPTool   string
	MCPServer string
	Resource  string
	// Args are the call's arguments as Beacon records them.
	Args map[string]interface{}
	// SubagentTaskID is the task a subagent call started.
	SubagentTaskID string
	// CommandID is the long-running command a write_to_long_running_shell_command or
	// read_shell_command_output call addresses.
	CommandID string
}

// FileEdit is one file an apply_file_diffs call changes.
type FileEdit struct {
	Path string
	// Operation is create, modify or delete.
	Operation string
	// Diff is the change as Warp gave it: search and replace blocks, a V4A patch, or the new
	// file's content.
	Diff string
}

// ToolResult is a tool call result message.
type ToolResult struct {
	CallID string
	// Name is the schema name of the result case, which is the name of the tool that produced it
	// (cancel and denied_by_hook aside).
	Name string
	// Command is the command a shell result reports was actually run (the user may have edited
	// it).
	Command string
	// Finished says a shell command completed; Output and ExitCode are then its result.
	Finished bool
	Output   string
	ExitCode int
	// CommandID is the id Warp gave a shell command, which later results about a long-running
	// command name.
	CommandID string
	Started   time.Time
	Ended     time.Time
	// Running says the result is a snapshot of a command still running.
	Running bool
	// Failure names why the call did not do what it was asked: cancelled, denied_by_hook,
	// permission_denied, terminal_busy or error. Empty on success.
	Failure string
	// Reason is the error message or the hook's reason that goes with Failure.
	Reason string
	// Text is a result's text where Beacon keeps one: an MCP tool's text results, the files a
	// read returned.
	Text string
	// Files are the paths a successful file result reports.
	Files []string
}

// RequestMetadata is the server's account of one request: how it ended and what it cost.
type RequestMetadata struct {
	Incomplete bool
	// Outcome is the schema's enum value: 1 completed, 2 canceled, 3 errored.
	Outcome int
	// Usage is the request's token usage per model, summed over every usage category and billing
	// route.
	Usage []ModelUsage
}

// ModelUsage is the tokens one model consumed in a request.
type ModelUsage struct {
	Model      string
	Input      uint64
	Output     uint64
	CacheRead  uint64
	CacheWrite uint64
	// CostCents is what Warp reported charging, in US cents, summed over the token kinds. It is
	// set only when a charge was reported: Warp's provider list-price estimates are a different
	// field and are never read as a cost.
	CostCents float64
	HasCost   bool
}

var errMalformed = errors.New("malformed protobuf")

// field is one decoded protobuf field. Bytes is set for length-delimited fields, Varint for varint
// fields, Fixed for fixed32 and fixed64 fields.
type field struct {
	Num    protowire.Number
	Type   protowire.Type
	Bytes  []byte
	Varint uint64
	Fixed  uint64
}

// walk calls fn for each field of a message, in order. A message that does not parse stops the walk
// with errMalformed; groups, which no Warp message uses, are skipped.
func walk(b []byte, fn func(f field)) error {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return errMalformed
		}
		b = b[n:]
		f := field{Num: num, Type: typ}
		switch typ {
		case protowire.VarintType:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return errMalformed
			}
			f.Varint, n = v, m
		case protowire.Fixed32Type:
			v, m := protowire.ConsumeFixed32(b)
			if m < 0 {
				return errMalformed
			}
			f.Fixed, n = uint64(v), m
		case protowire.Fixed64Type:
			v, m := protowire.ConsumeFixed64(b)
			if m < 0 {
				return errMalformed
			}
			f.Fixed, n = v, m
		case protowire.BytesType:
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return errMalformed
			}
			f.Bytes, n = v, m
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return errMalformed
			}
			n = m
		}
		b = b[n:]
		fn(f)
	}
	return nil
}

// sub walks a length-delimited field as a message, ignoring a field of any other wire type.
func sub(f field, fn func(f field)) {
	if f.Type != protowire.BytesType {
		return
	}
	_ = walk(f.Bytes, fn)
}

func (f field) str() string {
	if f.Type != protowire.BytesType {
		return ""
	}
	return strings.ToValidUTF8(string(f.Bytes), "�")
}

func (f field) int32() int {
	if f.Type != protowire.VarintType {
		return 0
	}
	return int(int32(f.Varint))
}

func (f field) bool() bool { return f.Type == protowire.VarintType && f.Varint != 0 }

func (f field) float32() float64 {
	if f.Type != protowire.Fixed32Type {
		return 0
	}
	return float64(math.Float32frombits(uint32(f.Fixed)))
}

func (f field) double() float64 {
	if f.Type != protowire.Fixed64Type {
		return 0
	}
	return math.Float64frombits(f.Fixed)
}

// timestamp decodes a google.protobuf.Timestamp.
func timestamp(f field) time.Time {
	var seconds int64
	var nanos int64
	set := false
	sub(f, func(t field) {
		switch t.Num {
		case 1:
			seconds, set = int64(t.Varint), true
		case 2:
			nanos, set = int64(int32(t.Varint)), true
		}
	})
	if !set || seconds <= 0 {
		return time.Time{}
	}
	return time.Unix(seconds, nanos).UTC()
}

// DecodeTask decodes one agent_tasks.task blob.
func DecodeTask(b []byte) (Task, error) {
	var task Task
	err := walk(b, func(f field) {
		switch f.Num {
		case taskID:
			task.ID = f.str()
		case taskDescription:
			task.Description = f.str()
		case taskDependencies:
			sub(f, func(d field) {
				if d.Num == depParentTaskID {
					task.ParentTaskID = d.str()
				}
			})
		case taskMessages:
			if f.Type != protowire.BytesType {
				return
			}
			if msg, err := decodeMessage(f.Bytes); err == nil {
				task.Messages = append(task.Messages, msg)
			}
		}
	})
	return task, err
}

func decodeMessage(b []byte) (Message, error) {
	var msg Message
	err := walk(b, func(f field) {
		switch f.Num {
		case msgID:
			msg.ID = f.str()
		case msgTaskID:
			msg.TaskID = f.str()
		case msgRequestID:
			msg.RequestID = f.str()
		case msgTimestamp:
			msg.Time = timestamp(f)
		case msgUserQuery:
			msg.Kind = KindUserQuery
			sub(f, func(q field) {
				switch q.Num {
				case 1:
					msg.Query = q.str()
				case 2: // InputContext
					sub(q, func(c field) {
						if c.Num == 1 { // Directory
							sub(c, func(d field) {
								if d.Num == 1 {
									msg.QueryPwd = d.str()
								}
							})
						}
					})
				}
			})
		case msgAgentOutput:
			msg.Kind = KindAgentOutput
			sub(f, func(o field) {
				if o.Num == 1 {
					msg.Text = o.str()
				}
			})
		case msgAgentReasoning:
			msg.Kind = KindAgentReasoning
			sub(f, func(o field) {
				if o.Num == 1 {
					msg.Text = o.str()
				}
			})
		case msgSummarization:
			msg.Kind = KindSummarization
			sub(f, func(s field) {
				if s.Num == 1 { // ConversationSummary
					sub(s, func(c field) {
						if c.Num == 1 {
							msg.Text = c.str()
						}
					})
				}
			})
		case msgModelUsed:
			msg.Kind = KindModelUsed
			sub(f, func(m field) {
				switch m.Num {
				case 1:
					msg.ModelID = m.str()
				case 2:
					msg.ModelDisplayName = m.str()
				}
			})
		case msgToolCall:
			msg.Kind = KindToolCall
			msg.ToolCall = decodeToolCall(f)
		case msgToolCallResult:
			msg.Kind = KindToolCallResult
			msg.ToolResult = decodeToolResult(f)
		case msgRequestMetadata:
			msg.Kind = KindRequestMetadata
			msg.Metadata = decodeRequestMetadata(f)
		}
	})
	return msg, err
}

func decodeToolCall(f field) *ToolCall {
	call := &ToolCall{}
	sub(f, func(c field) {
		if c.Num == 1 {
			call.ID = c.str()
			return
		}
		if c.Type != protowire.BytesType {
			return
		}
		name, ok := toolNames[c.Num]
		if !ok {
			name = "tool_" + strconv.Itoa(int(c.Num))
		}
		call.Name = name
		switch name {
		case "run_shell_command":
			sub(c, func(s field) {
				if s.Num == 1 {
					call.Command = s.str()
				}
			})
			if call.Command != "" {
				call.Args = map[string]interface{}{"command": call.Command}
			}
		case "read_files":
			sub(c, func(s field) {
				if s.Num == 1 {
					sub(s, func(file field) {
						if file.Num == 1 {
							appendPath(&call.Paths, file.str())
						}
					})
				}
			})
			if len(call.Paths) > 0 {
				call.Args = map[string]interface{}{"files": stringsToAny(call.Paths)}
			}
		case "apply_file_diffs":
			decodeApplyFileDiffs(c, call)
		case "grep":
			var queries []string
			path := ""
			sub(c, func(s field) {
				switch s.Num {
				case 1:
					queries = append(queries, s.str())
				case 2:
					path = s.str()
				}
			})
			appendPath(&call.Paths, path)
			call.Args = nonEmptyArgs(map[string]interface{}{"queries": stringsToAny(queries), "path": path})
		case "file_glob", "file_glob_v2":
			var patterns []string
			dir := ""
			sub(c, func(s field) {
				switch s.Num {
				case 1:
					patterns = append(patterns, s.str())
				case 2:
					dir = s.str()
				}
			})
			appendPath(&call.Paths, dir)
			call.Args = nonEmptyArgs(map[string]interface{}{"patterns": stringsToAny(patterns), "path": dir})
		case "search_codebase":
			query, codebase := "", ""
			var filters []string
			sub(c, func(s field) {
				switch s.Num {
				case 1:
					query = s.str()
				case 2:
					filters = append(filters, s.str())
				case 3:
					codebase = s.str()
				}
			})
			appendPath(&call.Paths, codebase)
			call.Args = nonEmptyArgs(map[string]interface{}{"query": query, "path_filters": stringsToAny(filters), "codebase_path": codebase})
		case "call_mcp_tool":
			serverID, display := "", ""
			sub(c, func(s field) {
				switch s.Num {
				case 1:
					call.MCPTool = s.str()
				case 2:
					call.Args = decodeStruct(s)
				case 3:
					serverID = s.str()
				case 4:
					display = mcpDisplayName(s)
				}
			})
			call.MCPServer = firstNonEmpty(display, serverID)
		case "read_mcp_resource":
			serverID, display := "", ""
			sub(c, func(s field) {
				switch s.Num {
				case 1:
					call.Resource = s.str()
				case 2:
					serverID = s.str()
				case 3:
					display = mcpDisplayName(s)
				}
			})
			call.MCPServer = firstNonEmpty(display, serverID)
			if call.Resource != "" {
				call.Args = map[string]interface{}{"uri": call.Resource}
			}
		case "subagent":
			sub(c, func(s field) {
				if s.Num == 1 {
					call.SubagentTaskID = s.str()
				}
			})
			if call.SubagentTaskID != "" {
				call.Args = map[string]interface{}{"task_id": call.SubagentTaskID}
			}
		case "write_to_long_running_shell_command":
			sub(c, func(s field) {
				if s.Num == 3 {
					call.CommandID = s.str()
				}
			})
		case "read_shell_command_output":
			sub(c, func(s field) {
				if s.Num == 1 {
					call.CommandID = s.str()
				}
			})
		}
	})
	return call
}

// mcpDisplayName reads an MCPServerIdentity's display name.
func mcpDisplayName(f field) string {
	name := ""
	sub(f, func(i field) {
		if i.Num == 1 {
			name = i.str()
		}
	})
	return name
}

func decodeApplyFileDiffs(f field, call *ToolCall) {
	sub(f, func(s field) {
		switch s.Num {
		case 2: // FileDiff: file_path, search, replace
			var path, search, replace string
			sub(s, func(d field) {
				switch d.Num {
				case 1:
					path = d.str()
				case 2:
					search = d.str()
				case 3:
					replace = d.str()
				}
			})
			call.addEdit(path, "modify", searchReplaceDiff(search, replace))
		case 3: // NewFile: file_path, content
			var path, content string
			sub(s, func(d field) {
				switch d.Num {
				case 1:
					path = d.str()
				case 2:
					content = d.str()
				}
			})
			call.addEdit(path, "create", content)
		case 4: // DeleteFile: file_path
			path := ""
			sub(s, func(d field) {
				if d.Num == 1 {
					path = d.str()
				}
			})
			call.addEdit(path, "delete", "")
		case 5: // V4AFileUpdate: file_path, move_to, hunks
			var path, moveTo string
			var hunks []string
			sub(s, func(d field) {
				switch d.Num {
				case 1:
					path = d.str()
				case 2:
					moveTo = d.str()
				case 3:
					hunks = append(hunks, v4aHunk(d))
				}
			})
			diff := strings.Join(hunks, "")
			if moveTo != "" {
				diff = "*** Move to: " + moveTo + "\n" + diff
			}
			call.addEdit(path, "modify", diff)
		}
	})
	if len(call.Edits) > 0 {
		files := make([]interface{}, 0, len(call.Edits))
		for _, edit := range call.Edits {
			files = append(files, map[string]interface{}{"path": edit.Path, "operation": edit.Operation})
		}
		call.Args = map[string]interface{}{"files": files}
	}
}

func (c *ToolCall) addEdit(path, operation, diff string) {
	path = strings.TrimSpace(path)
	if path == "" {
		return
	}
	c.Edits = append(c.Edits, FileEdit{Path: path, Operation: operation, Diff: diff})
	appendPath(&c.Paths, path)
}

// searchReplaceDiff renders one search-and-replace edit the way the change is usually read: what
// was there, then what replaced it.
func searchReplaceDiff(search, replace string) string {
	if search == "" && replace == "" {
		return ""
	}
	return "<<<<<<< SEARCH\n" + search + "\n=======\n" + replace + "\n>>>>>>> REPLACE\n"
}

// v4aHunk renders one hunk of a V4A update as a unified-style patch: context, then removed lines,
// then added lines.
func v4aHunk(f field) string {
	var b strings.Builder
	var pre, old, neu, post string
	sub(f, func(h field) {
		switch h.Num {
		case 2:
			pre = h.str()
		case 3:
			old = h.str()
		case 4:
			neu = h.str()
		case 5:
			post = h.str()
		}
	})
	writeLines(&b, " ", pre)
	writeLines(&b, "-", old)
	writeLines(&b, "+", neu)
	writeLines(&b, " ", post)
	return b.String()
}

func writeLines(b *strings.Builder, prefix, text string) {
	if text == "" {
		return
	}
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		b.WriteString(prefix)
		b.WriteString(line)
		b.WriteString("\n")
	}
}

// resultNames names each ToolCallResult oneof case by its schema name.
var resultNames = map[protowire.Number]string{
	2:  "run_shell_command",
	3:  "search_codebase",
	4:  "server",
	5:  "read_files",
	6:  "apply_file_diffs",
	7:  "suggest_plan",
	8:  "suggest_create_plan",
	9:  "grep",
	10: "file_glob",
	14: "cancel",
	15: "read_mcp_resource",
	16: "call_mcp_tool",
	17: "write_to_long_running_shell_command",
	18: "suggest_new_conversation",
	19: "file_glob_v2",
	20: "suggest_prompt",
	21: "open_code_review",
	22: "init_project",
	23: "subagent",
	24: "read_documents",
	25: "edit_documents",
	26: "create_documents",
	27: "read_shell_command_output",
	28: "use_computer",
	29: "insert_review_comments",
	30: "read_skill",
	31: "request_computer_use",
	32: "fetch_conversation",
	34: "send_message_to_agent",
	35: "transfer_shell_command_control_to_user",
	36: "ask_user_question",
	38: "upload_file_artifact",
	39: "run_agents",
	40: "wait_for_events",
	41: "start_recording",
	42: "stop_recording",
	43: "denied_by_hook",
}

func decodeToolResult(f field) *ToolResult {
	result := &ToolResult{}
	sub(f, func(r field) {
		if r.Num == 1 {
			result.CallID = r.str()
			return
		}
		if r.Type != protowire.BytesType {
			return
		}
		name, ok := resultNames[r.Num]
		if !ok {
			// InputContext (11) and any case a later Warp adds.
			if r.Num != 11 {
				result.Name = "tool_" + strconv.Itoa(int(r.Num))
			}
			return
		}
		result.Name = name
		switch name {
		case "run_shell_command":
			decodeShellResult(r, result)
		case "write_to_long_running_shell_command":
			// LongRunningShellCommandSnapshot 1, ShellCommandFinished 2, ShellCommandError 3.
			decodeShellOutcome(r, result, 1, 2, 3)
		case "read_shell_command_output":
			sub(r, func(s field) {
				if s.Num == 1 {
					result.Command = s.str()
				}
			})
			decodeShellOutcome(r, result, 2, 3, 4)
		case "transfer_shell_command_control_to_user":
			decodeShellOutcome(r, result, 1, 2, 3)
		case "cancel":
			result.Failure = "cancelled"
		case "denied_by_hook":
			result.Failure = "denied_by_hook"
			sub(r, func(s field) {
				if s.Num == 1 {
					result.Reason = s.str()
				}
			})
		case "read_files":
			sub(r, func(s field) {
				switch s.Num {
				case 1: // TextFilesSuccess
					sub(s, func(t field) {
						if t.Num == 1 {
							path, content := fileContent(t)
							appendPath(&result.Files, path)
							result.Text += content
						}
					})
				case 3: // AnyFilesSuccess
					sub(s, func(t field) {
						if t.Num == 1 {
							sub(t, func(ac field) {
								path, content := fileContent(ac)
								appendPath(&result.Files, path)
								if ac.Num == 2 {
									result.Text += content
								}
							})
						}
					})
				case 2:
					result.Failure, result.Reason = "error", errorMessage(s)
				}
			})
		case "apply_file_diffs":
			sub(r, func(s field) {
				switch s.Num {
				case 1:
					sub(s, func(t field) {
						switch t.Num {
						case 1: // deprecated updated_files: FileContent
							path, _ := fileContent(t)
							appendPath(&result.Files, path)
						case 2: // UpdatedFileContent: file
							sub(t, func(u field) {
								if u.Num == 1 {
									path, _ := fileContent(u)
									appendPath(&result.Files, path)
								}
							})
						case 3: // DeletedFile
							sub(t, func(u field) {
								if u.Num == 1 {
									appendPath(&result.Files, u.str())
								}
							})
						}
					})
				case 2:
					result.Failure, result.Reason = "error", errorMessage(s)
				}
			})
		case "call_mcp_tool":
			sub(r, func(s field) {
				switch s.Num {
				case 1: // Success: repeated Result
					var texts []string
					sub(s, func(t field) {
						if t.Num == 1 {
							sub(t, func(u field) {
								if u.Num == 1 { // Text
									sub(u, func(v field) {
										if v.Num == 1 {
											texts = append(texts, v.str())
										}
									})
								}
							})
						}
					})
					result.Text = strings.Join(texts, "\n")
				case 2:
					result.Failure, result.Reason = "error", errorMessage(s)
				}
			})
		case "server":
			sub(r, func(s field) {
				if s.Num == 1 {
					result.Text = s.str()
				}
			})
		default:
			// Every other result with a Success/Error oneof puts its error at field 2.
			sub(r, func(s field) {
				if s.Num == 2 && s.Type == protowire.BytesType && name != "suggest_plan" && name != "ask_user_question" {
					if msg := errorMessage(s); msg != "" {
						result.Failure, result.Reason = "error", msg
					}
				}
			})
		}
	})
	return result
}

// decodeShellResult reads a RunShellCommandResult.
func decodeShellResult(f field, result *ToolResult) {
	var legacyOutput string
	var legacyExit int
	var legacy bool
	sub(f, func(s field) {
		switch s.Num {
		case 1:
			legacyOutput, legacy = s.str(), true
		case 2:
			legacyExit, legacy = s.int32(), true
		case 3:
			result.Command = s.str()
		case 4:
			result.Running = true
			decodeSnapshot(s, result)
		case 5:
			decodeFinished(s, result)
		case 6:
			result.Failure = "permission_denied"
		case 7:
			result.Failure = "terminal_busy"
		}
	})
	// Results written before ShellCommandFinished existed carry the output and exit code on the
	// result itself; such a result was always a finished command.
	if !result.Finished && !result.Running && result.Failure == "" && legacy {
		result.Finished, result.Output, result.ExitCode = true, legacyOutput, legacyExit
	}
}

// decodeShellOutcome reads a result whose oneof holds a snapshot, a finished command or an error at
// the given field numbers.
func decodeShellOutcome(f field, result *ToolResult, snapshot, finished, failed protowire.Number) {
	sub(f, func(s field) {
		switch s.Num {
		case snapshot:
			result.Running = true
			decodeSnapshot(s, result)
		case finished:
			decodeFinished(s, result)
		case failed:
			result.Failure, result.Reason = "error", errorMessage(s)
		}
	})
}

func decodeSnapshot(f field, result *ToolResult) {
	sub(f, func(s field) {
		switch s.Num {
		case 1:
			result.Output = s.str()
		case 3:
			result.CommandID = s.str()
		}
	})
}

// decodeFinished reads a ShellCommandFinished. Its exit_code is a proto3 int32, which the encoding
// leaves out when it is 0, so a finished command with no exit code field exited 0.
func decodeFinished(f field, result *ToolResult) {
	result.Finished, result.Running = true, false
	result.ExitCode = 0
	sub(f, func(s field) {
		switch s.Num {
		case 1:
			result.Output = s.str()
		case 2:
			result.ExitCode = s.int32()
		case 3:
			result.CommandID = s.str()
		case 4:
			result.Started = timestamp(s)
		case 5:
			result.Ended = timestamp(s)
		}
	})
}

// fileContent reads a FileContent (file_path 1, content 2).
func fileContent(f field) (string, string) {
	var path, content string
	sub(f, func(c field) {
		switch c.Num {
		case 1:
			path = c.str()
		case 2:
			content = c.str()
		}
	})
	return path, content
}

// errorMessage reads an Error message's message field, which every result's Error puts at 1.
func errorMessage(f field) string {
	msg := ""
	sub(f, func(e field) {
		if e.Num == 1 {
			msg = e.str()
		}
	})
	if msg == "" {
		msg = "error"
	}
	return msg
}

func decodeRequestMetadata(f field) *RequestMetadata {
	meta := &RequestMetadata{}
	byModel := map[string]*ModelUsage{}
	var order []string
	sub(f, func(m field) {
		switch m.Num {
		case 2: // RequestCharges: map<string, ChargedUsage> usage_by_category = 1
			sub(m, func(c field) {
				if c.Num != 1 {
					return
				}
				sub(c, func(entry field) {
					if entry.Num != 2 { // the map entry's value
						return
					}
					// ChargedUsage: maps of model id to InferenceUsage at 1, 2, 3 and 7.
					sub(entry, func(u field) {
						switch u.Num {
						case 1, 2, 3, 7:
							model, usage := inferenceUsageEntry(u)
							if model == "" && usage == (ModelUsage{}) {
								return
							}
							acc := byModel[model]
							if acc == nil {
								acc = &ModelUsage{Model: model}
								byModel[model] = acc
								order = append(order, model)
							}
							acc.Input += usage.Input
							acc.Output += usage.Output
							acc.CacheRead += usage.CacheRead
							acc.CacheWrite += usage.CacheWrite
							if usage.HasCost {
								acc.CostCents += usage.CostCents
								acc.HasCost = true
							}
						}
					})
				})
			})
		case 3:
			meta.Incomplete = m.bool()
		case 4:
			meta.Outcome = m.int32()
		}
	})
	for _, model := range order {
		meta.Usage = append(meta.Usage, *byModel[model])
	}
	return meta
}

// inferenceUsageEntry reads one map<string, InferenceUsage> entry.
func inferenceUsageEntry(f field) (string, ModelUsage) {
	var model string
	var usage ModelUsage
	sub(f, func(e field) {
		switch e.Num {
		case 1:
			model = e.str()
		case 2:
			sub(e, func(i field) {
				switch i.Num {
				case 1: // TokenCount
					sub(i, func(t field) {
						switch t.Num {
						case 1:
							usage.Input = t.Varint
						case 2:
							usage.Output = t.Varint
						case 3:
							usage.CacheRead = t.Varint
						case 4:
							usage.CacheWrite = t.Varint
						}
					})
				case 2: // token_cost; estimated_token_cost (9) is a list-price estimate, not read
					usage.HasCost = true
					sub(i, func(c field) {
						switch c.Num {
						case 1, 2, 3, 4:
							usage.CostCents += c.float32()
						}
					})
				}
			})
		}
	})
	return model, usage
}

// decodeStruct decodes a google.protobuf.Struct into a map.
func decodeStruct(f field) map[string]interface{} {
	out := map[string]interface{}{}
	sub(f, func(entry field) {
		if entry.Num != 1 {
			return
		}
		var key string
		var value interface{}
		sub(entry, func(kv field) {
			switch kv.Num {
			case 1:
				key = kv.str()
			case 2:
				value = decodeValue(kv, 0)
			}
		})
		if key != "" {
			out[key] = value
		}
	})
	if len(out) == 0 {
		return nil
	}
	return out
}

// maxValueDepth bounds how deeply nested a Struct value Beacon decodes. An MCP tool's arguments are
// written by a model, and a value nested past this is recorded as null rather than walked.
const maxValueDepth = 32

// decodeValue decodes a google.protobuf.Value.
func decodeValue(f field, depth int) interface{} {
	if depth > maxValueDepth {
		return nil
	}
	var value interface{}
	sub(f, func(v field) {
		switch v.Num {
		case 1:
			value = nil
		case 2:
			value = v.double()
		case 3:
			value = v.str()
		case 4:
			value = v.bool()
		case 5:
			m := map[string]interface{}{}
			sub(v, func(entry field) {
				if entry.Num != 1 {
					return
				}
				var key string
				var inner interface{}
				sub(entry, func(kv field) {
					switch kv.Num {
					case 1:
						key = kv.str()
					case 2:
						inner = decodeValue(kv, depth+1)
					}
				})
				if key != "" {
					m[key] = inner
				}
			})
			value = m
		case 6:
			list := []interface{}{}
			sub(v, func(item field) {
				if item.Num == 1 {
					list = append(list, decodeValue(item, depth+1))
				}
			})
			value = list
		}
	})
	return value
}

func appendPath(paths *[]string, path string) {
	path = strings.TrimSpace(path)
	if path == "" {
		return
	}
	for _, existing := range *paths {
		if existing == path {
			return
		}
	}
	*paths = append(*paths, path)
}

func stringsToAny(values []string) []interface{} {
	out := make([]interface{}, 0, len(values))
	for _, v := range values {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func nonEmptyArgs(args map[string]interface{}) map[string]interface{} {
	for key, value := range args {
		switch v := value.(type) {
		case string:
			if v == "" {
				delete(args, key)
			}
		case []interface{}:
			if len(v) == 0 {
				delete(args, key)
			}
		}
	}
	if len(args) == 0 {
		return nil
	}
	return args
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
