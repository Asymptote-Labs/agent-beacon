package policyevent

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

// EnforceRequest mirrors the JSON body of the edge's POST /v1/enforce/decide (beacon-mdr
// asymptote-edge enforce.py EnforceRequest).
type EnforceRequest struct {
	Phase          string      `json:"phase"`
	SessionID      string      `json:"session_id,omitempty"`
	Harness        string      `json:"harness,omitempty"`
	Cwd            string      `json:"cwd,omitempty"`
	Repository     string      `json:"repository,omitempty"`
	Branch         string      `json:"branch,omitempty"`
	Origin         string      `json:"origin,omitempty"`
	Subject        *Subject    `json:"subject,omitempty"`
	Prompt         string      `json:"prompt,omitempty"`
	LocalBlock     *LocalBlock `json:"local_block,omitempty"`
	ToolName       string      `json:"tool_name,omitempty"`
	ToolInput      interface{} `json:"tool_input,omitempty"`
	ToolUseID      string      `json:"tool_use_id,omitempty"`
	PermissionMode string      `json:"permission_mode,omitempty"`
	ToolKind       string      `json:"tool_kind,omitempty"`
	MCPServer      string      `json:"mcp_server,omitempty"`
	MCPTool        string      `json:"mcp_tool,omitempty"`
	Capabilities   []string    `json:"capabilities,omitempty"`
	DryRun         bool        `json:"dry_run,omitempty"`
	// Model is the model the harness reports for the session or the prompt (SessionStart
	// `model`, a model switch's `to_model`, Codex's and Cursor's per-prompt `model`).
	Model string `json:"model,omitempty"`
	// Skill is the skill the request loads: a `/name` the user typed, on a prompt request, or the
	// skill a tool call loads, which FromEnforceRequest otherwise reads from the call
	// (asymptoteobserve.SkillName).
	Skill string `json:"skill,omitempty"`
}

// Subject is who the request is from (asymptote-edge decisions.py Subject).
type Subject struct {
	Hostname string `json:"hostname,omitempty"`
	UserName string `json:"user_name,omitempty"`
	DeviceID string `json:"device_id,omitempty"`
}

// LocalBlock is a prompt Beacon already blocked on the machine (enforce.py LocalBlock).
type LocalBlock struct {
	PolicyID      string `json:"policy_id,omitempty"`
	PolicyName    string `json:"policy_name,omitempty"`
	Detector      string `json:"detector,omitempty"`
	Label         string `json:"label,omitempty"`
	MaskedExcerpt string `json:"masked_excerpt,omitempty"`
	Fingerprint   string `json:"fingerprint,omitempty"`
}

// The phases a decide request names (enforce.py EnforceRequest.phase).
const (
	PhasePrompt  = "prompt"
	PhaseTool    = "tool"
	PhaseSession = "session"
)

// sessionAction is the action a session's start is recorded under, the one event a session
// request reads as.
const sessionAction = "session.started"

// toolTables are the toolclass tables the hook adapter classifies each enforcement harness's tool
// calls by (beacon-hooks cmd/platforms.go hookPlatform.tools): Claude Code's own, Cursor's own,
// and Generic for Codex, which has none. Keyed by harness.name.
var toolTables = map[string]toolclass.Table{
	obs.HarnessClaudeCode: toolclass.Claude,
	obs.HarnessCursor:     toolclass.Cursor,
}

// pathKeys are the argument keys the hook adapter reads a call's file path from, in its order
// (beacon-hooks cmd/tool_class.go hookToolPath, shared spellings).
var pathKeys = []string{"file_path", "filePath", "path", "Path", "AbsolutePath", "absolute_path", "notebook_path", "DirectoryPath", "dir_path", "SearchPath", "searchPath"}

// FromEnforceRequest is the Event the telemetry hooks write for the hook input r was built from,
// so a CEL rule reads the same fields live as in history. It follows the hook adapter: the prompt
// as prompt-submit records it (cmd/prompt_submit.go, setPrompt in cmd/hook_event.go), a tool call
// as the pre-tool hook classifies it (toolEventInSession in cmd/post_tool.go): the blocks
// classifiedToolEvent (cmd/endpoint_events.go) reads from the name and arguments under the
// harness's toolclass table, the call id from the envelope (setToolCallID), and the action
// hookToolAction names, a command-bearing tool.invoked being command.executed. An MCP call is
// named by mcp_parts (enforce.py): mcp_server/mcp_tool, else the mcp__<server>__<tool> name.
//
// A session request reads as the session's start (session.started): its harness, model, session
// and subject. The model, on every phase, is the one the request names; the skill is the one it
// names, else, for a tool call, the one the call loads (asymptoteobserve.SkillName).
//
// What the request does not carry is left out: prompt.id, the raw payload, the endpoint OS and
// agent version, and the subject's device id (no Event field). tool_input reaches the edge
// masked, so arguments, command and path are what the hook sent after masking.
//
// A prompt request carrying a local_block (a record of a block already made on the machine, not
// a prompt to decide) and an unknown phase are errors.
func FromEnforceRequest(r EnforceRequest) (obs.Event, error) {
	platform := strings.ToLower(strings.TrimSpace(r.Harness))
	e := obs.Event{
		Vendor:        obs.Vendor,
		Product:       obs.Product,
		SchemaVersion: obs.SchemaVersion,
		Severity:      obs.SeverityInfo,
		Harness: obs.HarnessInfo{
			Name:             obs.NormalizeHarnessName(platform),
			CollectionMethod: obs.CollectionMethodHook,
		},
		Repository: r.Repository,
		Branch:     r.Branch,
		Model:      strings.TrimSpace(r.Model),
	}
	if skill := strings.TrimSpace(r.Skill); skill != "" {
		e.Skill = &obs.SkillInfo{Name: skill}
	}
	switch o := obs.Origin(r.Origin); o {
	case obs.OriginLocal, obs.OriginCloud, obs.OriginCI:
		e.Origin = o
	}
	if r.Subject != nil {
		e.Endpoint.Hostname = r.Subject.Hostname
		e.User.Name = r.Subject.UserName
	}
	if r.SessionID != "" || r.Cwd != "" {
		e.Session = &obs.SessionInfo{ID: r.SessionID, WorkingDirectory: r.Cwd}
	}
	if e.Repository == "" {
		e.Repository = r.Cwd
	}

	var action string
	switch r.Phase {
	case PhasePrompt:
		if r.LocalBlock != nil {
			return obs.Event{}, errors.New("policyevent: a local_block request records a block, it is no prompt to decide")
		}
		action = promptAction
		if r.Prompt != "" {
			e.Prompt = &obs.PromptInfo{Text: r.Prompt}
			e.GenAI = &obs.GenAIInfo{Input: &obs.GenAIInputInfo{Messages: obs.TextInputMessages(r.Prompt)}}
			e.Content = obs.ContentMarker(r.Prompt)
		}
	case PhaseTool:
		action = toolCall(&e, r, platform)
		if e.Skill == nil {
			if skill := obs.SkillName(strings.TrimSpace(r.ToolName), toolInput(r.ToolInput)); skill != "" {
				e.Skill = &obs.SkillInfo{Name: skill}
			}
		}
	case PhaseSession:
		action = sessionAction
	default:
		return obs.Event{}, fmt.Errorf("policyevent: unknown phase %q", r.Phase)
	}
	e.Event = obs.EventInfo{Kind: obs.KindAgentRuntime, Action: action, Category: obs.InferEventCategory(action)}
	return e, nil
}

// toolCall fills e's tool blocks from r and returns the call's action.
func toolCall(e *obs.Event, r EnforceRequest, platform string) string {
	name := strings.TrimSpace(r.ToolName)
	input := toolInput(r.ToolInput)
	table, ok := toolTables[e.Harness.Name]
	if !ok {
		table = toolclass.Generic
	}
	command := normalizeToolString(obs.ToolCommandLine(name, input))
	path := firstToolString(input, pathKeys...)

	var class toolclass.Class
	server, tool, isMCP := mcpParts(r)
	if isMCP {
		class = table.Of(toolclass.MCP, false)
		// Cursor names an MCP tool MCP:<tool> in the payloads its telemetry hooks record, and
		// tool.name is that name, so a rule on it reads the same live and in history. Only the
		// enforcement request also names the server.
		if e.Harness.Name == obs.HarnessCursor && tool != "" {
			name = cursorMCPToolPrefix + tool
		}
	} else if kind, file, ok := codexPatch(e.Harness.Name, name, input, r.Cwd); ok {
		// A patch is an edit of the file it names, not a shell command, though Codex sends its
		// text as `command`. Like any file edit, the event carries the path and not the text.
		class, path, command = table.Of(kind, false), file, ""
	} else {
		class = table.Classify(toolclass.Call{Name: name, Command: command != "", Path: path != "", Args: input})
	}

	if name != "" {
		e.Tool = &obs.ToolInfo{Name: name}
	}
	if command != "" && !class.Kind.IsFile() {
		e.Command = &obs.CommandInfo{Command: command}
		e.Tool = &obs.ToolInfo{Name: name, Command: command}
	}
	if path != "" {
		e.File = &obs.FileInfo{Path: path, Operation: class.Kind.FileOperation(), Language: strings.TrimPrefix(filepath.Ext(path), ".")}
		if e.Tool == nil {
			e.Tool = &obs.ToolInfo{}
		}
		e.Tool.Path = path
	}
	if isMCP {
		e.MCP = &obs.MCPInfo{Server: server, Tool: tool, Method: &obs.MCPMethodInfo{Name: "tools/call"}}
		e.GenAI = &obs.GenAIInfo{Operation: &obs.GenAIOperationInfo{Name: "execute_tool"}}
		if tool != "" || len(input) > 0 {
			e.GenAI.Tool = &obs.GenAIToolInfo{Name: tool}
			if len(input) > 0 {
				e.GenAI.Tool.Call = &obs.GenAIToolCallInfo{Arguments: input}
			}
		}
	}
	if r.ToolUseID != "" && (e.Tool != nil || e.Command != nil || e.File != nil || e.MCP != nil) {
		if id := obs.ToolCallIDFromEnvelope(platform, map[string]interface{}{"tool_use_id": r.ToolUseID}); id != "" {
			if e.GenAI == nil {
				e.GenAI = &obs.GenAIInfo{}
			}
			if e.GenAI.Tool == nil {
				e.GenAI.Tool = &obs.GenAIToolInfo{}
			}
			if e.GenAI.Tool.Call == nil {
				e.GenAI.Tool.Call = &obs.GenAIToolCallInfo{}
			}
			e.GenAI.Tool.Call.ID = id
		}
	}

	action := class.Action
	if class.Kind == toolclass.Tool {
		action = "tool.invoked"
	}
	if action == "tool.invoked" && e.Command != nil {
		action = "command.executed"
	}
	return action
}

// codexPatchTool is Codex's file-editing tool. Its one argument, `command`, is an apply_patch
// envelope (diff.ParsePatch).
const codexPatchTool = "apply_patch"

// codexPatch reads a Codex apply_patch call as the edit of the first file its patch names: the
// kind that section's header says (add, update, delete) and its path. A patch may change several
// files, and may move one; the event carries one path, so the enforcement hook sends a patch of
// several files as one request per file (a move's destination among them) and this reads each. A
// patch with no file section is not one (ok false) and is classified
// like any other call.
func codexPatch(harness, name string, input map[string]interface{}, cwd string) (toolclass.Kind, string, bool) {
	if !isCodex(harness) || name != codexPatchTool {
		return toolclass.None, "", false
	}
	text, _ := input["command"].(string)
	sections := diff.ParsePatch(text)
	if len(sections) == 0 {
		return toolclass.None, "", false
	}
	kind := toolclass.FileModified
	switch sections[0].Operation {
	case diff.PatchCreate:
		kind = toolclass.FileCreated
	case diff.PatchDelete:
		kind = toolclass.FileDeleted
	}
	// A patch names its files relative to the session's working directory; the other file
	// tools send absolute paths, so a rule on a path's start reads both alike.
	// WorkspacePath joins by the path's own convention, not this machine's, so a Windows
	// device and the edge read one path.
	return kind, obs.WorkspacePath(sections[0].Path, cwd), true
}

func isCodex(harness string) bool {
	return harness == obs.HarnessCodexCLI || harness == obs.HarnessCodexDesktop
}

// codexPatchOf is a patch that names path under the header operation stands for, with no body:
// what codexPatch reads back as that operation on that file.
func codexPatchOf(operation, path string) string {
	header := "*** Update File: "
	switch operation {
	case diff.PatchCreate:
		header = "*** Add File: "
	case diff.PatchDelete:
		header = "*** Delete File: "
	}
	return "*** Begin Patch\n" + header + path + "\n*** End Patch"
}

// cursorMCPToolPrefix is how Cursor names a tool reached over MCP: MCP:<tool>, with no server
// (asymptoteobserve.SplitMCPToolName).
const cursorMCPToolPrefix = "MCP:"

// mcpParts is the server and tool of an MCP call: those the request names, else what the tool's
// name says. A name in an MCP spelling (asymptoteobserve.IsMCPToolName) makes the call MCP
// whatever tool_kind says.
func mcpParts(r EnforceRequest) (server, tool string, ok bool) {
	server, tool = strings.TrimSpace(r.MCPServer), strings.TrimSpace(r.MCPTool)
	isMCP := strings.EqualFold(strings.TrimSpace(r.ToolKind), "mcp")
	if name := strings.TrimSpace(r.ToolName); obs.IsMCPToolName(name) {
		isMCP = true
		if namedServer, namedTool, split := obs.SplitMCPToolName(name); split {
			if server == "" {
				server = namedServer
			}
			if tool == "" {
				tool = namedTool
			}
		}
	}
	if !isMCP {
		return "", "", false
	}
	return server, tool, true
}

// DecisionView is e as a live enforcement decision saw it: the Event FromEnforceRequest builds
// from the request the enforcement hook sends for the hook input e was recorded from. A decision
// is made before a call runs, on its name and arguments, so the view has nothing only a finished
// call has (its result, output, exit code, duration), and a call's record before it ran and its
// record after read alike. A session's start reads as a session request. ok is false for an event
// that is none of these.
func DecisionView(e obs.Event) (obs.Event, bool) {
	r, ok := requestOf(e)
	if !ok {
		return obs.Event{}, false
	}
	view, err := FromEnforceRequest(r)
	if err != nil {
		return obs.Event{}, false
	}
	view.Event.ID = e.Event.ID
	return view, true
}

// requestOf is the request the enforcement hook would have sent for the hook input e was recorded
// from. The call's arguments are its own where the record kept them (the hooks keep an MCP call's);
// otherwise its command line and file path, which the hooks read from the arguments, stand in.
func requestOf(e obs.Event) (EnforceRequest, bool) {
	r := EnforceRequest{
		Harness:    e.Harness.Name,
		Repository: e.Repository,
		Branch:     e.Branch,
		Origin:     string(e.Origin),
	}
	if e.Endpoint.Hostname != "" || e.User.Name != "" {
		r.Subject = &Subject{Hostname: e.Endpoint.Hostname, UserName: e.User.Name}
	}
	if e.Session != nil {
		r.SessionID, r.Cwd = e.Session.ID, e.Session.WorkingDirectory
	}
	r.Model = e.Model
	if e.Skill != nil {
		r.Skill = e.Skill.Name
	}
	switch KindOf(e) {
	case KindSession:
		r.Phase = PhaseSession
	case KindPrompt:
		r.Phase = PhasePrompt
		if e.Prompt != nil {
			r.Prompt = e.Prompt.Text
		}
	case KindToolCall:
		r.Phase = PhaseTool
		var call *obs.GenAIToolCallInfo
		if e.GenAI != nil && e.GenAI.Tool != nil {
			r.ToolName, call = e.GenAI.Tool.Name, e.GenAI.Tool.Call
		}
		if e.Tool != nil && e.Tool.Name != "" {
			r.ToolName = e.Tool.Name
		}
		if call != nil {
			r.ToolInput, r.ToolUseID = call.Arguments, call.ID
		}
		if toolInput(r.ToolInput) == nil {
			input := map[string]interface{}{}
			if e.Command != nil && e.Command.Command != "" {
				input["command"] = e.Command.Command
			}
			if e.File != nil && e.File.Path != "" {
				input["file_path"] = e.File.Path
				// A Codex patch names its file in the patch, so its record reads back as one.
				if isCodex(e.Harness.Name) && r.ToolName == codexPatchTool {
					input = map[string]interface{}{"command": codexPatchOf(e.File.Operation, e.File.Path)}
				}
			}
			if len(input) > 0 {
				r.ToolInput = input
			}
		}
		if e.MCP != nil && (e.MCP.Server != "" || e.MCP.Tool != "") {
			r.ToolKind, r.MCPServer, r.MCPTool = "mcp", e.MCP.Server, e.MCP.Tool
		}
	default:
		return EnforceRequest{}, false
	}
	return r, true
}

// toolInput is the call's arguments as an object: Cursor's hooks send them as a JSON string.
func toolInput(v interface{}) map[string]interface{} {
	switch t := v.(type) {
	case map[string]interface{}:
		return t
	case string:
		var m map[string]interface{}
		if json.Unmarshal([]byte(t), &m) == nil {
			return m
		}
	}
	return nil
}

// firstToolString and normalizeToolString read an argument as the hook adapter does
// (beacon-hooks cmd/endpoint_events.go).
func firstToolString(input map[string]interface{}, keys ...string) string {
	for _, key := range keys {
		if value, ok := input[key]; ok {
			if s := normalizeToolString(value); s != "" {
				return s
			}
		}
	}
	return ""
}

func normalizeToolString(value interface{}) string {
	str := strings.TrimSpace(fmt.Sprint(value))
	if str == "" || str == "<nil>" {
		return ""
	}
	if len(str) >= 2 && str[0] == '"' && str[len(str)-1] == '"' && !strings.Contains(str[1:len(str)-1], `"`) {
		return strings.TrimSpace(str[1 : len(str)-1])
	}
	return str
}
