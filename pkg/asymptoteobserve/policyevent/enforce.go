package policyevent

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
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
	PhasePrompt = "prompt"
	PhaseTool   = "tool"
)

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
// as the policy seam builds it for a provider (cmd/policy.go newPolicyCandidate and event): the
// blocks classifiedToolEvent (cmd/endpoint_events.go) reads from the name and arguments under the
// harness's toolclass table, the call id from the envelope (setToolCallID), and the action
// hookToolAction names, a command-bearing tool.invoked being command.executed. An MCP call is
// named by mcp_parts (enforce.py): mcp_server/mcp_tool, else the mcp__<server>__<tool> name.
//
// What the request does not carry is left out: prompt.id, the model, the raw payload, the
// endpoint OS and agent version, and the subject's device id (no Event field). tool_input reaches
// the edge masked, so arguments, command and path are what the hook sent after masking.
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
		// Cursor's beforeMCPExecution payload names the bare tool beside mcp_server_name, which the
		// enforce hook composes into mcp__<server>__<tool> for the edge (beacon-enterprise
		// docs/vendor-behavior.md, internal/enforce/harness.go NewToolCall); tool.name is the bare
		// tool the telemetry hook records.
		if e.Harness.Name == obs.HarnessCursor && tool != "" {
			name = tool
		}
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

// mcpParts is enforce.py mcp_parts: the server and tool the client sent, else what an
// mcp__<server>__<tool> name says; an mcp__ name makes the call MCP whatever tool_kind says.
func mcpParts(r EnforceRequest) (server, tool string, ok bool) {
	server, tool = strings.TrimSpace(r.MCPServer), strings.TrimSpace(r.MCPTool)
	kind := strings.ToLower(strings.TrimSpace(r.ToolKind))
	if rest, found := strings.CutPrefix(strings.TrimSpace(r.ToolName), "mcp__"); found {
		namedServer, namedTool, _ := strings.Cut(rest, "__")
		if server == "" {
			server = namedServer
		}
		if tool == "" {
			tool = namedTool
		}
		kind = "mcp"
	}
	if kind != "mcp" {
		return "", "", false
	}
	return server, tool, true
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
