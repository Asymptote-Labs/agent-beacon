package opencodesession

import (
	"encoding/json"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
)

// toolPathKeys are the argument names OpenCode's tools give the file they act on: its own
// `filePath`, the snake-case spelling some providers emit, the bare `path`, and the
// `target`/`destination` of move-style tools.
var toolPathKeys = []string{"filePath", "file_path", "path", "target", "destination"}

// ApplyToolPart fills ev's tool, command, file and MCP blocks, and its error, from one finished
// OpenCode tool part: the tool's name, the part's state.input (args), state.output (output) and
// state.metadata (metadata), as OpenCode stores the part and as `opencode run --format json`
// streams it. class is the part's classification. It is the one reading of OpenCode's part grammar,
// so the session collector and the Harness² collector (which runs OpenCode as an executor) record
// one call with the same fields.
//
// The diff is built as the OpenCode hook builds it (diff.FromToolResponse over the input and the
// {output, metadata} response), so a call both paths report has one file.diff_hash. Where that
// yields nothing it falls back to the unified diff OpenCode keeps in metadata.diff, then to a patch
// in the arguments (apply_patch's patchText), then to the written content itself. A failed call
// changed nothing, so it carries no diff.
func ApplyToolPart(ev *schema.Event, class toolclass.Class, name string, args map[string]interface{}, output interface{}, metadata map[string]interface{}) {
	ev.Tool = toolBlock(name, args)
	switch {
	case class.Kind == toolclass.Command:
		info := &schema.CommandInfo{Command: ev.Tool.Command, Output: toolOutputText(output)}
		if code, ok := toolExitCode(metadata); ok {
			info.ExitCode = &code
		}
		if info.Output != "" {
			ev.Content = asymptoteobserve.ContentMarker(info.Output)
		}
		ev.Command = info
	case class.Kind.IsFile():
		path := ev.Tool.Path
		file := &schema.FileInfo{Path: path, Operation: class.Kind.FileOperation(), Language: jsonmap.Language(path)}
		if class.Kind.WritesFile() && !class.Failed {
			if text := toolPartDiff(name, args, output, metadata); text != "" {
				file.Diff = text
				ev.Content, file.DiffHash, file.DiffBytes = asymptoteobserve.DiffMarker(text)
			}
		}
		ev.File = file
	case class.Kind == toolclass.MCP:
		ev.MCP = class.MCP(name)
	}
	if class.Failed {
		ev.Error = &schema.ErrorInfo{Type: "tool_error"}
	}
}

// toolBlock is the tool block of an OpenCode call: its name, and the path and command its
// arguments name.
func toolBlock(name string, args map[string]interface{}) *schema.ToolInfo {
	return &schema.ToolInfo{
		Name:    name,
		Path:    asymptoteobserve.ToolPath(args, toolPathKeys...),
		Command: asymptoteobserve.ToolCommandLine(name, args),
	}
}

func toolPartDiff(name string, args map[string]interface{}, output interface{}, metadata map[string]interface{}) string {
	response := map[string]interface{}{}
	if output != nil {
		response["output"] = output
	}
	if len(metadata) > 0 {
		response["metadata"] = metadata
	}
	if text := diff.FromToolResponse(name, args, response); text != "" {
		return text
	}
	return asymptoteobserve.FirstNonBlank(
		jsonmap.String(metadata["diff"]),
		jsonmap.FirstString(args, "diff", "patch", "patchText"),
		jsonmap.FirstString(args, "content", "newString", "new_string"),
	)
}

// toolExitCode is the exit code OpenCode's bash tool keeps in metadata.exit (or a provider's
// snake/camel spelling of it). OpenCode reuses such keys for string statuses, and a process reports
// a 32-bit status, so anything else is absent rather than a plausible-looking code.
func toolExitCode(metadata map[string]interface{}) (int, bool) {
	for _, key := range []string{"exit", "exit_code", "exitCode"} {
		value, present := metadata[key]
		if !present {
			continue
		}
		return jsonmap.ExitCode(value)
	}
	return 0, false
}

// toolOutputText is a tool's output as text: a string as it is, anything else as its JSON.
func toolOutputText(value interface{}) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	default:
		data, err := json.Marshal(v)
		if err != nil {
			return ""
		}
		return string(data)
	}
}

// splitToolOutput separates the {output, metadata} pair the store keeps a part's output in when the
// part carries metadata (toolRecord, sessionToolRecord) back into the part's own two fields.
func splitToolOutput(stored interface{}) (output interface{}, metadata map[string]interface{}) {
	if wrapped := mapFromAny(stored); wrapped != nil {
		if metadata := mapFromAny(wrapped["metadata"]); metadata != nil {
			return wrapped["output"], metadata
		}
	}
	return stored, nil
}
