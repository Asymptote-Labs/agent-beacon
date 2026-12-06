package cmd

import (
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/config"
	hookdiff "github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/diff"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policycontract"
)

// JetBrains Junie CLI payload readers and tool taxonomy.
//
// Junie's hook runner was written to Claude Code's wire protocol on purpose -- its own reference
// says a Claude-style hook script can be reused -- so it rides the shared subcommands, the way
// Kimi Code, Kiro and DeepSeek Harness do and for the same reason: the shared path already carries
// log rotation, session state, the policy seam, content retention and the tool call id. What a
// hook reads on stdin is:
//
//	{"hook_event_name": "PostToolUse", "session_id": "...", "cwd": "...", "project_path": "...",
//	 "tool_name": "Write", "tool_input": {"file_path": "/abs/Foo.kt", "content": "..."},
//	 "tool_response": {"output": "...", "filePath": "/abs/Foo.kt"},
//	 "tool_use_id": "call_...", "duration_ms": 12}
//
// Junie renames its native actions onto Claude Code's tool names before a hook sees them (`bash`
// becomes `Bash`, `search_replace` becomes `Edit`, `open` becomes `Read`), and renames their
// arguments with them (`filename` -> `file_path`, `search`/`replace` -> `old_string`/`new_string`).
// So `session_id`, `cwd`, `tool_use_id`, `file_path`, `old_string` and `new_string` all resolve
// through the shared readers, and `last_assistant_message` on Stop is the field Claude Code
// documents. What is here is everything that renaming does not settle:
//
//   - The tool taxonomy. Two of Junie's tools keep their native names -- `apply_patch` and
//     `powershell` -- and the shared classifier would get both wrong: `powershell` contains none
//     of the words it reads as a shell, and `apply_patch` changes several files in one call.
//
//   - `apply_patch`, which is recorded as one edit per file it changed rather than one edit
//     claiming a single path. See junieApplyPatchEdits.
//
//   - The result. Junie puts a shell command's merged output under `tool_response.stdout` and,
//     for a command that ran to completion, its real exit code under `tool_response.exit_code`.
//     Claude Code reports neither of those in that shape, so the Claude reader does not run here.
//
//   - MCP tools, which arrive as `mcp_<server>_<tool>` with one underscore. See junieMCPTool.
//
// Deliberately not done, because the runtime makes it unsafe: Beacon registers no
// PermissionRequest hook on Junie. On that event a hook that exits 0 without a decision
// *approves* the action and skips the permission dialog, so an observing hook would silently
// disarm every prompt the user configured. There is therefore no approval event on this runtime,
// and none is synthesized from PreToolUse, which fires before Junie decides whether to ask.
//
// Not collected, because Junie exposes none of it on a hook: token usage, cost, and failed tool
// calls. PostToolUse fires only for a call that completed; Junie's reference says a
// PostToolUseFailure event will cover failures later.

const juniePlatform = "junie"

// junieBlockExitCode is how a Junie hook refuses the event that triggered it.
//
// Junie reads exit code 2 as a block with stderr as the reason, whatever is on stdout, and any
// other non-zero code as a hook failure that lets the action proceed. The object-shaped deny it
// also accepts would have to be printed, and Junie appends a hook's plain stdout to the model's
// context on PreToolUse, so Beacon prints nothing on this runtime and refuses by exit code.
const junieBlockExitCode = 2

// junieToolKind is what one Junie tool does, as far as the endpoint schema is concerned.
type junieToolKind int

const (
	junieToolOther junieToolKind = iota
	junieToolRead
	junieToolCreate
	junieToolModify
	junieToolPatch
	junieToolShell
)

// junieToolKinds maps every tool name Junie sends a hook onto what it does.
//
// The renamed set is read from Junie's own normalization table, and the native names are the ones
// its hook reference says arrive unrenamed. Matched lowercased and exactly; a name that is not
// here -- an MCP tool, a tool added after this table -- falls through to the shared classifier.
var junieToolKinds = map[string]junieToolKind{
	// Reads. `Grep` and `Glob` take a file or directory to search; recording that path with
	// operation "read" is the shape the Kimi, Kiro and Qwen taxonomies already produce.
	"read": junieToolRead,
	"grep": junieToolRead,
	"glob": junieToolRead,

	// Writes. `Write` is Junie's `create`, which writes a whole file; `Edit` is its
	// `search_replace` over a file that already exists.
	"write": junieToolCreate,
	"edit":  junieToolModify,

	// A patch in the OpenAI apply_patch format, which can add, update and delete several files in
	// one call.
	"apply_patch": junieToolPatch,

	// Shell. `Bash` is the renamed native `bash`; `powershell` is the Windows executor, which
	// keeps its own name and which nothing in the shared classifier recognizes as a shell.
	"bash":       junieToolShell,
	"powershell": junieToolShell,

	// No filesystem or shell meaning. `Agent` spawns a sub-agent whose own tool calls fire their
	// own hooks, so classifying the wrapper as more would count its work twice. `ExitPlanMode`
	// is Junie's `suggest_plan`, which names no file the agent chose.
	"webfetch":        junieToolOther,
	"websearch":       junieToolOther,
	"askuserquestion": junieToolOther,
	"agent":           junieToolOther,
	"exitplanmode":    junieToolOther,
}

func junieToolKindFor(toolName string) (junieToolKind, bool) {
	kind, ok := junieToolKinds[strings.ToLower(strings.TrimSpace(toolName))]
	return kind, ok
}

// junieToolAction maps a Junie tool call onto an endpoint event action, or returns "" to let the
// shared classifier decide.
func junieToolAction(toolName string) string {
	kind, known := junieToolKindFor(toolName)
	if !known {
		return ""
	}
	switch kind {
	case junieToolRead:
		return "file.read"
	case junieToolCreate, junieToolModify, junieToolPatch:
		return "file.modified"
	case junieToolShell:
		return "command.executed"
	default:
		// Returned rather than "" so the substring classifier never sees a known name.
		return "tool.invoked"
	}
}

// junieFileOperation is the `file.operation` value for a Junie tool, or "" to fall through.
//
// `apply_patch` answers "" here: its operation is per file, and junieApplyPatchEdits sets it on
// each edit it records.
func junieFileOperation(toolName string) string {
	kind, known := junieToolKindFor(toolName)
	if !known {
		return ""
	}
	switch kind {
	case junieToolRead:
		return "read"
	case junieToolCreate:
		return "create"
	case junieToolModify:
		return "modify"
	default:
		return ""
	}
}

// isJunieFileEditTool reports whether a Junie tool changes files, which routes a post-tool payload
// down the diff path.
func isJunieFileEditTool(toolName string) bool {
	kind, known := junieToolKindFor(toolName)
	return known && (kind == junieToolCreate || kind == junieToolModify || kind == junieToolPatch)
}

// junieMCPTool returns the tool half of a Junie MCP tool name, or "" when the name is not one.
//
// Junie names an MCP tool `mcp_<server>_<tool>`, joining with single underscores, and a server
// name may itself contain underscores (Junie's own IDE bridge is `mcp_ijembedded_xdebug_...`).
// So no split of the string recovers the server reliably, and guessing one would record a wrong
// server on every call to a server with an underscore in its name. The whole name after the
// prefix is recorded as the tool, and the server is left empty: an honest blank rather than a
// confident mistake. `mcp__` is excluded because the shared reader already splits that spelling.
func junieMCPTool(toolName string) string {
	trimmed := strings.TrimSpace(toolName)
	lower := strings.ToLower(trimmed)
	if !strings.HasPrefix(lower, "mcp_") || strings.HasPrefix(lower, "mcp__") {
		return ""
	}
	return trimmed[len("mcp_"):]
}

// applyJunieToolResult attaches what the shared toolFieldsWithResponse does not read from a Junie
// result: a shell command's output and exit code.
//
// The output is `stdout` -- Junie merges both streams into it and always sends `stderr` empty --
// falling back to `output`, the text every tool result carries. The exit code is written only
// when Junie sent one. Its reference says it is absent when the command timed out or was started
// in the background, and writing 0 for either would make it indistinguishable from a command that
// succeeded.
func applyJunieToolResult(fields map[string]interface{}, toolName string, toolResponse map[string]interface{}) {
	if operation := junieFileOperation(toolName); operation != "" {
		if file, ok := fields["file"].(map[string]interface{}); ok {
			file["operation"] = operation
		}
	}
	kind, known := junieToolKindFor(toolName)
	if !known || kind != junieToolShell || toolResponse == nil {
		return
	}
	command := mutableChild(fields["command"])
	output := firstToolString(toolResponse, "stdout")
	if output == "" {
		output = firstToolString(toolResponse, "output")
	}
	if output != "" {
		command["output"] = output
		if _, exists := fields["content"]; !exists {
			fields["content"] = retainedContentFields(output)
		}
	}
	if code, ok := junieExitCode(toolResponse["exit_code"]); ok {
		command["exit_code"] = code
	}
	if len(command) > 0 {
		fields["command"] = command
	}
	if interrupted, _ := toolResponse["interrupted"].(bool); interrupted {
		fields["raw"] = mergeNested(fields["raw"], map[string]interface{}{"junie_interrupted": true})
	}
}

// junieExitCode reads `tool_response.exit_code`, which a decoded payload holds as a float64.
//
// Only a whole number is an exit code. Anything else is a payload this build does not understand,
// and it is left out rather than truncated into a code the command never returned.
func junieExitCode(value interface{}) (int, bool) {
	switch v := value.(type) {
	case float64:
		if v != float64(int(v)) {
			return 0, false
		}
		return int(v), true
	case int:
		return v, true
	default:
		return 0, false
	}
}

// parseJunieEdits turns one post-tool payload into the file edits it performed.
//
// A slice, as on OpenHands, because one `apply_patch` call legitimately changes several files and
// recording only the first would assert a patch touched one file when it touched four. An empty
// result is not a failure: it means this payload is not a recordable edit, and the caller falls
// through to the observing path, which still records the tool call.
//
// There is no failure guard, and that is not an omission: Junie fires PostToolUse only for a call
// that completed, so a rejected write never reaches this function.
func parseJunieEdits(input map[string]interface{}, logger *logging.Logger) []*evaluationParams {
	toolName := getFirstStr(input, "tool_name")
	if !isJunieFileEditTool(toolName) {
		return nil
	}
	toolInput := resolveToolInput(input)
	if kind, _ := junieToolKindFor(toolName); kind == junieToolPatch {
		return junieApplyPatchEdits(input, toolName, toolInput, logger)
	}
	// Junie resolves a file tool's relative path against the agent's directory before it calls
	// the hook, so `file_path` is absolute here.
	filePath := hookdiff.NormalizePath(firstToolString(toolInput, "file_path", "path"))
	if edit := junieEdit(input, toolName, filePath, junieFileOperation(toolName),
		hookdiff.FromToolResponse(junieDiffToolName(toolName), toolInput, nil), logger); edit != nil {
		return []*evaluationParams{edit}
	}
	return nil
}

// junieDiffToolName is the name the shared diff builder knows a Junie write tool by. Junie sends
// Claude Code's spellings already; this only makes the match independent of case.
func junieDiffToolName(toolName string) string {
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "write":
		return "Write"
	case "edit":
		return "Edit"
	default:
		return toolName
	}
}

// junieEdit builds one recordable edit, or nil when there is nothing to record.
func junieEdit(input map[string]interface{}, toolName, filePath, operation, diffStr string, logger *logging.Logger) *evaluationParams {
	if filePath == "" {
		return nil
	}
	if !config.IsScannableFile(filePath) {
		logger.Debug("Skipping non-scannable file: " + filePath)
		return nil
	}
	if diffStr == "" {
		logger.Debug("Could not construct diff, skipping", "tool_name", toolName, "file_path", filePath)
		return nil
	}
	return &evaluationParams{
		sessionID:     resolveSessionID(input, juniePlatform),
		toolName:      toolName,
		filePath:      filePath,
		diffStr:       diffStr,
		fileOperation: operation,
	}
}

// junieFileChange is one file an `apply_patch` call changes: its resolved path, the operation, and
// the diff of that file alone ("" when there is none to build, as for the source of a move).
type junieFileChange struct {
	path      string
	operation string
	diff      string
}

// junieApplyPatchChanges reads every file an `apply_patch` call changes.
//
// The patch is the OpenAI apply_patch format: `*** Begin Patch`, then one section per file headed
// `*** Add File: <path>`, `*** Update File: <path>` (optionally followed by `*** Move to: <path>`)
// or `*** Delete File: <path>`, then `*** End Patch`. Each section is handed to the shared patch
// converter on its own, so each change carries the diff of its own file and nothing of the others.
//
// Paths in the patch are relative to the agent's directory, which Junie sends as `cwd`, so they
// are resolved against it; a relative path with no `cwd` to resolve against is kept as written. A
// rename is two changes: the destination, which carries the section's diff, and the source, which
// is gone afterwards and is recorded as a delete with no diff, so a rule or a reviewer watching the
// source path still sees it change.
//
// Both the post-tool recorder and the pre-tool policy candidate read this one list, so a policy
// provider is asked about exactly the files the log will say were changed.
func junieApplyPatchChanges(input map[string]interface{}, toolInput map[string]interface{}) []junieFileChange {
	patch := firstToolString(toolInput, "patch", "input")
	if patch == "" {
		return nil
	}
	cwd := getFirstStr(input, "cwd", "project_path")
	var changes []junieFileChange
	for _, section := range junieSplitPatch(patch) {
		filePath := junieResolvePath(cwd, section.path)
		if section.movedTo != "" {
			destination := junieResolvePath(cwd, section.movedTo)
			changes = append(changes, junieFileChange{
				path:      destination,
				operation: section.operation,
				diff:      hookdiff.FromToolResponse("apply_patch", map[string]interface{}{"input": section.text, "file_path": destination}, nil),
			})
			if filePath != "" && filePath != destination {
				changes = append(changes, junieFileChange{path: filePath, operation: "delete"})
			}
			continue
		}
		if filePath == "" {
			continue
		}
		changes = append(changes, junieFileChange{
			path:      filePath,
			operation: section.operation,
			diff:      hookdiff.FromToolResponse("apply_patch", map[string]interface{}{"input": section.text, "file_path": filePath}, nil),
		})
	}
	return changes
}

// junieResolvePath resolves a patch path against the agent's directory.
//
// A path that is rooted in the way the patch wrote it -- absolute for this OS, or starting with a
// slash or backslash -- is kept as written: on Windows `/abs/f.go` is not filepath.IsAbs, and
// joining it to `cwd` would invent a file under the project that the patch never named.
func junieResolvePath(cwd, path string) string {
	path = hookdiff.NormalizePath(path)
	if path == "" || cwd == "" || filepath.IsAbs(path) || strings.HasPrefix(path, "/") || strings.HasPrefix(path, `\`) {
		return path
	}
	return filepath.Join(cwd, path)
}

// junieApplyPatchEdits records one edit per file an `apply_patch` call changed.
//
// Every file gets a `file.modified` event with its path and operation, whatever its type: a patch
// that touches a YAML file or a README changed that file, and dropping it would leave no trace of
// the change. A diff is attached only to the files the endpoint retains diffs for
// (config.IsScannableFile), the same rule a Write or Edit follows.
//
// Junie reports the input only -- the result is a text summary -- so these edits say what the
// patch asked for. PostToolUse fires only when the call completed, which is what makes that the
// same as what landed.
func junieApplyPatchEdits(input map[string]interface{}, toolName string, toolInput map[string]interface{}, logger *logging.Logger) []*evaluationParams {
	var edits []*evaluationParams
	for _, change := range junieApplyPatchChanges(input, toolInput) {
		diffStr := change.diff
		if !config.IsScannableFile(change.path) {
			logger.Debug("Recording non-scannable patched file without its diff: " + change.path)
			diffStr = ""
		}
		edits = append(edits, &evaluationParams{
			sessionID:     resolveSessionID(input, juniePlatform),
			toolName:      toolName,
			filePath:      change.path,
			diffStr:       diffStr,
			fileOperation: change.operation,
		})
	}
	return edits
}

// junieApplyPatchCandidates is the policy seam's view of an `apply_patch` call: one candidate per
// file it changes, each carrying that file's path, operation and diff, so a rule that denies a
// write to a path denies it whether the agent used Write, Edit or a patch. Nil when the call is not
// a Junie patch, and the caller asks about the call as a whole.
func junieApplyPatchCandidates(input map[string]interface{}, base policyCandidate) []policyCandidate {
	if platformFlag != juniePlatform || !strings.EqualFold(strings.TrimSpace(getFirstStr(input, "tool_name", "toolName")), "apply_patch") {
		return nil
	}
	var candidates []policyCandidate
	for _, change := range junieApplyPatchChanges(input, resolveToolInput(input)) {
		fields := map[string]interface{}{}
		for key, value := range base.fields {
			fields[key] = value
		}
		for key, value := range diffFields(change.path, change.diff) {
			fields[key] = value
		}
		if file, ok := fields["file"].(map[string]interface{}); ok {
			file["operation"] = change.operation
		}
		candidates = append(candidates, policyCandidate{action: "file.modified", category: "file", fields: fields})
	}
	return candidates
}

// junieSection is one file's part of an apply_patch body.
type junieSection struct {
	operation string
	path      string
	movedTo   string
	text      string
}

// junieSplitPatch cuts an apply_patch body into one self-contained patch per file.
//
// Every section is re-wrapped in `*** Begin Patch` / `*** End Patch` so the shared converter reads
// it exactly as it reads a whole patch. Lines before the first file header and the closing marker
// belong to no file and are dropped.
func junieSplitPatch(patch string) []junieSection {
	var sections []junieSection
	var current *junieSection
	var body []string
	flush := func() {
		if current == nil {
			return
		}
		current.text = "*** Begin Patch\n" + strings.Join(body, "\n") + "\n*** End Patch"
		sections = append(sections, *current)
		current, body = nil, nil
	}
	for _, line := range strings.Split(patch, "\n") {
		// A line the open section takes as the file's own text is that, whatever it reads like
		// after its first character, as the apply_patch parser takes it: a context line of a file
		// that documents the format (` *** Update File: foo.go`, ` *** End Patch`) must not close
		// the section or open another, which would record an edit of a file never touched and cut
		// the real one. Only the lines that kind of section takes count, so a padded header after
		// an Add or Delete section is still a header and its file is still asked about.
		if current != nil && junieSectionTakes(current.operation, line) {
			body = append(body, line)
			continue
		}
		trimmed := strings.TrimSpace(line)
		operation, path, isHeader := junieFileHeader(trimmed)
		switch {
		case isHeader:
			flush()
			current = &junieSection{operation: operation, path: path}
			body = []string{trimmed}
		case current != nil && strings.HasPrefix(trimmed, "*** Move to:"):
			current.movedTo = strings.TrimSpace(strings.TrimPrefix(trimmed, "*** Move to:"))
			// The diff is recorded against the destination, so the header the converter reads
			// names the destination too. The source is recorded as a delete of its own.
			body[0] = "*** Update File: " + current.movedTo
		case trimmed == "*** End Patch" || trimmed == "*** Begin Patch":
			continue
		case current != nil:
			body = append(body, line)
		}
	}
	flush()
	return sections
}

// junieSectionTakes reports whether a section of the given operation takes line as its file's text,
// as the apply_patch parser reads a hunk: an Update takes context (` `), added (`+`) and removed
// (`-`) lines, an Add takes only added lines, and a Delete has no body.
func junieSectionTakes(operation, line string) bool {
	if line == "" {
		return false
	}
	switch operation {
	case "modify":
		return strings.ContainsRune(" +-", rune(line[0]))
	case "create":
		return line[0] == '+'
	default:
		return false
	}
}

// junieFileHeader reads one apply_patch file header, returning the file operation it implies.
func junieFileHeader(trimmed string) (operation, path string, ok bool) {
	for _, header := range []struct{ prefix, operation string }{
		{"*** Add File:", "create"},
		{"*** Update File:", "modify"},
		{"*** Delete File:", "delete"},
	} {
		if rest, found := strings.CutPrefix(trimmed, header.prefix); found {
			if path = strings.TrimSpace(rest); path == "" {
				return "", "", false
			}
			return header.operation, path, true
		}
	}
	return "", "", false
}

// juniePolicyDenial is the policy seam's denial on Junie: exit code 2 with the reason on stderr.
//
// Only the pre-tool phase can reach it. Beacon registers no PermissionRequest hook on this runtime
// (see the note at the top of this file), and a denial in a phase Beacon never runs in is nil
// rather than an exit the runtime would never see.
func juniePolicyDenial(reason string, phase policycontract.Phase) *policyDenial {
	if phase != policycontract.PhasePreTool {
		return nil
	}
	return &policyDenial{exitCode: junieBlockExitCode, stderr: reason}
}
