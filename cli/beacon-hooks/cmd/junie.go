package cmd

import (
	"path/filepath"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/logging"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	hookdiff "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policycontract"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/toolclass"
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

// applyJunieToolResult attaches what the shared toolFieldsWithResponse does not read from a Junie
// result: a shell command's output and exit code.
//
// The output is `stdout` -- Junie merges both streams into it and always sends `stderr` empty --
// falling back to `output`, the text every tool result carries. The exit code is written only
// when Junie sent one. Its reference says it is absent when the command timed out or was started
// in the background, and writing 0 for either would make it indistinguishable from a command that
// succeeded.
func applyJunieToolResult(event *asymptoteobserve.Event, toolName string, toolResponse map[string]interface{}) {
	if toolResponse == nil || hookToolKind(toolName, nil, nil) != toolclass.Command {
		return
	}
	output := firstToolString(toolResponse, "stdout")
	if output == "" {
		output = firstToolString(toolResponse, "output")
	}
	code, hasCode := junieExitCode(toolResponse["exit_code"])
	if output != "" || hasCode {
		command := commandOf(event)
		if output != "" {
			command.Output = output
			if event.Content == nil {
				event.Content = asymptoteobserve.ContentMarker(output)
			}
		}
		if hasCode {
			command.ExitCode = &code
		}
	}
	if interrupted, _ := toolResponse["interrupted"].(bool); interrupted {
		addRaw(event, map[string]interface{}{"junie_interrupted": true})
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
	toolInput := resolveToolInput(input)
	kind := hookToolKind(toolName, toolInput, nil)
	if !writesContent(kind) {
		return nil
	}
	if strings.EqualFold(strings.TrimSpace(toolName), "apply_patch") {
		return junieApplyPatchEdits(input, toolName, toolInput, logger)
	}
	// Junie resolves a file tool's relative path against the agent's directory before it calls
	// the hook, so `file_path` is absolute here.
	filePath := hookdiff.NormalizePath(firstToolString(toolInput, "file_path", "path"))
	if edit := junieEdit(input, toolName, filePath, kind,
		hookdiff.FromToolResponse(junieDiffToolName(kind, toolName), toolInput, nil), logger); edit != nil {
		return []*evaluationParams{edit}
	}
	return nil
}

// junieDiffToolName is the name the shared diff builder knows a Junie write tool of kind by. Junie
// sends Claude Code's spellings already; this only makes the match independent of case.
func junieDiffToolName(kind toolclass.Kind, toolName string) string {
	switch kind {
	case toolclass.FileCreated:
		return "Write"
	case toolclass.FileModified:
		return "Edit"
	default:
		return toolName
	}
}

// junieEdit builds one recordable edit, or nil when there is nothing to record.
func junieEdit(input map[string]interface{}, toolName, filePath string, kind toolclass.Kind, diffStr string, logger *logging.Logger) *evaluationParams {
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
		sessionID: resolveSessionID(input, juniePlatform),
		toolName:  toolName,
		filePath:  filePath,
		diffStr:   diffStr,
		kind:      kind,
	}
}

// junieFileChange is one file an `apply_patch` call changes: its resolved path, what was done to
// it, and the diff of that file alone ("" when there is none to build, as for the source of a
// move).
type junieFileChange struct {
	path string
	kind toolclass.Kind
	diff string
}

// junieApplyPatchChanges reads every file an `apply_patch` call changes.
//
// The patch is the OpenAI apply_patch format: `*** Begin Patch`, then one section per file headed
// `*** Add File: <path>`, `*** Update File: <path>` (optionally followed by `*** Move to: <path>`)
// or `*** Delete File: <path>`, then `*** End Patch`, read by the one parser every path shares
// (hookdiff.ParsePatch). Each section is handed to the shared patch converter on its own, so each
// change carries the diff of its own file and nothing of the others.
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
	for _, section := range hookdiff.ParsePatch(patch) {
		filePath := junieResolvePath(cwd, section.Path)
		if section.MoveTo != "" {
			destination := junieResolvePath(cwd, section.MoveTo)
			changes = append(changes, junieFileChange{
				path: destination,
				kind: patchSectionKinds[section.Operation],
				diff: junieSectionDiff(section, destination),
			})
			if filePath != "" && filePath != destination {
				changes = append(changes, junieFileChange{path: filePath, kind: toolclass.FileDeleted})
			}
			continue
		}
		if filePath == "" {
			continue
		}
		changes = append(changes, junieFileChange{
			path: filePath,
			kind: patchSectionKinds[section.Operation],
			diff: junieSectionDiff(section, filePath),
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

// junieSectionDiff is the diff of one patch section, re-wrapped as a patch of its own so the shared
// converter reads it exactly as it reads a whole patch. A moved file's diff is recorded against its
// destination, so the header the converter reads names the destination; the source is recorded as
// a delete of its own.
func junieSectionDiff(section hookdiff.PatchSection, filePath string) string {
	header := section.Header()
	if section.MoveTo != "" {
		header = "*** Update File: " + section.MoveTo
	}
	text := "*** Begin Patch\n" + strings.Join(append([]string{header}, section.Body...), "\n") + "\n*** End Patch"
	return hookdiff.FromToolResponse("apply_patch", map[string]interface{}{"input": text, "file_path": filePath}, nil)
}

// junieApplyPatchEdits records one edit per file an `apply_patch` call changed.
//
// Every file gets an event with its path and what was done to it, whatever its type: a patch that
// touches a YAML file or a README changed that file, and dropping it would leave no trace of the
// change. A diff is attached only to the files the endpoint retains diffs for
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
			sessionID: resolveSessionID(input, juniePlatform),
			toolName:  toolName,
			filePath:  change.path,
			diffStr:   diffStr,
			kind:      change.kind,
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
		call := new(asymptoteobserve.CloneEvent(*base.call))
		call.Content = nil
		setDiff(call, change.path, change.diff)
		if call.File != nil {
			call.File.Operation = change.kind.FileOperation()
		}
		candidates = append(candidates, policyCandidate{action: change.kind.Action(), call: call})
	}
	return candidates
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
