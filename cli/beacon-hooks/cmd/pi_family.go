package cmd

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/diff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// The Pi family is Pi (pi.dev) and the forks that kept its extension API.
//
// Oh My Pi and Prime Agent are both hard forks of pi-mono, and their extension event payloads are
// structurally the same as Pi's: the same `type` discriminator, the same `toolName`/`input`/
// `details` shape on tool events, the same assistant message parts, and the same
// input/output/cacheRead/cacheWrite/cost usage object. Mapping them three times would mean three
// copies of that knowledge drifting apart -- and the drift would be silent, because a mapper that
// stops recognizing a field emits an event missing a column rather than an error.
//
// So the shape lives here once, and each runtime supplies only what actually differs: which
// `--platform` it was installed as, and what to call it in an event message. What must NOT be
// shared is the identity: they are separately installed products, they get separate harness names
// (see asymptoteobserve.NormalizeHarnessName), and every event carries its own runtime's name in
// `raw` so an operator reading a row can tell which binary produced it.
//
// Events one runtime has and the others do not are mapped here too, and gated by the subscription
// list and the tool catalog rather than by a branch: Oh My Pi's extension subscribes to its
// approval and user_python events and Pi's does not, and only Prime Agent ships an `ipython` tool,
// so those cases are simply never reached for the runtimes that lack them. That is a stronger
// guarantee than a platform check would be -- Beacon cannot synthesize a Pi approval because Pi
// never sends one, not because a condition remembered to say so. Inventing one to keep the
// runtimes symmetric would put a decision nobody made into the log.
type piFamily struct {
	// platform is the `--platform` value the runtime's hook is installed with. It selects the
	// session-id and working-directory readers in helpers.go, keys this runtime's block inside
	// `raw`, and prefixes the runtime-specific keys nested under it.
	platform string
	// displayName is how the runtime is named in an event's human-readable message.
	displayName string
	// resolvesToolPaths marks a runtime whose read, edit and write tools take a path the way Oh
	// My Pi's do -- relative to the session's working directory or to `~`, with an inline selector
	// such as `main.go:10-40` or `notes.md:raw` -- and whose results report the absolute file they
	// resolved it to. Such a runtime's file events carry that file; see filePath.
	//
	// It is declared rather than inferred because Pi and Prime Agent are also read back from their
	// session files (pisession, primesession), which record the path as written. A hook event and
	// a session-file event for the same read are merged only when their file.path matches, so
	// resolving the path on one side alone would record each read twice.
	resolvesToolPaths bool
}

var (
	piRuntime  = piFamily{platform: "pi", displayName: "Pi"}
	ompRuntime = piFamily{platform: "omp", displayName: "Oh My Pi", resolvesToolPaths: true}
	// Prime Agent's `--platform` is `prime` rather than `prime-agent` because the platform value is
	// also the prefix on this runtime's keys inside `raw`, and `prime_agent_session_reason` reads
	// as a field of a harness named `prime_agent` -- which is exactly what it is. The harness name
	// events are written under is still `prime_agent`; NormalizeHarnessName pins both spellings so
	// one session cannot be recorded under two names.
	primeRuntime = piFamily{platform: "prime", displayName: "Prime Agent"}
	// Senpi is the standalone edition of oh-my-openagent: an in-flight fork of pi-mono
	// (code-yeongyu/senpi) that OMO brands and bundles its own extension into, distributed as the
	// `omo` command. Its ExtensionEvent union kept Pi's shape -- the same `type` discriminator, the
	// same toolName/input/details tool events, the same usage object -- even where it added events
	// Pi does not have, so the seven events Beacon's Senpi extension subscribes to map through this
	// family unchanged. "omo" rather than "senpi" because that is the binary the operator runs and
	// the directory Beacon installs into (~/.omo/agent); "senpi" is the upstream project name, not
	// the product. The harness name events are written under is omo_senpi, not omo, because "omo"
	// alone would not distinguish this edition from oh-my-openagent's OpenCode and Codex CLI
	// editions if Beacon ever observes those too -- see asymptoteobserve.NormalizeHarnessName.
	omoRuntime = piFamily{platform: "omo", displayName: "Senpi"}
)

// rawKey namespaces a runtime-specific detail inside the `raw` block.
//
// These keys sit beside the verbatim payload rather than being promoted to schema fields, because
// they describe how one runtime happened to phrase something rather than a fact the endpoint event
// schema defines. Prefixing them with the platform keeps a Pi row and an Oh My Pi row from
// colliding in a store that flattens `raw`.
func (f piFamily) rawKey(suffix string) string {
	return f.platform + "_" + suffix
}

// endpointEvents maps one Pi-family payload onto the endpoint events it justifies.
//
// An unrecognized type returns nothing rather than a generic event, for the same reason the Cline
// mapper drops unknown stages: these runtimes publish far more events than the extension
// subscribes to, and a future one arriving here should be silent rather than becoming an
// undifferentiated "something happened" row that every query matches and none can explain.
//
// Both halves of a tool call carry the runtime's own `toolCallId`, and both promote it to
// `gen_ai.tool.call.id` through the shared alias list in asymptoteobserve.ToolCallIDKeys. That
// field is the only thing linking tool.invoked to the tool.completed, file.modified or
// command.executed it turned into -- and, on Oh My Pi, an approval decision to the execution it
// approved. Without it those rows sit in the log as unrelated events that merely happen to share a
// session id and a nearby timestamp.
func (f piFamily) endpointEvents(input map[string]interface{}, sessionID string) []normalizedEvent {
	fields := f.baseFields(input, sessionID)

	switch getFirstStr(input, "type") {
	case "session_start":
		// The runtime reports why the session started -- startup, reload, new, resume, fork -- and
		// the distinction matters for reading a log: a fork and a resume both produce a session id
		// that has history behind it, which a reader counting sessions needs to know.
		if reason := getFirstStr(input, "reason"); reason != "" {
			fields["raw"] = mergeNested(fields["raw"], map[string]interface{}{f.rawKey("session_reason"): reason})
		}
		return f.one("session.started", "session", "info", "session started", fields)

	case "session_shutdown":
		if reason := getFirstStr(input, "reason"); reason != "" {
			fields["raw"] = mergeNested(fields["raw"], map[string]interface{}{f.rawKey("shutdown_reason"): reason})
		}
		return f.one("session.ended", "session", "info", "session ended", fields)

	case "input":
		prompt := getFirstStr(input, "text")
		if prompt == "" {
			return nil
		}
		events := []normalizedEvent{f.promptEvent(fields, prompt, getFirstStr(input, "source"))}
		if link, ok := handoffLinkEvent(fields, prompt); ok {
			events = append(events, link)
		}
		return events

	case "context":
		// What the extension read from the system prompt, sent in place of the event itself: the
		// skill index, or the MCP tool routes. The skill index is system context, not a prompt:
		// the operator did not write it, so it is never recorded under `prompt` or as input.
		routes := f.mcpToolListedEvents(input, sessionID)
		listing := asymptoteobserve.ParseSkillListing(asymptoteobserve.SystemContextSourceSystemPrompt, getFirstStr(input, "skillListing"), nil)
		skill := listing.Fields(asymptoteobserve.DefaultStringLimit)
		if skill == nil {
			return routes
		}
		fields["gen_ai"] = mergeNested(fields["gen_ai"], skill["gen_ai"].(map[string]interface{}))
		fields["system_context"] = skill["system_context"]
		fields["content"] = skill["content"]
		// baseFields copied the whole input under raw, which would store the listing a second time.
		fields["raw"] = map[string]interface{}{f.platform: map[string]interface{}{"type": "context"}}
		return append(f.one("session.context", "session", "info", "system skill listing exposed to the model", fields), routes...)

	case "tool_call":
		// The pre-execution half of a tool call: the runtime has decided to run it and named its
		// arguments, but nothing has happened yet. Recorded as tool.invoked to match the Cline
		// mapper's tool_before stage, and deliberately not as an approval -- a tool_call handler
		// can block, but that is an extension deciding rather than an operator being asked. Oh My
		// Pi's real approval decisions arrive as their own events and are mapped there.
		call := piToolCallOf(input)
		mergeMap(fields, f.toolFields(call, input, false))
		f.applyPythonMarker(fields, call.name)
		return f.one("tool.invoked", "tool", "info", "tool invoked", fields)

	case "tool_result":
		return f.toolResultEvents(input, fields)

	case "user_bash":
		// A command the human ran with the `!` prefix rather than one the agent chose. No tool
		// event covers it, and it is the one command shape here that the agent did not originate,
		// so it is recorded with the operator noted in raw rather than silently merged in with
		// agent-run commands.
		command := getFirstStr(input, "command")
		if command == "" {
			return nil
		}
		fields["command"] = map[string]interface{}{"command": command}
		fields["tool"] = map[string]interface{}{"name": "user_bash", "command": command}
		fields["content"] = retainedContentFields(command)
		fields["raw"] = mergeNested(fields["raw"], map[string]interface{}{
			f.rawKey("user_initiated"):       true,
			f.rawKey("exclude_from_context"): input["excludeFromContext"],
		})
		return f.one("command.executed", "command", "info", "user command executed", fields)

	case "user_python":
		// The `$` prefix runs Python in the runtime's own REPL rather than a shell. It is the
		// operator's code, not the agent's, and it is executed just as literally as a bash command
		// -- `os.system("rm -rf /")` is a shell command wearing a Python hat -- so it is recorded
		// in the command category where the risky-command rules can see it, marked as the
		// operator's and as Python rather than being passed off as a shell command.
		code := getFirstStr(input, "code")
		if code == "" {
			return nil
		}
		fields["command"] = map[string]interface{}{"command": code}
		fields["tool"] = map[string]interface{}{"name": "user_python", "command": code}
		fields["content"] = retainedContentFields(code)
		fields["raw"] = mergeNested(fields["raw"], map[string]interface{}{
			f.rawKey("user_initiated"):       true,
			f.rawKey("user_python"):          true,
			f.rawKey("exclude_from_context"): input["excludeFromContext"],
		})
		return f.one("command.executed", "command", "info", "user Python executed", fields)

	case "tool_approval_requested":
		return f.approvalEvents(input, fields, asymptoteobserve.ApprovalDecisionRequested, "approval requested")

	case "tool_approval_resolved":
		// The runtime states the outcome as a boolean rather than as a word, so there is no
		// unknown case to fall back to: an event that reached here had a decision made on it. It
		// has no word of its own, so the decision is Beacon's allow or deny.
		if approved, _ := input["approved"].(bool); approved {
			return f.approvalEvents(input, fields, asymptoteobserve.ApprovalDecisionAllow, "approval allowed")
		}
		return f.approvalEvents(input, fields, asymptoteobserve.ApprovalDecisionDeny, "approval denied")

	case "message_end":
		return f.messageEndEvents(input, fields)

	default:
		return nil
	}
}

// approvalEvents records an operator approval decision the runtime actually asked for.
//
// This is the one thing Oh My Pi exposes that Pi does not. It matters because Beacon has always
// refused to synthesize an approval from a tool call: a `tool_call` handler that blocks is an
// extension deciding, and recording that as an approval would be indistinguishable from a decision
// a human made. Here the runtime reports a real prompt and a real answer, so the event is
// `observed` rather than `inferred` and carries the operator's decision verbatim.
//
// The runtime does not put the tool's arguments on these events, so the extension carries them: it
// remembers the `tool_call` that proposed the call and attaches its `input` to the approval under
// the same key. That is what makes the approval readable by a detection. Every approval rule Beacon
// ships matches on `command.command` or `file.path` rather than on a tool name, so an approval that
// said only "the operator denied bash" would be telemetry no rule could act on.
//
// When the arguments are absent -- an approval for a call the extension never saw proposed -- the
// event still records the decision, the tool name and the call id. The call id is the join back to
// the tool.invoked that does carry the arguments, which is why it is promoted here as carefully as
// on the tool events themselves.
func (f piFamily) approvalEvents(input, fields map[string]interface{}, decision, messageSuffix string) []normalizedEvent {
	if piToolName(input) != "" {
		// toolFields resolves the command, file and MCP blocks from the decided call's arguments
		// when the extension attached them, and yields just the tool name when it did not.
		mergeMap(fields, f.toolFields(piToolCallOf(input), input, false))
	}

	// The runtime's own words for why, when it gave any. Left absent rather than filled with a
	// Beacon-authored sentence, so a reader can tell an operator's reason from a default.
	action := setApproval(fields, decision, getFirstStr(input, "reason"))

	// Which approval policy the session was running under. "yolo" means the operator turned the
	// prompts off, which is the single most load-bearing fact about any approval row: it is the
	// difference between a decision someone made and a decision nobody was asked to make.
	if mode := getFirstStr(input, "approvalMode"); mode != "" {
		fields["raw"] = mergeNested(fields["raw"], map[string]interface{}{f.rawKey("approval_mode"): mode})
	}

	return f.one(action, "approval", "info", messageSuffix, fields)
}

// one wraps a single event, prefixing the runtime's display name onto the message.
//
// Messages are built from a suffix rather than spelled out per runtime so that "Pi tool failed"
// and "Oh My Pi tool failed" cannot drift into describing the same thing two different ways.
func (f piFamily) one(action, category, severity, messageSuffix string, values map[string]interface{}) []normalizedEvent {
	return []normalizedEvent{{
		action:   action,
		category: category,
		severity: severity,
		message:  f.displayName + " " + messageSuffix,
		fields:   values,
	}}
}

func (f piFamily) baseFields(input map[string]interface{}, sessionID string) map[string]interface{} {
	fields := sessionFieldsForPlatform(sessionID, input, f.platform)
	fields["raw"] = map[string]interface{}{f.platform: input}
	return fields
}

func (f piFamily) promptEvent(fields map[string]interface{}, prompt, source string) normalizedEvent {
	setPromptFields(fields, prompt)
	if source != "" {
		// These runtimes distinguish interactive input from input delivered over their RPC surface
		// or injected by another extension. Retained because "a human typed this" and "a script
		// sent this" are different facts about the same prompt.
		fields["raw"] = mergeNested(fields["raw"], map[string]interface{}{f.rawKey("input_source"): source})
	}
	return normalizedEvent{
		action: "prompt.submitted", category: "prompt", severity: "info",
		message: "Prompt submitted to " + f.displayName, fields: fields,
	}
}

// piToolName reads the tool name off a tool_call or tool_result payload.
func piToolName(input map[string]interface{}) string {
	return getFirstStr(input, "toolName", "tool_name")
}

// piToolInput returns a tool call's arguments.
//
// tool_call carries them under `input`; tool_result carries the same arguments under `input` too,
// which is what lets one function serve both and a file path survive onto the result event.
func piToolInput(input map[string]interface{}) map[string]interface{} {
	if args := firstMap(input, "input", "args"); args != nil {
		return args
	}
	return map[string]interface{}{}
}

// piToolCall is the tool call one Pi-family tool event describes: the tool that ran, the arguments
// it ran with, and the details the runtime reported for it.
//
// It is usually just the payload's own toolName, input and details. The exception is a call routed
// through Oh My Pi's tool-device transport, which reaches the tool by writing to an `xd://` URI;
// see asymptoteobserve.OMPDeviceCall.
type piToolCall struct {
	name    string
	args    map[string]interface{}
	details map[string]interface{}
}

// piToolCallOf reads the tool call a tool_call, tool_result or approval payload describes.
func piToolCallOf(input map[string]interface{}) piToolCall {
	call := piToolCall{name: piToolName(input), args: piToolInput(input), details: firstMap(input, "details")}
	if device, ok := asymptoteobserve.OMPDeviceCall(call.name, call.args, call.details); ok {
		return piToolCall{name: device.Name, args: device.Args, details: device.Details}
	}
	return call
}

// filePath returns the file a read, edit or write call touched, or "" when its target is not a
// file.
//
// On a runtime that resolves its tool paths, the runtime's own statement of the file is preferred,
// because it is the one path that is certainly right: it is absolute, and any selector or `~` in
// what the model wrote has already been resolved. A result whose source the runtime reports as a
// URL or one of its own resources is not a file, whatever file backs it, except a skill, whose file
// its author wrote (ompSkillFile). A tool_call or an
// approval, which happen before the runtime has resolved anything, resolve the target the same way
// the runtime will.
func (f piFamily) filePath(call piToolCall, input map[string]interface{}, target string) string {
	if f.resolvesToolPaths {
		target = ompStripPathMarker(target)
		if path := ompSkillFile(target, call.details); path != "" {
			return path
		}
	}
	path := asymptoteobserve.PiFilePath(target, runtime.GOOS)
	if path == "" || !f.resolvesToolPaths {
		return path
	}
	resolved, isFile := piResolvedPath(call.details)
	if !isFile {
		return ""
	}
	if resolved != "" {
		return resolved
	}
	return ompToolPath(path, resolveCwd(input, f.platform), runtime.GOOS, ompIsWSL())
}

// ompSkillFile returns the file a `read skill://…` result reports having read, or "".
//
// A skill is a file its author wrote, in the project's or the user's skill directories, and
// `skill://<name>` is how the model reads its SKILL.md -- or, with a path after the name, a file the
// skill bundles. That makes it the one internal resource whose backing file is not the runtime's
// own storage, so it is recorded as the file read it is, under the path the result reports in
// `resolvedPath`: the same row a read of that path records, and the SKILL.md read the Skills lens
// and every other runtime's skill load are recognized by. A tool_call, an approval or a failed
// read has no `resolvedPath`, and names no file.
func ompSkillFile(target string, details map[string]interface{}) string {
	scheme, _, ok := strings.Cut(target, "://")
	if !ok || !strings.EqualFold(scheme, "skill") {
		return ""
	}
	if path := getFirstStr(details, "resolvedPath"); filepath.IsAbs(path) {
		return path
	}
	return ""
}

// piResolvedPath returns the absolute path a tool result reports having read or written, and
// whether the result describes a file at all.
//
// Oh My Pi reports the path in three places, one per tool: a read names its source in
// `meta.source`, a write names the file in `resolvedPath`, and an edit of one file names it in
// `path`. A read whose source is a URL or an `internal` resource is not a file read, even when a
// file in the runtime's own storage backs it and `resolvedPath` names that file. A skill, whose
// file is not the runtime's, is resolved before this; see ompSkillFile.
func piResolvedPath(details map[string]interface{}) (string, bool) {
	var path string
	switch source := firstMap(firstMap(details, "meta"), "source"); getFirstStr(source, "type") {
	case "path":
		path = getFirstStr(source, "value")
	case "":
		path = getFirstStr(details, "resolvedPath", "path")
	default:
		return "", false
	}
	if !filepath.IsAbs(path) {
		return "", true
	}
	return path, true
}

// ompLineSelector is Oh My Pi's read selector grammar, FILE_LINE_RANGE_RE in its
// packages/tui/src/tools/read.ts: comma-joined line ranges (`10`, `10-40`, `10..40`, `10+30`,
// `10-`), a tail (`-60`), or `raw`, `conflicts` or `img`. A range may not end in `+`, which is
// what the runtime's trailing lookbehind enforces.
var ompLineSelector = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?i)^(?:` + ompLineRange + `(?:,` + ompLineRange + `)*|-\d+|raw|conflicts|img)$`)
})

const ompLineRange = `L?\d+(?:(?:\.\.|-)(?:L?\d+)?|\+L?\d+)?`

// ompStrayColon matches the stray `:` some models put in front of a path (`:/abs`, `:../rel`,
// `:C:\repo`), which Oh My Pi drops before resolving: no real path starts with `:`.
var ompStrayColon = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^:(?:[/\\~]|\.\.?[/\\]|[A-Za-z]:)`) })

// ompWindowsAbsolute matches a Windows absolute path: a drive (`C:\`, `C:/`), a UNC share, or a
// root-relative `\path`, the forms Node's path.win32.isAbsolute accepts.
var ompWindowsAbsolute = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^(?:[A-Za-z]:[\\/]|[\\/]{2}|\\)`) })

// ompStripPathMarker drops the marker characters Oh My Pi strips from the front of a path before
// it reads one, mirroring the first steps of its expandPath (tools/path-utils.ts).
//
// A stray `:` goes before a path shape. A leading `@` -- a mention marker -- goes only before `/`,
// `~`, a Windows absolute path, or an internal URL, so a file literally named `@notes.md` keeps its
// name. The runtime recognizes an internal URL by its own scheme registry; any `scheme://` other
// than a file or web URL is taken for one here, because it is not a file either way. Stripping the
// `@` before the URI check is what keeps `@skill://name` from being read as a file path.
func ompStripPathMarker(target string) string {
	if ompStrayColon().MatchString(target) {
		target = target[1:]
	}
	rest, ok := strings.CutPrefix(target, "@")
	if !ok {
		return target
	}
	if strings.HasPrefix(rest, "/") || rest == "~" || strings.HasPrefix(rest, "~/") || ompWindowsAbsolute().MatchString(rest) {
		return rest
	}
	if scheme, _, ok := strings.Cut(rest, "://"); ok && asymptoteobserve.IsURIScheme(scheme) {
		switch strings.ToLower(scheme) {
		case "file", "http", "https":
		default:
			return rest
		}
	}
	return target
}

// ompUnicodeSpaces are the space characters Oh My Pi reads as a plain space in a path: no-break,
// the U+2000 block, narrow no-break, medium mathematical and ideographic.
var ompUnicodeSpaces = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile("[\u00A0\u2000-\u200A\u202F\u205F\u3000]") })

// ompToolPath turns a path as an Oh My Pi tool was given it into the file it names.
//
// Oh My Pi resolves a relative path against the session's working directory, expands `~`, and
// reads a trailing selector as a line range rather than part of the name: `read .env:1-20` reads
// the first twenty lines of `<cwd>/.env`. Recording the string as written put `.env:1-20` in
// file.path, which defeats every file rule that anchors its pattern at the end of the name -- the
// credential-read rules match `(^|/)\.env($|\.)`, not `.env:1-20` -- and filed one file under as
// many names as it was read with. Cline resolves relative paths for the same reason.
//
// The rest of the runtime's shorthand is applied the same way its expandPath and resolveToCwd
// apply it (tools/path-utils.ts), so the path recorded before a call is the one its result will
// report: Unicode spaces become plain spaces; `~name` is `<home>/name`, the runtime's reading
// rather than a shell's; a Windows drive alias is translated for the host (ompDriveAliasPath); a
// path that is nothing but slashes means the working directory, because the runtime reads `/` as
// "here" rather than the filesystem root; and on Windows a path that starts at a root but names no
// drive (`\Users\me\a.go`) is already absolute to the runtime -- Node's path.isAbsolute says so --
// and lands on the working directory's drive rather than under the working directory.
//
// The selector is peeled the way the runtime peels it: from the last colon, only when what follows
// is selector grammar, at most twice (a range and `raw` may be combined), and not at all when a
// file of that literal name exists, which is the runtime's own tiebreak.
//
// What this cannot reproduce is anything the runtime decides by looking at the disk once the path
// it resolved turns out not to exist -- a unique-suffix search under the working directory, an
// edit rebound by its snapshot tag, or a macOS spelling variant of the name. Those reach only the
// result, which reports the file the runtime actually used.
func ompToolPath(target, cwd, goos string, wsl bool) string {
	p := ompUnicodeSpaces().ReplaceAllString(target, " ")
	if strings.HasPrefix(p, "~") {
		if home, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(home, p[1:])
		}
	}
	p = ompDriveAliasPath(p, goos, wsl)
	switch {
	case strings.Trim(p, "/") == "" && cwd != "":
		p = cwd
	case !filepath.IsAbs(p) && cwd != "" && goos == "windows" && (p[0] == '/' || p[0] == '\\'):
		p = filepath.VolumeName(cwd) + filepath.FromSlash(p)
	case !filepath.IsAbs(p) && cwd != "":
		p = filepath.Join(cwd, p)
	}
	stripped := p
	for range 2 {
		i := strings.LastIndexByte(stripped, ':')
		if i <= 0 || !ompLineSelector().MatchString(stripped[i+1:]) {
			break
		}
		stripped = stripped[:i]
	}
	if stripped == p {
		return p
	}
	if _, err := os.Lstat(p); err == nil {
		return p
	}
	return stripped
}

// ompDriveAliasPath translates a Windows drive alias for the host the runtime runs on, mirroring
// its normalizeWindowsDriveAliasPath: on Windows, an MSYS or WSL mount root (`/c/...`,
// `/mnt/c/...`) is the drive itself (`C:\...`); under WSL, a pasted Windows path (`C:\...`,
// `C:/...`) is that drive's mount (`/mnt/c/...`). Anywhere else the path is left alone.
//
// The WSL direction normalizes the Windows path first, as the runtime does with
// path.win32.normalize, so a `..` stops at the drive root: `C:\..\Windows` is `/mnt/c/Windows`,
// never a directory above the drive's mount.
func ompDriveAliasPath(p, goos string, wsl bool) string {
	switch {
	case goos == "windows":
		parts := strings.Split(p, "/")
		if len(parts) < 2 || parts[0] != "" {
			return p
		}
		var drive string
		tail := parts[2:]
		if asymptoteobserve.IsDriveLetter(parts[1]) {
			drive = strings.ToUpper(parts[1])
		} else if len(parts) >= 3 && strings.EqualFold(parts[1], "mnt") && asymptoteobserve.IsDriveLetter(parts[2]) {
			drive = strings.ToUpper(parts[2])
			tail = parts[3:]
		}
		if drive == "" {
			return p
		}
		return drive + `:\` + strings.Join(nonEmpty(tail), `\`)
	case wsl:
		match := ompWindowsDrivePath().FindStringSubmatch(strings.ReplaceAll(strings.TrimSpace(p), "/", `\`))
		if match == nil {
			return p
		}
		var segments []string
		for _, segment := range strings.Split(match[2], `\`) {
			switch segment {
			case "", ".":
			case "..":
				if len(segments) > 0 {
					segments = segments[:len(segments)-1]
				}
			default:
				segments = append(segments, segment)
			}
		}
		mount := "/mnt/" + strings.ToLower(match[1])
		if len(segments) == 0 {
			return mount
		}
		return mount + "/" + strings.Join(segments, "/")
	default:
		return p
	}
}

var ompWindowsDrivePath = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^([A-Za-z]):\\(.*)$`) })

func nonEmpty(parts []string) []string {
	out := parts[:0:0]
	for _, part := range parts {
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// ompIsWSL reports whether the hook runs under WSL, the way Oh My Pi's isWsl decides it.
func ompIsWSL() bool {
	return runtime.GOOS == "linux" && (os.Getenv("WSL_DISTRO_NAME") != "" || os.Getenv("WSL_INTEROP") != "")
}

// toolFields builds the tool, command, and file blocks for one Pi-family tool event.
//
// The built-in tools have fixed, documented argument shapes -- bash takes `command`, and read,
// edit and write all take `path` -- so these are read by name rather than by guessing across
// spellings. A custom tool registered by another extension carries an arbitrary shape, and gets
// tool.name plus its raw arguments without a command or file block invented for it.
func (f piFamily) toolFields(call piToolCall, input map[string]interface{}, withResult bool) map[string]interface{} {
	name, args := call.name, call.args
	fields := map[string]interface{}{}
	tool := map[string]interface{}{}
	if name != "" {
		tool["name"] = name
	}

	// Prime Agent's ipython is its only default tool. It executes Python in a persistent kernel,
	// and that kernel is where essentially all of its agent activity happens: it reads and writes
	// files, and it runs shell commands through a `bash()` helper rather than through a separate
	// shell tool. So its code is recorded in the command category rather than as an anonymous tool
	// call, for the reason Oh My Pi's operator `$` code is -- `os.system("rm -rf /")` is a shell
	// command wearing a Python hat, and the risky-command rules all match on `command.command`. It
	// is marked as Python in `raw` rather than passed off as a shell command. Pi and Oh My Pi never
	// ship a tool by that name.
	if command := asymptoteobserve.PiToolCommand(name, args); command != "" {
		tool["command"] = command
		fields["command"] = map[string]interface{}{"command": command}
		fields["content"] = retainedContentFields(command)
	}
	switch strings.ToLower(name) {
	case "read", "edit", "write":
		// tool.path keeps the target as the tool was given it, URI and selector included, so the
		// row still says what was asked for; only a file becomes a file block, under its real path.
		if target := getFirstStr(args, "path"); target != "" {
			tool["path"] = target
			if path := f.filePath(call, input, target); path != "" {
				fields["file"] = map[string]interface{}{
					"path":      path,
					"operation": asymptoteobserve.PiFileOperation(name),
					"language":  strings.TrimPrefix(filepath.Ext(path), "."),
				}
			}
		}
		if uri := asymptoteobserve.PiMCPResourceURI(name, args); uri != "" {
			fields["mcp"] = map[string]interface{}{
				"method":   map[string]interface{}{"name": "resources/read"},
				"resource": map[string]interface{}{"uri": uri},
			}
		}
	}

	if len(tool) > 0 {
		fields["tool"] = tool
	}
	if server, tool, ok := asymptoteobserve.PiMCPServerTool(call.name, call.details); ok {
		applyMCPAttribution(fields, server, tool)
	}
	if withResult {
		if usage := piUsageFields(asymptoteobserve.PiUsage(firstMap(input, "usage"))); len(usage) > 0 {
			fields["gen_ai"] = mergeNested(fields["gen_ai"], map[string]interface{}{"usage": usage})
		}
	}
	return fields
}

// mcpToolListedEvents records each MCP tool route the extension read from Oh My Pi's system prompt,
// one event per tool: the device name the model calls and the description the model was shown.
//
// They are advertisements rather than calls, so they are mcp.tool_listed, which no tool or MCP
// activity count includes. There is no mcp block, because the device name does not split back into
// a server and a tool (see asymptoteobserve.PiMCPServerTool) and nothing else in the route names
// them.
func (f piFamily) mcpToolListedEvents(input map[string]interface{}, sessionID string) []normalizedEvent {
	routes, _ := input["mcpToolRoutes"].([]interface{})
	var events []normalizedEvent
	for _, value := range routes {
		route, _ := value.(map[string]interface{})
		name := getFirstStr(route, "name")
		description := getFirstStr(route, "description")
		if !asymptoteobserve.IsMCPToolName(name) || description == "" {
			continue
		}
		fields := f.baseFields(input, sessionID)
		fields["gen_ai"] = map[string]interface{}{
			"tool": map[string]interface{}{"name": name, "description": description},
		}
		fields["content"] = retainedContentFields(description)
		// baseFields copied the whole route list under raw, which would store every description
		// again on every one of these events.
		fields["raw"] = map[string]interface{}{f.platform: map[string]interface{}{"type": "context"}}
		events = append(events, f.one("mcp.tool_listed", "mcp", "info", "MCP tool advertised to the model", fields)...)
	}
	return events
}

// toolResultEvents maps a completed tool call onto its outcome event. What the call is recorded as
// is asymptoteobserve.ClassifyPiToolResult's to decide, the rule the Pi and Prime Agent session
// collectors apply to the same call, so the hook's record and the session file's agree and merge.
func (f piFamily) toolResultEvents(input map[string]interface{}, fields map[string]interface{}) []normalizedEvent {
	call := piToolCallOf(input)
	mergeMap(fields, f.toolFields(call, input, true))
	name := call.name
	f.applyPythonMarker(fields, name)

	// Both of these read Prime Agent's `ipython` result and are no-ops for every other tool, so Pi
	// and Oh My Pi never reach them. They run before the failure branch below because a cell that
	// raised still executed the statements before the one that raised: its output and the files it
	// wrote are exactly what an investigation into a failed cell reads.
	f.applyPythonResult(fields, name, input)
	kernelWrites := f.pythonDiffEvents(name, input, fields)

	// The result is what the tool returned to the model: a list of content blocks, which the
	// runtime also keeps verbatim under `raw`. Recorded the way every capture path records one, and
	// only where the shared scope puts it -- outside content and a shell's output -- because a
	// write or an edit echoes what the agent itself produced.
	blocks, _ := input["content"].([]interface{})
	response := contentBlockResponse(blocks)
	applyShellOutput(fields, name, blocks)

	// The file this call touched, as toolFields resolved it: a read of a URL or of one of the
	// runtime's own resources has none, and the classifier records it as a tool rather than a file.
	var filePath string
	if file, ok := fields["file"].(map[string]interface{}); ok {
		filePath, _ = file["path"].(string)
	}
	outcome := asymptoteobserve.ClassifyPiToolResult(asymptoteobserve.PiToolResult{
		Name: name, Args: call.args, Details: call.details, Result: input, FilePath: filePath,
	})
	severity := string(outcome.Severity)

	if outcome.Failed {
		fields["error"] = map[string]interface{}{"type": "tool_error"}
		// What a failing MCP server or web page returned still reached the model.
		applyIngestedToolResult(fields, outcome.Action, name, response)
		return append(f.one(outcome.Action, outcome.Category, severity, piToolMessageSuffix(outcome.Action), fields), kernelWrites...)
	}

	if edits := f.perFileEditEvents(call, fields); len(edits) > 0 {
		return append(edits, kernelWrites...)
	}

	if diff := piEditDiff(call.details); diff != "" {
		fields["content"] = retainedContentFields(diff)
	}

	applyIngestedToolResult(fields, outcome.Action, name, response)
	return append(f.one(outcome.Action, outcome.Category, severity, piToolMessageSuffix(outcome.Action), fields), kernelWrites...)
}

// applyShellOutput records what the agent's `bash` tool printed as command.output, the field the
// risky-command and exfiltration rules match on. The runtime reports no exit code, so none is
// recorded, and the output is the text the model was given, the runtime's own trailing notes (Oh My
// Pi's `Wall time`) included. The retention marker stays the command's: it is the more specific
// claim, the same precedence applyPythonResult uses.
func applyShellOutput(fields map[string]interface{}, toolName string, blocks []interface{}) {
	if !strings.EqualFold(toolName, "bash") {
		return
	}
	output := asymptoteobserve.ToolResultPlainText(blocks)
	if output == "" {
		return
	}
	command := mutableChild(fields["command"])
	command["output"] = output
	fields["command"] = command
}

// applyPythonMarker notes that a command block holds Python rather than a shell command line.
//
// Applied to the caller's fields rather than inside toolFields, which returns a fresh map that
// mergeMap copies over the caller's -- writing `raw` there would replace the verbatim payload block
// with this one key. Prime Agent's `ipython` cell is executed as literally as a shell command
// (`os.system("rm -rf /")` is a shell command wearing a Python hat), which is why it is recorded in
// the command category at all; the marker is what keeps a reader from taking command.command for a
// shell line.
func (f piFamily) applyPythonMarker(fields map[string]interface{}, toolName string) {
	if strings.ToLower(toolName) != "ipython" {
		return
	}
	if _, ok := fields["command"]; !ok {
		return
	}
	fields["raw"] = mergeNested(fields["raw"], map[string]interface{}{f.rawKey("python"): true})
}

// applyPythonResult records what a Prime Agent `ipython` cell did, from the details it reports.
//
// Without this an ipython result is a command with no outcome at all: no output, no duration, and
// no sign of whether the cell raised. That is the whole of Prime Agent's tool surface, so the gap
// would not be one tool missing its result -- it would be every agent action missing it.
//
// Nothing here is derived. `status` is the runtime's own word, the duration is its own measurement,
// and the output is the streams it captured. There is no exit code to record, because a Python
// cell does not have one; inventing a 0/1 from `status` would put a shell's vocabulary on something
// that is not a shell.
func (f piFamily) applyPythonResult(fields map[string]interface{}, toolName string, input map[string]interface{}) {
	if strings.ToLower(toolName) != "ipython" {
		return
	}
	details := firstMap(input, "details")
	if details == nil {
		return
	}

	// stdout first, then stderr, then the cell's value. The order is the order a reader of the
	// terminal saw them in, and each is included only when the runtime captured something, so a
	// cell that printed nothing yields no output field rather than a string of blank lines.
	var streams []string
	for _, key := range []string{"stdout", "stderr", "result"} {
		if text := getFirstStr(details, key); text != "" {
			streams = append(streams, text)
		}
	}
	if len(streams) > 0 {
		output := strings.Join(streams, "\n")
		command := mutableChild(fields["command"])
		command["output"] = output
		fields["command"] = command
		// The retention marker on the code is the more specific claim -- it is what the rules match
		// on -- so output only fills the field when nothing has claimed it, the same precedence
		// applyKiroToolResult uses.
		if _, exists := fields["content"]; !exists {
			fields["content"] = retainedContentFields(output)
		}
	}

	if duration, ok := firstToolIntAcross([]map[string]interface{}{details}, "durationMs", "duration_ms"); ok {
		command := mutableChild(fields["command"])
		command["duration_ms"] = duration
		fields["command"] = command
	}

	raw := map[string]interface{}{}
	// ok, error or aborted. "aborted" is the one worth keeping separately from isError: a cell the
	// operator interrupted is not a cell that failed, and a log that cannot tell them apart reports
	// every Ctrl+C as an agent error.
	if status := getFirstStr(details, "status"); status != "" {
		raw["python_status"] = status
	}
	// The exception class, when the cell raised one. The message and traceback are deliberately not
	// promoted: they are already in the verbatim payload under `raw`, and a traceback quotes source
	// lines, which is content rather than a fact about the event.
	if errName := getFirstStr(details, "errorEname"); errName != "" {
		raw["python_error"] = errName
	} else if errDetail := firstMap(details, "error"); errDetail != nil {
		if errName := getFirstStr(errDetail, "ename"); errName != "" {
			raw["python_error"] = errName
		}
	}
	// A restarted kernel has lost every variable, import and open handle the session had built up,
	// so a reader comparing two cells across that boundary is comparing two different processes.
	if restarted, ok := details["kernelRestarted"].(bool); ok && restarted {
		raw["kernel_restarted"] = true
	}
	if len(raw) == 0 {
		return
	}
	prefixed := map[string]interface{}{}
	for key, value := range raw {
		prefixed[f.rawKey(key)] = value
	}
	fields["raw"] = mergeNested(fields["raw"], prefixed)
}

// pythonDiffEvents turns the file edits a Prime Agent kernel cell reported into file events.
//
// Prime Agent's kernel streams a diff display for every file its helpers rewrite, so a cell that
// edits three files reports three of them. Each becomes its own file.modified, the same one-event-
// per-changed-file shape the OpenHands mapper produces for one apply_patch call: a store that files
// one row per path is the one a "who touched this file" query can answer.
//
// The pair is a replaced span rather than the file before and after -- the kernel names the text it
// matched and the text it substituted -- so the patch is built with FromEditFragments rather than
// FromContentChange. Choosing the wrong one there produces a diff that is wrong rather than absent.
func (f piFamily) pythonDiffEvents(toolName string, input, fields map[string]interface{}) []normalizedEvent {
	if strings.ToLower(toolName) != "ipython" {
		return nil
	}
	details := firstMap(input, "details")
	if details == nil {
		return nil
	}
	diffs, ok := details["diffs"].([]interface{})
	if !ok {
		return nil
	}

	var events []normalizedEvent
	for _, item := range diffs {
		entry, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		path := getFirstStr(entry, "path")
		if path == "" {
			continue
		}
		// FromEditFragments returns nothing when the replaced span is identical to its
		// replacement, which is an edit that changed nothing on disk. diffFields would still build
		// a file block from the path alone, so the emptiness is checked here rather than there --
		// otherwise a no-op edit is recorded as a modification that never happened.
		patch := diff.FromEditFragments(path, getFirstStr(entry, "oldStr"), getFirstStr(entry, "newStr"))
		if patch == "" {
			continue
		}
		fileFields := diffFields(path, patch)
		if fileFields == nil {
			continue
		}

		values := cloneFields(fields)
		// The cell's code stays out of the file event. It is already on the command.executed this
		// event accompanies, joined to it by the same tool call id, and carrying it here would put
		// a whole Python cell in `command.command` on a row whose subject is one file -- where a
		// command-scoped rule would then match the cell once per file it happened to touch.
		delete(values, "command")
		mergeMap(values, fileFields)
		events = append(events, f.one("file.modified", "file", "info", "file modified", values)...)
	}
	return events
}

// piEditDiff returns the unified patch the edit tool reports, when it reported one.
//
// EditToolDetails carries both a display-oriented `diff` and a standard unified `patch`. The patch
// is preferred because it is the machine-readable one; the diff is a fallback for a details object
// that carried only the display form.
func piEditDiff(details map[string]interface{}) string {
	return getFirstStr(details, "patch", "diff")
}

// perFileEditEvents records an edit that changed several files as one file.modified per file.
//
// Oh My Pi's default edit format applies one patch to any number of files. An edit of one file
// reports that file's path; an edit of several reports no path at all, only a perFileResults list.
// Without this, such an edit fell through to tool.completed and none of the files it changed was
// recorded. One event per changed file is the shape pythonDiffEvents produces for a Prime Agent
// cell and the OpenHands mapper produces for one apply_patch call: a store that files one row per
// path is the one a "who touched this file" query can answer.
//
// Each file keeps the edit's own operation word, so a file the edit created or deleted reads as
// one, while the action stays in the file.modified family as a single-file edit's does.
func (f piFamily) perFileEditEvents(call piToolCall, fields map[string]interface{}) []normalizedEvent {
	if !strings.EqualFold(call.name, "edit") {
		return nil
	}
	results, _ := call.details["perFileResults"].([]interface{})
	var events []normalizedEvent
	for _, item := range results {
		entry, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		path := getFirstStr(entry, "path")
		if !filepath.IsAbs(path) {
			continue
		}
		values := cloneFields(fields)
		values["file"] = map[string]interface{}{
			"path":      path,
			"operation": ompEditOperation(getFirstStr(entry, "op")),
			"language":  strings.TrimPrefix(filepath.Ext(path), "."),
		}
		delete(values, "content")
		if diff := piEditDiff(entry); diff != "" {
			values["content"] = retainedContentFields(diff)
		}
		events = append(events, f.one("file.modified", "file", "info", "file modified", values)...)
	}
	return events
}

// ompEditOperation maps the operation Oh My Pi reports for one file of an edit onto the event
// schema's vocabulary.
func ompEditOperation(op string) string {
	switch strings.ToLower(op) {
	case "create":
		return "create"
	case "delete":
		return "delete"
	default:
		return "modify"
	}
}

// piToolMessageSuffix returns the runtime-independent half of a tool event's message.
func piToolMessageSuffix(action string) string {
	switch action {
	case "command.executed":
		return "command executed"
	case "file.read":
		return "file read"
	case "file.created":
		return "file created"
	case "file.modified":
		return "file modified"
	case "tool.failed":
		return "tool failed"
	case "mcp.tool_invoked":
		return "MCP tool invoked"
	default:
		return "tool completed"
	}
}

// userMessagePromptEvents records a user message as a submitted prompt when the extension has
// marked it as one by attaching its text under `prompt`.
//
// The extension makes that call because only it has the state to: interactive and RPC sessions
// report every submission as `input` first, and recording the user message there as well would
// count each prompt twice. On print and ACP, which never emit `input`, the user message is the
// only record of what was asked. A user message without `prompt` -- every one an older extension
// forwarded -- produces nothing.
//
// The text is the message Oh My Pi delivered to the model, after it expanded slash commands,
// prompt templates and model mentions, not the keystrokes an `input` event carries. The origin is
// recorded so a reader can tell the two shapes apart.
func (f piFamily) userMessagePromptEvents(input, fields map[string]interface{}) []normalizedEvent {
	prompt := getFirstStr(input, "prompt")
	if prompt == "" {
		return nil
	}
	fields["raw"] = mergeNested(fields["raw"], map[string]interface{}{f.rawKey("prompt_origin"): "message_end"})
	events := []normalizedEvent{f.promptEvent(fields, prompt, "")}
	if link, ok := handoffLinkEvent(fields, prompt); ok {
		events = append(events, link)
	}
	return events
}

// messageEndEvents records a finished assistant message's visible text, token usage, and the
// model's reasoning when the provider returned any. A user message is a prompt; see
// userMessagePromptEvents.
//
// A finalized message is the only place these runtimes report usage, and message_end fires for
// toolResult messages too, so a message with no text, usage or reasoning produces nothing rather
// than an empty row per turn.
func (f piFamily) messageEndEvents(input map[string]interface{}, fields map[string]interface{}) []normalizedEvent {
	message := firstMap(input, "message")
	if message == nil {
		return nil
	}
	role := getFirstStr(message, "role")
	if role == "user" {
		return f.userMessagePromptEvents(input, fields)
	}
	if role != "assistant" {
		return nil
	}
	if model := getFirstStr(message, "model", "responseModel"); model != "" {
		fields["model"] = model
	}

	var events []normalizedEvent

	if reasoning := piPartsText(message, "thinking", "thinking", "text", "content"); reasoning != "" {
		reasoningFields := cloneFields(fields)
		reasoningFields["gen_ai"] = mergeNested(reasoningFields["gen_ai"], map[string]interface{}{
			"output": map[string]interface{}{
				"messages": []interface{}{map[string]interface{}{
					"role":  "assistant",
					"parts": []interface{}{map[string]interface{}{"type": "reasoning", "content": reasoning}},
				}},
			},
		})
		reasoningFields["content"] = retainedContentFields(reasoning)
		events = append(events, f.one("agent.reasoning", "reasoning", "info", "agent reasoning", reasoningFields)...)
	}

	if reply := assistantMessageEvent(cloneFields(fields), piPartsText(message, "text", "text")); reply.action != "" {
		events = append(events, reply)
	}

	if usage := piUsageFields(asymptoteobserve.PiUsage(firstMap(message, "usage"))); len(usage) > 0 {
		usageFields := cloneFields(fields)
		usageFields["gen_ai"] = mergeNested(usageFields["gen_ai"], map[string]interface{}{"usage": usage})
		events = append(events, f.one("token.usage", "metric", "info", "token usage", usageFields)...)
	}

	return events
}

// piPartsText concatenates the parts of an assistant message that have the given type.
//
// Assistant content is a list of parts, and a reasoning model emits thinking alongside text in the
// same message. Thinking parts are reasoning and text parts are the visible answer; keeping them
// apart keeps the model's output out of where a reader looking for its private deliberation expects
// to find it.
func piPartsText(message map[string]interface{}, partType string, keys ...string) string {
	content, _ := message["content"].([]interface{})
	var parts []string
	for _, item := range content {
		part, ok := item.(map[string]interface{})
		if !ok || getFirstStr(part, "type") != partType {
			continue
		}
		if text := getFirstStr(part, keys...); text != "" {
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, "\n")
}

// piUsageFields is asymptoteobserve.PiUsage, the one Pi-family usage mapping, in the field-map form
// the hook builds events in.
func piUsageFields(usage *asymptoteobserve.GenAIUsageInfo) map[string]interface{} {
	if usage == nil {
		return nil
	}
	out := map[string]interface{}{}
	if usage.InputTokens != nil {
		out["input_tokens"] = *usage.InputTokens
	}
	if usage.OutputTokens != nil {
		out["output_tokens"] = *usage.OutputTokens
	}
	if usage.CacheRead != nil && usage.CacheRead.InputTokens != nil {
		out["cache_read"] = map[string]interface{}{"input_tokens": *usage.CacheRead.InputTokens}
	}
	if c := usage.CacheCreation; c != nil && c.InputTokens != nil {
		creation := map[string]interface{}{"input_tokens": *c.InputTokens}
		if c.Ephemeral1hInputTokens != nil {
			creation["ephemeral_1h_input_tokens"] = *c.Ephemeral1hInputTokens
		}
		out["cache_creation"] = creation
	}
	if usage.Reasoning != nil && usage.Reasoning.OutputTokens != nil {
		out["reasoning"] = map[string]interface{}{"output_tokens": *usage.Reasoning.OutputTokens}
	}
	if usage.CostUSD != nil {
		out["cost_usd"] = *usage.CostUSD
	}
	return out
}
