package hooks

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tomledit"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// Mistral Vibe registers hooks in a `[[hooks]]` array of tables in `$VIBE_HOME/hooks.toml`, each
// entry binding one lifecycle `type` to a command Vibe runs with the event payload on stdin. Unlike
// Kimi Code's file, this one is Vibe's own hooks file rather than the file that also holds its API
// keys -- but the same two properties shape the installer, because other tools may register their
// own hooks here and a hook `name` must be unique across every hooks file Vibe loads.
//
// The first property: Beacon never re-serializes this file. It appends its `[[hooks]]` entries to
// the end of the text and leaves every byte above them exactly as found, so another tool's entries,
// and whatever comments a person wrote around them, cannot be reordered, re-quoted or dropped by a
// round trip through a parser. Appending is sound rather than merely convenient: an array-of-tables
// header at the end of a TOML document opens a new table and cannot change the meaning of anything
// before it. Every write is parsed back and compared against what it was supposed to produce before
// it replaces the file, so a scanning mistake fails the install instead of corrupting the file.
//
// The second: detection and removal go by the hook command, not by the comment Beacon writes above
// its block. A comment is a label for a person reading the file; the command is what identifies a
// Beacon hook, and it is what survives a tool that rewrites this file by serializing it.
//
// Three choices are specific to Vibe:
//
//   - One command for every type. Vibe dispatches on the payload's own `hook_event_name`, so all
//     eight entries run the same `vibe-event` subcommand and differ only in `type`, `name` and
//     `timeout`. The adapter tells the events apart; the installer does not need a subcommand per
//     type.
//
//   - `strict` is never written. A strict Vibe hook denies the call or ends the turn on any failure
//     -- a non-zero exit, or non-JSON stdout -- which is not what a telemetry hook should ever do.
//     Omitting it leaves Vibe's default (false), so a hook that cannot start or crashes is discarded
//     and the agent is untouched.
//
//   - One inline-array shape is refused rather than written into: a `hooks` key written as
//     `hooks = [{...}]`. TOML forbids appending `[[hooks]]` after that, so the file would stop
//     loading. The refusal names the shape and what to do about it.

const (
	// vibeHooksFileName is the runtime's own name for its hooks file. Beacon does not own this file;
	// it is a guest in it.
	vibeHooksFileName = "hooks.toml"

	// vibeHooksKey is the top-level array of tables hook entries live in.
	vibeHooksKey = "hooks"

	// vibeEnvHome moves Vibe's whole data root -- config, sessions and hooks. On a machine that sets
	// it, ~/.vibe is not where the runtime looks, so an install that ignored it would write into a
	// file nothing reads.
	vibeEnvHome = "VIBE_HOME"

	// vibeHomeDirName is the default data root under the user's home directory.
	vibeHomeDirName = ".vibe"

	// vibeEventSubcommand is the one beacon-hooks subcommand every Vibe hook runs; it dispatches on
	// the payload's hook_event_name.
	vibeEventSubcommand = "vibe-event"

	// vibeHookNamePrefix is how a Beacon entry's `name` is built, one per type. Vibe requires a hook
	// name to be unique across every hooks file it loads, so each type gets its own.
	vibeHookNamePrefix = "beacon-endpoint-"
)

// vibeManagedComment labels Beacon's block for a person reading the file. Informational only --
// uninstall and status match on the command, which survives a rewrite that drops comments.
const vibeManagedComment = "# Beacon endpoint telemetry. Managed by `beacon endpoint hooks install --harness vibe`."

// Vibe hook timeouts are seconds, and the runtime's own default is 60.
//
// Stated at the value rather than inherited because the same `timeout` field means milliseconds on
// some runtimes and seconds here, and these are ceilings on a hang rather than budgets -- a
// telemetry hook finishes in milliseconds. The two long ones are long because the closing events
// flush cloud telemetry, which has a ten-second timeout of its own, and prompt submission can wait
// on the policy seam.
const (
	vibeSessionStartTimeoutSeconds = 10
	vibePromptTimeoutSeconds       = 30
	vibeToolTimeoutSeconds         = 10
	vibeModelTimeoutSeconds        = 10
	vibeCloseTimeoutSeconds        = 45
	vibeNotificationTimeoutSeconds = 10
)

// vibeEvent binds one Vibe lifecycle type to its timeout. All types share vibeEventSubcommand.
type vibeEvent struct {
	eventType string
	timeout   int
}

// vibeEvents are the eight events Beacon subscribes to.
//
// pre_llm is deliberately left out: it fires before each model call and carries only the model name,
// which post_llm also carries alongside the usage that makes post_llm worth recording. Subscribing
// to it would spawn a process per model call to record nothing the turn does not already have.
var vibeEvents = []vibeEvent{
	{"session_start", vibeSessionStartTimeoutSeconds},
	{"session_end", vibeCloseTimeoutSeconds},
	{"pre_agent", vibePromptTimeoutSeconds},
	{"post_agent", vibeCloseTimeoutSeconds},
	{"pre_tool", vibeToolTimeoutSeconds},
	{"post_tool", vibeToolTimeoutSeconds},
	{"post_llm", vibeModelTimeoutSeconds},
	{"notification", vibeNotificationTimeoutSeconds},
}

type VibeOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type VibeStatus struct {
	Installed  bool   `json:"installed"`
	BinaryPath string `json:"binary_path,omitempty"`
	HooksPath  string `json:"hooks_path,omitempty"`
	Message    string `json:"message,omitempty"`
}

// vibeHookEntry is one row of the `[[hooks]]` array, in the fields Beacon writes and reads.
//
// Beacon writes `name`, `type`, `command` and `timeout`; it never writes `match` (a Vibe hook with
// no match runs for every tool, which is what a telemetry hook wants) or `strict` (left at its
// default of false) or `description`. A row another tool wrote may carry those, and they are
// preserved in the file untouched; this struct is the subset Beacon compares on, so a kept entry and
// its re-parsed self compare equal whether or not it carries them.
type vibeHookEntry struct {
	Name    string `toml:"name"`
	Type    string `toml:"type"`
	Command string `toml:"command"`
	Timeout int    `toml:"timeout,omitempty"`
}

var vibeRuntime = hookRuntime{
	displayName: "Mistral Vibe",
	configPath:  vibeConfigPath,
	install:     installVibeHooks,
	uninstall:   removeVibeHooks,
	isInstalled: isVibeInstalledAt,
}

func InstallVibe(opts VibeOptions) (VibeStatus, error) {
	status, err := installRuntimeHooks(vibeRuntime, RuntimeOptions(opts))
	if err != nil {
		return VibeStatus{}, err
	}
	return vibeStatusFromRuntime(status), nil
}

func UninstallVibe(opts VibeOptions) (VibeStatus, error) {
	status, err := uninstallRuntimeHooks(vibeRuntime, RuntimeOptions(opts))
	if err != nil {
		return VibeStatus{}, err
	}
	return vibeStatusFromRuntime(status), nil
}

func VibeHookStatus(opts VibeOptions) VibeStatus {
	return vibeStatusFromRuntime(runtimeHookStatus(vibeRuntime, RuntimeOptions(opts)))
}

func IsVibeInstalled(opts VibeOptions) bool {
	return isRuntimeInstalled(vibeRuntime, RuntimeOptions(opts))
}

func vibeStatusFromRuntime(status runtimeStatus) VibeStatus {
	return VibeStatus{
		Installed:  status.Installed,
		BinaryPath: status.BinaryPath,
		HooksPath:  status.ConfigPath,
		Message:    status.Message,
	}
}

// vibeCommandPrefix builds the command Vibe will execute, quoted for the shell that parses it on this
// machine. Vibe runs a hook through cmd.exe on Windows and a POSIX shell elsewhere, the same contract
// Kimi Code's spawn has, so the quoting is cmdExeCommandPrefix's.
func vibeCommandPrefix(binaryPath, logPath, configPath string) string {
	return cmdExeCommandPrefix(vibePlatformName, binaryPath, logPath, configPath)
}

// vibePlatformName is the --platform value Beacon's Vibe hooks carry. It matches the adapter's
// vibePlatform and the canonical harness name.
const vibePlatformName = "mistral_vibe"

// vibeCommand is the full command string every Vibe entry runs.
func vibeCommand(binaryPath, logPath, configPath string) string {
	return vibeCommandPrefix(binaryPath, logPath, configPath) + " " + vibeEventSubcommand
}

// vibeHookName is the unique `name` for one type's entry.
func vibeHookName(eventType string) string {
	return vibeHookNamePrefix + eventType
}

// vibeBlock renders the `[[hooks]]` entries Beacon appends, as TOML text.
//
// Rendered rather than marshalled, for the comment Kimi Code's block is rendered for: a document has
// no place for a line of prose above an array element. The values that could need escaping go
// through the marshaller -- see vibeTOMLString -- so what is hand-written here is only the structure.
func vibeBlock(binaryPath, logPath, configPath, eol string) (string, error) {
	command, err := vibeTOMLString(vibeCommand(binaryPath, logPath, configPath))
	if err != nil {
		return "", err
	}

	var builder strings.Builder
	builder.WriteString(vibeManagedComment)
	builder.WriteString(eol)
	for index, event := range vibeEvents {
		name, err := vibeTOMLString(vibeHookName(event.eventType))
		if err != nil {
			return "", err
		}
		eventType, err := vibeTOMLString(event.eventType)
		if err != nil {
			return "", err
		}
		builder.WriteString("[[" + vibeHooksKey + "]]" + eol)
		builder.WriteString("name = " + name + eol)
		builder.WriteString("type = " + eventType + eol)
		builder.WriteString("command = " + command + eol)
		builder.WriteString(fmt.Sprintf("timeout = %d"+eol, event.timeout))
		if index < len(vibeEvents)-1 {
			builder.WriteString(eol)
		}
	}
	return builder.String(), nil
}

// vibeTOMLString renders one string as a TOML value through the marshaller rather than by hand, so a
// backslash in a Windows install path or a quote in a POSIX one cannot produce a file the runtime
// refuses to load.
func vibeTOMLString(value string) (string, error) {
	encoded, err := toml.Marshal(map[string]string{"v": value})
	if err != nil {
		return "", err
	}
	_, rendered, found := strings.Cut(strings.TrimRight(string(encoded), "\r\n"), "= ")
	if !found {
		return "", fmt.Errorf("could not render %q as a TOML string", value)
	}
	return rendered, nil
}

// installVibeHooks appends Beacon's block to Vibe's hooks file, replacing any block it left before.
func installVibeHooks(path, binaryPath, logPath, configPath string) error {
	original, err := readVibeConfigText(path)
	if err != nil {
		return err
	}
	parsed, err := parseVibeConfig(path, original)
	if err != nil {
		return err
	}
	if err := vibeHooksAreAppendable(path, original, parsed); err != nil {
		return err
	}

	eol := vibeLineEnding(original)
	stripped := stripVibeHooks(original)
	block, err := vibeBlock(binaryPath, logPath, configPath, eol)
	if err != nil {
		return err
	}
	updated := tomledit.EndWithNewline(tomledit.Append(stripped, block, eol), eol)

	want := append(vibeKeptEntries(parsed), vibeExpectedEntries(binaryPath, logPath, configPath)...)
	if err := verifyVibeRewrite(path, original, updated, want); err != nil {
		return err
	}
	return writeVibeConfig(path, updated)
}

// removeVibeHooks takes Beacon's entries back out, and reports whether any were there. A file Beacon
// never wrote into, or one made unparseable by something else, is left alone.
func removeVibeHooks(path string) (bool, error) {
	original, err := readVibeConfigText(path)
	if err != nil {
		return false, err
	}
	if original == "" {
		return false, nil
	}
	parsed, err := parseVibeConfig(path, original)
	if err != nil {
		return false, nil
	}
	if !vibeConfigHasEndpointHooks(parsed) {
		return false, nil
	}

	stripped := stripVibeHooks(original)
	updated := tomledit.EndWithNewline(stripped, vibeLineEnding(original))
	if err := verifyVibeRewrite(path, original, updated, vibeKeptEntries(parsed)); err != nil {
		return false, err
	}
	return true, writeVibeConfig(path, updated)
}

func isVibeInstalledAt(path string) bool {
	original, err := readVibeConfigText(path)
	if err != nil || original == "" {
		return false
	}
	parsed, err := parseVibeConfig(path, original)
	if err != nil {
		return false
	}
	return vibeConfigHasEndpointHooks(parsed)
}

// vibeConfigHasEndpointHooks reports whether the parsed config registers a Beacon command, matched by
// the command rather than by Beacon's comment.
func vibeConfigHasEndpointHooks(parsed map[string]interface{}) bool {
	for _, entry := range vibeHookEntries(parsed) {
		if hookcmd.IsEndpointHook(entry.Command, vibePlatformName) {
			return true
		}
	}
	return false
}

// vibeHookEntries reads the `hooks` array out of a parsed config, tolerant of a malformed row: a hook
// entry that is not a table, or whose fields are the wrong type, is somebody else's problem -- Vibe
// rejects the file on its own -- and refusing the rest of the array would mean Beacon could not find
// its own hooks in a file with one bad row.
func vibeHookEntries(parsed map[string]interface{}) []vibeHookEntry {
	raw, ok := parsed[vibeHooksKey].([]interface{})
	if !ok {
		return nil
	}
	entries := make([]vibeHookEntry, 0, len(raw))
	for _, item := range raw {
		table, ok := item.(map[string]interface{})
		if !ok {
			entries = append(entries, vibeHookEntry{})
			continue
		}
		entry := vibeHookEntry{}
		entry.Name, _ = table["name"].(string)
		entry.Type, _ = table["type"].(string)
		entry.Command, _ = table["command"].(string)
		if timeout, ok := table["timeout"].(int64); ok {
			entry.Timeout = int(timeout)
		}
		entries = append(entries, entry)
	}
	return entries
}

// vibeKeptEntries are the hook entries that survive a strip of Beacon's blocks -- every entry whose
// command is not Beacon's -- read from the parsed config rather than from the stripped block text.
// The text strip only needs to recognize Beacon's own single-line command to remove its blocks, but
// the entries used to verify the rewrite must come from a real TOML parse: a user's non-Beacon hook
// whose command, name or type is spelled as a multi-line string (basic or literal) and so
// cannot be read line by line, and comparing a line-scanned value against the real parse would make
// verifyVibeRewrite refuse a correct edit. These entries are in file order, matching the order the
// surviving blocks keep in the rewritten document.
func vibeKeptEntries(parsed map[string]interface{}) []vibeHookEntry {
	entries := vibeHookEntries(parsed)
	kept := make([]vibeHookEntry, 0, len(entries))
	for _, entry := range entries {
		if hookcmd.IsEndpointHook(entry.Command, vibePlatformName) {
			continue
		}
		kept = append(kept, entry)
	}
	return kept
}

// vibeHooksAreAppendable reports whether Beacon may append `[[hooks]]` to this document. It may not
// when `hooks` was written as an inline array -- `hooks = [{...}]` -- because TOML treats that key as
// already defined and an appended `[[hooks]]` header is a redefinition that stops the document
// parsing. Detected by asking the text, because the parse cannot tell the two spellings apart.
func vibeHooksAreAppendable(path, text string, parsed map[string]interface{}) error {
	if _, present := parsed[vibeHooksKey]; !present {
		return nil
	}
	if vibeCountHookHeaders(text) > 0 {
		return nil
	}
	return fmt.Errorf(
		"%s defines `hooks` as an inline array, and TOML does not allow [[hooks]] entries to be "+
			"added after one -- appending would leave a hooks file Vibe refuses to load. Rewrite the "+
			"existing hooks as [[hooks]] blocks and run the install again",
		path)
}

// vibeHookHeaderPattern matches an array-of-tables header for the hooks key. `[hooks]` and
// `[[a.hooks]]` are different keys, and treating them as this one would have Beacon delete a table it
// does not own.
func vibeHookHeaderPattern(line string) bool {
	key, array, ok := tomledit.Header(line)
	return ok && array && len(key) == 1 && key[0] == vibeHooksKey
}

func vibeCountHookHeaders(text string) int {
	count := 0
	for _, line := range strings.Split(text, "\n") {
		if vibeHookHeaderPattern(line) {
			count++
		}
	}
	return count
}

// stripVibeHooks removes every `[[hooks]]` block whose command is Beacon's, and returns the remaining
// text. The surviving entries are not returned: verifyVibeRewrite reads them from a real parse of the
// result (vibeKeptEntries), because a line scan cannot read a value spelled as a multi-line string.
//
// Line-based and deliberately unsophisticated about TOML's harder corners: it does not track
// multi-line strings, so a `"""` value elsewhere containing a line that looks like a `[[hooks]]`
// header would confuse it. That is safe rather than merely unlikely, because nothing it produces is
// written without first being parsed and compared -- see verifyVibeRewrite. Beacon's own block is
// found by its single-line command (which vibeEntryFromBlock always reads), so the blocks it removes
// are exact; Beacon's own comment line is removed with the block when it sits directly above one, so
// a reinstall does not stack comments.
//
// The scan to the next header overshoots Beacon's block: it stops at the next `[[hooks]]` or EOF, so
// it also covers the blank and comment lines between Beacon's last value and whatever follows. Those
// lines belong to the next party -- a `# OtherTool hooks` comment above the next block, or a closing
// comment at end of file -- not to Beacon, so the removal is cut back to Beacon's last key/value line
// and the trailing lines are kept. verifyVibeRewrite compares parsed values only, so it cannot catch
// a dropped comment; the boundary has to be correct here.
func stripVibeHooks(text string) string {
	lines := strings.Split(text, "\n")
	kept := make([]string, 0, len(lines))

	for index := 0; index < len(lines); index++ {
		if !vibeHookHeaderPattern(lines[index]) {
			kept = append(kept, lines[index])
			continue
		}
		end := index + 1
		for end < len(lines) {
			if _, _, header := tomledit.Header(lines[end]); header {
				break
			}
			end++
		}
		block := lines[index:end]
		entry := vibeEntryFromBlock(block)
		if !hookcmd.IsEndpointHook(entry.Command, vibePlatformName) {
			kept = append(kept, block...)
			index = end - 1
			continue
		}
		// Beacon's block ends at its last key/value line; the header is block[0], always part of it.
		// Lines after that last value (block[lastValue+1:]) are trailing blanks and comments that
		// belong to whatever follows, so they are preserved rather than dropped with the block.
		lastValue := 0
		for j := 1; j < len(block); j++ {
			if trimmed := strings.TrimSpace(block[j]); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
				lastValue = j
			}
		}
		for len(kept) > 0 && strings.TrimSpace(kept[len(kept)-1]) == vibeManagedComment {
			kept = kept[:len(kept)-1]
		}
		for len(kept) > 0 && strings.TrimSpace(kept[len(kept)-1]) == "" {
			kept = kept[:len(kept)-1]
		}
		kept = append(kept, block[lastValue+1:]...)
		index = end - 1
	}
	return strings.Join(kept, "\n")
}

// vibeEntryFromBlock reads one hook entry out of the lines of its block. Only the four fields Beacon
// compares on are read; a row's other fields stay in the file untouched and are not part of the
// comparison, so a kept entry and its re-parsed self match.
func vibeEntryFromBlock(block []string) vibeHookEntry {
	entry := vibeHookEntry{}
	for _, line := range block[1:] {
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		switch strings.TrimSpace(key) {
		case "name":
			entry.Name = vibeUnquote(value)
		case "type":
			entry.Type = vibeUnquote(value)
		case "command":
			entry.Command = vibeUnquote(value)
		case "timeout":
			entry.Timeout = vibeAtoi(strings.TrimSpace(value))
		}
	}
	return entry
}

// vibeUnquote recovers a TOML string value's contents through the parser, so the escape rules are
// TOML's. A value the parser cannot read comes back as the raw text, which fails the comparison in
// verifyVibeRewrite rather than passing it by accident.
func vibeUnquote(value string) string {
	var holder struct {
		V string `toml:"v"`
	}
	if err := toml.Unmarshal([]byte("v ="+value+"\n"), &holder); err != nil {
		return strings.TrimSpace(value)
	}
	return holder.V
}

func vibeAtoi(value string) int {
	var holder struct {
		V int `toml:"v"`
	}
	if err := toml.Unmarshal([]byte("v = "+value+"\n"), &holder); err != nil {
		return 0
	}
	return holder.V
}

// vibeExpectedEntries is what Beacon's block should parse back into.
func vibeExpectedEntries(binaryPath, logPath, configPath string) []vibeHookEntry {
	command := vibeCommand(binaryPath, logPath, configPath)
	entries := make([]vibeHookEntry, 0, len(vibeEvents))
	for _, event := range vibeEvents {
		entries = append(entries, vibeHookEntry{
			Name:    vibeHookName(event.eventType),
			Type:    event.eventType,
			Command: command,
			Timeout: event.timeout,
		})
	}
	return entries
}

// verifyVibeRewrite refuses a write that would change anything other than the hooks array. The
// proposed text is parsed and compared against the original parse: every top-level key other than
// `hooks` must be deeply equal, and `hooks` must be exactly the entries the caller intended. So a
// scanner that misread a multi-line string, a quoting mistake, or a block boundary off by one fails
// here with an explanation, before anything reaches the disk.
func verifyVibeRewrite(path, original, updated string, want []vibeHookEntry) error {
	before, err := parseVibeConfig(path, original)
	if err != nil {
		return err
	}
	after, err := parseVibeConfig(path, updated)
	if err != nil {
		return fmt.Errorf("Beacon's edit to %s would not parse as TOML (%w); the file was left "+
			"unchanged", path, err)
	}

	for key, value := range before {
		if key == vibeHooksKey {
			continue
		}
		other, present := after[key]
		if !present || !reflect.DeepEqual(value, other) {
			return fmt.Errorf("Beacon's edit to %s would have changed %q, which it does not own; "+
				"the file was left unchanged", path, key)
		}
	}
	for key := range after {
		if key == vibeHooksKey {
			continue
		}
		if _, present := before[key]; !present {
			return fmt.Errorf("Beacon's edit to %s would have added %q, which it does not own; "+
				"the file was left unchanged", path, key)
		}
	}

	got := vibeHookEntries(after)
	if len(want) == 0 && len(got) == 0 {
		return nil
	}
	if !reflect.DeepEqual(got, want) {
		return fmt.Errorf("Beacon's edit to %s would have left %d hook entries rather than %d; "+
			"the file was left unchanged", path, len(got), len(want))
	}
	return nil
}

// vibeLineEnding is the line ending the existing document uses, so an edit does not mix them. A file
// with no newline gets the platform's.
func vibeLineEnding(text string) string {
	if runtime.GOOS == "windows" {
		return tomledit.LineEnding(text, "\r\n")
	}
	return tomledit.LineEnding(text, "\n")
}

func readVibeConfigText(path string) (string, error) {
	data, err := userfile.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	return string(data), nil
}

func parseVibeConfig(path, text string) (map[string]interface{}, error) {
	parsed := map[string]interface{}{}
	if strings.TrimSpace(text) == "" {
		return parsed, nil
	}
	if err := toml.Unmarshal([]byte(text), &parsed); err != nil {
		return nil, fmt.Errorf(
			"%s is not valid TOML (%w). Vibe refuses to load a hooks file it cannot parse, so Beacon "+
				"will not write into one -- fix the file and run the install again",
			path, err)
	}
	return parsed, nil
}

// writeVibeConfig replaces the hooks file, keeping whatever mode it already had and creating a new
// one at 0600. This file holds no secret, but 0600 on a file Beacon brings into existence is the
// stricter default and matches the Kimi Code writer; an existing file keeps its own mode.
func writeVibeConfig(path, text string) error {
	mode := os.FileMode(0600)
	if info, err := userfile.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	if err := userfile.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return userfile.WriteFile(path, []byte(text), mode)
}

// VibeConfigPath is where Beacon registers Vibe's hooks. Exported because `harness` reports on the
// same file and must not rebuild the path itself.
func VibeConfigPath(level Level) (string, error) {
	return vibeConfigPath(level)
}

func vibeConfigPath(level Level) (string, error) {
	dir, err := vibeHomeDir(level)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, vibeHooksFileName), nil
}

// vibeHomeDir resolves Vibe's data root for a scope.
//
// User scope only, and the project case is an error carrying its reason rather than a silent
// fallback to user scope: an operator asking for a repository-scoped install would otherwise get a
// machine-wide one with no indication. Vibe reads one user-level hooks.toml; its own answer to
// per-project isolation is to point VIBE_HOME somewhere else, which this function honors.
func vibeHomeDir(level Level) (string, error) {
	switch level {
	case "", LevelUser:
		if base := strings.TrimSpace(os.Getenv(vibeEnvHome)); base != "" {
			return base, nil
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, vibeHomeDirName), nil
	case LevelProject:
		return "", fmt.Errorf(
			"Mistral Vibe has no project-scoped hook configuration: it reads one user-level " +
				"hooks.toml. Install at user scope, which covers every project on this machine, or " +
				"point VIBE_HOME at a per-project data root and install again under it")
	default:
		return "", fmt.Errorf("unknown hook level %q", level)
	}
}
