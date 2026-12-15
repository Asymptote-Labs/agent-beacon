package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/userfile"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/filelock"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/hookcmd"
)

// Charm's Crush hook installer.
//
// Crush reads hooks from the `hooks` object of its user config, crush.json, in a FLAT shape:
// event name -> list of `{name?, matcher?, command, timeout?}`. That is not Claude Code's nested
// `{matcher, hooks: [...]}`, so the shared settings writer does not fit, and the same file holds
// the user's provider `api_key`s. So Beacon never re-serializes it: spliceCrushHooks inserts and
// removes only Beacon's own entries as text, and everything outside them keeps its bytes. Every
// edit is then decoded and compared against what it was meant to produce (verifyCrushEdit) before
// anything replaces the file.
//
// Facts this rests on (Crush v0.105.0):
//
//   - The user config is $CRUSH_GLOBAL_CONFIG/crush.json, else $XDG_CONFIG_HOME/crush/crush.json,
//     else ~/.config/crush/crush.json -- on every OS, Windows included.
//   - It is strict JSON (encoding/json). A file with comments or trailing commas already stops
//     Crush loading, so Beacon refuses to edit one rather than guess at it.
//   - Event keys are matched case-insensitively with underscores ignored, and an UNKNOWN key makes
//     Crush refuse the whole config. Beacon registers exactly the known events below, with no
//     matcher (a matcher on a non-tool event also fails the load), and appends into a spelling the
//     user already has (`pre_tool_use`) rather than adding a second one.
//   - Hooks run through Crush's embedded POSIX shell on every OS, so the command is quoted for a
//     POSIX shell on Windows too (endpointCommandPrefix), not for cmd.exe.
//
// User scope only: a project's crush.json sits in a repository Beacon has no business editing, and
// the user file covers every project.

const (
	crushEnvGlobalConfig = "CRUSH_GLOBAL_CONFIG"
	crushConfigFileName  = "crush.json"
	crushHooksKey        = "hooks"
	// crushEntryName labels Beacon's entries for a person reading the file. Nothing matches on it:
	// detection and removal go by the command.
	crushEntryName = "beacon"
	// crushSubcommand is the one beacon-hooks subcommand every event runs; the adapter reads the
	// event from the payload's hook_event_name.
	crushSubcommand = "crush-event"

	crushToolTimeoutSeconds    = 10
	crushSessionTimeoutSeconds = 10
	crushTurnTimeoutSeconds    = 30
	// Crush gives SessionEnd two seconds in total when the app exits.
	crushSessionEndTimeoutSeconds = 2
)

// crushLockWait bounds how long an install waits for another writer of crush.json.
var crushLockWait = 5 * time.Second

// crushRename is the final step of a write; a test replaces it to prove a failed rename leaves the
// file as it was.
var crushRename = userfile.Rename

type crushEvent struct {
	name    string
	timeout int
}

// crushEvents are the events Beacon registers. Not PreCompact: it can block compaction, and
// Beacon has nothing to say about it that PostCompact does not.
var crushEvents = []crushEvent{
	{"PreToolUse", crushToolTimeoutSeconds},
	{"PostToolUse", crushToolTimeoutSeconds},
	{"PostToolUseFailure", crushToolTimeoutSeconds},
	{"PermissionRequest", crushToolTimeoutSeconds},
	{"PermissionResult", crushToolTimeoutSeconds},
	{"SessionStart", crushSessionTimeoutSeconds},
	{"SessionEnd", crushSessionEndTimeoutSeconds},
	{"TurnStart", crushTurnTimeoutSeconds},
	{"TurnEnd", crushTurnTimeoutSeconds},
	{"StopFailure", crushTurnTimeoutSeconds},
	{"Interrupt", crushTurnTimeoutSeconds},
	{"PostCompact", crushSessionTimeoutSeconds},
}

type CrushOptions struct {
	Level    Level
	LogPath  string
	UserMode bool
}

type CrushStatus struct {
	Installed  bool   `json:"installed"`
	State      string `json:"state,omitempty"`
	BinaryPath string `json:"binary_path,omitempty"`
	ConfigPath string `json:"config_path,omitempty"`
	Message    string `json:"message,omitempty"`
}

// crushEntry is one hook as Beacon writes it, in the order its fields are written.
type crushEntry struct {
	Name    string `json:"name"`
	Command string `json:"command"`
	Timeout int    `json:"timeout"`
}

// crushHook is one wanted registration: a canonical event and its entry.
type crushHook struct {
	Event string
	Entry crushEntry
}

var crushRuntime = hookRuntime{
	displayName: "Crush",
	configPath:  crushConfigPath,
	install:     installCrushHooks,
	uninstall:   removeCrushHooks,
	isInstalled: isCrushInstalledAt,
}

func InstallCrush(opts CrushOptions) (CrushStatus, error) {
	status, err := installRuntimeHooks(crushRuntime, RuntimeOptions(opts))
	if err != nil {
		return CrushStatus{}, err
	}
	return CrushStatus{Installed: true, State: string(crushInstalled), BinaryPath: status.BinaryPath, ConfigPath: status.ConfigPath, Message: status.Message}, nil
}

func UninstallCrush(opts CrushOptions) (CrushStatus, error) {
	status, err := uninstallRuntimeHooks(crushRuntime, RuntimeOptions(opts))
	if err != nil {
		return CrushStatus{}, err
	}
	return CrushStatus{Installed: status.Installed, ConfigPath: status.ConfigPath, Message: status.Message}, nil
}

func IsCrushInstalled(opts CrushOptions) bool {
	return isRuntimeInstalled(crushRuntime, RuntimeOptions(opts))
}

// CrushHookStatus reports whether Beacon's hooks are in crush.json and whether they are the ones
// this install would write (crushInstallState).
func CrushHookStatus(opts CrushOptions) CrushStatus {
	path, err := crushConfigPath(opts.Level)
	if err != nil {
		return CrushStatus{Message: err.Error()}
	}
	status := CrushStatus{ConfigPath: path}
	binaryPath, err := endpointHookBinaryPath(opts.UserMode)
	if err == nil {
		status.BinaryPath = binaryPath
	}
	logPath := opts.LogPath
	if logPath == "" {
		logPath = defaultLogPath(opts.UserMode)
	}
	data, readErr := userfile.ReadFile(path)
	state := classifyCrushConfig(data, readErr, crushWantedHooks(binaryPath, logPath, endpointConfigPathForHook(logPath, opts.UserMode)))
	status.State = string(state)
	status.Installed = state.hasBeaconHooks()
	status.Message = state.statusMessage()
	if state == crushReadFailed {
		status.Message += ": " + readErr.Error()
	}
	return status
}

// crushState is what crush.json says about Beacon's install. Every state comes from
// classifyCrushConfig; each one has exactly one status message.
type crushState string

const (
	crushAbsent     crushState = "absent"
	crushInstalled  crushState = "installed"
	crushStale      crushState = "stale"       // Beacon entries with another binary, log or config path
	crushModified   crushState = "modified"    // Beacon's commands, but the set or timeouts differ
	crushUnreadable crushState = "unreadable"  // read, but not strict JSON with an object `hooks`
	crushReadFailed crushState = "read_failed" // the file exists and could not be read
)

// hasBeaconHooks reports whether the state means some Beacon entry is in the file.
func (s crushState) hasBeaconHooks() bool {
	return s == crushInstalled || s == crushStale || s == crushModified
}

// statusMessage is what `beacon endpoint hooks status` says for the state.
func (s crushState) statusMessage() string {
	switch s {
	case crushAbsent:
		return "Crush endpoint hooks are not installed"
	case crushInstalled:
		return "Crush endpoint hooks are installed"
	case crushStale:
		return "Crush endpoint hooks are installed but run a hooks binary or log other than this install's; run `beacon endpoint hooks install --harness crush` to update them"
	case crushModified:
		return "Crush endpoint hooks are installed but differ from what Beacon writes (an event or timeout was changed); reinstall to restore them"
	case crushUnreadable:
		return "crush.json is not strict JSON with an object `hooks`; Beacon will not edit it until it is fixed"
	case crushReadFailed:
		return "crush.json could not be read"
	}
	return "unknown Crush hook state " + string(s)
}

// classifyCrushConfig is the one pure classification of crush.json: the result of reading it
// (bytes, or the read error) and the hooks this install would write give its state. A missing
// file is absent; any other read error is crushReadFailed, never mistaken for absent.
func classifyCrushConfig(data []byte, readErr error, want []crushHook) crushState {
	switch {
	case errors.Is(readErr, os.ErrNotExist):
		return crushAbsent
	case readErr != nil:
		return crushReadFailed
	}
	return crushInstallState(data, want)
}

// crushInstallState classifies crush.json's bytes against the hooks an install would write.
// An entry whose command is not one this install writes (another binary, log or config path)
// makes the install stale, even when other entries are current: reinstalling fixes both.
func crushInstallState(data []byte, want []crushHook) crushState {
	doc, err := decodeCrushConfig(data)
	if err != nil {
		return crushUnreadable
	}
	got := crushBeaconHooks(doc)
	if len(got) == 0 {
		return crushAbsent
	}
	commands := map[string]bool{}
	for _, hook := range want {
		commands[hook.Entry.Command] = true
	}
	for _, hook := range got {
		if !commands[hook.Entry.Command] {
			return crushStale
		}
	}
	if sameCrushHooks(got, want) {
		return crushInstalled
	}
	return crushModified
}

// crushWantedHooks is every entry Beacon registers, for this binary, log and config.
func crushWantedHooks(binaryPath, logPath, configPath string) []crushHook {
	command := endpointCommandPrefix("crush", binaryPath, logPath, configPath) + " " + crushSubcommand
	hooks := make([]crushHook, 0, len(crushEvents))
	for _, event := range crushEvents {
		hooks = append(hooks, crushHook{Event: event.name, Entry: crushEntry{Name: crushEntryName, Command: command, Timeout: event.timeout}})
	}
	return hooks
}

func installCrushHooks(path, binaryPath, logPath, configPath string) error {
	return editCrushConfig(path, func(original []byte) ([]byte, error) {
		return spliceCrushHooks(original, crushWantedHooks(binaryPath, logPath, configPath))
	})
}

func removeCrushHooks(path string) (bool, error) {
	// Nothing to remove from a file that is not there: return before editCrushConfig creates the
	// directory or the lock, so an uninstall on a machine without Crush leaves no trace.
	if _, err := userfile.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("crush: stat %s: %w", path, err)
	}
	removed := false
	err := editCrushConfig(path, func(original []byte) ([]byte, error) {
		if len(bytes.TrimSpace(original)) == 0 {
			return original, nil
		}
		updated, err := spliceCrushHooks(original, nil)
		if err == nil && !bytes.Equal(updated, original) {
			removed = true
		}
		return updated, err
	})
	return removed, err
}

func isCrushInstalledAt(path string) bool {
	data, err := userfile.ReadFile(path)
	if err != nil {
		return false
	}
	doc, err := decodeCrushConfig(data)
	return err == nil && len(crushBeaconHooks(doc)) > 0
}

// editCrushConfig runs one read-modify-write of crush.json under `<path>.lock`, the lock name
// Crush's own config writers use, and replaces the file atomically only when the bytes changed.
// A symlinked config is written through the link. The original is copied beside it first.
//
// The lock is deliberately `<path>.lock` of the path as given, not of the symlink target: Crush's
// ConfigStore.lockConfig locks configPath()+".lock" without resolving links (config/store.go), so
// only that name excludes a concurrent Crush write. The bytes still go to the resolved target, so a
// symlinked crush.json (dotfiles) stays a link.
func editCrushConfig(path string, edit func([]byte) ([]byte, error)) error {
	if err := userfile.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("crush: create config directory %s: %w", filepath.Dir(path), err)
	}
	lockFile, err := userfile.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("crush: open lock file %s.lock: %w", path, err)
	}
	defer lockFile.Close()
	ctx, cancel := context.WithTimeout(context.Background(), crushLockWait)
	defer cancel()
	lock, err := filelock.ExclusiveContext(ctx, lockFile)
	if err != nil {
		return fmt.Errorf("another program is editing %s (waited %s for %s.lock): %w", path, crushLockWait, path, err)
	}
	defer lock.Release()

	real := path
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		real = resolved
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("crush: resolve symlink %s: %w", path, err)
	}
	if err := sameHome(path, real); err != nil {
		return fmt.Errorf("crush: %w", err)
	}
	mode := os.FileMode(0o600)
	original, err := userfile.ReadFile(real)
	switch {
	case err == nil:
		if info, statErr := userfile.Stat(real); statErr == nil {
			mode = info.Mode().Perm()
		}
	case errors.Is(err, os.ErrNotExist):
		original = nil
	default:
		return fmt.Errorf("crush: read %s: %w", real, err)
	}

	updated, err := edit(original)
	if err != nil {
		var unreadable *UnreadableConfigError
		if errors.As(err, &unreadable) {
			unreadable.Path = path
		}
		return err
	}
	if bytes.Equal(updated, original) {
		return nil
	}
	if len(bytes.TrimSpace(original)) > 0 {
		if err := backupCrushConfig(real, original); err != nil {
			return err
		}
	}
	if err := writeFileAtomic(real, updated, mode); err != nil {
		return fmt.Errorf("crush: replace %s: %w", real, err)
	}
	return nil
}

// sameHome refuses, for a privileged process, a crush.json in a person's home whose link leads out
// of it: every later step acts on the link's target, which userfile would not confine, so root or
// SYSTEM would rewrite a file the person could not.
func sameHome(path, real string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	anchor, ok, err := userfile.Anchor(abs)
	if err != nil || !ok {
		return err
	}
	anchors := []string{filepath.Clean(anchor)}
	if resolved, err := filepath.EvalSymlinks(anchor); err == nil {
		anchors = append(anchors, resolved)
	}
	for _, base := range anchors {
		if rel, err := filepath.Rel(base, real); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) {
			return nil
		}
	}
	return fmt.Errorf("refusing to follow %s to %s with elevated rights: %w %s", path, real, userfile.ErrOutsideHome, anchor)
}

// backupCrushConfig copies the config beside itself as <file>.beacon.<UTC time>.bak (0600), the
// naming the endpoint installers and `beacon mcp connect` use.
func backupCrushConfig(path string, data []byte) error {
	base := fmt.Sprintf("%s.beacon.%s", path, time.Now().UTC().Format("20060102T150405Z"))
	target := base + ".bak"
	for i := 1; ; i++ {
		if _, err := userfile.Lstat(target); errors.Is(err, os.ErrNotExist) {
			break
		}
		target = fmt.Sprintf("%s.%d.bak", base, i)
	}
	if err := userfile.WriteFile(target, data, 0o600); err != nil {
		return fmt.Errorf("crush: write backup %s: %w", target, err)
	}
	pruneCrushBackups(path)
	return nil
}

// crushBackupsKept is how many of Beacon's own crush.json backups are kept. They hold provider API
// keys, so they are not left to pile up.
const crushBackupsKept = 3

var crushBackupName = regexp.MustCompile(`^\.beacon\.(\d{8}T\d{6}Z)(?:\.(\d+))?\.bak$`)

// pruneCrushBackups removes Beacon's backups of path (only names backupCrushConfig writes) beyond
// the newest crushBackupsKept, ordered by their time and then their same-second counter.
// Failures are ignored: a backup left behind is not worth failing an install for.
func pruneCrushBackups(path string) {
	entries, err := userfile.ReadDir(filepath.Dir(path))
	if err != nil {
		return
	}
	type backup struct {
		name, stamp string
		seq         int
	}
	prefix := filepath.Base(path)
	var backups []backup
	for _, entry := range entries {
		rest, ok := strings.CutPrefix(entry.Name(), prefix)
		if !ok || !entry.Type().IsRegular() {
			continue
		}
		m := crushBackupName.FindStringSubmatch(rest)
		if m == nil {
			continue
		}
		seq := 0
		if m[2] != "" {
			if seq, err = strconv.Atoi(m[2]); err != nil {
				continue
			}
		}
		backups = append(backups, backup{name: entry.Name(), stamp: m[1], seq: seq})
	}
	if len(backups) <= crushBackupsKept {
		return
	}
	sort.Slice(backups, func(i, j int) bool {
		if backups[i].stamp != backups[j].stamp {
			return backups[i].stamp < backups[j].stamp
		}
		return backups[i].seq < backups[j].seq
	})
	for _, old := range backups[:len(backups)-crushBackupsKept] {
		_ = userfile.Remove(filepath.Join(filepath.Dir(path), old.name))
	}
}

// writeFileAtomic writes a temporary file in the same directory with mode and renames it over
// path, so a reader sees the old file or the new one and never half of either.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := userfile.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".beacon-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer userfile.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := userfile.Chmod(tmpName, mode); err != nil {
		return err
	}
	return crushRename(tmpName, path)
}

// spliceCrushHooks returns original with every Beacon entry removed and want's entries added
// (want nil removes only). It owns the whole edit: it refuses what it cannot read, edits only the
// text of Beacon's entries, and checks the result decodes to exactly the intended value before
// returning it. An empty original becomes a minimal file.
func spliceCrushHooks(original []byte, want []crushHook) ([]byte, error) {
	text := original
	if len(bytes.TrimSpace(text)) == 0 {
		if len(want) == 0 {
			return original, nil
		}
		text = []byte("{}\n")
	}
	before, err := decodeCrushConfig(text)
	if err != nil {
		return nil, err
	}

	// Remove Beacon's entries one at a time, rescanning after each, so every removal works on
	// offsets of the text as it now is.
	for {
		next, removed, err := removeOneCrushEntry(text)
		if err != nil {
			return nil, err
		}
		if !removed {
			break
		}
		text = next
	}
	if len(want) > 0 {
		text, err = addCrushEntries(text, want)
		if err != nil {
			return nil, err
		}
	}
	if err := verifyCrushEdit(before, text, want); err != nil {
		return nil, err
	}
	return text, nil
}

// decodeCrushConfig decodes crush.json the way Beacon is willing to edit it: strict JSON, an
// object root, `hooks` absent or an object of arrays, and no key repeated where Beacon edits.
func decodeCrushConfig(data []byte) (map[string]any, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return map[string]any{}, nil
	}
	fail := func(reason string, err error) error {
		if err == nil {
			err = errors.New(reason)
		}
		return &UnreadableConfigError{Runtime: "Crush", Err: err}
	}
	if !json.Valid(data) {
		var probe any
		err := json.Unmarshal(data, &probe)
		return nil, fail("", fmt.Errorf("not strict JSON (comments and trailing commas stop Crush loading it too): %w", err))
	}
	start := skipJSONSpace(data, 0)
	if data[start] != '{' {
		return nil, fail("the top level is not a JSON object", nil)
	}
	root := scanJSONObject(data, start)
	if dup := root.duplicateKey(); dup != "" {
		return nil, fail(fmt.Sprintf("key %q appears twice at the top level", dup), nil)
	}
	// encoding/json matches keys case-insensitively, so `Hooks` would decode as Crush's hooks while
	// this text editor looks only for `hooks`. Refuse any other spelling rather than guess.
	for _, member := range root.members {
		if member.key != crushHooksKey && strings.EqualFold(member.key, crushHooksKey) {
			return nil, fail(fmt.Sprintf("top-level key %q is a case variant of `hooks`; rename it to `hooks`", member.key), nil)
		}
	}
	if hooks, ok := root.member(crushHooksKey); ok {
		if data[hooks.value.start] != '{' {
			return nil, fail("`hooks` is not an object", nil)
		}
		object := scanJSONObject(data, hooks.value.start)
		if dup := object.duplicateKey(); dup != "" {
			return nil, fail(fmt.Sprintf("hook event %q appears twice", dup), nil)
		}
		for _, member := range object.members {
			if data[member.value.start] != '[' {
				return nil, fail(fmt.Sprintf("hook event %q is not an array", member.key), nil)
			}
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var doc map[string]any
	if err := decoder.Decode(&doc); err != nil {
		return nil, fail("", err)
	}
	return doc, nil
}

// crushEventKey folds an event key the way Crush matches it.
func crushEventKey(name string) string {
	return strings.ToLower(strings.ReplaceAll(name, "_", ""))
}

func crushCanonicalEvent(key string) string {
	for _, event := range crushAllEvents {
		if crushEventKey(event) == crushEventKey(key) {
			return event
		}
	}
	return key
}

// crushAllEvents is every event Crush knows, PreCompact included, for reading a user's keys.
var crushAllEvents = []string{"PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionRequest", "PermissionResult", "SessionStart", "SessionEnd", "TurnStart", "TurnEnd", "StopFailure", "Interrupt", "PreCompact", "PostCompact"}

func isCrushBeaconEntry(value any) bool {
	entry, ok := value.(map[string]any)
	if !ok {
		return false
	}
	command, _ := entry["command"].(string)
	return hookcmd.IsEndpointHook(command, "crush")
}

// crushBeaconHooks lists Beacon's entries in a decoded config, by canonical event.
func crushBeaconHooks(doc map[string]any) []crushHook {
	hooks, _ := doc[crushHooksKey].(map[string]any)
	var out []crushHook
	for key, list := range hooks {
		items, _ := list.([]any)
		for _, item := range items {
			if !isCrushBeaconEntry(item) {
				continue
			}
			entry := item.(map[string]any)
			hook := crushHook{Event: crushCanonicalEvent(key)}
			hook.Entry.Name, _ = entry["name"].(string)
			hook.Entry.Command, _ = entry["command"].(string)
			if number, ok := entry["timeout"].(json.Number); ok {
				if n, err := number.Int64(); err == nil {
					hook.Entry.Timeout = int(n)
				}
			}
			if len(entry) != 3 || hook.Entry.Name != crushEntryName {
				hook.Entry.Name = "\x00modified"
			}
			out = append(out, hook)
		}
	}
	return out
}

func sameCrushHooks(got, want []crushHook) bool {
	count := map[crushHook]int{}
	for _, hook := range got {
		count[hook]++
	}
	for _, hook := range want {
		count[hook]--
	}
	for _, n := range count {
		if n != 0 {
			return false
		}
	}
	return true
}

// withoutCrushBeacon is doc with Beacon's entries gone, and with the event arrays and `hooks`
// object that leaves empty gone too: an empty array or hooks object means the same to Crush as an
// absent one, and removing Beacon's last entry removes the container it was added in.
func withoutCrushBeacon(doc map[string]any) map[string]any {
	out := make(map[string]any, len(doc))
	for key, value := range doc {
		out[key] = value
	}
	hooks, ok := doc[crushHooksKey].(map[string]any)
	if !ok {
		return out
	}
	kept := map[string]any{}
	for key, list := range hooks {
		var items []any
		for _, item := range list.([]any) {
			if !isCrushBeaconEntry(item) {
				items = append(items, item)
			}
		}
		if len(items) > 0 {
			kept[key] = items
		}
	}
	if len(kept) == 0 {
		delete(out, crushHooksKey)
	} else {
		out[crushHooksKey] = kept
	}
	return out
}

// verifyCrushEdit refuses an edit unless the result decodes, keeps everything but Beacon's entries
// equal to before, and holds exactly want.
func verifyCrushEdit(before map[string]any, updated []byte, want []crushHook) error {
	after, err := decodeCrushConfig(updated)
	if err != nil {
		return fmt.Errorf("Beacon's edit of crush.json would not decode (%w); the file was left unchanged", err)
	}
	if !reflect.DeepEqual(withoutCrushBeacon(before), withoutCrushBeacon(after)) {
		return errors.New("Beacon's edit of crush.json would have changed something other than its own hooks; the file was left unchanged")
	}
	if !sameCrushHooks(crushBeaconHooks(after), want) {
		return errors.New("Beacon's edit of crush.json did not leave exactly its own hooks; the file was left unchanged")
	}
	return nil
}

// removeOneCrushEntry deletes the text of the first Beacon entry, with the separator that joined
// it to its neighbour. An array it empties goes with it, and a `hooks` object that leaves empty
// goes too.
func removeOneCrushEntry(text []byte) ([]byte, bool, error) {
	root := scanJSONObject(text, skipJSONSpace(text, 0))
	hooksMember, ok := root.member(crushHooksKey)
	if !ok {
		return text, false, nil
	}
	hooks := scanJSONObject(text, hooksMember.value.start)
	for mi, member := range hooks.members {
		array := scanJSONArray(text, member.value.start)
		for ei, element := range array.elements {
			var value any
			if json.Unmarshal(text[element.start:element.end], &value) != nil || !isCrushBeaconEntry(value) {
				continue
			}
			if len(array.elements) > 1 {
				return deleteJSONListItem(text, array.elements, ei), true, nil
			}
			if len(hooks.members) > 1 {
				return deleteJSONListItem(text, memberSpans(hooks.members), mi), true, nil
			}
			return deleteJSONListItem(text, memberSpans(root.members), root.index(crushHooksKey)), true, nil
		}
	}
	return text, false, nil
}

// deleteJSONListItem removes item i of a list and one separator: the one before it, or for the
// first item the one after it. Removing the only item leaves the container empty.
func deleteJSONListItem(text []byte, items []jsonSpan, i int) []byte {
	var from, to int
	switch {
	case len(items) == 1:
		from, to = items[0].start, items[0].end
		// Collapse to an empty container: drop the whitespace on both sides too.
		for from > 0 && isJSONSpace(text[from-1]) {
			from--
		}
		for to < len(text) && isJSONSpace(text[to]) {
			to++
		}
	case i > 0:
		from, to = items[i-1].end, items[i].end
	default:
		from, to = items[0].start, items[1].start
	}
	out := make([]byte, 0, len(text)-(to-from))
	out = append(out, text[:from]...)
	return append(out, text[to:]...)
}

// addCrushEntries appends want's entries: into an event array the user already has under any
// spelling of the event (the first one, in file order), else as new keys at the end of `hooks`,
// else as a new `hooks` at the end of the root object.
func addCrushEntries(text []byte, want []crushHook) ([]byte, error) {
	var newKeys []crushHook
	for _, hook := range want {
		root := scanJSONObject(text, skipJSONSpace(text, 0))
		hooksMember, ok := root.member(crushHooksKey)
		if !ok {
			newKeys = append(newKeys, hook)
			continue
		}
		hooks := scanJSONObject(text, hooksMember.value.start)
		appended := false
		for _, member := range hooks.members {
			if crushEventKey(member.key) != crushEventKey(hook.Event) {
				continue
			}
			array := scanJSONArray(text, member.value.start)
			var err error
			text, err = insertJSONListItem(text, array.open, array.close, array.elements, false, nil, hook.Entry)
			if err != nil {
				return nil, err
			}
			appended = true
			break
		}
		if !appended {
			newKeys = append(newKeys, hook)
		}
	}
	if len(newKeys) == 0 {
		return text, nil
	}
	root := scanJSONObject(text, skipJSONSpace(text, 0))
	if _, ok := root.member(crushHooksKey); ok {
		for _, hook := range newKeys {
			root = scanJSONObject(text, skipJSONSpace(text, 0))
			hooksMember, _ := root.member(crushHooksKey)
			hooks := scanJSONObject(text, hooksMember.value.start)
			var err error
			text, err = insertJSONListItem(text, hooks.open, hooks.close, memberSpans(hooks.members), true, hook.Event, []crushEntry{hook.Entry})
			if err != nil {
				return nil, err
			}
		}
		return text, nil
	}
	value := orderedCrushHooks(newKeys)
	return insertJSONListItem(text, root.open, root.close, memberSpans(root.members), true, crushHooksKey, value)
}

// orderedCrushHooks renders a new `hooks` object with its events in crushEvents order.
type orderedCrushHooks []crushHook

func (o orderedCrushHooks) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, hook := range o {
		if i > 0 {
			buf.WriteByte(',')
		}
		key, _ := json.Marshal(hook.Event)
		value, err := marshalCrushJSON([]crushEntry{hook.Entry})
		if err != nil {
			return nil, err
		}
		buf.Write(key)
		buf.WriteByte(':')
		buf.Write(value)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func marshalCrushJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// insertJSONListItem appends one item to the object or array whose brackets are at open and close,
// laid out like the items already there: the same separator text before it, and its own value
// indented to match. For an object the item is `key: value`, written with the file's colon spacing
// when it has members to copy from.
func insertJSONListItem(text []byte, open, close int, items []jsonSpan, isObject bool, key any, value any) ([]byte, error) {
	eol := "\n"
	if bytes.Contains(text, []byte("\r\n")) {
		eol = "\r\n"
	}
	parentIndent := jsonLineIndent(text, open)
	var sep, itemIndent string
	var multiline bool
	if len(items) > 0 {
		sep = string(text[open+1 : items[0].start])
		if i := strings.LastIndex(sep, "\n"); i >= 0 {
			itemIndent = sep[i+1:]
			multiline = true
		}
	} else {
		trimmed := bytes.TrimSpace(text)
		multiline = len(trimmed) <= 2 || bytes.Contains(trimmed, []byte("\n"))
		if multiline {
			itemIndent = parentIndent + jsonIndentUnit(text)
			sep = eol + itemIndent
		}
	}
	unit := jsonIndentUnit(text)
	if len(itemIndent) > len(parentIndent) && strings.HasPrefix(itemIndent, parentIndent) {
		unit = itemIndent[len(parentIndent):]
	}

	raw, err := marshalCrushJSON(value)
	if err != nil {
		return nil, err
	}
	rendered := raw
	if multiline {
		var buf bytes.Buffer
		if err := json.Indent(&buf, raw, itemIndent, unit); err != nil {
			return nil, err
		}
		rendered = bytes.ReplaceAll(buf.Bytes(), []byte("\n"), []byte(eol))
	}
	var item []byte
	if isObject {
		keyJSON, err := marshalCrushJSON(key)
		if err != nil {
			return nil, err
		}
		colon := ":"
		if multiline {
			colon = ": "
		}
		if len(items) > 0 {
			first := items[0]
			keyEnd := scanJSONString(text, first.start)
			colonAt := skipJSONSpace(text, keyEnd)
			colon = string(text[keyEnd:skipJSONSpace(text, colonAt+1)])
		}
		item = append(append(keyJSON, colon...), rendered...)
	} else {
		item = rendered
	}

	var insert []byte
	at := open + 1
	if len(items) > 0 {
		at = items[len(items)-1].end
		insert = append(append([]byte(","), sep...), item...)
	} else {
		closing := ""
		if multiline {
			closing = eol + parentIndent
		}
		insert = append(append([]byte(sep), item...), closing...)
		// An empty container may hold whitespace already; replace it so the item is laid out once.
		text = append(append(append([]byte{}, text[:open+1]...), insert...), text[close:]...)
		return text, nil
	}
	out := make([]byte, 0, len(text)+len(insert))
	out = append(out, text[:at]...)
	out = append(out, insert...)
	return append(out, text[at:]...), nil
}

// jsonLineIndent is the whitespace that opens the line pos is on.
func jsonLineIndent(text []byte, pos int) string {
	start := bytes.LastIndexByte(text[:pos], '\n') + 1
	end := start
	for end < pos && (text[end] == ' ' || text[end] == '\t') {
		end++
	}
	return string(text[start:end])
}

// jsonIndentUnit guesses the file's indentation step from its first indented line.
func jsonIndentUnit(text []byte) string {
	for _, line := range bytes.Split(text, []byte("\n")) {
		n := 0
		for n < len(line) && (line[n] == ' ' || line[n] == '\t') {
			n++
		}
		if n > 0 && n < len(line) && line[n] != '\r' {
			return string(line[:n])
		}
	}
	return "  "
}

// --- a minimal JSON scanner over text json.Valid has accepted, reporting byte spans ---

type jsonSpan struct{ start, end int }

type jsonMember struct {
	key   string
	span  jsonSpan // key through end of value
	value jsonSpan
}

type jsonObject struct {
	open, close int
	members     []jsonMember
}

type jsonArray struct {
	open, close int
	elements    []jsonSpan
}

func (o jsonObject) member(key string) (jsonMember, bool) {
	if i := o.index(key); i >= 0 {
		return o.members[i], true
	}
	return jsonMember{}, false
}

func (o jsonObject) index(key string) int {
	for i, member := range o.members {
		if member.key == key {
			return i
		}
	}
	return -1
}

func (o jsonObject) duplicateKey() string {
	seen := map[string]bool{}
	for _, member := range o.members {
		if seen[member.key] {
			return member.key
		}
		seen[member.key] = true
	}
	return ""
}

func memberSpans(members []jsonMember) []jsonSpan {
	spans := make([]jsonSpan, len(members))
	for i, member := range members {
		spans[i] = member.span
	}
	return spans
}

func isJSONSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func skipJSONSpace(text []byte, i int) int {
	for i < len(text) && isJSONSpace(text[i]) {
		i++
	}
	return i
}

// scanJSONString returns the index just past the string starting at i.
func scanJSONString(text []byte, i int) int {
	for j := i + 1; j < len(text); j++ {
		switch text[j] {
		case '\\':
			j++
		case '"':
			return j + 1
		}
	}
	return len(text)
}

// scanJSONValue returns the index just past the value starting at i.
func scanJSONValue(text []byte, i int) int {
	switch text[i] {
	case '"':
		return scanJSONString(text, i)
	case '{', '[':
		depth := 0
		for j := i; j < len(text); j++ {
			switch text[j] {
			case '"':
				j = scanJSONString(text, j) - 1
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return j + 1
				}
			}
		}
		return len(text)
	default:
		j := i
		for j < len(text) && !isJSONSpace(text[j]) && text[j] != ',' && text[j] != '}' && text[j] != ']' {
			j++
		}
		return j
	}
}

func scanJSONObject(text []byte, open int) jsonObject {
	object := jsonObject{open: open}
	i := skipJSONSpace(text, open+1)
	for i < len(text) && text[i] != '}' {
		keyEnd := scanJSONString(text, i)
		var key string
		_ = json.Unmarshal(text[i:keyEnd], &key)
		valueStart := skipJSONSpace(text, skipJSONSpace(text, keyEnd)+1)
		valueEnd := scanJSONValue(text, valueStart)
		object.members = append(object.members, jsonMember{key: key, span: jsonSpan{i, valueEnd}, value: jsonSpan{valueStart, valueEnd}})
		i = skipJSONSpace(text, valueEnd)
		if i < len(text) && text[i] == ',' {
			i = skipJSONSpace(text, i+1)
		}
	}
	object.close = i
	return object
}

func scanJSONArray(text []byte, open int) jsonArray {
	array := jsonArray{open: open}
	i := skipJSONSpace(text, open+1)
	for i < len(text) && text[i] != ']' {
		end := scanJSONValue(text, i)
		array.elements = append(array.elements, jsonSpan{i, end})
		i = skipJSONSpace(text, end)
		if i < len(text) && text[i] == ',' {
			i = skipJSONSpace(text, i+1)
		}
	}
	array.close = i
	return array
}

// CrushConfigPath is the user crush.json Beacon writes. Exported so discovery and inventory report
// on the file the installer writes.
func CrushConfigPath(level Level) (string, error) {
	return crushConfigPath(level)
}

func crushConfigPath(level Level) (string, error) {
	switch level {
	case "", LevelUser:
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(CrushConfigDirForHome(home), crushConfigFileName), nil
	case LevelProject:
		return "", fmt.Errorf(
			"Beacon installs Crush hooks at user scope only: a project's crush.json lives in the " +
				"repository, and the user crush.json already covers every project on this machine")
	default:
		return "", fmt.Errorf("unknown hook level %q", level)
	}
}

// CrushConfigDirForHome is the directory of Crush's user crush.json for a home, as Crush resolves
// it on every OS: CRUSH_GLOBAL_CONFIG, else XDG_CONFIG_HOME/crush, else <home>/.config/crush.
func CrushConfigDirForHome(home string) string {
	if dir := strings.TrimSpace(os.Getenv(crushEnvGlobalConfig)); dir != "" {
		return dir
	}
	if dir := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); dir != "" {
		return filepath.Join(dir, "crush")
	}
	return filepath.Join(home, ".config", "crush")
}
