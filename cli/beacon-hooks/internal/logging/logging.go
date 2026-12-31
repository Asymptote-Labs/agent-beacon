package logging

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	osuser "os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/agentproc"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/runenv"
	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/version"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/activesession"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/localingest"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/shareauto"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
)

// endpointSequence numbers the endpoint events emitted by this hook process, in the order
// they are written.
var endpointSequence asymptoteobserve.Sequencer

const (
	defaultEndpointRotateBytes    = asymptoteobserve.DefaultRuntimeLogRotateBytes
	defaultEndpointRotateArchives = asymptoteobserve.DefaultRuntimeLogRotateArchives
	// endpointRuntimeFileMode is the shared (system-mode) log's mode. A log inside the current
	// user's home is private instead; asymptoteobserve.RuntimeLogModes decides, identically in all
	// three writers.
	endpointRuntimeFileMode = asymptoteobserve.SharedRuntimeLogFileMode
)

// endpointEventsSuppressed stops this process writing endpoint events. A hook sets it when another
// hook of Beacon's records the same event, as when Cursor runs Beacon's Claude Code hooks next to
// its own.
var endpointEventsSuppressed bool

// compatHookSource records the foreign hook platform (e.g. "claude") when a runtime executes
// another runtime's hook config and Beacon relabels it (such as Devin running ~/.claude/settings.json).
// Stamped on harness.compat_source inside baseEndpointEvent so every event emitted in the process
// (including requestShareOnce and >64 KiB events whose raw block is trimmed) carries it.
var compatHookSource string

// SuppressEndpointEvents turns endpoint event writes off (true) or back on (false) for the rest of
// this process.
func SuppressEndpointEvents(suppress bool) {
	endpointEventsSuppressed = suppress
}

// SetCompatHookSource marks endpoint events emitted by this process with harness.compat_source
// (or clears the mark when source is empty).
func SetCompatHookSource(source string) {
	compatHookSource = strings.TrimSpace(source)
}

// Logger provides structured JSON logging for hook events
type Logger struct {
	hookName  string
	logFile   string
	sessionID string
	platform  string
}

// NewLoggerForPlatform creates a logger for a specific hook and platform
func NewLoggerForPlatform(hookName, platform string) *Logger {
	config.EnsureStateDir(platform)
	return &Logger{hookName: hookName, logFile: config.GetLogFile(platform), platform: platform}
}

// NewSessionLogger creates a logger that writes to a per-session log file.
// Log file path: ~/.beacon/{platform}/logs/{session_id}.log
func NewSessionLogger(hookName, platform, sessionID string) *Logger {
	config.EnsureSessionLogDir(platform)
	return &Logger{
		hookName:  hookName,
		logFile:   config.GetSessionLogFile(platform, sessionID),
		sessionID: sessionID,
		platform:  platform,
	}
}

func (l *Logger) formatEntry(level, message string, fields ...interface{}) map[string]interface{} {
	entry := map[string]interface{}{
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"hook":      l.hookName,
		"level":     level,
		"message":   message,
	}

	if l.sessionID != "" {
		entry["session_id"] = l.sessionID
	}

	// Add additional fields
	for i := 0; i < len(fields)-1; i += 2 {
		if key, ok := fields[i].(string); ok {
			entry[key] = fields[i+1]
		}
	}

	return entry
}

func (l *Logger) write(entry map[string]interface{}) {
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}

	f, err := os.OpenFile(l.logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			fmt.Fprintf(os.Stderr, "logging: failed to close log file %s: %v\n", l.logFile, cerr)
		}
	}()

	if _, err := f.Write(data); err != nil {
		fmt.Fprintf(os.Stderr, "logging: failed to write log entry to %s: %v\n", l.logFile, err)
		return
	}
	if _, err := f.WriteString("\n"); err != nil {
		fmt.Fprintf(os.Stderr, "logging: failed to write newline to %s: %v\n", l.logFile, err)
		return
	}
}

// EndpointEvent writes an event whose action the runtime named for us, which is the normal case
// on this path: a hook or plugin fires for a specific lifecycle event and the action follows from
// which one. Callers that instead derive an action from an adjacent observation must use
// EndpointEventWithFidelity and say so. event is what the mapper read from the payload; nil is an
// event with nothing beyond its base (see endpointEvent). Its category is the one its action
// implies, filled when the line is written (asymptoteobserve.PrepareEventForWrite).
func (l *Logger) EndpointEvent(action, severity, message string, event *asymptoteobserve.Event) error {
	return l.EndpointEventWithFidelity(action, severity, message, asymptoteobserve.FidelityObserved, event)
}

// EndpointEventWithFidelity is EndpointEvent with an explicit event.fidelity. It exists for the
// handful of hook paths that report an action the payload did not contain -- synthesizing an
// approval from a pre-tool notification, for instance -- so those events are distinguishable from
// the ones a runtime actually reported.
func (l *Logger) EndpointEventWithFidelity(action, severity, message, fidelity string, fields *asymptoteobserve.Event) error {
	if endpointEventsSuppressed {
		return nil
	}
	path := endpointLogPath()
	if path == "" {
		return nil
	}
	if severity == "" {
		severity = "info"
	}
	event := l.endpointEvent(action, severity, message, fidelity, fields)
	normalizeEventModel(&event)
	asymptoteobserve.AttachDerivedTrace(&event)
	if err := writeEndpointJSON(path, &event); err != nil {
		// A hook inside a sandbox that confines writes to the session workspace cannot reach the
		// runtime log (DeepSeek Harness first, #605; container and operator sandboxes since, #1284)
		// but can write the workspace. Staging the event there keeps capture live; a sweep, `beacon
		// endpoint spool drain`, or this session's next hook that can reach the log drains it. A
		// staged event is not reported as lost; the first one a session stages prints one note
		// saying where it waits (stageInWorkspaceSpool). When staging fails too -- read-only mode,
		// no workspace, unsafe ids, a full spool, a Beacon-only action -- the NOT-recorded
		// explanation below fires unchanged, which is the honest report for an event nothing
		// captured.
		if l.stageInWorkspaceSpool(&event, path) {
			return nil
		}
		fmt.Fprintf(os.Stderr, "logging: failed to write endpoint event to %s: %v\n", path, err)
		reportEndpointWriteFailure(os.Stderr, l.platform, path, err)
		return err
	}
	l.drainOwnWorkspaceSpool(path, &event)
	recordActiveSession(&event)
	l.requestShareOnce(&event)
	return nil
}

// ShareSettingsPath locates the user's share settings. It is never taken from the environment,
// which a repository can supply; tests replace it.
var ShareSettingsPath = shareauto.HookPath

// requestShareOnce writes one session.share_requested event for the event's session when the person
// turned auto-share on for its working directory (`beacon share auto enable`). It is the first event
// of the session the hooks see -- SessionStart where the runtime has one -- and never more than one
// per session, deduplicated under a lock in the active-session record.
//
// The event is only written to the local runtime log. Beacon Cloud forwarding ships it like any
// other line, and beacon.sh publishes the session when it receives it; without forwarding it is an
// inert record. Nothing here touches the network. It is event.fidelity=inferred because Beacon
// originated it: no runtime reported a share request.
func (l *Logger) requestShareOnce(event *asymptoteobserve.Event) {
	if event.Event.Action == asymptoteobserve.ActionShareRequested {
		return
	}
	id, dir, name := sessionOf(event)
	if id == "" || dir == "" || name == "" {
		return
	}
	decision := shareauto.ForHook(ShareSettingsPath(), dir)
	if !decision.Enabled {
		return
	}
	recordPath := activesession.DefaultPath()
	markedAt := time.Now()
	first, err := activesession.MarkShareRequested(recordPath, name, id, markedAt)
	if err != nil || !first {
		return
	}
	request := &asymptoteobserve.Event{
		Session:    &asymptoteobserve.SessionInfo{ID: id, WorkingDirectory: dir},
		Repository: event.Repository,
		Branch:     event.Branch,
	}
	if visibility := decision.Visibility; visibility == "public" || visibility == "direct" || visibility == "private" {
		request.Share = &asymptoteobserve.ShareInfo{Visibility: visibility}
	}
	if err := l.EndpointEventWithFidelity(asymptoteobserve.ActionShareRequested, "info", "Auto-share requested for this session", asymptoteobserve.FidelityInferred, request); err != nil {
		// The request was not written (a read-only log, a sandbox): take the mark back so the next
		// hook of the session asks again, rather than leave the session marked and never requested.
		// Like the rest of this path it stays silent and never fails the hook.
		_ = activesession.UnmarkShareRequested(recordPath, name, id, markedAt)
	}
}

// sessionOf is the session id, working directory and harness name an event names, each "" when
// it names none.
func sessionOf(event *asymptoteobserve.Event) (id, dir, harness string) {
	if event.Session != nil {
		id, dir = event.Session.ID, event.Session.WorkingDirectory
	}
	return id, dir, event.Harness.Name
}

// recordActiveSession notes the event's session as the one its runtime is running in its working
// directory, for `beacon share --current`. It is a local file write and never fails the hook: the
// record is a convenience, the event above is what matters. Nothing here touches the network.
func recordActiveSession(event *asymptoteobserve.Event) {
	id, dir, name := sessionOf(event)
	if id == "" || dir == "" || name == "" {
		return
	}
	// Silent on failure: stderr is shown to the person on some runtimes, and a missing record
	// only means `beacon share --current` falls back to the newest session in the directory.
	_ = activesession.Record(activesession.DefaultPath(), name, id, dir, time.Now())
}

// stageInWorkspaceSpool stages one event this hook could not write to the runtime log at logPath
// in its session's workspace spool (asymptoteobserve.WorkspaceSpoolDir), and reports whether it
// did.
//
// Every harness stages, because every harness's spool has a drain: the sweep, `beacon endpoint
// spool drain`, and the session's own next hook that reaches the log. It began as DeepSeek
// Harness's alone (#605) and became general once other sandboxes showed the same shape (#1284).
// The session id and harness name must be safe directory names on BOTH the writing and the
// draining side (ValidSpoolName is what they share), so a hook without a session id stages
// nothing. The workspace comes from the event's own session.working_directory -- the directory a
// sandbox confines writes to -- with the process cwd as the fallback for callers that did not
// carry the field.
//
// An action only Beacon writes (IsBeaconOnlyAction) is never staged: every drain refuses it, as it
// must refuse one a repository planted, so staging would only turn a write the caller can retry
// (requestShareOnce takes its mark back) into one silently lost.
//
// The spool is a localingest.Spool, the store a restricted-mode hook already falls back to, not the
// runtime log's writer: it is private to this account wherever the workspace lives, bounded, and
// waits at most its short lock timeout for a drain under way, so a hook never holds the agent up
// behind one. A hook running as root never stages in a workspace another account owns
// (rootInAnotherAccountsWorkspace): that account could never drain the root-owned files.
func (l *Logger) stageInWorkspaceSpool(event *asymptoteobserve.Event, logPath string) bool {
	if l == nil || l.sessionID == "" {
		return false
	}
	if asymptoteobserve.IsBeaconOnlyAction(event.Event.Action) {
		return false
	}
	harness := asymptoteobserve.NormalizeHarnessName(l.platform)
	workspace := spoolWorkspace(event)
	dir, ok := asymptoteobserve.WorkspaceSpoolDir(workspace, harness, l.sessionID)
	// A workspace on the sandbox's own root filesystem (a cwd the sandbox never mounted) would
	// hold the spool only as long as the sandbox lives.
	if !ok || rootInAnotherAccountsWorkspace(workspace) || asymptoteobserve.OnSandboxRoot(dir) || !spoolPathIsReal(dir, true) {
		return false
	}
	line, err := encodeEndpointLine(event)
	if err != nil {
		return false
	}
	// <ws>/.beacon/spool, two levels above <harness>/<session>. Nothing is staged unless its
	// .gitignore keeps the spool out of git (ensureSpoolGitignore).
	spoolRoot := filepath.Dir(filepath.Dir(dir))
	if !ensureSpoolGitignore(spoolRoot) {
		return false
	}
	spool := localingest.Spool{Dir: dir}
	pending, _, err := spool.Pending()
	first := err != nil || pending == 0
	if dropped, err := spool.Append([][]byte{line}); err != nil || dropped > 0 {
		return false
	}
	ensureSpoolGitExclude(spoolRoot)
	if first {
		reportStagedSession(os.Stderr, harness, l.sessionID, logPath, dir, workspace)
	}
	return true
}

// reportStagedSession prints, once for each session's spool (when it starts holding events), where
// this session's events now wait and what delivers them. Not on every event: a hook runs as one
// process per event, and every note lands in the runtime's hook stderr stream. Nothing tells the
// hook whether a drain will find the session -- that needs Beacon to have recorded it outside the
// sandbox, or the workspace under workspace_spool_roots -- so the note names the drain the person
// can always run. That command names this session alone and the log this hook writes, shell-quoted
// to paste as it is: pasted, it vouches for one session, never for every spool a cloned repository
// planted beside it, and delivers to the log the hook meant, whatever mode the command runs in.
// DeepSeek Harness is the exception: `beacon endpoint dsh sync` finds its sessions through its own
// store, so its staging stays silent as it always was.
func reportStagedSession(w io.Writer, harness, sessionID, logPath, dir, workspace string) {
	if harness == asymptoteobserve.HarnessDeepSeek {
		return
	}
	fmt.Fprintf(w, "beacon-hooks: cannot write the Beacon runtime log %s here; this session's events are held in %s until Beacon drains them.\n", logPath, dir)
	fmt.Fprintf(w, "beacon-hooks: they are delivered by this session's next hook that reaches the log, or by running this outside the sandbox: beacon endpoint spool drain --log-path %s --workspace %s --harness %s --session %s\n",
		shellQuote(logPath), shellQuote(workspace), shellQuote(harness), shellQuote(sessionID))
}

// shellQuote quotes s for a POSIX shell, so a path with spaces, quotes or `$(...)` pastes as one
// literal argument.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// spoolWorkspace is the workspace an event's session runs in: its session.working_directory, or
// the process cwd when the caller did not carry one.
func spoolWorkspace(event *asymptoteobserve.Event) string {
	cwd := ""
	if event.Session != nil {
		cwd = event.Session.WorkingDirectory
	}
	if strings.TrimSpace(cwd) == "" {
		cwd, _ = os.Getwd()
	}
	return cwd
}

// spoolPathIsReal reports whether the components WorkspaceSpoolDir adds below the workspace --
// .beacon, spool, <harness> and <session> -- are real directories and the spool file, if present,
// a regular file no larger than a spool can grow. allowMissing lets components that do not exist
// yet pass, for a writer that creates them.
//
// The sandboxed agent can write the workspace and knows its own session id, so it can plant the
// session directory as a link to the account's own spool; the hook's drain, running outside the
// sandbox, would then remove the lines it refuses from that spool. Spool.Append never lets the
// file outgrow DefaultSpoolMaxBytes, so a larger one was written by hand and is not read. Lstat
// checks the components themselves, from the session directory up, so a missing spool costs a
// drain one stat.
func spoolPathIsReal(dir string, allowMissing bool) bool {
	file := localingest.Spool{Dir: dir}.FilePath()
	for i := 0; i < 4; i, dir = i+1, filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		switch {
		case err == nil:
			if !info.IsDir() {
				return false
			}
		case allowMissing && os.IsNotExist(err):
		default:
			return false
		}
	}
	info, err := os.Lstat(file)
	return err != nil || (info.Mode().IsRegular() && info.Size() <= localingest.DefaultSpoolMaxBytes)
}

// ownSpoolDrainBatch bounds how many staged lines one hook delivers, so a long-sandboxed session's
// backlog never makes a single hook slow; what is left waits for a sweep or a later process.
const ownSpoolDrainBatch = 256

// drainedOwnSpools remembers the spool directories this process has already drained, so a hook
// that emits several events drains once rather than once per event.
var drainedOwnSpools sync.Map

// drainOwnWorkspaceSpool delivers, after this hook reached the runtime log at path, one batch of
// what earlier hooks of the same session staged when they could not -- a session that leaves its
// sandbox, or whose log comes back, catches up without waiting for a sweep.
//
// Only this hook's own session spool is drained: the hook knows its own session id is genuine, and
// cannot know that of any other directory under the workspace, which anything able to write the
// workspace (a cloned repository included) may have planted. Lines are untrusted all the same, so
// each passes AdmitStagedLine first; a refused one counts as processed, discarded rather than
// retried forever. A delivery error leaves it and the rest staged for the next drain.
//
// Everything here is best-effort and quiet: it never stages, never goes back through
// EndpointEventWithFidelity, never writes stderr and never fails the hook. It drains only through
// real directories (spoolPathIsReal), and Spool.Drain skips without waiting when another drainer
// holds the spool. Each admitted line is decoded as a written event (DecodeWrittenEvent) and
// written again through encodeEndpointLine, as every line this hook writes is -- redacted,
// size-capped and stamped, keeping the event.id and action it was staged with -- never appended
// byte for byte. Like staging, a hook running as root never drains in a workspace another account
// owns: the rewrite would leave that account's pending.jsonl root's.
func (l *Logger) drainOwnWorkspaceSpool(path string, event *asymptoteobserve.Event) {
	if l == nil || l.sessionID == "" {
		return
	}
	harness := asymptoteobserve.NormalizeHarnessName(l.platform)
	workspace := spoolWorkspace(event)
	dir, ok := asymptoteobserve.WorkspaceSpoolDir(workspace, harness, l.sessionID)
	if !ok || rootInAnotherAccountsWorkspace(workspace) {
		return
	}
	if _, done := drainedOwnSpools.LoadOrStore(dir, true); done || !spoolPathIsReal(dir, false) {
		return
	}
	_, _ = localingest.Spool{Dir: dir}.Drain(ownSpoolDrainBatch, func(lines [][]byte) (int, error) {
		for i, line := range lines {
			if !asymptoteobserve.AdmitStagedLine(line, harness, l.sessionID) {
				continue
			}
			staged, err := asymptoteobserve.DecodeWrittenEvent(line)
			if err != nil {
				continue
			}
			encoded, err := encodeEndpointLine(&staged)
			if err != nil {
				continue
			}
			if err := deliverEndpointLine(path, encoded); err != nil {
				return i, err
			}
		}
		return len(lines), nil
	})
}

// reportedWriteFailures remembers which runtime log paths this process has already explained a
// write failure for, so the explanation is printed once per path rather than once per event. One
// hook invocation can emit several events -- a post-tool hook records the tool result, the file
// edit and the command in turn -- and a runtime that shows hook stderr to the person at the
// keyboard would otherwise repeat the same paragraph for each.
var reportedWriteFailures sync.Map

// reportEndpointWriteFailure explains, on stderr, that an endpoint event was not recorded and what
// to do about it.
//
// The one-line error above it names the path and the errno, which is enough for someone reading a
// log and not enough for someone watching a hook fail: "read-only file system" from inside an
// agent's sandbox reads like a broken disk, not like a runtime that confines its hooks.
//
// The exit status is deliberately not changed. Every hook path exits 0, and on the Claude-shaped
// hook contract DeepSeek
// Harness and several others reproduce, exit 2 is a *block*: it would refuse the tool call, erase
// the prompt, or -- on Stop -- keep the agent running, on every event, for as long as the log stays
// unwritable. A telemetry write that failed must never become a control decision, so the failure is
// made loud here, on the stream a runtime shows or logs for a hook, and detectable from outside by
// `beacon endpoint doctor`, which is where an operator can act on it.
func reportEndpointWriteFailure(w io.Writer, platform, path string, err error) {
	if w == nil || err == nil {
		return
	}
	if _, already := reportedWriteFailures.LoadOrStore(path, true); already {
		return
	}
	fmt.Fprintf(w, "beacon-hooks: this event was NOT recorded: cannot write the Beacon runtime log %s (%v).\n", path, err)
	if asymptoteobserve.NormalizeHarnessName(platform) == asymptoteobserve.HarnessDeepSeek {
		// DeepSeek Harness runs hook commands sandboxed to the session's working directory in
		// every sandbox mode except danger-full-access, and its sandbox policy has no writable-path
		// allow-list, so a log under the user's home is unreachable from a hook by design (#605).
		fmt.Fprintln(w, "beacon-hooks: DeepSeek Harness runs hooks inside the session sandbox, which can write only the session workspace unless the sandbox mode is danger-full-access; if this session is sandboxed, that is the cause and live hook capture is off for it.")
		fmt.Fprintln(w, "beacon-hooks: run `beacon endpoint dsh sync` outside the harness to backfill this session from DeepSeek's own session store, and `beacon endpoint doctor` to check hook capture.")
		return
	}
	fmt.Fprintln(w, "beacon-hooks: check that this user can write that path (the hook may be running in a sandbox that confines writes), then run `beacon endpoint doctor`.")
}

// normalizeEventModel canonicalizes event.Model in place, the way the harness name is
// canonicalized in endpointEvent and for the same reason: every token report groups by this
// field, so one model reported under two spellings is two rows in the BY MODEL rollup.
//
// It runs after the caller's event is merged rather than inside each mapper because every hook
// platform sets the model from its own payload -- Cline reads modelId, OpenCode reads a nested
// model object, the shared path reads "model" -- and normalizing in one place is what keeps a new
// mapper from quietly reintroducing the split.
//
// The provider prefix that normalizing removes is not dropped: it is recorded as
// gen_ai.provider.name when the runtime did not already report one, so "anthropic/claude-..."
// loses nothing by being canonicalized. An existing provider always wins, since the runtime
// naming its own provider is a better source than a prefix parsed out of a model string.
func normalizeEventModel(event *asymptoteobserve.Event) {
	if strings.TrimSpace(event.Model) == "" {
		return
	}
	name, provider := asymptoteobserve.SplitModelProvider(event.Model)
	event.Model = name
	if provider == "" {
		return
	}
	if event.GenAI == nil {
		event.GenAI = &asymptoteobserve.GenAIInfo{}
	}
	if event.GenAI.Provider == nil {
		event.GenAI.Provider = &asymptoteobserve.GenAIProviderInfo{}
	}
	if strings.TrimSpace(event.GenAI.Provider.Name) == "" {
		event.GenAI.Provider.Name = provider
	}
}

// endpointEvent is the event the logger writes: fields, what the caller's mapper read, over the
// base every hook event carries (who wrote it, where, through which harness, and what happened).
// A top-level part the caller set is the caller's, as a mapper that names a session's working
// directory names its session; every part it left zero is the base's. fields is not changed.
func (l *Logger) endpointEvent(action, severity, message, fidelity string, fields *asymptoteobserve.Event) asymptoteobserve.Event {
	var event asymptoteobserve.Event
	if fields != nil {
		event = *fields
	}
	// Field by field, so an event built as a marker (asymptoteobserve.NewTurnEndEvent) keeps the
	// action and category it was built with and still gets its kind and fidelity.
	if event.Event.Kind == "" {
		event.Event.Kind = asymptoteobserve.KindAgentRuntime
	}
	if event.Event.Action == "" {
		event.Event.Action = action
	}
	if event.Event.Fidelity == "" {
		event.Event.Fidelity = fidelity
	}
	if event.Timestamp == "" {
		event.Timestamp = asymptoteobserve.FormatTimestamp(time.Now())
	}
	if event.Sequence == 0 {
		// Emission order within this hook invocation. One invocation can emit several events (a
		// post-tool hook records the tool result, the file edit and the command in turn), and on
		// a coarse clock those can land on the same nanosecond -- the counter is what still
		// separates them. It restarts at 1 in every hook process, which is why it is a tiebreaker
		// under the timestamp rather than an ordering key of its own; see
		// asymptoteobserve.Event.Sequence.
		event.Sequence = endpointSequence.Next()
	}
	if event.Vendor == "" {
		event.Vendor = asymptoteobserve.Vendor
	}
	if event.Product == "" {
		event.Product = asymptoteobserve.Product
	}
	if event.SchemaVersion == "" {
		event.SchemaVersion = asymptoteobserve.SchemaVersion
	}
	if event.Severity == "" {
		event.Severity = asymptoteobserve.Severity(severity)
	}
	if event.Endpoint == (asymptoteobserve.EndpointInfo{}) {
		hostname, _ := os.Hostname()
		event.Endpoint = asymptoteobserve.EndpointInfo{Hostname: hostname, OS: runtime.GOOS}
	}
	// The Beacon release that wrote the event. Without it a destination that shows an endpoint's
	// version (a Sentinel workbook, a SIEM dashboard) could only read it from the CLI's own install
	// and update events, and showed the last of those rather than what is running.
	if event.Endpoint.AgentVersion == "" {
		event.Endpoint.AgentVersion = version.Version
	}
	if event.User == (asymptoteobserve.UserInfo{}) {
		event.User = endpointUser()
	}
	if event.Harness == (asymptoteobserve.HarnessInfo{}) {
		event.Harness = asymptoteobserve.HarnessInfo{
			// Normalized rather than written raw. The OTLP path already reports the canonical name
			// for the same session, so emitting the raw --platform value here recorded one session
			// under two names -- splitting it for any query or SIEM detection that groups by
			// harness.name. The flag itself is unchanged, so existing installs are fixed without
			// having their settings.json rewritten.
			Name: asymptoteobserve.NormalizeHarnessName(l.platform),
			// Derived from --platform rather than from the normalized name above, because the flag
			// is what records which integration shape is installed. The two differ for VS Code,
			// whose hook and OTLP telemetry share a harness name.
			CollectionMethod: asymptoteobserve.CollectionMethodForPlatform(l.platform),
		}
	}
	if compatHookSource != "" && event.Harness.CompatSource == "" {
		event.Harness.CompatSource = compatHookSource
	}
	if event.Message == "" {
		event.Message = asymptoteobserve.CleanString(message, asymptoteobserve.DefaultStringLimit, true)
	}
	if event.Origin == "" {
		event.Origin = asymptoteobserve.Origin(runenv.First("BEACON_ORIGIN"))
	}
	if event.Run == nil {
		event.Run = runenv.Run()
	}
	if event.Session == nil && l.sessionID != "" {
		event.Session = &asymptoteobserve.SessionInfo{ID: l.sessionID}
	}
	// How the agent was launched: its own program, where it was started, and the IDE that ran it.
	// What the caller's fields carry wins.
	agent := FindAgent(event.Harness.Name)
	if event.Harness.ExecutablePath == "" {
		event.Harness.ExecutablePath = agent.Path
	}
	// The extension's copy describes the program found, not one the caller's fields name.
	extension := ""
	if event.Harness.ExecutablePath == agent.Path {
		extension = agent.Extension
	}
	launch := launchOf(event.Harness.Name, event.Harness.ExecutablePath, extension, agent.Environments)
	if event.Harness.LaunchSurface == "" {
		event.Harness.LaunchSurface = launch.Surface
	}
	if event.UserAgent == nil {
		event.UserAgent = launch.UserAgent
		// An extension's environment does not say the editor's version; the editor running it does.
		if ua := event.UserAgent; ua != nil && ua.Version == "" && launch.Surface == asymptoteobserve.LaunchSurfaceIDEExtension {
			if version := FindEditorVersion(event.Harness.Name, ua.Name); version != "" {
				event.UserAgent = &asymptoteobserve.UserAgentInfo{Name: ua.Name, Version: version}
			}
		}
	}
	return event
}

// launchOf is what every one of environments says of how the agent was launched, and nothing where
// they differ. extension is the editor extension's copy a wrapper at executable was handed, or "".
func launchOf(harness, executable, extension string, environments []func(string) string) asymptoteobserve.Launch {
	var launch asymptoteobserve.Launch
	for i, getenv := range environments {
		next := asymptoteobserve.LaunchThrough(harness, executable, extension, getenv)
		if i == 0 {
			launch = next
			continue
		}
		if next.Surface != launch.Surface {
			launch.Surface = ""
		}
		if next.UserAgent == nil || launch.UserAgent == nil || *next.UserAgent != *launch.UserAgent {
			launch.UserAgent = nil
		}
	}
	return launch
}

// FindAgent is the agent that ran this hook, with its program's path for the runtimes whose install
// path events carry. A variable because a test suite run by one of them has it as an ancestor.
var FindAgent = func(harness string) agentproc.Agent {
	switch harness {
	case asymptoteobserve.HarnessClaudeCode, asymptoteobserve.HarnessCodexCLI:
		return agentproc.Find(harness)
	}
	return agentproc.Agent{Environments: []func(string) string{os.Getenv}}
}

// FindEditorVersion is the version of the editor this hook runs under. A variable for the same
// reason as FindAgent.
var FindEditorVersion = agentproc.EditorVersion

// endpointUser is the account the hook runs as: a cloud run's hashed user id where one is
// configured, the OS account's uid otherwise.
func endpointUser() asymptoteobserve.UserInfo {
	user := asymptoteobserve.UserInfo{Name: os.Getenv("USER")}
	if uid := runenv.First("BEACON_CLOUD_USER_ID_HASH", "BEACON_CLOUD_USER_ID"); uid != "" {
		user.UID = uid
	} else if current, err := osuser.Current(); err == nil {
		user.UID = current.Uid
		if user.Name == "" {
			user.Name = current.Username
		}
	}
	return user
}

// writeEndpointJSON appends one endpoint event to the runtime log. A variable so a test can make one
// write fail.
var writeEndpointJSON = writeEndpointJSONFile

func writeEndpointJSONFile(path string, event *asymptoteobserve.Event) error {
	deidentifier := asymptoteobserve.DeidentifierForConfig(deidentifyConfigPath())
	compatRetention := false
	if deidentifier != nil && EndpointIngest.Applies(path) {
		capable, answered := EndpointIngest.ProbeDeidentify(path)
		if capable && !deidentifier.HasPlaceholderKey() {
			// On a restricted-log system install whose collector supports beacon_ingest
			// de-identification, defer de-identification to the privileged collector so hook
			// events share the root-only deidentify-key and session-stable placeholders with
			// OTLP events. Only send through the socket (never direct-append or spool raw).
			deferred := *event
			data, err := encodeEndpointLineWith(&deferred, nil, false)
			if err != nil {
				return err
			}
			handled, sendErr := EndpointIngest.SendOnly(path, data)
			if handled {
				event.Event.ID = deferred.Event.ID
				return sendErr
			}
			// Collector stopped between probe and send; fall back to local de-identification
			// below with collector-compatible retention.
			compatRetention = true
		} else if (answered && !capable) || (!answered && asymptoteobserve.RuntimeLogAccessRestricted(path)) {
			// Older beacon_ingest collectors predate content.retention="deidentified" and
			// permanently reject it via Event.Validate(). Keep "redacted" so events are never
			// dropped (a newer collector draining the spool later upgrades retention).
			compatRetention = true
		}
	}
	data, err := encodeEndpointLineWith(event, deidentifier, compatRetention)
	if err != nil {
		return err
	}
	return deliverEndpointLine(path, data)
}

// encodeEndpointLine is the line an endpoint event is written as: prepared for writing
// (asymptoteobserve.PrepareEventForWrite: its action named, sanitized, the excerpts of its cut
// texts kept), then fitted to the event size limit and stamped with its event.id the way every
// writer does (FitEventLine). The id is set on event too, so an event encoded again (staged after
// a failed write) keeps it. An event decoded from a line a hook already wrote (a staged one,
// DecodeWrittenEvent) keeps the excerpts that hook kept.
func encodeEndpointLine(event *asymptoteobserve.Event) ([]byte, error) {
	return encodeEndpointLineWith(event, asymptoteobserve.DeidentifierForConfig(deidentifyConfigPath()), false)
}

func encodeEndpointLineWith(event *asymptoteobserve.Event, deidentifier *asymptoteobserve.Deidentifier, compatRetention bool) ([]byte, error) {
	if deidentifier != nil && !deidentifier.HasPlaceholderKey() {
		// Each hook runs as a separate process: when no shared persistent placeholder_key is
		// readable, use an ephemeral per-process key so separate invocations never collide on
		// [PERSON_1].
		deidentifier = deidentifier.WithEphemeralKey()
	}
	line := asymptoteobserve.PrepareEventForWrite(*event, asymptoteobserve.DefaultMaxEventBytes, asymptoteobserve.EventSanitizeOptions{
		RedactSecrets: true,
		Excerpts:      asymptoteobserve.ExcerptsFor(excerptPlanPath(), asymptoteobserve.InlineExcerptBudget),
		Deidentifier:  deidentifier,
	})
	if compatRetention && line.Content != nil && line.Content.Retention == asymptoteobserve.ContentRetentionDeidentified {
		c := *line.Content
		c.Retention = asymptoteobserve.ContentRetentionRedacted
		line.Content = &c
	}
	data, err := json.Marshal(line)
	if err != nil {
		return nil, err
	}
	var stamp func(id string) ([]byte, error)
	if strings.TrimSpace(event.Event.ID) == "" {
		stamp = func(id string) ([]byte, error) {
			event.Event.ID = id
			line.Event.ID = id
			return json.Marshal(line)
		}
	}
	return asymptoteobserve.FitEventLine(data, asymptoteobserve.DefaultMaxEventBytes, stamp)
}

// EndpointIngest delivers to the system log through the collector when the endpoint is in the
// restricted log access mode. Tests point it at a socket and spool of their own; nothing else
// changes it.
var EndpointIngest = defaultEndpointIngest()

// defaultEndpointIngest is the real socket and the account's spool, except in a test binary, where
// a test writing a system log as an ordinary account must never reach the machine's collector or
// leave lines in the developer's own spool.
func defaultEndpointIngest() localingest.Deliverer {
	if !testing.Testing() {
		return localingest.Deliverer{}
	}
	dir := filepath.Join(os.TempDir(), fmt.Sprintf("beacon-hooks-test-%d", os.Getpid()))
	socket := filepath.Join(dir, "no-collector.sock")
	if runtime.GOOS == "windows" {
		socket = fmt.Sprintf(`\\.\pipe\beacon-hooks-test-%d-none`, os.Getpid())
	}
	return localingest.Deliverer{
		Client: localingest.Client{SocketPath: socket},
		Spool:  localingest.Spool{Dir: filepath.Join(dir, "spool")},
	}
}

// deliverEndpointLine writes one finished line to the runtime log at path.
//
// A hook writing the system log as an ordinary account hands the line to the collector over the
// local ingest socket when the endpoint has one (the restricted log access mode, in which the log
// is not writable by this account at all), and otherwise appends directly, as hooks always have.
// Only a direct append the log refuses -- a restricted endpoint whose collector is restarting --
// puts the line in this account's private spool, and it reaches the log with a later event
// instead of being lost. Root and per-user logs are always written directly. See
// localingest.Deliverer.Write.
func deliverEndpointLine(path string, data []byte) error {
	return EndpointIngest.Write(path, data, func(line []byte) error {
		return appendEndpointJSONL(path, append(line[:len(line):len(line)], '\n'), defaultEndpointRotateBytes, defaultEndpointRotateArchives)
	})
}

// EndpointLogConfigured reports whether this process has a runtime log to write to. Without one,
// EndpointEvent records nothing and returns nil, so a caller reporting what it recorded checks this
// rather than reading a nil error as a write.
func EndpointLogConfigured() bool {
	return endpointLogPath() != ""
}

func endpointLogPath() string {
	if path := runenv.LogPath(); path != "" {
		return path
	}
	if os.Getenv("BEACON_ENDPOINT_MODE") == "" {
		return ""
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".beacon", "endpoint", "logs", "runtime.jsonl")
}

// excerptPlanPath is the excerpt plan of the endpoint's rules store: rules/ beside the endpoint
// config the hook was given, or the user's own store. It is read only when a hook cuts a text.
func excerptPlanPath() string {
	if config := strings.TrimSpace(os.Getenv("BEACON_ENDPOINT_CONFIG")); config != "" {
		return textscan.PlanPath(filepath.Join(filepath.Dir(config), "rules"))
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return textscan.PlanPath(filepath.Join(home, ".beacon", "endpoint", "rules"))
}

// deidentifyConfigPath is the endpoint config file that carries optional de-identification
// settings: BEACON_ENDPOINT_CONFIG when set, otherwise the user's endpoint config.json.
func deidentifyConfigPath() string {
	if cfg := strings.TrimSpace(os.Getenv("BEACON_ENDPOINT_CONFIG")); cfg != "" {
		return cfg
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".beacon", "endpoint", "config.json")
}

// appendEndpointJSONL is asymptoteobserve.AppendRuntimeLogLine, the append every Beacon writer
// shares. A hook usually runs as the person at the keyboard, so on a system-mode log its rotation is
// usually deferred to the privileged writers (see AppendRuntimeLogLine).
func appendEndpointJSONL(path string, line []byte, rotateBytes int64, rotateArchives int) error {
	return asymptoteobserve.AppendRuntimeLogLine(path, line, rotateBytes, rotateArchives, asymptoteobserve.RuntimeLogAppendHooks{})
}

// Debug logs a debug message
func (l *Logger) Debug(message string, fields ...interface{}) {
	entry := l.formatEntry("debug", message, fields...)
	l.write(entry)
}

// Info logs an info message
func (l *Logger) Info(message string, fields ...interface{}) {
	entry := l.formatEntry("info", message, fields...)
	l.write(entry)
}

// Warn logs a warning message
func (l *Logger) Warn(message string, fields ...interface{}) {
	entry := l.formatEntry("warn", message, fields...)
	l.write(entry)
}

// Error logs an error message and also writes to stderr
func (l *Logger) Error(message string, fields ...interface{}) {
	entry := l.formatEntry("error", message, fields...)
	l.write(entry)
	fmt.Fprintf(os.Stderr, "[%s] ERROR: %s\n", l.hookName, message)
}
