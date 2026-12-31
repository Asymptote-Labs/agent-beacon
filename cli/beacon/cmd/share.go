package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/account"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/handoff"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/version"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/activesession"
)

// `beacon share` publishes one local agent session as a shared trace on beacon.sh. It is the
// only part of the CLI that uploads session content on request, so it is explicit about it: the
// session it picked is named before anything is sent, --print shows the exact payload without a
// network call, a public share asks first, and the content goes through the same sanitizer the
// runtime log uses before it is projected into a beacon.trace.v1 trace
// (asymptoteobserve.BuildShareBundle), the projection the local dashboard shows.
//
// After an upload it records one session.shared event in the session's own timeline, so the local
// trace list and dashboard show the session as shared. That event is inferred bookkeeping: no
// harness collected it.

// errShareNothingYet is a session with no events to share yet. --follow waits for some.
var errShareNothingYet = errors.New("has nothing to share yet")

var (
	shareAccountLoad           = account.Load
	shareHTTPClient            = &http.Client{Timeout: 60 * time.Second}
	shareNow                   = time.Now
	shareGetenv                = os.Getenv
	shareIsTTY                 = func() bool { return isTerminal(os.Stdin) }
	shareStdin       io.Reader = os.Stdin
	// shareGitRemote reads the remote of the repository a session ran in, best effort.
	shareGitRemote = gitRemoteForDir
	// shareActiveSessionsPath is the hooks' record of each runtime's current session per directory.
	shareActiveSessionsPath = activesession.DefaultPath
	// shareDeidentifyConfig reads optional de-identification settings from the endpoint config.
	shareDeidentifyConfig = loadShareDeidentifyConfig
)

// Environment a runtime's shell commands carry to name the session they run in. Beacon's Claude
// Code SessionStart hook writes both into CLAUDE_ENV_FILE; any other launcher may set them too.
const (
	shareSessionEnv = "BEACON_SESSION_ID"
	shareHarnessEnv = "BEACON_HARNESS"
)

// shareActiveMaxAge is how recently a hook must have seen a session for --current to take it from
// the active-session record. An agent that is running reports on every tool call, so a day is
// generous; anything older is more likely a session that has since ended.
const shareActiveMaxAge = 24 * time.Hour

type shareOptions struct {
	session    string
	sourcePath string
	cwd        string
	harness    string
	visibility string
	title      string
	key        string
	authURL    string
	jsonOutput bool
	follow     bool
	interval   time.Duration
	current    bool
	list       bool
	print      bool
	dryRun     bool
	deidentify bool
	yes        bool
	limit      int
	logPath    string
	storeDirs  []string
}

var shareOpts shareOptions

var shareCmd = &cobra.Command{
	Use:   "share",
	Short: "Share a local agent session as a trace on beacon.sh",
	Long: `Share one local agent session as a trace on beacon.sh, and print its link.

With no selector (or --current) the session is the one this command runs inside: the session
named by BEACON_SESSION_ID (and BEACON_HARNESS), which Beacon's Claude Code hook exports to the
agent's shell; otherwise the session a Beacon hook last saw in this directory; otherwise the most
recent session in this directory. --harness narrows every step to one runtime. --session,
--source-path or --cwd names another session; --list shows the candidates. It is read from its runtime's own session store
when Beacon reads that runtime's store, and from Beacon's runtime log otherwise.

What is uploaded: the session's prompts, assistant text and reasoning, tool calls with their
arguments, commands, file paths and diffs, and tool output, after the same secret redaction and size
limits the runtime log applies. Paths are rewritten relative to the session's directory, and the
home directory becomes ~. When this endpoint forwards to Beacon Cloud in Metadata-only mode, the
share leaves out what forwarding leaves out: prompts, answers, reasoning, tool arguments and results,
command output, diffs and the derived title. Use --print to see exactly what would be sent without
sending it.

Visibility: direct (the default for a new trace) means anyone with the link; private means only
you; public lists the trace in Discover for anyone, and asks for confirmation first. Re-sharing
a session updates the same trace and keeps its visibility unless --visibility is given.

Sharing needs ` + "`beacon login`" + ` (with the traces:write permission) or a Beacon API key in --key or
BEACON_API_KEY. Hooks never upload anything, except the git pre-push hook after
` + "`beacon git setup --share-sessions`" + `; ` + "`beacon share auto`" + ` asks Beacon Cloud to publish new sessions
from the events it already receives.`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         func(cmd *cobra.Command, args []string) error { return shareJSONErrors(cmd, runShare(cmd)) },
}

var shareRefreshCmd = &cobra.Command{
	Use:   "refresh [external-id|session-id]",
	Short: "Upload a shared session's new events",
	Long: `Upload the events a session has gained since it was shared.

The argument is the trace's external id (<runtime>:<session-id>, as ` + "`beacon share --json`" + ` prints
it) or a session id or unique prefix; without one, the session it runs inside, found the way
` + "`beacon share --current`" + ` finds it.
beacon.sh reports the last event it has, and only the events after it are sent (with that event and
any tool call still waiting for its result). Re-sending is
harmless, so a refresh that fails part way can simply be run again. The trace's visibility is not
changed.`,
	Args:         cobra.MaximumNArgs(1),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return shareJSONErrors(cmd, runShareRefresh(cmd, args))
	},
}

func init() {
	rootCmd.AddCommand(shareCmd)
	shareCmd.AddCommand(shareRefreshCmd)
	for _, c := range []*cobra.Command{shareCmd, shareRefreshCmd} {
		f := c.Flags()
		f.StringVar(&shareOpts.harness, "harness", "auto", "Only sessions of this runtime ("+strings.Join(handoff.RuntimeNames(), ", ")+"), or auto")
		f.StringVar(&shareOpts.key, "key", "", "Beacon API key (bcn_api_...) to share with instead of your sign-in")
		f.StringVar(&shareOpts.authURL, "auth-url", "", "Beacon service an API key is sent to (defaults to "+account.DefaultBaseURL+", or "+account.BaseURLEnv+")")
		f.BoolVar(&shareOpts.jsonOutput, "json", false, "Print the result as JSON")
		f.StringVar(&shareOpts.logPath, "log-path", "", "Runtime JSONL log to read sessions from and record the share in (default the local runtime log)")
		f.StringArrayVar(&shareOpts.storeDirs, "store-dir", nil, "Read a runtime's sessions from this directory, as <runtime>=<path> (repeatable)")
		f.StringVar(&shareOpts.cwd, "cwd", "", "Use the most recent session that ran in this directory (default: the current directory)")
		f.BoolVar(&shareOpts.print, "print", false, "Print the payload that would be uploaded and send nothing")
		f.BoolVar(&shareOpts.dryRun, "dry-run", false, "Same as --print")
		f.BoolVar(&shareOpts.deidentify, "deidentify", false, "De-identify personal and business entities in retained content with session-stable placeholders before uploading")
		f.StringVar(&shareOpts.title, "title", "", "Title for the shared trace (default for a new trace: the session's title or first prompt, or none in Metadata-only mode; an existing trace keeps its title)")
	}
	f := shareCmd.Flags()
	f.StringVar(&shareOpts.session, "session", "", "Session id, or a unique prefix of at least 6 characters")
	f.StringVar(&shareOpts.sourcePath, "source-path", "", "The session's file in its runtime's store")
	f.StringVar(&shareOpts.visibility, "visibility", asymptoteobserve.ShareVisibilityDirect, "Who can view the trace: public, direct (anyone with the link) or private")
	f.BoolVar(&shareOpts.current, "current", false, "Share the session this command runs inside (the default with no other selector)")
	f.BoolVar(&shareOpts.list, "list", false, "List the sessions that could be shared, newest first, and share nothing")
	f.IntVar(&shareOpts.limit, "limit", 20, "With --list, the most sessions to show (0 for all)")
	f.BoolVar(&shareOpts.yes, "yes", false, "Share publicly without asking")
	f.BoolVar(&shareOpts.follow, "follow", false, "Keep uploading the session's new events until it ends or Ctrl+C")
	f.DurationVar(&shareOpts.interval, "interval", shareFollowDefaultInterval, "With --follow, how often to check the session for new events")
	shareCmd.MarkFlagsMutuallyExclusive("session", "source-path", "cwd", "current")
}

// shareJSONErrors also reports a failure as {"ok":false,...} on stdout under --json, so a script
// reading stdout always gets a document.
func shareJSONErrors(cmd *cobra.Command, err error) error {
	if err != nil && shareOpts.jsonOutput {
		_ = json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"ok": false, "error": err.Error()})
	}
	return err
}

type shareResult struct {
	TraceID    string `json:"trace_id"`
	ExternalID string `json:"external_id"`
	SharedURL  string `json:"shared_url"`
	Visibility string `json:"visibility"`
	Harness    string `json:"harness"`
	EventCount int    `json:"event_count"`
	// Uploaded is how many events this run sent; on a first share it equals the trace's count.
	Uploaded int `json:"uploaded"`
	// SelectedBy says how the session was chosen: session, source_path, env, active or recent.
	SelectedBy string `json:"selected_by,omitempty"`
	// SharedThrough is when the session was read for this upload: an event logged after it was
	// not sent, however soon the upload finished. The session.shared record carries it as
	// shared_through, which is what the dashboard compares later activity against.
	SharedThrough time.Time `json:"-"`
	// sharedAt is when beacon.sh created the trace, for a refresh or re-share to record as the
	// share date (empty when unknown).
	sharedAt string
}

// sharePayload is what --print shows: the external id the requests go to, the body of the PUT
// request (trace) and every event the batch requests would carry (events), in order.
type sharePayload struct {
	ExternalID string                          `json:"external_id"`
	Trace      asymptoteobserve.ShareTraceV1   `json:"trace"`
	Events     []asymptoteobserve.TraceEventV1 `json:"events"`
	// earlierIDs are the ids an earlier share of the session may have used
	// (asymptoteobserve.ShareEarlierExternalIDs), which sharedTrace looks for after ExternalID.
	earlierIDs []string
}

// harness is the normalized runtime name a trace's summary carries.
func (p sharePayload) harness() string { return p.Trace.Summary.Harness.Name }

// traceIDs is every external id the session's trace may be under on beacon.sh: ExternalID, then
// the ids an earlier share of the session may have used (earlierIDs).
func (p sharePayload) traceIDs() []string {
	return append([]string{p.ExternalID}, p.earlierIDs...)
}

func (o shareOptions) printOnly() bool { return o.print || o.dryRun }

func runShare(cmd *cobra.Command) error {
	if err := validateShareFlags(cmd); err != nil {
		return err
	}
	harness, err := shareHarness()
	if err != nil {
		return err
	}
	if shareOpts.list {
		return runShareList(cmd, harness)
	}
	subject, err := resolveShareSubject(harness, shareOpts.session)
	if err != nil {
		return err
	}
	readAt := shareNow()
	plan, err := prepareShare(subject)
	if err != nil {
		return err
	}
	subject = plan.subject
	payload, err := plan.payload()
	if err != nil && !(shareOpts.follow && errors.Is(err, errShareNothingYet)) {
		return err
	}
	if cmd.Flags().Changed("visibility") {
		payload.Trace.Visibility = shareOpts.visibility
	}
	errOut := cmd.ErrOrStderr()
	if shareOpts.printOnly() {
		return writeIndentedJSON(cmd.OutOrStdout(), payload)
	}
	if payload.Trace.Visibility == asymptoteobserve.ShareVisibilityPublic && !shareOpts.yes {
		if err := confirmPublicShare(errOut, subject.session, len(payload.Events)); err != nil {
			return err
		}
	}
	client, err := newShareClient()
	if err != nil {
		return err
	}
	if shareOpts.follow {
		visibility := ""
		if cmd.Flags().Changed("visibility") {
			visibility = shareOpts.visibility
		}
		return runShareFollow(cmd, client, subject, visibility)
	}
	if !shareOpts.jsonOutput {
		fmt.Fprintf(errOut, "Sharing %s session %s (%d events)%s.\n", subject.session.Harness, subject.session.ID, len(payload.Events), shareSourceNote(subject))
	}
	ctx := commandContext(cmd)
	payload, state, found, err := sharedTrace(ctx, client, payload)
	if err != nil {
		return err
	}
	externalID := payload.ExternalID
	if found {
		var changed bool
		if plan, changed, err = alignShare(plan, payload.ExternalID, state); err != nil {
			return err
		}
		if changed {
			subject = plan.subject
			if payload, err = plan.payload(); err != nil {
				return err
			}
			payload.ExternalID = externalID
		}
		if cmd.Flags().Changed("visibility") {
			payload.Trace.Visibility = shareOpts.visibility
		}
		keepSharedTitle(cmd, &payload)
	}
	if err := checkShareSecrets(ctx, payload.ExternalID, payload.Trace, payload.Events); err != nil {
		return err
	}
	if (plan.deidentify || shareOpts.deidentify) && !plan.fwd.metadataOnly {
		if err := recordShareDeidentify(payload.ExternalID); err != nil {
			return err
		}
	}
	trace, err := client.PutTrace(ctx, payload.ExternalID, payload.Trace)
	if err != nil {
		return err
	}
	uploaded, err := client.PostEvents(ctx, payload.ExternalID, asymptoteobserve.ShareEventsBatchV1{Events: payload.Events})
	if err != nil {
		return fmt.Errorf("the trace was created at %s, but uploading its events failed (run the same command again to retry): %w", trace.URL, err)
	}
	result := shareResult{
		TraceID:       trace.ID,
		ExternalID:    payload.ExternalID,
		SharedURL:     trace.URL,
		Visibility:    trace.Visibility,
		Harness:       payload.harness(),
		EventCount:    uploaded.EventCount,
		Uploaded:      len(payload.Events),
		SelectedBy:    subject.selectedBy,
		SharedThrough: readAt,
	}
	if uploaded.Batches == 0 {
		result.EventCount = trace.EventCount
	}
	// Sharing a trace that already exists updates it: the share date stays the trace's own.
	if found {
		result.sharedAt = state.CreatedAt
	}
	if err := recordShareEvent(subject.session, result, found); err != nil {
		fmt.Fprintf(errOut, "warning: the session was shared, but the runtime log was not updated: %v\n", err)
	}
	return printShareResult(cmd, result)
}

func runShareRefresh(cmd *cobra.Command, args []string) error {
	harness, err := shareHarness()
	if err != nil {
		return err
	}
	id := ""
	if len(args) == 1 {
		id = strings.TrimSpace(args[0])
		if shareOpts.cwd != "" {
			return errors.New("pass a session or --cwd, not both")
		}
		if h, sessionID, ok := parseShareExternalID(id); ok {
			if harness != "" && h != harness {
				return fmt.Errorf("%s is a %s trace, not %s", id, h, harness)
			}
			harness, id = h, sessionID
		} else if strings.Contains(id, ":sha256-") {
			return fmt.Errorf("%s names a session by a digest of its id; pass the session id instead", id)
		}
	}
	subject, err := resolveShareSubject(harness, id)
	if err != nil {
		return err
	}
	readAt := shareNow()
	plan, err := prepareShare(subject)
	if err != nil {
		return err
	}
	subject = plan.subject
	payload, err := plan.payload()
	if err != nil {
		return err
	}
	if shareOpts.printOnly() {
		return writeIndentedJSON(cmd.OutOrStdout(), payload)
	}
	client, err := newShareClient()
	if err != nil {
		return err
	}
	ctx := commandContext(cmd)
	payload, state, found, err := sharedTrace(ctx, client, payload)
	if err != nil {
		return err
	}
	externalID := payload.ExternalID
	if !found {
		return fmt.Errorf("%s is not shared yet: run `beacon share --session %s` first", payload.ExternalID, subject.session.ID)
	}
	plan, changed, err := alignShare(plan, payload.ExternalID, state)
	if err != nil {
		return err
	}
	if changed {
		subject = plan.subject
		if payload, err = plan.payload(); err != nil {
			return err
		}
		payload.ExternalID = externalID
	}
	keepSharedTitle(cmd, &payload)
	pending := asymptoteobserve.ShareEventsAfter(payload.Events, state.LastEventID, state.MaxNumber)
	if err := checkShareSecrets(ctx, payload.ExternalID, payload.Trace, pending); err != nil {
		return err
	}
	if (plan.deidentify || shareOpts.deidentify) && !plan.fwd.metadataOnly {
		if err := recordShareDeidentify(payload.ExternalID); err != nil {
			return err
		}
	}
	trace, err := client.PutTrace(ctx, payload.ExternalID, payload.Trace)
	if err != nil {
		return err
	}
	uploaded, err := client.PostEvents(ctx, payload.ExternalID, asymptoteobserve.ShareEventsBatchV1{Events: pending})
	if err != nil {
		return err
	}
	result := shareResult{
		TraceID:       trace.ID,
		ExternalID:    payload.ExternalID,
		SharedURL:     trace.URL,
		Visibility:    trace.Visibility,
		Harness:       payload.harness(),
		EventCount:    state.EventCount,
		Uploaded:      len(pending),
		SelectedBy:    subject.selectedBy,
		SharedThrough: readAt,
	}
	if uploaded.Batches > 0 {
		result.EventCount = uploaded.EventCount
	}
	result.sharedAt = state.CreatedAt
	if err := recordShareEvent(subject.session, result, true); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "warning: the trace was refreshed, but the runtime log was not updated: %v\n", err)
	}
	return printShareResult(cmd, result)
}

func validateShareFlags(cmd *cobra.Command) error {
	if !asymptoteobserve.ValidShareVisibility(shareOpts.visibility) {
		return fmt.Errorf("--visibility must be public, direct or private, not %q", shareOpts.visibility)
	}
	if shareOpts.list {
		switch {
		case shareOpts.session != "" || shareOpts.sourcePath != "" || shareOpts.current:
			return errors.New("--list shows candidates; combine it with --cwd or --harness, not --session, --source-path or --current")
		case shareOpts.printOnly():
			return errors.New("--list and --print cannot be combined")
		case shareOpts.follow:
			return errors.New("--list and --follow cannot be combined")
		}
	}
	if shareOpts.follow && shareOpts.printOnly() {
		return errors.New("--follow uploads; it cannot be combined with --print")
	}
	if shareOpts.limit < 0 {
		return errors.New("--limit cannot be negative")
	}
	return nil
}

func shareHarness() (string, error) {
	value := strings.TrimSpace(shareOpts.harness)
	if value == "" || strings.EqualFold(value, "auto") {
		return "", nil
	}
	return handoff.ParseHarness(value)
}

func shareLogPath() string {
	return lifecycle.ResolveRuntimeLog(true, shareOpts.logPath).EffectiveLogPath
}

func shareStoreDirs() (handoff.StoreDirs, error) {
	dirs := handoff.StoreDirs{}
	for _, entry := range shareOpts.storeDirs {
		name, dir, ok := strings.Cut(entry, "=")
		if !ok || strings.TrimSpace(name) == "" || dir == "" {
			return nil, fmt.Errorf("--store-dir %q: want <runtime>=<path>", entry)
		}
		harness, err := handoff.ParseHarness(name)
		if err != nil {
			return nil, fmt.Errorf("--store-dir %q: %w", entry, err)
		}
		abs, err := filepath.Abs(dir)
		if err != nil {
			return nil, err
		}
		dirs[harness] = abs
	}
	return dirs, nil
}

// shareDirectory is the directory --cwd names, absolute, or the current one.
func shareDirectory() (string, error) {
	dir := shareOpts.cwd
	if strings.TrimSpace(dir) == "" {
		dir = "."
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("resolve --cwd %s: %w", dir, err)
	}
	return abs, nil
}

// sharedTrace finds the session's trace on beacon.sh: under the payload's external id, else under
// an id an earlier share of the session used (sharePayload.earlierIDs), which the payload then goes
// to, so a session shared before its runtime's name had one spelling goes on updating the trace it
// was shared as. The caller lines a found trace up with this copy of the session (alignShare).
func sharedTrace(ctx context.Context, client *account.ShareClient, payload sharePayload) (sharePayload, *asymptoteobserve.ShareTraceStateV1, bool, error) {
	for _, id := range payload.traceIDs() {
		state, found, err := client.GetTrace(ctx, id)
		if err != nil {
			return payload, nil, false, err
		}
		if found {
			payload.ExternalID = id
			return payload, state, true, nil
		}
	}
	return payload, nil, false, nil
}

// keepSharedTitle leaves an existing trace's title alone unless --title names a new one: the
// derived title would otherwise replace one set with --title or renamed on beacon.sh. An omitted
// title keeps the stored one, as an omitted visibility does.
func keepSharedTitle(cmd *cobra.Command, payload *sharePayload) {
	if f := cmd.Flags().Lookup("title"); f == nil || !f.Changed {
		payload.Trace.Title = ""
	}
}

// shareSubject is a session to share and, when it came from the runtime log, every capture path's
// report of its events, in the order they were written (handoff.LogSessionReports).
type shareSubject struct {
	session   handoff.Session
	fromLog   bool
	logEvents []schema.Event
	// selectedBy says how the session was chosen (see shareResult.SelectedBy).
	selectedBy string
	// alternate reads the session from its store the other way its runtime's source can
	// (handoff.AlternateEvents): the way that names the events of the trace being continued.
	alternate bool
}

func shareSourceNote(subject shareSubject) string {
	if subject.fromLog {
		return " from Beacon's runtime log"
	}
	return ""
}

// resolveShareSubject finds the session to share: by id (prefix ok), by its store file, or as the
// most recent session in a directory. Stores come first, then the runtime log.
func resolveShareSubject(harness, id string) (shareSubject, error) {
	dirs, err := shareStoreDirs()
	if err != nil {
		return shareSubject{}, err
	}
	sources := handoffSources(dirs)
	switch {
	case id != "":
		subject, err := resolveShareID(sources, harness, id)
		subject.selectedBy = "session"
		return subject, err
	case strings.TrimSpace(shareOpts.sourcePath) != "":
		subject, err := resolveShareSourcePath(sources, harness, shareOpts.sourcePath)
		subject.selectedBy = "source_path"
		return subject, err
	default:
		return resolveShareCurrent(sources, harness)
	}
}

// resolveShareID finds a session by id or unique prefix: in the runtimes' stores, then in the
// runtime log.
func resolveShareID(sources []handoff.Source, harness, id string) (shareSubject, error) {
	session, findErr := handoff.Find(sources, harness, id)
	if findErr == nil {
		return shareSubject{session: session}, nil
	}
	// A prefix that names several sessions is the person's to narrow: falling back to the log
	// would share whichever of them the log happens to hold.
	var ambiguous *handoff.AmbiguousError
	if errors.As(findErr, &ambiguous) {
		return shareSubject{}, findErr
	}
	// Not in any store, or a store could not be read: the runtime log may have the session.
	var notFound *handoff.NotFoundError
	isNotFound := errors.As(findErr, &notFound)
	logPath := shareLogPath()
	session, events, found, err := handoff.LogSessionReports(logPath, id, harness)
	if err != nil {
		if !isNotFound {
			return shareSubject{}, findErr
		}
		return shareSubject{}, fmt.Errorf("read runtime log %s: %w", logPath, err)
	}
	if !found || (harness != "" && session.Harness != harness) {
		if !isNotFound {
			return shareSubject{}, findErr
		}
		return shareSubject{}, fmt.Errorf("%w; not in the runtime log %s either (`beacon share --list` shows what is available)", notFound, logPath)
	}
	return shareSubject{session: session, fromLog: true, logEvents: events}, nil
}

// resolveShareCurrent finds the session this command runs inside, in order:
//
//  1. BEACON_SESSION_ID (with BEACON_HARNESS), which the Claude Code hook exports to the agent's
//     shell. Skipped under --cwd, which names another directory, and when --harness names another
//     runtime (a Codex started from a Claude Code shell inherits Claude's variables), and refused
//     without --harness when something here contradicts them (shareEnvContradiction). An id that is
//     set but cannot be found, or set with a missing or unknown BEACON_HARNESS, is an error rather
//     than a reason to share some other session.
//  2. The session a Beacon hook last saw in the directory, from the active-session record.
//  3. The most recent session in the directory.
func resolveShareCurrent(sources []handoff.Source, harness string) (shareSubject, error) {
	dir, err := shareDirectory()
	if err != nil {
		return shareSubject{}, err
	}
	if strings.TrimSpace(shareOpts.cwd) == "" {
		if id := strings.TrimSpace(shareGetenv(shareSessionEnv)); id != "" {
			// The two variables name one session together. A runtime name that is missing or
			// unknown is an error, never a reason to share some other session; only --harness naming
			// a different runtime passes over them on purpose.
			rawHarness := strings.TrimSpace(shareGetenv(shareHarnessEnv))
			if rawHarness == "" {
				return shareSubject{}, fmt.Errorf("%s=%s is set but %s is not; set both, or name the session with --session", shareSessionEnv, id, shareHarnessEnv)
			}
			envHarness, herr := handoff.ParseHarness(rawHarness)
			if herr != nil {
				return shareSubject{}, fmt.Errorf("%s=%q: %w", shareHarnessEnv, rawHarness, herr)
			}
			if harness == "" || envHarness == harness {
				subject, err := resolveShareID(sources, envHarness, id)
				if err != nil {
					return shareSubject{}, fmt.Errorf("%s=%s names this session, but it cannot be read yet: %w", shareSessionEnv, id, err)
				}
				// Without --harness the variables are only a claim: a runtime started from a Claude
				// Code shell (Codex, OpenCode, Cursor) inherits them, and sharing them would publish
				// the parent's session. Refuse when anything here contradicts them.
				if harness == "" {
					if err := shareEnvContradiction(sources, dir, subject); err != nil {
						return shareSubject{}, err
					}
				}
				subject.selectedBy = "env"
				return subject, nil
			}
		}
	}
	candidates, err := shareCandidates(sources, harness, dir, 1)
	if err != nil {
		return shareSubject{}, err
	}
	if entry, ok := shareActiveSession(dir, harness); ok && shareActiveIsNewest(entry, candidates) {
		// A record whose session cannot be read (a runtime Beacon reads only from the log, whose
		// events have rotated away) falls through to the directory's most recent session.
		if subject, err := resolveShareID(sources, entry.Harness, entry.SessionID); err == nil {
			subject.selectedBy = "active"
			return subject, nil
		}
	}
	if len(candidates) == 0 {
		return shareSubject{}, shareNoSessionError(sources, harness, dir)
	}
	// A session listed by its runtime's store is read from that store; one the store has lost or
	// cannot read since falls back to the log when its events are read (shareEvents). A session
	// only the log listed is read from the log: its store may be unreadable.
	candidate := candidates[0]
	if !candidate.FromLog && handoff.ReadsStore(candidate.Harness) {
		return shareSubject{session: candidate, selectedBy: "recent"}, nil
	}
	subject, err := resolveShareLog(candidate)
	subject.selectedBy = "recent"
	return subject, err
}

// shareEnvContradiction is the error when the session BEACON_SESSION_ID names may not be the one
// this command runs inside: it ran in another directory (neither this one nor a parent of it), or
// another runtime has worked in this directory since that session was last active, which is what an
// agent started from that session's shell looks like. Refusing is safer than guessing which
// session to publish; --harness or --session settles it.
func shareEnvContradiction(sources []handoff.Source, dir string, subject shareSubject) error {
	session := subject.session
	advice := "pass --harness <runtime> for the runtime you are in, or --session <id>"
	if session.Directory != "" && !handoff.DirectoryWithin(dir, session.Directory) {
		return fmt.Errorf("%s=%s names %s session %s, which ran in %s, not in %s or a directory above it; a runtime started from that session's shell inherits its variables: %s",
			shareSessionEnv, session.ID, session.Harness, session.ID, session.Directory, dir, advice)
	}
	newer := func(harness, id string, at time.Time) error {
		return fmt.Errorf("%s=%s names %s session %s, but %s session %s worked in %s more recently (%s); a runtime started from a %s shell inherits its variables: %s",
			shareSessionEnv, session.ID, session.Harness, session.ID, harness, id, dir, at.Local().Format(time.RFC3339), session.Harness, advice)
	}
	if entries, err := activesession.Read(shareActiveSessionsPath()); err == nil {
		now := shareNow()
		for _, e := range entries {
			if !handoff.SameDirectory(e.WorkingDirectory, dir) || now.Sub(e.LastSeen) > shareActiveMaxAge {
				continue
			}
			name, err := handoff.ParseHarness(e.Harness)
			if err != nil || name == session.Harness || !e.LastSeen.After(session.UpdatedAt) {
				continue
			}
			return newer(name, e.SessionID, e.LastSeen)
		}
	}
	candidates, _ := shareCandidates(sources, "", dir, 0)
	for _, c := range candidates {
		if c.Harness != session.Harness && c.UpdatedAt.After(session.UpdatedAt) {
			return newer(c.Harness, c.ID, c.UpdatedAt)
		}
	}
	return nil
}

// shareActiveIsNewest reports whether the active-session entry may stand for this directory's
// session: only hooks write the record, so a runtime Beacon sees only through OTLP or a store (an
// OTLP-only or poll runtime) never updates it, and an older entry would otherwise win over that
// runtime's newer session. The entry is used when it is the newest candidate itself, or was seen at
// least as recently as the newest candidate was updated.
func shareActiveIsNewest(entry activesession.Entry, candidates []handoff.Session) bool {
	if len(candidates) == 0 {
		return true
	}
	newest := candidates[0]
	if newest.Harness == entry.Harness && newest.ID == entry.SessionID {
		return true
	}
	return !entry.LastSeen.Before(newest.UpdatedAt)
}

func resolveShareLog(session handoff.Session) (shareSubject, error) {
	logPath := shareLogPath()
	found, events, ok, err := handoff.LogSessionReports(logPath, session.ID, session.Harness)
	if err != nil {
		return shareSubject{}, fmt.Errorf("read runtime log %s: %w", logPath, err)
	}
	if !ok {
		return shareSubject{}, fmt.Errorf("%s session %s is not in the runtime log %s", session.Harness, session.ID, logPath)
	}
	return shareSubject{session: found, fromLog: true, logEvents: events}, nil
}

func resolveShareSourcePath(sources []handoff.Source, harness, path string) (shareSubject, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return shareSubject{}, err
	}
	if _, err := os.Stat(abs); err != nil {
		return shareSubject{}, fmt.Errorf("--source-path %s: %w", path, err)
	}
	resolved, _ := filepath.EvalSymlinks(abs)
	sessions, listErr := handoff.List(sources, handoff.Filter{Harness: harness, IncludeSubagents: true})
	for _, session := range sessions {
		if session.SourcePath == "" {
			continue
		}
		if session.SourcePath == abs || (resolved != "" && evalSymlinks(session.SourcePath) == resolved) {
			return shareSubject{session: session}, nil
		}
	}
	if listErr != nil {
		return shareSubject{}, fmt.Errorf("no session store lists %s (some stores could not be read: %v)", path, listErr)
	}
	return shareSubject{}, fmt.Errorf("no session store Beacon reads lists %s as a session file", path)
}

func evalSymlinks(path string) string {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return path
	}
	return resolved
}

// shareActiveSession is the session a Beacon hook last saw in dir, limited to harness when it is
// set, from the active-session record. Entries older than shareActiveMaxAge are ignored.
func shareActiveSession(dir, harness string) (activesession.Entry, bool) {
	entries, err := activesession.Read(shareActiveSessionsPath())
	if err != nil {
		return activesession.Entry{}, false
	}
	now := shareNow()
	for _, e := range entries {
		if !handoff.SameDirectory(e.WorkingDirectory, dir) || now.Sub(e.LastSeen) > shareActiveMaxAge {
			continue
		}
		name, err := handoff.ParseHarness(e.Harness)
		if err != nil || (harness != "" && name != harness) {
			continue
		}
		e.Harness = name
		return e, true
	}
	return activesession.Entry{}, false
}

// shareNoSessionError explains that nothing ran in dir and names the most recent sessions anywhere,
// so the next command can name one.
func shareNoSessionError(sources []handoff.Source, harness, dir string) error {
	msg := fmt.Sprintf("no agent session found in %s", dir)
	all, _ := handoff.ListWithLog(sources, shareLogPath(), handoff.Filter{Harness: harness, Limit: 5})
	if len(all) == 0 {
		return errors.New(msg + "; Beacon has no sessions recorded yet (is `beacon endpoint install` set up for this runtime?)")
	}
	var b strings.Builder
	b.WriteString(msg + "; recent sessions elsewhere (pass one with --session, or use --cwd DIR):")
	for _, s := range all {
		fmt.Fprintf(&b, "\n  %s %s  %s", s.Harness, s.ID, s.Directory)
	}
	return errors.New(b.String())
}

// shareCandidates lists the sessions in dir, newest first: those in the runtimes' own stores, then
// sessions only Beacon's runtime log has. Each session carries FromLog so a log-only session (its
// store lost it, or cannot be read) is read from the log rather than sent back to its store. A
// store that cannot be read is skipped; only a log failure with no usable store result stops the
// listing.
func shareCandidates(sources []handoff.Source, harness, dir string, limit int) ([]handoff.Session, error) {
	sessions, err := handoff.ListWithLog(sources, shareLogPath(), handoff.Filter{Harness: harness, Directory: dir, Limit: limit})
	var logErr *handoff.LogReadError
	if len(sessions) == 0 && errors.As(err, &logErr) {
		return nil, fmt.Errorf("read %w", logErr)
	}
	return sessions, nil
}

func runShareList(cmd *cobra.Command, harness string) error {
	dirs, err := shareStoreDirs()
	if err != nil {
		return err
	}
	dir, err := shareDirectory()
	if err != nil {
		return err
	}
	sessions, err := shareCandidates(handoffSources(dirs), harness, dir, shareOpts.limit)
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	if shareOpts.jsonOutput {
		if sessions == nil {
			sessions = []handoff.Session{}
		}
		return json.NewEncoder(out).Encode(map[string]any{"ok": true, "data": map[string]any{"directory": dir, "sessions": sessions}})
	}
	printHandoffSessions(out, sessions, shareNow())
	return nil
}

// shareEvents reads the subject's events: from its runtime's store, or from the runtime log when the
// session came from there or its store has lost it since it was listed.
func shareEvents(subject shareSubject) (shareSubject, []schema.Event, error) {
	if subject.fromLog {
		return subject, subject.logEvents, nil
	}
	dirs, err := shareStoreDirs()
	if err != nil {
		return subject, nil, err
	}
	sources := handoffSources(dirs)
	var events []schema.Event
	if subject.alternate {
		var ok bool
		if events, ok, err = handoff.AlternateEvents(sources, subject.session); err == nil && !ok {
			// The session can no longer be read the other way: it is read the one way it can be.
			subject.alternate = false
		}
	}
	if !subject.alternate {
		events, err = handoff.Events(sources, subject.session)
	}
	if err == nil {
		return subject, events, nil
	}
	// The store lost the session, or cannot be read (locked, corrupt, no permission): the runtime
	// log may still have it.
	logSubject, logErr := resolveShareLog(subject.session)
	if logErr == nil && !errors.Is(err, handoff.ErrNotFound) && !shareHasProjectable(logSubject.logEvents) {
		// The log holds nothing of the session but Beacon's own bookkeeping (a session.shared
		// record from an earlier upload): it is no copy of the session, so the store's error stands.
		logErr = fmt.Errorf("%s session %s is not in the runtime log %s", subject.session.Harness, subject.session.ID, shareLogPath())
	}
	if logErr != nil {
		if errors.Is(err, handoff.ErrNotFound) {
			return subject, nil, logErr
		}
		return subject, nil, fmt.Errorf("read %s session %s: %w (and the runtime log: %v)", subject.session.Harness, subject.session.ID, err, logErr)
	}
	return logSubject, logSubject.logEvents, nil
}

// shareHasProjectable reports whether events hold activity of the session's own
// (asymptoteobserve.SessionActivity): a session without any is empty in the dashboard too, and has
// nothing to share.
func shareHasProjectable(events []schema.Event) bool {
	for _, event := range events {
		if asymptoteobserve.SessionActivity(event) {
			return true
		}
	}
	return false
}

// sharePlan is one upload of a session: the copy of it that was read (subject, with its events),
// what this endpoint's forwarding does with content, and the key the trace names its events under
// (nil: by their own ids; see share_ids.go).
type sharePlan struct {
	subject    shareSubject
	events     []schema.Event
	fwd        shareForwarding
	key        []byte
	deidentify bool
}

// prepareShare reads subject's events and plans their upload under the key proposedShareKey gives
// the trace; alignShare settles it against what beacon.sh holds before anything is added to an
// existing trace.
func prepareShare(subject shareSubject) (sharePlan, error) {
	subject, events, err := shareEvents(subject)
	if err != nil {
		return sharePlan{}, err
	}
	fwd := currentShareForwarding()
	externalID := asymptoteobserve.ShareExternalID(subject.session.Harness, subject.session.ID)
	earlierIDs := asymptoteobserve.ShareEarlierExternalIDs(subject.session.Harness, subject.session.ID, events)
	recordedDeid, err := recordedShareDeidentify(externalID, earlierIDs...)
	if err != nil {
		return sharePlan{}, err
	}
	endpointDeid := false
	if !fwd.metadataOnly {
		deidCfg, err := shareDeidentifyConfig()
		if err != nil {
			return sharePlan{}, fmt.Errorf("read de-identification config: %w", err)
		}
		endpointDeid = deidCfg.Enabled
	}
	deidentify := shareOpts.deidentify || recordedDeid || endpointDeid
	// De-identified shares key event IDs just like keyed Metadata-only so plain event IDs
	// derived from raw PII-bearing lines are never published.
	key, err := proposedShareKey(externalID, fwd, deidentify && !fwd.metadataOnly)
	if err != nil {
		return sharePlan{}, err
	}
	return sharePlan{
		subject:    subject,
		events:     events,
		fwd:        fwd,
		key:        key,
		deidentify: deidentify,
	}, nil
}

// payload builds what the plan uploads. A Metadata-only endpoint shares what its forwarding leaves
// of each event, with digests and sizes as its metadata hash mode writes them (keyed under the
// trace's key), so publishing a session never sends more than the endpoint's privacy mode allows.
func (p sharePlan) payload() (sharePayload, error) {
	session, events := p.subject.session, p.events
	var metadata *asymptoteobserve.MetadataDigest
	if p.fwd.metadataOnly {
		var err error
		if metadata, err = asymptoteobserve.NewMetadataDigest(p.fwd.hash, p.key); err != nil {
			return sharePayload{}, err
		}
	}
	metadataOnly := metadata != nil
	var deidentifier *asymptoteobserve.Deidentifier
	if !metadataOnly {
		deidCfg, err := shareDeidentifyConfig()
		if err != nil {
			return sharePayload{}, fmt.Errorf("read de-identification config: %w", err)
		}
		if p.deidentify || shareOpts.deidentify {
			deidCfg.Enabled = true
		}
		if deidCfg.Enabled {
			// Clear any local endpoint PlaceholderKey for shared bundles so BuildShareBundle uses
			// clean chronological [PERSON_1] placeholders and clears pre-deidentification hashes
			// (event IDs are already keyed under the trace's share key).
			deidCfg.PlaceholderKey = ""
			if deidentifier, err = asymptoteobserve.NewDeidentifier(deidCfg); err != nil {
				return sharePayload{}, fmt.Errorf("configure de-identification: %w", err)
			}
		}
	}
	eventIDs, err := shareIDDigest(p.key)
	if err != nil {
		return sharePayload{}, err
	}
	bundle := asymptoteobserve.BuildShareBundle(events, asymptoteobserve.ShareOptions{
		WorkingDirectory: session.Directory,
		BeaconVersion:    version.GetVersion(),
		GeneratedAt:      shareNow(),
		Metadata:         metadata,
		Deidentify:       deidentifier,
		EventIDs:         eventIDs,
	})
	if len(bundle.Events) == 0 {
		return sharePayload{}, fmt.Errorf("%s session %s %w", session.Harness, session.ID, errShareNothingYet)
	}
	// Visibility is set only when the person names one, so a re-share keeps the trace's own.
	trace := asymptoteobserve.NewShareTrace(bundle, "")
	if trace.Summary.Harness.Name == "" {
		trace.Summary.Harness.Name = session.Harness
	}
	if name := asymptoteobserve.NormalizeHarnessName(trace.Summary.Harness.Name); name != "" {
		trace.Summary.Harness.Name = name
	}
	switch {
	case strings.TrimSpace(shareOpts.title) != "":
		trace.Title = asymptoteobserve.ShareTitle(shareOpts.title)
	case metadataOnly:
		// Most runtimes title a session with its first prompt, which Metadata-only keeps off the
		// trace like every other prompt. Only a title the person typed is sent.
		trace.Title = ""
	default:
		if title := asymptoteobserve.ShareTitle(session.Title); title != "" {
			title = asymptoteobserve.RedactString(title)
			if deidentifier != nil {
				title, _ = deidentifier.DeidentifyString(asymptoteobserve.DeidentifySessionKey(trace.Summary.Harness.Name, session.ID), title)
			}
			trace.Title = title
		}
	}
	shareSummaryFromSession(&trace.Summary, session)
	if session.Subagent && session.ParentID != "" {
		trace.RelatedTo = asymptoteobserve.ShareExternalID(session.Harness, session.ParentID)
		trace.RelationshipType = asymptoteobserve.ShareRelationshipSubagent
	} else {
		trace.RelatedTo, trace.RelationshipType = asymptoteobserve.ShareRelation(events)
	}
	// The trace's token total is counted as the local trace's is (dashboard.TraceTokenUsage): the
	// token aggregator resolves cumulative metric series and live-versus-backfill overlap. Cost is
	// what runtimes reported, never an estimate.
	trace.Summary.TokenUsage = dashboard.TraceTokenUsage(events)
	return sharePayload{
		ExternalID: asymptoteobserve.ShareExternalID(session.Harness, session.ID),
		Trace:      trace,
		Events:     bundle.Events,
		earlierIDs: asymptoteobserve.ShareEarlierExternalIDs(session.Harness, session.ID, events),
	}, nil
}

// shareSummaryFromSession fills what the events did not say from the session listing and the
// repository it ran in: its branch, its origin remote (credentials removed), and the project's name
// from that remote when the events named only the directory.
func shareSummaryFromSession(summary *asymptoteobserve.TraceSummaryV1, session handoff.Session) {
	repo := summary.Repository
	if repo == nil {
		repo = &asymptoteobserve.TraceRepositoryV1{}
	}
	if repo.Branch == "" {
		repo.Branch = asymptoteobserve.ShareBranch(session.Branch)
	}
	if repo.RemoteURL == "" && session.Directory != "" {
		repo.RemoteURL = asymptoteobserve.ShareRemoteURL(shareGitRemote(session.Directory))
		if summary.Project == nil || summary.Project.Name == filepath.Base(session.Directory) {
			if name := strings.TrimSuffix(lastURLSegment(repo.RemoteURL), ".git"); name != "" {
				summary.Project = &asymptoteobserve.TraceProjectV1{Name: name}
			}
		}
	}
	if *repo == (asymptoteobserve.TraceRepositoryV1{}) {
		summary.Repository = nil
	} else {
		summary.Repository = repo
	}
}

func lastURLSegment(value string) string {
	value = strings.TrimRight(value, "/")
	if i := strings.LastIndexAny(value, "/:"); i >= 0 {
		return value[i+1:]
	}
	return ""
}

// gitRemoteForDir reads the origin remote of the repository at dir, or "" when there is none. It
// is a local read of git's config; nothing is fetched.
func gitRemoteForDir(dir string) string {
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", "-C", dir, "config", "--get", "remote.origin.url").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func confirmPublicShare(errOut io.Writer, session handoff.Session, events int) error {
	if !shareIsTTY() || isCIEnvironment() {
		return errors.New("a public trace is listed for anyone to find; pass --yes to share publicly without a terminal to confirm")
	}
	fmt.Fprintf(errOut, "Share %s session %s (%d events) publicly? Anyone can find and read it in Discover. [y/N] ", session.Harness, session.ID, events)
	if !confirmNo(shareStdin) {
		return errors.New("not shared")
	}
	return nil
}

func newShareClient() (*account.ShareClient, error) {
	cred, err := account.ResolveShareCredential(account.ResolveShareCredentialOptions{
		Key:     shareOpts.key,
		BaseURL: shareOpts.authURL,
		Load:    shareAccountLoad,
		Getenv:  shareGetenv,
		Now:     shareNow(),
	})
	if err != nil {
		return nil, err
	}
	return account.NewShareClient(cred, shareHTTPClient)
}

func parseShareExternalID(value string) (harness, sessionID string, ok bool) {
	name, rest, found := strings.Cut(value, ":")
	if !found || rest == "" || strings.HasPrefix(rest, "sha256-") || !asymptoteobserve.ValidShareExternalID(value) {
		return "", "", false
	}
	h, err := handoff.ParseHarness(name)
	if err != nil {
		return "", "", false
	}
	return h, rest, true
}

// recordShareEvent writes the session.shared event into the session's own timeline, with the
// sharing fields the trace list reads (shared_url, visibility, shared_at, last_refreshed_at).
func recordShareEvent(session handoff.Session, result shareResult, refresh bool) error {
	event := shareRecordEvent(session, result, refresh, shareNow())
	_, err := writer.AppendEvent(event, writer.Options{Path: shareLogPath(), UserMode: true})
	return err
}

func shareRecordEvent(session handoff.Session, result shareResult, refresh bool, now time.Time) schema.Event {
	verb := "shared"
	if refresh {
		verb = "refreshed"
	}
	event := schema.NewEvent(schema.NewEventOptions{
		Action:       asymptoteobserve.ActionSessionShared,
		Category:     "session",
		Severity:     schema.SeverityInfo,
		AgentVersion: version.GetVersion(),
		Harness:      schema.HarnessInfo{Name: session.Harness},
		Fidelity:     asymptoteobserve.FidelityInferred,
		Message:      fmt.Sprintf("session %s to beacon.sh (%s, %d events)", verb, result.Visibility, result.EventCount),
	})
	event.Timestamp = schema.FormatTimestamp(now)
	event.Session = &schema.SessionInfo{ID: session.ID, WorkingDirectory: session.Directory}
	stamp := now.UTC().Format(time.RFC3339)
	event.Raw = map[string]interface{}{
		"shared_url":        result.SharedURL,
		"visibility":        result.Visibility,
		"shared_trace_id":   result.TraceID,
		"external_id":       result.ExternalID,
		"last_refreshed_at": stamp,
	}
	if !refresh {
		event.Raw["shared_at"] = stamp
	} else if created, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(result.sharedAt)); err == nil {
		// A refresh keeps the share date: the trace's creation on beacon.sh, which also stands in
		// for a first record that has rotated out of the log.
		event.Raw["shared_at"] = created.UTC().Format(time.RFC3339)
	}
	if !result.SharedThrough.IsZero() {
		event.Raw["shared_through"] = schema.FormatTimestamp(result.SharedThrough)
	}
	return event
}

func printShareResult(cmd *cobra.Command, result shareResult) error {
	out := cmd.OutOrStdout()
	if shareOpts.jsonOutput {
		return json.NewEncoder(out).Encode(map[string]any{"ok": true, "data": result})
	}
	fmt.Fprintln(out, result.SharedURL)
	fmt.Fprintf(cmd.ErrOrStderr(), "%s, %d events (%d sent). External id: %s\n", result.Visibility, result.EventCount, result.Uploaded, result.ExternalID)
	return nil
}

// loadShareDeidentifyConfig reads optional de-identification settings from the local endpoint
// config (user config first, then system config), falling back to the readable deidentify.json
// sidecar when a system config.json is root-only. A corrupt or unreadable sidecar returns an
// error so beacon share fails closed rather than silently uploading raw PII.
func loadShareDeidentifyConfig() (asymptoteobserve.DeidentifyConfig, error) {
	for _, userMode := range []bool{true, false} {
		cfg, enabled, err := asymptoteobserve.LoadDeidentifyConfigForReader(endpointconfig.ConfigPath(userMode))
		if err != nil {
			if enabled {
				return asymptoteobserve.DeidentifyConfig{}, err
			}
			continue
		}
		if enabled {
			return cfg, nil
		}
		// Even when disabled in config.json, inherit custom terms/patterns if present for an
		// explicit `beacon share --deidentify` run.
		if rawCfg, loadErr := endpointconfig.Load(userMode); loadErr == nil && rawCfg.Deidentify != nil {
			return *rawCfg.Deidentify, nil
		}
	}
	return asymptoteobserve.DeidentifyConfig{}, nil
}
