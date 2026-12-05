package cmd

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/account"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/feedback"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/onboarding"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/telemetry"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/version"
)

// `beacon feedback` sends the Beacon team a bug report or feedback that a coding agent drafted with
// the person it works for. The agent writes the answers to a file (`beacon feedback schema` says
// which), shows the person exactly what will be sent (`send --print`), and sends it only after they
// say yes (`send --yes`); at a terminal, `send` asks itself. The CLI adds its own version and
// environment, redacts secrets and the home directory from every answer, and posts the report to
// Beacon Cloud. It is an explicit, user-confirmed request: no hook, plugin or background job sends
// one, and the telemetry opt-outs refuse it.

// feedbackIssuesURL is where a person who has opted out of telemetry can report instead.
const feedbackIssuesURL = "https://github.com/Asymptote-Labs/agent-beacon/issues"

// feedbackMaxDraftBytes bounds the draft file read. The largest valid draft is well under it.
const feedbackMaxDraftBytes = 256 << 10

var (
	feedbackAccountLoad                  = account.Load
	feedbackHTTPClient                   = &http.Client{Timeout: 30 * time.Second}
	feedbackNow                          = time.Now
	feedbackGetenv                       = os.Getenv
	feedbackIsTTY                        = func() bool { return isTerminal(os.Stdin) }
	feedbackStdin              io.Reader = os.Stdin
	feedbackHome                         = os.UserHomeDir
	feedbackLoadEndpointConfig           = endpointconfig.Load
	feedbackEnvironment                  = currentFeedbackEnvironment
)

type feedbackOptions struct {
	file      string
	print     bool
	yes       bool
	anonymous bool
	json      bool
	authURL   string
	kind      string

	attachShare  bool
	shareSession string
	shareHarness string
}

var feedbackOpts feedbackOptions

var feedbackCmd = &cobra.Command{
	Use:   "feedback",
	Short: "Send the Beacon team a bug report or feedback",
	Long: `Send the Beacon team a bug report or feedback.

A coding agent usually drafts the report with you: it writes the answers to a JSON file
(see "beacon feedback schema"), shows you exactly what will be sent with
"beacon feedback send --file <draft> --print", and sends it with --yes once you agree.
The CLI adds its version and environment (never paths, hostnames or names), redacts secrets
and your home directory from every answer, and posts the report to Beacon Cloud.

Reports are sent anonymously unless you are signed in with "beacon login" and the sign-in
allows sending feedback. BEACON_TELEMETRY=0 and DO_NOT_TRACK turn sending off; open a
GitHub issue instead.`,
}

var feedbackSchemaCmd = &cobra.Command{
	Use:          "schema",
	Short:        "Print the questions a report answers",
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runFeedbackSchema(cmd.OutOrStdout())
	},
}

var feedbackSendCmd = &cobra.Command{
	Use:   "send --file <draft.json>",
	Short: "Review and send a drafted report",
	Long: `Review and send a drafted report.

The draft is one JSON object: "kind" ("bug" or "general") and that kind's answers by name.
--print shows the exact report and sends nothing. --yes sends without asking, for an agent
whose person has already approved what --print showed; without it, send asks at a terminal
and refuses elsewhere.

--attach-share first shares the agent session the report is about to beacon.sh, as
"beacon share" would (the session this command runs inside, or --share-session), and links
the trace to the report. --print names the session and how many events it holds; at a
terminal, sharing it is a question of its own. A new trace can be opened by anyone with its
link; a session already shared keeps its visibility.`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, _ []string) error {
		return runFeedbackSend(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr())
	},
}

func init() {
	feedbackSchemaCmd.Flags().StringVar(&feedbackOpts.kind, "kind", "", "Only this kind: bug or general")
	feedbackSchemaCmd.Flags().BoolVar(&feedbackOpts.json, "json", false, "Print JSON")

	feedbackSendCmd.Flags().StringVar(&feedbackOpts.file, "file", "", "The draft JSON file, or - for standard input")
	feedbackSendCmd.Flags().BoolVar(&feedbackOpts.print, "print", false, "Show the exact report and send nothing")
	feedbackSendCmd.Flags().BoolVar(&feedbackOpts.yes, "yes", false, "Send without asking (the person approved the report --print showed)")
	feedbackSendCmd.Flags().BoolVar(&feedbackOpts.anonymous, "anonymous", false, "Send without the Beacon sign-in")
	feedbackSendCmd.Flags().BoolVar(&feedbackOpts.json, "json", false, "Print JSON")
	feedbackSendCmd.Flags().StringVar(&feedbackOpts.authURL, "auth-url", "", "Beacon service to send to (defaults to BEACON_AUTH_URL, then https://beacon.sh)")
	feedbackSendCmd.Flags().BoolVar(&feedbackOpts.attachShare, "attach-share", false, "Share the agent session to beacon.sh first and link it to the report")
	feedbackSendCmd.Flags().StringVar(&feedbackOpts.shareSession, "share-session", "", "With --attach-share, the session id (or a unique prefix) to share instead of the current one")
	feedbackSendCmd.Flags().StringVar(&feedbackOpts.shareHarness, "share-harness", "", "With --attach-share, only sessions of this runtime")
	_ = feedbackSendCmd.MarkFlagRequired("file")

	feedbackCmd.AddCommand(feedbackSchemaCmd, feedbackSendCmd)
	rootCmd.AddCommand(feedbackCmd)
}

// feedbackSchema is what `beacon feedback schema --json` prints.
type feedbackSchema struct {
	Schema string               `json:"schema"`
	Kinds  []feedbackSchemaKind `json:"kinds"`
}

type feedbackSchemaKind struct {
	Kind   string                `json:"kind"`
	Fields []feedbackSchemaField `json:"fields"`
}

type feedbackSchemaField struct {
	Name       string `json:"name"`
	Label      string `json:"label"`
	Help       string `json:"help"`
	Required   bool   `json:"required"`
	MaxChars   int    `json:"max_chars"`
	SingleLine bool   `json:"single_line"`
}

func runFeedbackSchema(out io.Writer) error {
	kinds := feedback.Kinds
	if feedbackOpts.kind != "" {
		if _, err := feedback.Fields(feedbackOpts.kind); err != nil {
			return err
		}
		kinds = []string{feedbackOpts.kind}
	}
	schema := feedbackSchema{Schema: feedback.SchemaVersion}
	for _, kind := range kinds {
		fields, _ := feedback.Fields(kind)
		entry := feedbackSchemaKind{Kind: kind}
		for _, f := range fields {
			entry.Fields = append(entry.Fields, feedbackSchemaField{Name: f.Name, Label: f.Label, Help: f.Help, Required: f.Required, MaxChars: f.MaxRunes, SingleLine: f.SingleLine})
		}
		schema.Kinds = append(schema.Kinds, entry)
	}
	if feedbackOpts.json {
		return writeIndentedJSON(out, schema)
	}
	fmt.Fprintln(out, `A draft is one JSON object: {"kind": "<kind>", "<field>": "<answer>", ...}.`)
	for _, kind := range schema.Kinds {
		fmt.Fprintf(out, "\nkind %q\n", kind.Kind)
		for _, f := range kind.Fields {
			need := "optional"
			if f.Required {
				need = "required"
			}
			shape := fmt.Sprintf("at most %d characters", f.MaxChars)
			if f.SingleLine {
				shape += ", one line"
			}
			fmt.Fprintf(out, "  %-9s %s (%s, %s)\n            %s\n", f.Name, f.Label, need, shape, f.Help)
		}
	}
	return nil
}

// feedbackPrinted is what `send --print --json` prints.
type feedbackPrinted struct {
	Destination string          `json:"destination"`
	Sender      string          `json:"sender"`
	Anonymous   string          `json:"anonymous_reason,omitempty"`
	Review      string          `json:"review"`
	Payload     json.RawMessage `json:"payload"`
	// Share is the session --attach-share would share first.
	Share *feedbackShareSummary `json:"share,omitempty"`
}

// feedbackSent is what `send --json` prints after sending.
type feedbackSent struct {
	ID         string `json:"id"`
	ReportID   string `json:"report_id"`
	Attributed bool   `json:"attributed"`
	Duplicate  bool   `json:"duplicate"`
	SharedURL  string `json:"shared_url,omitempty"`
}

func runFeedbackSend(ctx context.Context, out, errOut io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	optedOut := telemetry.OptedOut(feedbackGetenv)
	if optedOut && !feedbackOpts.print {
		return fmt.Errorf("feedback is not sent while telemetry is turned off (%s or %s); open an issue at %s instead", telemetry.EnvTelemetry, telemetry.EnvDoNotTrack, feedbackIssuesURL)
	}
	if feedbackOpts.print && feedbackOpts.yes {
		return errors.New("--print sends nothing; drop --print to send with --yes")
	}
	if !feedbackOpts.attachShare && (feedbackOpts.shareSession != "" || feedbackOpts.shareHarness != "") {
		return errors.New("--share-session and --share-harness go with --attach-share")
	}
	data, err := readFeedbackDraft(feedbackOpts.file)
	if err != nil {
		return err
	}
	draft, err := feedback.ParseDraft(data)
	if err != nil {
		return fmt.Errorf("draft %s: %w", feedbackDraftName(feedbackOpts.file), err)
	}
	sender, err := account.ResolveFeedbackSender(account.ResolveFeedbackSenderOptions{
		BaseURL:   feedbackOpts.authURL,
		Anonymous: feedbackOpts.anonymous,
		Load:      feedbackAccountLoad,
		Getenv:    feedbackGetenv,
		Now:       feedbackNow(),
	})
	if err != nil {
		return err
	}
	env := feedbackEnvironment()
	env.SignedIn = "no"
	if sender.Signed() {
		env.SignedIn = "yes"
	}
	home, _ := feedbackHome()
	report, err := feedback.Prepare(draft, feedback.PrepareOptions{Home: home, Environment: env})
	if err != nil {
		return fmt.Errorf("draft %s: %w", feedbackDraftName(feedbackOpts.file), err)
	}
	var share *feedbackShare
	if feedbackOpts.attachShare {
		if share, err = prepareFeedbackShare(sender); err != nil {
			return err
		}
		report.SharedTraceExternalID = share.payload.ExternalID
	}
	if key, err := feedbackReportIDKey(home); err == nil {
		report.ID = feedback.ReportIDFor(key, report)
	} else {
		// Without the key the report keeps its random id: it is still sent, but a --print before
		// the send shows a different id, and a resend is stored again.
		fmt.Fprintf(errOut, "warning: %v; this report gets a one-time id\n", err)
	}
	body, err := report.Wire()
	if err != nil {
		return err
	}
	destination := sender.APIBase + account.FeedbackPath
	if feedbackOpts.print {
		if feedbackOpts.json {
			printed := feedbackPrinted{Destination: destination, Sender: sender.String(), Anonymous: sender.Anonymous, Review: report.Review(), Payload: body}
			if share != nil {
				summary := share.summary()
				printed.Share = &summary
			}
			return writeIndentedJSON(out, printed)
		}
		fmt.Fprint(out, report.Review())
		if share != nil {
			fmt.Fprintf(out, "\nWould first share %s to %s and link it to the report. The send shares the session as it is then, which includes anything recorded after this review.\n", share.describe(), share.client.BaseURL())
		}
		fmt.Fprintf(out, "\nWould be sent to %s as %s.\n", destination, feedbackSenderPhrase(sender))
		if optedOut {
			fmt.Fprintf(out, "Telemetry is turned off, so this report will not be sent; open an issue at %s instead.\n", feedbackIssuesURL)
		} else {
			fmt.Fprintln(out, "Nothing was sent.")
		}
		return nil
	}
	if !feedbackOpts.yes {
		if feedbackOpts.file == "-" || !feedbackIsTTY() || onboarding.IsCIEnvironment(feedbackGetenv) {
			return errors.New("nothing was sent: show the report with --print, and once the person approves it, send it with --yes")
		}
		fmt.Fprint(errOut, report.Review())
		answers := bufio.NewReader(feedbackStdin)
		if share != nil {
			fmt.Fprintln(errOut)
			if !feedbackAsk(errOut, answers, fmt.Sprintf("Share %s to %s so the report can link it? Anyone with the link can open a new trace.", share.describe(), share.client.BaseURL())) {
				return errors.New("not sent: drop --attach-share to send the report without the session")
			}
		}
		fmt.Fprintln(errOut)
		if !feedbackAsk(errOut, answers, fmt.Sprintf("Send this report to %s as %s?", destination, feedbackSenderPhrase(sender))) {
			return errors.New("not sent")
		}
	}
	if share != nil {
		externalID, url, err := share.upload(ctx, errOut)
		if err != nil {
			return err
		}
		report.SharedTraceExternalID, report.SharedTraceURL = externalID, url
		if body, err = report.Wire(); err != nil {
			return err
		}
	}
	result, err := account.SendFeedback(ctx, sender, body, feedbackHTTPClient)
	if err != nil {
		return err
	}
	if feedbackOpts.json {
		return writeIndentedJSON(out, feedbackSent{ID: result.ID, ReportID: report.ID, Attributed: result.Attributed, Duplicate: result.Duplicate, SharedURL: report.SharedTraceURL})
	}
	if report.SharedTraceURL != "" {
		fmt.Fprintf(out, "Shared the session: %s\n", report.SharedTraceURL)
	}
	switch {
	case result.Duplicate:
		fmt.Fprintf(out, "Beacon already has this report (%s); it was not stored twice.\n", result.ID)
	case result.Attributed:
		fmt.Fprintf(out, "Sent report %s, signed as %s. Thank you.\n", result.ID, sender.User.Email)
	default:
		fmt.Fprintf(out, "Sent report %s anonymously. Thank you.\n", result.ID)
	}
	return nil
}

func feedbackSenderPhrase(sender account.FeedbackSender) string {
	if sender.Signed() {
		return sender.String()
	}
	return "an anonymous report (" + sender.Anonymous + ")"
}

func feedbackDraftName(path string) string {
	if path == "-" {
		return "from standard input"
	}
	return path
}

func readFeedbackDraft(path string) ([]byte, error) {
	var r io.Reader
	if path == "-" {
		r = feedbackStdin
	} else {
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("read draft: %w", err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("read draft: %s is not a regular file", path)
		}
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("read draft: %w", err)
		}
		defer f.Close()
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, feedbackMaxDraftBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read draft: %w", err)
	}
	if len(data) > feedbackMaxDraftBytes {
		return nil, fmt.Errorf("draft %s is larger than %d KiB", feedbackDraftName(path), feedbackMaxDraftBytes>>10)
	}
	return data, nil
}

// currentFeedbackEnvironment reads what the CLI knows about itself and this endpoint. It reads the
// user endpoint config, then the system one, and takes only values from fixed sets.
func currentFeedbackEnvironment() feedback.Environment {
	env := feedback.Environment{
		BeaconVersion: version.GetVersion(),
		Edition:       version.ReportedEdition(),
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		InstallMode:   telemetry.InstallModeUser,
		InstallMethod: onboarding.InstallMethod(),
		InvokingAgent: telemetry.InvokingAgent(os.Environ()),
		Endpoint:      "not_installed",
	}
	if onboardingIsRoot() {
		env.InstallMode = telemetry.InstallModeSystem
	}
	for _, userMode := range []bool{true, false} {
		cfg, err := feedbackLoadEndpointConfig(userMode)
		if !userMode && errors.Is(err, fs.ErrPermission) {
			// A system config that holds a destination secret is root-only: the endpoint is
			// installed, and what it is configured with cannot be read from this account.
			env.Endpoint = "installed"
			env.Destination = "unknown"
			env.LogAccess = "unknown"
			break
		}
		if err != nil {
			continue
		}
		env.Endpoint = "installed"
		env.Destination = "local"
		if cfg.ManagedIngest != nil && cfg.ManagedIngest.Enabled {
			env.Destination = "cloud"
		}
		if !userMode {
			env.LogAccess = "shared"
			if cfg.RestrictedLogAccess() {
				env.LogAccess = "restricted"
			}
		}
		env.Harnesses = append([]string(nil), cfg.Harnesses...)
		break
	}
	return env
}

// feedbackReportIDKeyName is where, under the home directory, the key report ids are derived with
// is kept. It never leaves the machine; see feedback.ReportIDFor.
const feedbackReportIDKeyName = ".beacon/feedback/report-id.key"

// feedbackReportIDKey returns this account's report id key, making it the first time.
func feedbackReportIDKey(home string) ([]byte, error) {
	if home == "" {
		return nil, errors.New("no home directory to keep the report id key in")
	}
	path := filepath.Join(home, filepath.FromSlash(feedbackReportIDKeyName))
	read := func() ([]byte, error) {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		key, err := hex.DecodeString(strings.TrimSpace(string(data)))
		if err != nil || len(key) < 32 {
			return nil, fmt.Errorf("the report id key %s is not valid; remove it to make a new one", path)
		}
		return key, nil
	}
	if key, err := read(); !errors.Is(err, fs.ErrNotExist) {
		return key, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("keep the report id key: %w", err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("make the report id key: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		// Another send made it first.
		return read()
	}
	if err != nil {
		return nil, fmt.Errorf("keep the report id key: %w", err)
	}
	_, werr := f.WriteString(hex.EncodeToString(key) + "\n")
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(path)
		return nil, fmt.Errorf("keep the report id key: %w", werr)
	}
	return key, nil
}
