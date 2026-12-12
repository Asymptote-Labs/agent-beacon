package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/brewpath"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pricing"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/statusline"
)

type statuslineOptions struct {
	userMode    bool
	systemMode  bool
	logPath     string
	jsonOutput  bool
	noColor     bool
	format      string
	session     string
	pricingFile string
}

var statuslineOpts statuslineOptions

// statuslineStdin is set by tests that feed a status payload. Production reads os.Stdin.
var statuslineStdin io.Reader

var statuslineCmd = &cobra.Command{
	Use:   "statusline",
	Short: "Print session and daily spend for a status bar",
	Long: `Print one line for a coding agent's status bar: this session's spend, today's
spend across every agent, the session's cache-hit rate, and how full its context
window is.

Claude Code passes the session as JSON on stdin. With no stdin, pass --session.
The numbers come from the local runtime log. Nothing is sent over the network.

  beacon statusline install    add it to Claude Code's status bar
  beacon statusline uninstall  remove only Beacon's statusLine command

install does nothing when a statusLine command is already set. beacon endpoint
install does not turn this on.

The line is a template. --format replaces {session_cost}, {today_cost},
{harnesses}, {cache}, {ctx}, and {findings}. A cost Beacon estimated, because
the runtime reported none, is marked with a tilde (~$1.84). {findings} is 0;
threat findings stay in beacon scan.

On any failure the command prints "◆ beacon" and exits 0, so a status bar is
never broken by an error.`,
	SilenceUsage: true,
	RunE:         runStatusline,
}

var statuslineInstallCmd = &cobra.Command{
	Use:          "install",
	Short:        "Show Beacon's numbers on Claude Code's status bar",
	SilenceUsage: true,
	RunE:         runStatuslineInstall,
}

var statuslineUninstallCmd = &cobra.Command{
	Use:          "uninstall",
	Short:        "Remove Beacon from Claude Code's status bar",
	SilenceUsage: true,
	RunE:         runStatuslineUninstall,
}

func runStatusline(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	neutral := func() error {
		fmt.Fprintln(out, "◆ beacon")
		return nil
	}
	session := strings.TrimSpace(statuslineOpts.session)
	model := ""
	if session == "" {
		if reader, ok := statuslineInput(); ok {
			parsed, err := readClaudeStatus(reader)
			if err != nil {
				return neutral()
			}
			session = strings.TrimSpace(parsed.SessionID)
			model = strings.TrimSpace(parsed.Model)
		}
	}
	// --system selects the log and its pricing overrides. The cache stays in
	// the user's directory: the system directory is root-owned, and a failure
	// to create the cache would blank the status bar.
	logMode := statuslineOpts.userMode && !statuslineOpts.systemMode
	pricer, err := statuslinePricer(logMode, statuslineOpts.pricingFile)
	if err != nil {
		return neutral()
	}
	logPath := lifecycle.ResolveRuntimeLog(logMode, statuslineOpts.logPath).EffectiveLogPath
	view, err := statusline.Load(statusline.Options{
		LogPath:   logPath,
		CacheDir:  filepath.Join(endpointconfig.BaseDir(true), "statusline"),
		SessionID: session,
		Model:     model,
		Pricer:    pricer,
	})
	if err != nil {
		return neutral()
	}
	if statuslineOpts.jsonOutput {
		if err := statusline.WriteJSON(out, view); err != nil {
			return neutral()
		}
		return nil
	}
	line := statusline.Format(view, statuslineOpts.format)
	if statuslineColor(cmd) {
		line = strings.ReplaceAll(line, "◆", beaconPurple+"◆"+resetColor)
	}
	fmt.Fprintln(out, line)
	return nil
}

// statuslinePricer fails only for a --pricing-file the user named. The default overrides file
// may be unreadable (root-only under --system) or invalid (a typo, a half-saved edit), and the
// status bar runs unattended on every refresh: like the dashboard, it then prices from the
// catalog, which pricing.LoadPricer still returns, rather than blank itself.
func statuslinePricer(userMode bool, explicit string) (*pricing.Pricer, error) {
	p, err := tokenUsagePricer(userMode, explicit)
	if err != nil && strings.TrimSpace(explicit) == "" {
		if p == nil {
			p = pricing.NewPricer(pricing.Default(), nil)
		}
		return p, nil
	}
	return p, err
}

func runStatuslineInstall(cmd *cobra.Command, args []string) error {
	exe, err := statuslineExecutable()
	if err != nil {
		return err
	}
	path, err := hooks.ClaudeUserSettingsPath()
	if err != nil {
		return err
	}
	result, err := hooks.InstallClaudeStatusLine(path, exe)
	if err != nil {
		return err
	}
	fmt.Fprintln(cmd.OutOrStdout(), result.Message)
	return nil
}

func runStatuslineUninstall(cmd *cobra.Command, args []string) error {
	exe, err := statuslineExecutable()
	if err != nil {
		return err
	}
	path, err := hooks.ClaudeUserSettingsPath()
	if err != nil {
		return err
	}
	result, err := hooks.UninstallClaudeStatusLine(path, exe)
	if err != nil {
		return err
	}
	fmt.Fprintln(cmd.OutOrStdout(), result.Message)
	return nil
}

func statuslineExecutable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return brewpath.Stable(exe), nil
}

func statuslineInput() (io.Reader, bool) {
	if statuslineStdin != nil {
		return statuslineStdin, true
	}
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, false
	}
	return os.Stdin, true
}

func statuslineColor(cmd *cobra.Command) bool {
	if statuslineOpts.noColor || statuslineOpts.jsonOutput {
		return false
	}
	f, ok := cmd.OutOrStdout().(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

type claudeStatusInput struct {
	SessionID string
	Model     string
	Workspace struct {
		CurrentDir string
	}
}

func readClaudeStatus(r io.Reader) (claudeStatusInput, error) {
	data, err := io.ReadAll(io.LimitReader(r, 1<<20+1))
	if err != nil {
		return claudeStatusInput{}, err
	}
	if len(data) > 1<<20 {
		return claudeStatusInput{}, errors.New("status json is too large")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return claudeStatusInput{}, nil
	}
	var raw struct {
		SessionID string          `json:"session_id"`
		Model     json.RawMessage `json:"model"`
		Workspace struct {
			CurrentDir string `json:"current_dir"`
		} `json:"workspace"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&raw); err != nil {
		return claudeStatusInput{}, err
	}
	return claudeStatusInput{
		SessionID: raw.SessionID,
		Model:     claudeModelID(raw.Model),
		Workspace: struct{ CurrentDir string }{CurrentDir: raw.Workspace.CurrentDir},
	}, nil
}

// claudeModelID accepts the string form and Claude Code's object form
// ({"id","display_name"}). A shape it cannot read leaves the model empty
// instead of failing the status line: session_id is enough to show spend.
func claudeModelID(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return ""
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return strings.TrimSpace(text)
	}
	var object struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(raw, &object); err == nil {
		return strings.TrimSpace(object.ID)
	}
	return ""
}

func init() {
	rootCmd.AddCommand(statuslineCmd)
	statuslineCmd.AddCommand(statuslineInstallCmd, statuslineUninstallCmd)
	statuslineCmd.Flags().BoolVar(&statuslineOpts.userMode, "user", true, "Use per-user endpoint paths")
	statuslineCmd.Flags().BoolVar(&statuslineOpts.systemMode, "system", false, "Use system endpoint paths")
	statuslineCmd.Flags().StringVar(&statuslineOpts.logPath, "log-path", "", "Runtime JSONL log path (defaults to the local runtime log)")
	statuslineCmd.Flags().BoolVar(&statuslineOpts.jsonOutput, "json", false, "Print the numbers as JSON")
	statuslineCmd.Flags().BoolVar(&statuslineOpts.noColor, "no-color", false, "Do not color the line")
	statuslineCmd.Flags().StringVar(&statuslineOpts.format, "format", "", "Line template; see {session_cost}, {today_cost}, {harnesses}, {cache}, {ctx}, {findings}")
	statuslineCmd.Flags().StringVar(&statuslineOpts.session, "session", "", "Session to summarize (otherwise the session JSON on stdin)")
	statuslineCmd.Flags().StringVar(&statuslineOpts.pricingFile, "pricing-file", "", "Pricing overrides file for the cost estimate")
}
