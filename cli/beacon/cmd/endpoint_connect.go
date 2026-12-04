package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/account"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/auth"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/asymptote"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/managedprivacy"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/onboarding"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/version"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

var connectOpts struct {
	dashboardURL    string
	noBrowser       bool
	vectorBin       string
	keepCredentials bool
	privacyMode     string
	metadataHash    string
}

// metadataHashUsage is the --metadata-hash help, shared by connect and install.
const metadataHashUsage = "Metadata-only forwarding: write content hashes, sizes and event ids plain (as computed), keyed (HMACs under a key that stays on this machine, sizes rounded up to a power of two) or omit (no hashes or sizes, ids keyed) (defaults to the recorded choice, else plain)"

var (
	connectAccountLoad     = account.Load
	connectManagedEndpoint = asymptote.Connect
)

var endpointConnectCmd = &cobra.Command{
	Use:   "connect",
	Short: "Forward this endpoint's telemetry to Beacon Cloud",
	Long: `Connect this endpoint to Beacon Cloud.

For a user endpoint, uses the signed-in Beacon account to mint a device-specific
ingest key, stores that key in a private secrets file, and starts a Vector
forwarder. The account token is never given to Vector or copied into endpoint
configuration. System mode retains browser device approval.

Requires Vector 0.50 or newer: the signed macOS package and the Linux .deb and
.rpm install it at /opt/beacon/bin/vector, Homebrew provides it, and the Windows
MSI installs vector.exe beside beacon.exe in %ProgramFiles%\Beacon\bin. On
Windows a system endpoint runs the forwarder as the BeaconAsymptoteForwarder
service; a user endpoint runs it as a supervised process, like its collector,
which nothing restarts and which stops at sign-out (install or repair starts it
again). Revoke a device from the dashboard's Beacon Endpoints page; run
"beacon endpoint disconnect" to stop forwarding locally.`,
	SilenceUsage: true,
	RunE:         runEndpointConnect,
}

var endpointDisconnectCmd = &cobra.Command{
	Use:   "disconnect",
	Short: "Stop forwarding to Asymptote and remove the local forwarder",
	Long: `Stop the Asymptote forwarder and remove its configuration and, unless
--keep-credentials is given, the stored device key and enrollment record.

This does not revoke the device on the server. Revoke it from the dashboard's
Beacon Endpoints page so the key can never be used again.`,
	SilenceUsage: true,
	RunE:         runEndpointDisconnect,
}

func init() {
	for _, c := range []*cobra.Command{endpointConnectCmd, endpointDisconnectCmd} {
		addEndpointPathFlags(c)
		c.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print output as JSON")
	}
	endpointConnectCmd.Flags().StringVar(&connectOpts.dashboardURL, "dashboard-url", "", "Beacon service URL (defaults to "+auth.DefaultDashboardURL+", or "+auth.DashboardURLEnv+")")
	endpointConnectCmd.Flags().BoolVar(&connectOpts.noBrowser, "no-browser", false, "System mode: print the device approval URL instead of opening a browser")
	endpointConnectCmd.Flags().StringVar(&connectOpts.vectorBin, "vector-bin", "", "Vector binary to run (defaults to "+asymptote.VectorBinEnv+", the packaged Vector ("+asymptote.PackagedVectorPath+`, or vector.exe beside beacon.exe on Windows), Homebrew, then PATH)`)
	endpointConnectCmd.Flags().BoolVar(&endpointOpts.noBackfill, "no-backfill", false, "Do not upload the last 30 days of agent sessions read from their local session stores (also "+endpointBackfillEnv+"=0)")
	endpointConnectCmd.Flags().StringVar(&connectOpts.privacyMode, "privacy-mode", "", "Beacon Cloud forwarding privacy: standard or metadata-only (defaults to onboarding choice)")
	endpointConnectCmd.Flags().StringVar(&connectOpts.metadataHash, "metadata-hash", "", metadataHashUsage)
	endpointDisconnectCmd.Flags().BoolVar(&connectOpts.keepCredentials, "keep-credentials", false, "Keep the enrollment record and device key so a later connect can reuse this device")
	endpointCmd.AddCommand(endpointConnectCmd)
	endpointCmd.AddCommand(endpointDisconnectCmd)
}

func runEndpointConnect(cmd *cobra.Command, args []string) error {
	userMode := endpointUserMode()
	if !userMode && !lifecycle.HasSystemPrivileges() {
		return fmt.Errorf("connecting a system endpoint needs elevated privileges; %s, or pass --user for a per-user install",
			lifecycle.SystemPrivilegeHint())
	}
	return connectEndpoint(cmd, userMode, loadOrDefaultConfig().LogPath, false)
}

// connectEndpoint runs the enrollment and forwarder setup for the given mode and log
// path, printing the outcome. `endpoint install --connect` and the onboarding offer
// call it after a successful install; `endpoint connect` calls it directly. backfilled
// says the caller has just run the session backfill, so connect only ships it.
func connectEndpoint(cmd *cobra.Command, userMode bool, logPath string, backfilled bool) error {
	return connectEndpointFor(cmd, userMode, logPath, backfilled, nil)
}

// connectEndpointFor is connectEndpoint for an install that closes on the wizard's short summary
// when summary is non-nil: it says one line for the connection, then the install's backfill report,
// and leaves the dashboard and what comes next to finishCloudSetup.
func connectEndpointFor(cmd *cobra.Command, userMode bool, logPath string, backfilled bool, summary *cloudSummary) error {
	hostname, _ := os.Hostname()
	out := cmd.OutOrStdout()
	if endpointOpts.jsonOutput {
		out = cmd.ErrOrStderr()
	}
	privacyMode, err := selectedManagedPrivacyMode(userMode)
	if err != nil {
		return err
	}
	metadataHash, err := selectedMetadataHash(userMode)
	if err != nil {
		return err
	}
	options := asymptote.ConnectOptions{
		UserMode:     userMode,
		LogPath:      logPath,
		VectorBin:    connectOpts.vectorBin,
		PrivacyMode:  privacyMode,
		MetadataHash: metadataHash,
		Backfill:     endpointConnectBackfill(out, userMode, logPath, backfilled),
		Out:          out,
		Quiet:        summary != nil,
		Enroll: asymptote.EnrollOptions{
			DashboardURL: connectOpts.dashboardURL,
			NoBrowser:    connectOpts.noBrowser,
			OpenBrowser:  connectBrowserOpener(userMode),
			Device: asymptote.DeviceInfo{
				Hostname:      hostname,
				OS:            runtime.GOOS,
				Arch:          runtime.GOARCH,
				BeaconVersion: version.GetVersion(),
			},
		},
	}
	signedInAs := ""
	if userMode {
		session, err := connectAccountLoad()
		if err != nil {
			return fmt.Errorf("Beacon account sign-in is required: run `beacon login` first: %w", err)
		}
		if session.Expired(time.Now()) {
			return errors.New("Beacon account session expired: run `beacon login` again")
		}
		if !hasAccountScope(session.Scopes, account.ScopeDeviceEnroll) {
			return fmt.Errorf("Beacon account session lacks %s: run `beacon login` again", account.ScopeDeviceEnroll)
		}
		requestedDashboard := connectOpts.dashboardURL
		if requestedDashboard == "" {
			requestedDashboard = os.Getenv(auth.DashboardURLEnv)
		}
		if requestedDashboard != "" && auth.NormalizeDashboardURL(requestedDashboard) != auth.NormalizeDashboardURL(session.BaseURL) {
			return errors.New("--dashboard-url must match the signed-in Beacon account service")
		}
		options.Enroll.DashboardURL = session.BaseURL
		options.AccountEnroll = &asymptote.AccountEnrollOptions{
			BaseURL:     session.BaseURL,
			AccessToken: session.AccessToken,
		}
		signedInAs = session.User.Email
	}
	result, err := connectManagedEndpoint(context.Background(), options)
	if err != nil {
		return err
	}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	if summary != nil {
		fmt.Fprintln(out, connectedSummaryLine(result.Enrollment, signedInAs))
		_, _ = summary.backfill.WriteTo(out)
		summary.dashboardURL = dashboardHomeURL(result.Enrollment.DashboardURL)
		if result.Backfill != nil {
			summary.uploading = result.Backfill.Events
		}
		return nil
	}
	fmt.Fprintf(out, "Connected to Beacon Cloud as device %s", result.Enrollment.DeviceID)
	if result.Enrollment.OrganizationName != "" {
		fmt.Fprintf(out, " for %s", result.Enrollment.OrganizationName)
	}
	fmt.Fprintln(out)
	fmt.Fprintf(out, "Forwarder: %s (loaded=%t running=%t)\n", result.Forwarder, result.ForwarderState.Loaded, result.ForwarderState.Running)
	fmt.Fprintf(out, "Managed privacy: %s\n", managedprivacy.LabelWithHash(result.Enrollment.PrivacyMode, result.Enrollment.MetadataHash))
	if result.Enrollment.PrivacyMode == managedprivacy.MetadataOnly && result.Enrollment.MetadataHash != asymptoteobserve.MetadataHashPlain {
		fmt.Fprintf(out, "Metadata hash key: %s (never sent; readable by whoever can read the runtime log)\n", asymptote.MetadataHashKeyPath(userMode))
	}
	fmt.Fprintf(out, "Vector config: %s\n", result.VectorConfig)
	fmt.Fprintf(out, "Device key: %s (never printed; the Vector forwarder reads it)\n", result.SecretsFile)
	// Close on what to do next rather than on more state. Setup is finished here,
	// and this is the moment the user has the most intent and the least idea what
	// happens now. The runtime source starts at the connection point, so apart from
	// the staged session backfill the dashboard fills as agents run.
	fmt.Fprintln(out)
	if result.Backfill != nil && result.Backfill.Events > 0 {
		fmt.Fprintf(out, "Uploading %d events of recent session history; they appear at %s within about 15 seconds.\n", result.Backfill.Events, dashboardHomeURL(result.Enrollment.DashboardURL))
		fmt.Fprintln(out, "Next: keep using your agents as you normally would; new sessions appear within about 15 seconds of the activity.")
		return nil
	}
	fmt.Fprintln(out, "Next: run any supported agent as you normally would.")
	fmt.Fprintf(out, "Its sessions appear at %s within about 15 seconds of the activity.\n", dashboardHomeURL(result.Enrollment.DashboardURL))
	return nil
}

// connectedSummaryLine is the first line of the wizard's short closing: Beacon works, and where its
// telemetry goes. The account is the one that authorized the device, falling back to the signed-in
// session and then the organization.
func connectedSummaryLine(enrollment asymptote.Enrollment, signedInAs string) string {
	account := enrollment.Email
	if account == "" {
		account = signedInAs
	}
	if account == "" {
		account = enrollment.OrganizationName
	}
	line := "Beacon is installed and connected to Beacon Cloud"
	if account != "" {
		line += " as " + account
	}
	return fmt.Sprintf("%s (device %s, %s privacy).", line, enrollment.DeviceID, managedprivacy.LabelWithHash(enrollment.PrivacyMode, enrollment.MetadataHash))
}

func selectedManagedPrivacyMode(userMode bool) (string, error) {
	if connectOpts.privacyMode != "" {
		return managedprivacy.Normalize(connectOpts.privacyMode)
	}
	if enrollment, err := asymptote.LoadEnrollment(userMode); err == nil && enrollment.PrivacyMode != "" {
		return managedprivacy.Normalize(enrollment.PrivacyMode)
	}
	if userMode {
		profile := onboarding.Load()
		if profile.Onboarding.PrivacyMode != "" {
			return managedprivacy.Normalize(profile.Onboarding.PrivacyMode)
		}
	}
	return managedprivacy.Standard, nil
}

// selectedMetadataHash is --metadata-hash, else what the endpoint's enrollment records, so a
// re-connect keeps the choice, else plain.
func selectedMetadataHash(userMode bool) (string, error) {
	if connectOpts.metadataHash != "" {
		return asymptoteobserve.NormalizeMetadataHash(connectOpts.metadataHash)
	}
	if enrollment, err := asymptote.LoadEnrollment(userMode); err == nil {
		return asymptoteobserve.NormalizeMetadataHash(enrollment.MetadataHash)
	}
	return asymptoteobserve.MetadataHashPlain, nil
}

func hasAccountScope(scopes []string, target string) bool {
	for _, scope := range scopes {
		if scope == target {
			return true
		}
	}
	return false
}

func runEndpointDisconnect(cmd *cobra.Command, args []string) error {
	userMode := endpointUserMode()
	if !userMode && !lifecycle.HasSystemPrivileges() {
		return fmt.Errorf("disconnecting a system endpoint needs elevated privileges; %s, or pass --user for a per-user install",
			lifecycle.SystemPrivilegeHint())
	}
	enrollment, loadErr := asymptote.LoadEnrollment(userMode)
	cfg := loadOrDefaultConfig()
	if err := asymptote.Disconnect(asymptote.DisconnectOptions{
		UserMode:        userMode,
		LogPath:         cfg.LogPath,
		KeepCredentials: connectOpts.keepCredentials,
	}); err != nil {
		return err
	}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"disconnected":     true,
			"kept_credentials": connectOpts.keepCredentials,
			"device_id":        deviceIDOrEmpty(enrollment, loadErr),
		})
	}
	out := cmd.OutOrStdout()
	fmt.Fprintln(out, "Asymptote forwarder stopped and removed.")
	if connectOpts.keepCredentials {
		fmt.Fprintf(out, "Enrollment record and device key kept under %s.\n", asymptote.Dir(userMode))
	} else {
		fmt.Fprintf(out, "Local enrollment record and device key removed from %s.\n", asymptote.Dir(userMode))
	}
	if loadErr == nil && enrollment != nil {
		fmt.Fprintf(out, "The device %s is still registered server-side; revoke it from %s.\n", enrollment.DeviceID, dashboardHomeURL(enrollment.DashboardURL))
	} else {
		fmt.Fprintln(out, "Revoke the device from the dashboard's Beacon Endpoints page if it is still registered.")
	}
	return nil
}

func deviceIDOrEmpty(e *asymptote.Enrollment, err error) string {
	if err != nil || e == nil {
		return ""
	}
	return e.DeviceID
}

// connectBrowserOpener returns the browser opener for enrollment. A system-mode connect runs
// as root, where opening a browser would start it as root (or fail under launchd); it opens
// as the active console user instead, which is the person sitting at the machine. On Windows
// Geteuid is -1, so the default opener runs: an elevated connect there is run by the person at
// the desktop, in their own session, and the browser opens for them.
func connectBrowserOpener(userMode bool) func(string) error {
	if userMode || os.Geteuid() != 0 {
		return nil
	}
	info, ok, err := defaultActiveConsoleUser()
	if err != nil || !ok {
		return nil
	}
	return func(url string) error {
		var opener []string
		switch runtime.GOOS {
		case "darwin":
			opener = []string{"open", url}
		case "linux":
			opener = []string{"xdg-open", url}
		default:
			return auth.OpenBrowser(url)
		}
		args := append([]string{"-u", info.Username, "env", "HOME=" + info.HomeDir, "USER=" + info.Username, "LOGNAME=" + info.Username}, opener...)
		cmd := exec.Command("sudo", args...)
		cmd.Stdout, cmd.Stderr = nil, nil
		return cmd.Start()
	}
}

// cloudStatusLine is the Beacon Cloud line of `beacon endpoint status`, or "" when it has nothing
// to say.
//
// A connected or half-connected endpoint always gets the line. An unconnected one gets it only on a
// per-user install that sends nowhere else: a system install is an MDM or package rollout, often
// forwarding to the customer's own S3, GCS or Falcon, and its hint, a per-user
// `beacon endpoint connect`, fails there for want of a personal sign-in. Admins read that line as
// a step left undone.
func cloudStatusLine(status asymptote.ManagedIngestStatus, userMode, ownForwarder bool) string {
	if !status.Enabled && status.Message == "" && (!userMode || ownForwarder) {
		return ""
	}
	return managedIngestStatusLine(status)
}

// scriptForwarderStatusLine renders one package-helper forwarder for `beacon endpoint status`.
func scriptForwarderStatusLine(status service.Status) string {
	name := status.Label
	switch status.Label {
	case "com.beacon.endpoint.s3-forwarder":
		name = "S3 forwarder"
	case "com.beacon.endpoint.gcs-forwarder":
		name = "GCS forwarder"
	case "com.beacon.endpoint.falcon-forwarder":
		name = "Falcon LogScale forwarder"
	}
	line := fmt.Sprintf("%s: %s", name, loadedRunning(status))
	if !status.Loaded && status.Message != "" {
		line += " (" + status.Message + ")"
	}
	return line
}

// managedIngestStatusLine renders the human status line for `beacon endpoint status`.
// dashboardHomeURL turns the recorded service URL into the page a person can
// actually open.
//
// The recorded value is the service root, which serves the marketing site, and the
// dashboard is a single page at /dashboard with its views as tabs. Deep links like
// /dashboard/telemetry have no route behind them, so anything printed here has to
// stop at the dashboard itself.
func dashboardHomeURL(base string) string {
	return auth.DashboardHomeURL(base)
}

func managedIngestStatusLine(status asymptote.ManagedIngestStatus) string {
	if status.Unknown {
		return "Beacon Cloud: unknown (" + status.Message + ")"
	}
	if !status.Enabled {
		if status.Message != "" {
			return "Beacon Cloud: not connected (" + status.Message + ")"
		}
		return "Beacon Cloud: not connected (run `beacon endpoint connect`)"
	}
	var b strings.Builder
	b.WriteString("Beacon Cloud: connected")
	if status.OrganizationName != "" {
		fmt.Fprintf(&b, " to %s", status.OrganizationName)
	}
	fmt.Fprintf(&b, " as device %s", status.DeviceID)
	fmt.Fprintf(&b, "; forwarder %s", loadedRunning(status.Forwarder))
	if status.PrivacyMode != "" {
		fmt.Fprintf(&b, "; privacy %s", managedprivacy.LabelWithHash(status.PrivacyMode, status.MetadataHash))
	}
	switch status.Credential {
	case "valid":
		b.WriteString("; credential valid")
	case "revoked":
		b.WriteString("; credential revoked (run `beacon endpoint connect` to re-enroll)")
	case "unknown":
		b.WriteString("; credential unknown (" + status.CredentialMessage + ")")
	}
	if status.UnsentBytes > 0 {
		fmt.Fprintf(&b, "; %s not yet confirmed by Beacon Cloud", humanBytes(status.UnsentBytes))
	}
	if status.LegacyQueuedEvents > 0 {
		fmt.Fprintf(&b, "; forwarder still runs an earlier Beacon version's config, with %d events in its disk queue (`beacon endpoint repair` stops it, which sends what it can, and switches it over if nothing is left", status.LegacyQueuedEvents)
		if status.Credential == "revoked" {
			b.WriteString("; with a revoked credential nothing can be sent until `beacon endpoint connect` gives it a new key, keeping its settings")
		}
		b.WriteString(")")
	}
	return b.String()
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
