package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/netd"
)

// Seams so the commands can be tested without launchd, the keychain, network settings or root.
var (
	enableNetd                = netd.Enable
	disableNetd               = netd.Disable
	reconcileNetd             = netd.Reconcile
	readNetd                  = netd.ReadStatus
	netdPrivileged            = lifecycle.HasSystemPrivileges
	netdIsTTY                 = func() bool { return isTerminal(os.Stdin) }
	netdStdin       io.Reader = os.Stdin
	netdConfirmYes  bool
	netdApps        []string
	netdManaged     bool
	netdKitOut      string
	netdGOOS        = func() string { return runtime.GOOS }
	plannedNetdApps = netd.PlannedApps
	stagedKitApps   = netd.StagedKitApps
	netdNow         = time.Now
)

// netdMachine is how messages name the machine.
func netdMachine() string {
	if netdGOOS() == "windows" {
		return "this PC"
	}
	if netdGOOS() == "linux" {
		return "this Linux machine"
	}
	return "this Mac"
}

// netdCommand is a beacon-netd command as the person runs it: with sudo on macOS, from an elevated
// shell on Windows.
func netdCommand(args string) string {
	if netdGOOS() == "windows" {
		return "beacon " + args + " (from an elevated shell)"
	}
	return "sudo beacon " + args
}

// netdExample is a command's help examples: with sudo on macOS, and on Windows under a line that
// says to run them from an elevated shell.
func netdExample(commands ...string) string {
	var lines []string
	prefix := "sudo beacon "
	if netdGOOS() == "windows" {
		lines = append(lines, "  # from an elevated shell")
		prefix = "beacon "
	}
	for _, c := range commands {
		lines = append(lines, "  "+prefix+c)
	}
	return strings.Join(lines, "\n")
}

// netdConsent is what `beacon endpoint proxy enable` says before changing anything. Enable is the
// consent point: it decrypts traffic and records conversations for every account on the machine.
func netdConsent(apps []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "beacon-netd reads the chats of the apps below, for every account on %s, and records each\n", netdMachine())
	b.WriteString("prompt and reply in Beacon's log:\n\n")
	for _, name := range apps {
		a, _ := netd.Lookup(name)
		if netdGOOS() == "linux" {
			a.Title, _, _ = strings.Cut(a.Title, ":")
		}
		fmt.Fprintf(&b, "  - %s (decrypts %s)\n", a.Title, strings.Join(a.Hosts, ", "))
	}
	if netdGOOS() == "linux" {
		b.WriteString(`
Beacon installs mandatory browser policies for all profiles of Google Chrome, or
Debian Chromium if Chrome is absent. Re-enabling keeps the original browser.
The policy trusts a local CA restricted to the hosts above and directs those
hosts to the beacon-netd systemd service on 127.0.0.1:8899. Other sites go direct.
This overrides the browser's use of desktop and user proxy settings. Do not
enable on a network requiring another proxy. Restart the browser after changes.
Run 'sudo beacon endpoint proxy disable --system' to remove Beacon's policy and service.
`)
		return b.String()
	}
	if netdGOOS() == "windows" {
		b.WriteString(`
To do that it will:

  - create a certificate authority on this PC that can sign only for those hosts, and trust it
    in the machine's Trusted Root Certification Authorities store (LocalMachine Root);
  - run beacon-netd as the BeaconNetd Windows service on 127.0.0.1:8899;
  - set a machine-wide proxy auto-configuration pointing at it, for every account on this PC,
    including accounts not signed in now: while it is enabled, it overrides their own proxy
    settings, and turns off automatic proxy detection (WPAD), whose answer would take its place.

Only those hosts are decrypted. Every other site connects directly; on a network whose proxy is
found by automatic detection, that proxy is not used while beacon-netd is enabled. If beacon-netd stops,
apps connect directly too. Apps already running may need a restart to pick up the proxy. Another
app is recorded only when --apps names it (see 'beacon endpoint proxy apps').
'beacon endpoint proxy disable --system', from an elevated shell, undoes all of it.
`)
		return b.String()
	}
	b.WriteString(`
To do that it will:

  - create a certificate authority on this Mac that can sign only for those hosts, and trust it
    in the System keychain for TLS (macOS may ask you to approve this);
  - run beacon-netd as a system service on 127.0.0.1:8899;
  - point the automatic proxy configuration of every enabled network service at it.

Only those hosts are decrypted. Every other site connects directly, as before. If beacon-netd stops,
apps connect directly too. Another app is recorded only when --apps names it (see
'beacon endpoint proxy apps'). 'sudo beacon endpoint proxy disable --system' undoes all of it.
`)
	return b.String()
}

// netdManagedConsent is what `enable --managed` says on a terminal. The admin who deployed the MDM
// kit chose the apps; the kit's profile, not Beacon, trusts the CA and sets the proxy.
func netdManagedConsent(apps []string) string {
	var b strings.Builder
	b.WriteString("beacon-netd reads the chats of the apps below, for every account on this Mac, and records each\n")
	b.WriteString("prompt and reply in Beacon's log:\n\n")
	for _, name := range apps {
		a, _ := netd.Lookup(name)
		fmt.Fprintf(&b, "  - %s (decrypts %s)\n", a.Title, strings.Join(a.Hosts, ", "))
	}
	b.WriteString(`
It uses the certificate authority in your organization's MDM kit, staged on this Mac by the kit's
script, and runs as a system service on 127.0.0.1:8899. It changes no trust or proxy setting:
the kit's configuration profile, installed by your MDM, trusts the CA and points this Mac's proxy
at beacon-netd. 'sudo beacon endpoint proxy disable --system' stops it and removes the staged kit.
`)
	return b.String()
}

// netdAppsHelp describes --apps from the apps beacon-netd has.
func netdAppsHelp() string {
	var names []string
	for _, a := range netd.Apps {
		if netdGOOS() == "linux" && a.Name == "granola" {
			continue
		}
		names = append(names, a.Name)
	}
	return fmt.Sprintf("Apps to record, comma-separated, from: %s. Without it: the apps already recorded, or %s on a first enable. Any other app is recorded only when named here",
		strings.Join(names, ", "), strings.Join(netd.DefaultApps(), ","))
}

// newEndpointProxyCommand is `beacon endpoint proxy`: beacon-netd on a macOS or Windows system install.
func newEndpointProxyCommand() *cobra.Command {
	group := &cobra.Command{
		Use:   "proxy",
		Short: "Record AI chat apps such as Claude and ChatGPT through beacon-netd (macOS, Windows and systemd Linux, system installs)",
		Long: `Run beacon-netd, Beacon's network proxy, which records the conversations people have in AI
chat apps that offer Beacon no hooks or session store: Claude in the desktop app and on claude.ai,
and ChatGPT on chatgpt.com. It reads the chats from the apps' own traffic, decrypting only the
hosts of the apps it records with a certificate authority created on the machine. Run
'beacon endpoint proxy apps' for the apps it supports. System installs only. Linux supports Google Chrome or Debian Chromium 132+ on systemd.`,
	}

	enable := &cobra.Command{
		Use:   "enable",
		Short: "Start recording AI chat apps on this machine",
		Long: `Start beacon-netd: create its certificate authority and trust it for TLS, run it as a system
service, and point every enabled network service's automatic proxy configuration at it (on
Windows, the machine-wide configuration, and on Linux, managed browser policy for all accounts).
On Linux this overrides user and desktop proxies. It refuses when a competing managed proxy
is already configured, and changes nothing then. A failure partway undoes what was done. Asks for
confirmation on a terminal; without one it needs --yes.

--apps chooses the apps to record. Claude and ChatGPT are recorded unless --apps leaves them out;
any other app only when --apps names it. Enabling again with other apps replaces the certificate
authority, since it can sign only for the recorded apps' hosts.

Quit and reopen the apps and your browsers afterwards, so they pick up the proxy.`,
		Example: netdExample("endpoint proxy enable --system", "endpoint proxy enable --system --apps claude") +
			"\n  beacon endpoint proxy apps",
		SilenceUsage: true,
		RunE:         runNetdEnable,
	}
	addEndpointPathFlags(enable)
	enable.Flags().BoolVar(&netdConfirmYes, "yes", false, "Enable without asking for confirmation")
	enable.Flags().StringSliceVar(&netdApps, "apps", nil, netdAppsHelp())
	enable.Flags().BoolVar(&netdManaged, "managed", false, "Turn beacon-netd on from the MDM kit staged on this Mac by the kit's script (macOS); the kit names the apps, and its profile trusts the CA and sets the proxy")
	enable.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print output as JSON")

	disable := &cobra.Command{
		Use:          "disable",
		Short:        "Stop beacon-netd and undo everything enable changed",
		Long:         `Put back each network service's proxy configuration, stop and remove beacon-netd, and remove its certificate authority and the trust in it.`,
		Example:      netdExample("endpoint proxy disable --system"),
		SilenceUsage: true,
		RunE:         runNetdDisable,
	}
	addEndpointPathFlags(disable)

	status := &cobra.Command{
		Use:          "status",
		Short:        "Show whether beacon-netd is running and what it is attached to",
		SilenceUsage: true,
		RunE:         runNetdStatus,
	}
	addEndpointPathFlags(status)
	status.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print output as JSON")

	reconcile := &cobra.Command{
		Use:   "reconcile",
		Short: "Internal: bring beacon-netd's settings and service up to date",
		Long: `Rewrite beacon-netd's settings and launchd job for this version and restart it in place,
keeping its port held. It never changes trust or proxy settings. Where an MDM kit's script staged
its CA before Beacon was installed, it turns beacon-netd on from the kit. Install and repair do
this on their own; the macOS package runs it after an upgrade.`,
		Hidden:       true,
		SilenceUsage: true,
		RunE:         runNetdReconcile,
	}
	addEndpointPathFlags(reconcile)

	applyKit := &cobra.Command{
		Use:   "apply-kit",
		Short: "Internal: move beacon-netd onto a staged MDM kit once this Mac trusts its CA",
		Long: `Run every minute by a launchd job that exists only while an MDM kit's script has staged a kit
this Mac's proxy cannot use yet: beacon-netd switches to it once macOS trusts its CA, and the job
removes itself.`,
		Hidden:       true,
		SilenceUsage: true,
		RunE:         runNetdApplyKit,
	}
	addEndpointPathFlags(applyKit)

	mdmKit := &cobra.Command{
		Use:   "mdm-kit",
		Short: "Make the files that roll beacon-netd out to Macs through an MDM",
		Long: `Make a certificate authority for your organization's Macs, constrained to the hosts of the apps
--apps names, and the files that deliver it through an MDM such as Jamf Pro, Kandji, Fleet or
Rippling. It changes nothing on this machine and needs no Beacon install or root.

  BeaconProxy.mobileconfig   upload to your MDM as a custom configuration profile: it trusts the
                             CA and points each Mac's proxy at beacon-netd
  install-beacon-proxy.sh    run as root from your MDM on each Mac: it stages the CA and turns
                             beacon-netd on ('enable --managed') once Beacon is installed
  beacon-proxy-ca.pem        the CA certificate
  beacon-proxy-ca-key.pem    the CA's private key

The script and the key file hold the CA's private key: anyone who has it can impersonate those
hosts to your Macs. Keep both where only MDM administrators can read them. --out must name a new
or empty directory; no file is ever replaced.`,
		Example:      "  beacon endpoint proxy mdm-kit --out ./beacon-proxy-kit\n  beacon endpoint proxy mdm-kit --apps claude,chatgpt,gemini --out ./beacon-proxy-kit",
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE:         runNetdMDMKit,
	}
	mdmKit.Flags().StringSliceVar(&netdApps, "apps", nil, fmt.Sprintf("Apps to record, comma-separated (default %s); see 'beacon endpoint proxy apps'", strings.Join(netd.DefaultApps(), ",")))
	mdmKit.Flags().StringVar(&netdKitOut, "out", "", "Directory to write the kit into; must be new or empty (required)")
	_ = mdmKit.MarkFlagRequired("out")
	mdmKit.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print output as JSON")

	apps := &cobra.Command{
		Use:          "apps",
		Short:        "List the apps beacon-netd can record and which it records on this machine",
		SilenceUsage: true,
		RunE:         runNetdApps,
	}
	apps.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print output as JSON")

	group.AddCommand(enable, disable, status, apps, mdmKit, reconcile, applyKit)
	return group
}

// requireSystemNetd refuses user mode, other platforms and an unprivileged run.
func requireSystemNetd(action string) error {
	if goos := netdGOOS(); goos != "darwin" && goos != "windows" && goos != "linux" {
		return errors.New("beacon-netd runs on macOS, Windows and systemd Linux only")
	}
	if endpointUserMode() {
		return errors.New("beacon-netd runs only with a system install; pass --system")
	}
	if !netdPrivileged() {
		return fmt.Errorf("%s beacon-netd needs elevated privileges; %s", action, lifecycle.SystemPrivilegeHint())
	}
	return nil
}

func runNetdEnable(cmd *cobra.Command, args []string) error {
	if err := requireSystemNetd("enabling"); err != nil {
		return err
	}
	if netdManaged {
		return runNetdEnableManaged(cmd)
	}
	var named []string
	if cmd.Flags().Changed("apps") {
		named = netdApps
		if named == nil {
			named = []string{}
		}
	}
	apps, err := plannedNetdApps(named)
	if err != nil {
		return err
	}
	if !netdConfirmYes {
		if !netdIsTTY() || isCIEnvironment() {
			return fmt.Errorf("enabling beacon-netd records AI chat conversations for every account on %s; pass --yes to enable it without a terminal to confirm", netdMachine())
		}
		fmt.Fprint(cmd.ErrOrStderr(), netdConsent(apps))
		fmt.Fprint(cmd.ErrOrStderr(), "\nEnable beacon-netd? [y/N] ")
		if !confirmNo(netdStdin) {
			return errors.New("not enabled")
		}
	}
	result, err := enableNetd(netd.EnableOptions{LogPath: loadOrDefaultConfig().LogPath, Apps: apps})
	if err != nil {
		return err
	}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "beacon-netd is running and recording %s.\n", joinAnd(netd.Titles(result.Apps)))
	if netdGOOS() == "windows" {
		fmt.Fprintln(out, "  Proxy settings: machine-wide, for every account on this PC")
	} else if netdGOOS() == "linux" {
		fmt.Fprintf(out, "  Managed browser: %s (all accounts)\n", strings.Join(result.Services, ", "))
	} else {
		fmt.Fprintf(out, "  Network services: %s\n", strings.Join(result.Services, ", "))
	}
	for _, skipped := range result.Skipped {
		fmt.Fprintf(cmd.ErrOrStderr(), "Warning: not attached to %s; its traffic is not read\n", skipped)
	}
	fmt.Fprintf(out, "  CA: %s (SHA-1 %s, valid until %s)\n", result.CA.Cert, result.CA.SHA1, result.CA.NotAfter.Format("2006-01-02"))
	fmt.Fprintln(out, "Quit and reopen the apps and your browsers so they pick up the proxy.")
	return nil
}

// runNetdEnableManaged is `enable --managed`, which the MDM kit's script runs.
func runNetdEnableManaged(cmd *cobra.Command) error {
	if netdGOOS() != "darwin" {
		return errors.New("--managed is for macOS; on Windows, have your MDM run `beacon endpoint proxy enable --system --yes` as an administrator")
	}
	if cmd.Flags().Changed("apps") {
		return errors.New("--apps cannot be used with --managed: the MDM kit names the apps; make a new kit with `beacon endpoint proxy mdm-kit --apps ...` to change them")
	}
	apps, err := stagedKitApps()
	if err != nil {
		return err
	}
	if !netdConfirmYes {
		if !netdIsTTY() || isCIEnvironment() {
			return errors.New("enabling beacon-netd records AI chat conversations for every account on this Mac; pass --yes to enable it without a terminal to confirm")
		}
		fmt.Fprint(cmd.ErrOrStderr(), netdManagedConsent(apps))
		fmt.Fprint(cmd.ErrOrStderr(), "\nEnable beacon-netd? [y/N] ")
		if !confirmNo(netdStdin) {
			return errors.New("not enabled")
		}
	}
	result, err := enableNetd(netd.EnableOptions{LogPath: loadOrDefaultConfig().LogPath, Managed: true})
	if errors.Is(err, netd.ErrKitAwaitsProfile) {
		// Not a failure: the new kit is staged and the switch waits for its profile, so the MDM's
		// script run succeeds.
		if endpointOpts.jsonOutput {
			return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{"pending": true, "reason": err.Error()})
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Staged the new MDM kit. %s.\n", strings.ToUpper(err.Error()[:1])+err.Error()[1:])
		return nil
	}
	if err != nil {
		return err
	}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "beacon-netd is running from the MDM kit and recording %s.\n", joinAnd(netd.Titles(result.Apps)))
	fmt.Fprintf(out, "  CA: SHA-256 %s, valid until %s\n", result.CA.SHA256, result.CA.NotAfter.Format("2006-01-02"))
	if st := readNetd(); !st.CATrusted || !st.ProxyInEffect {
		fmt.Fprintf(cmd.ErrOrStderr(), "Chats are recorded once your MDM installs %s on this Mac; it is not installed yet.\n", netd.KitProfileFile)
	}
	return nil
}

// runNetdMDMKit is `beacon endpoint proxy mdm-kit`.
func runNetdMDMKit(cmd *cobra.Command, args []string) error {
	apps := netd.DefaultApps()
	if cmd.Flags().Changed("apps") {
		apps = netdApps
	}
	kit, err := netd.NewKit(apps, netdNow())
	if err != nil {
		return err
	}
	files, err := netd.WriteKit(netdKitOut, kit)
	if err != nil {
		return err
	}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
			netd.Kit
			Files []string `json:"files"`
		}{kit, files})
	}
	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Wrote an MDM kit for %s to %s:\n", joinAnd(netd.Titles(kit.Apps)), netdKitOut)
	for _, f := range files {
		fmt.Fprintf(out, "  %s\n", f)
	}
	fmt.Fprintf(out, "\nCA SHA-256 %s, valid until %s. It can sign only for %s.\n", kit.SHA256, kit.NotAfter.Format("2006-01-02"), strings.Join(kit.Hosts, ", "))
	fmt.Fprintf(out, `
Next, in your MDM, for the Macs that get the Beacon package:
  1. Upload %s as a custom configuration profile.
  2. Add %s as a script that runs once, as root.
Each Mac starts recording once it has the package, the profile and the script, in any order.
Macs already running an earlier kit switch to this one a minute after its profile arrives; keep the
earlier profile on them until then (beacon endpoint proxy status --system shows this CA).

The script and the key file hold the CA's private key. Keep them where only MDM administrators
can read them, and delete the key file if you do not need to rebuild the script.
`, netd.KitProfileFile, netd.KitScriptFile)
	return nil
}

// joinAnd joins names as a sentence does: "Claude and ChatGPT".
func joinAnd(names []string) string {
	switch len(names) {
	case 0:
		return "nothing"
	case 1:
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// netdAppView is one app as `beacon endpoint proxy apps` shows it.
type netdAppView struct {
	netd.App
	// On says this machine records the app.
	On bool `json:"on"`
}

func runNetdApps(cmd *cobra.Command, args []string) error {
	status := readNetd()
	on := map[string]bool{}
	if status.Enabled && status.State != nil {
		apps := status.State.Apps
		if len(apps) == 0 {
			apps = []string{"claude"}
		}
		for _, a := range apps {
			on[a] = true
		}
	}
	views := make([]netdAppView, 0, len(netd.Apps))
	for _, a := range netd.Apps {
		if netdGOOS() == "linux" {
			if a.Name == "granola" {
				continue
			}
			a.Title, _, _ = strings.Cut(a.Title, ":")
		}
		views = append(views, netdAppView{App: a, On: on[a.Name]})
	}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(views)
	}
	out := cmd.OutOrStdout()
	fmt.Fprintln(out, "Apps beacon-netd can record:")
	width := 0
	for _, v := range views {
		width = max(width, len(v.Name))
	}
	indent := strings.Repeat(" ", 2+width+1+4+1) // under the title
	for _, v := range views {
		state := "off"
		if !status.Enabled {
			state = "-"
		} else if v.On {
			state = "on"
		}
		recorded := "recorded only when --apps names it"
		if v.Default {
			recorded = "recorded unless --apps leaves it out"
		}
		fmt.Fprintf(out, "\n  %-*s %-4s %s\n", width, v.Name, state, v.Title)
		fmt.Fprintf(out, "%sRecords %s.\n", indent, v.Records)
		fmt.Fprintf(out, "%sDecrypts %s; %s.\n", indent, strings.Join(v.Hosts, ", "), recorded)
	}
	if !status.Enabled {
		fmt.Fprintf(out, "\nbeacon-netd is not enabled on %s.\n", netdMachine())
	}
	fmt.Fprintln(out, "\nChoose apps with: "+netdCommand("endpoint proxy enable --system --apps <app>,<app>"))
	return nil
}

func runNetdDisable(cmd *cobra.Command, args []string) error {
	if err := requireSystemNetd("disabling"); err != nil {
		return err
	}
	var before netd.State
	if st := readNetd(); st.State != nil {
		before = *st.State
	}
	if err := disableNetd(); err != nil {
		if errors.Is(err, netd.ErrNotEnabled) {
			fmt.Fprintln(cmd.OutOrStdout(), "beacon-netd is not enabled.")
			return nil
		}
		return err
	}
	if before.Managed {
		fmt.Fprintf(cmd.OutOrStdout(), "beacon-netd is stopped and removed, with the MDM kit staged on this Mac. Remove %s from this Mac in your MDM, and stop its script from running here again.\n", netd.KitProfileFile)
		return nil
	}
	fmt.Fprintln(cmd.OutOrStdout(), "beacon-netd is stopped and removed, with its certificate authority, and the proxy settings it changed are put back.")
	return nil
}

func runNetdStatus(cmd *cobra.Command, args []string) error {
	if endpointUserMode() {
		return errors.New("beacon-netd runs only with a system install; pass --system")
	}
	status := readNetd()
	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(status)
	}
	out := cmd.OutOrStdout()
	fmt.Fprintln(out, netdStatusLine(status))
	if !status.Enabled {
		return nil
	}
	if status.State != nil {
		apps := status.State.Apps
		if len(apps) == 0 {
			apps = []string{"claude"}
		}
		fmt.Fprintf(out, "  Apps:     %s\n", strings.Join(apps, ", "))
	}
	fmt.Fprintf(out, "  CA:       %s, SHA-1 %s, valid until %s\n", trustedWord(status.CATrusted), status.State.CA.SHA1,
		status.State.CA.NotAfter.Format("2006-01-02"))
	if status.State.Managed {
		fmt.Fprintln(out, "  Managed:  from an MDM kit; the MDM's profile trusts the CA and sets the proxy")
		state := "uses beacon-netd"
		if !status.ProxyInEffect {
			state = "does not use beacon-netd; install " + netd.KitProfileFile + " through your MDM"
		}
		fmt.Fprintf(out, "  Proxy:    %s\n", state)
		if status.KitSwitchFailure != "" {
			fmt.Fprintf(out, "  New kit:  %s\n", status.KitSwitchFailure)
		}
	}
	for _, s := range status.Services {
		state := "uses beacon-netd"
		if !s.Proxy {
			state = "no longer uses beacon-netd"
		}
		fmt.Fprintf(out, "  Service:  %s %s\n", s.Name, state)
	}
	for _, name := range status.State.Skipped {
		fmt.Fprintf(out, "  Service:  %s would not take a proxy configuration; its traffic is not read\n", name)
	}
	return nil
}

func trustedWord(trusted bool) string {
	if trusted {
		return "trusted"
	}
	return "NOT trusted"
}

// netdStatusLine is the one line `beacon endpoint status` prints for beacon-netd.
func netdStatusLine(status netd.Status) string {
	if status.Unfinished {
		if netdGOOS() == "windows" {
			return "beacon-netd: off, but its last disable did not finish; run `beacon endpoint proxy disable --system` again from an elevated shell"
		}
		return "beacon-netd: off, but its last disable did not finish; run `sudo beacon endpoint proxy disable --system` again"
	}
	if !status.Enabled {
		return "beacon-netd: not enabled"
	}
	line := "beacon-netd: " + loadedRunning(status.Service)
	if status.Service.Running && !status.Answering {
		line += ", not answering on its port"
	}
	var problems []string
	if status.PortHolder != "" {
		problems = append(problems, "its port is held by "+status.PortHolder)
	}
	if !status.CATrusted {
		problems = append(problems, "its CA is not trusted")
	}
	if status.State != nil && status.State.Managed && !status.ProxyInEffect {
		problems = append(problems, "this Mac's proxy does not use it")
	}
	if status.KitSwitchFailure != "" {
		problems = append(problems, "it has not switched to the new MDM kit")
	}
	for _, s := range status.Services {
		if !s.Proxy {
			problems = append(problems, s.Name+" no longer uses it")
		}
	}
	if len(problems) > 0 {
		line += "; " + strings.Join(problems, "; ")
	}
	return line
}

func runNetdReconcile(cmd *cobra.Command, args []string) error {
	if err := requireSystemNetd("reconciling"); err != nil {
		return err
	}
	result, err := reconcileNetd(netd.ReconcileOptions{LogPath: loadOrDefaultConfig().LogPath, Restart: true})
	if err != nil {
		return err
	}
	if msg := result.Message(); msg != "" {
		fmt.Fprintln(cmd.OutOrStdout(), msg)
	}
	return nil
}

// applyStagedKit is the seam for the kit job's run.
var applyStagedKit = netd.ApplyStagedKit

func runNetdApplyKit(cmd *cobra.Command, args []string) error {
	if err := requireSystemNetd("updating"); err != nil {
		return err
	}
	// It reports to the job's log itself: once the kit is applied, removing the job ends this run.
	_, err := applyStagedKit(loadOrDefaultConfig().LogPath, cmd.OutOrStdout())
	return err
}

// reportNetd prints the install or repair reconcile outcome when beacon-netd is enabled.
func reportNetd(out, errOut io.Writer, result *netd.ReconcileResult) {
	if result == nil || result.Skipped {
		return
	}
	if result.Warning != "" {
		fmt.Fprintln(errOut, "Warning: "+result.Message())
		return
	}
	fmt.Fprintln(out, result.Message())
}
