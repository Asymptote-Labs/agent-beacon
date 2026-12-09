package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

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
	netdPlatformMac = func() bool { return runtime.GOOS == "darwin" }
)

// netdConsent is what `beacon endpoint proxy enable` says before changing anything. Enable is the
// consent point: it decrypts traffic and records conversations for every account on the Mac.
const netdConsent = `beacon-netd reads Claude conversations from the Claude desktop app and from claude.ai in any
browser, for every account on this Mac, and records each prompt and reply in Beacon's log. To do
that it will:

  - create a certificate authority on this Mac that can sign only for claude.ai, and trust it in
    the System keychain for TLS (macOS may ask you to approve this);
  - run beacon-netd as a system service on 127.0.0.1:8899;
  - point the automatic proxy configuration of every enabled network service at it.

Only claude.ai is decrypted. Every other site connects directly, as before. If beacon-netd stops,
apps connect directly too. 'sudo beacon endpoint proxy disable --system' undoes all of it.
`

// newEndpointProxyCommand is `beacon endpoint proxy`: beacon-netd on a macOS system install.
func newEndpointProxyCommand() *cobra.Command {
	group := &cobra.Command{
		Use:   "proxy",
		Short: "Record Claude desktop and claude.ai chats through beacon-netd (macOS, system installs)",
		Long: `Run beacon-netd, Beacon's network proxy, which records the conversations people have with
Claude in the Claude desktop app and on claude.ai in any browser. Those apps offer Beacon no
hooks or session store, so beacon-netd reads the chats from the apps' own traffic, decrypting
only claude.ai with a certificate authority created on this Mac. macOS and system installs only.`,
	}

	enable := &cobra.Command{
		Use:   "enable",
		Short: "Start recording Claude desktop and claude.ai chats on this Mac",
		Long: `Start beacon-netd: create its certificate authority and trust it for TLS, run it as a system
service, and point every enabled network service's automatic proxy configuration at it. It refuses
a network service that already uses a proxy, and changes nothing then. A failure partway undoes
what was done. Asks for confirmation on a terminal; without one it needs --yes.

Quit and reopen Claude and your browsers afterwards, so they pick up the proxy.`,
		Example:      `  sudo beacon endpoint proxy enable --system`,
		SilenceUsage: true,
		RunE:         runNetdEnable,
	}
	addEndpointPathFlags(enable)
	enable.Flags().BoolVar(&netdConfirmYes, "yes", false, "Enable without asking for confirmation")
	enable.Flags().BoolVar(&endpointOpts.jsonOutput, "json", false, "Print output as JSON")

	disable := &cobra.Command{
		Use:          "disable",
		Short:        "Stop beacon-netd and undo everything enable changed",
		Long:         `Put back each network service's proxy configuration, stop and remove beacon-netd, and remove its certificate authority and the trust in it.`,
		Example:      `  sudo beacon endpoint proxy disable --system`,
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
keeping its port held. It never changes trust or proxy settings. Install and repair do this on
their own; the macOS package runs it after an upgrade.`,
		Hidden:       true,
		SilenceUsage: true,
		RunE:         runNetdReconcile,
	}
	addEndpointPathFlags(reconcile)

	group.AddCommand(enable, disable, status, reconcile)
	return group
}

// requireSystemNetd refuses user mode, other platforms and an unprivileged run.
func requireSystemNetd(action string) error {
	if !netdPlatformMac() {
		return errors.New("beacon-netd runs on macOS only")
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
	if !netdConfirmYes {
		if !netdIsTTY() || isCIEnvironment() {
			return errors.New("enabling beacon-netd records Claude conversations for every account on this Mac; pass --yes to enable it without a terminal to confirm")
		}
		fmt.Fprint(cmd.ErrOrStderr(), netdConsent)
		fmt.Fprint(cmd.ErrOrStderr(), "\nEnable beacon-netd? [y/N] ")
		if !confirmNo(netdStdin) {
			return errors.New("not enabled")
		}
	}
	result, err := enableNetd(netd.EnableOptions{LogPath: loadOrDefaultConfig().LogPath})
	if err != nil {
		return err
	}
	if endpointOpts.jsonOutput {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}
	out := cmd.OutOrStdout()
	fmt.Fprintln(out, "beacon-netd is running and recording Claude chats.")
	fmt.Fprintf(out, "  Network services: %s\n", strings.Join(result.Services, ", "))
	for _, skipped := range result.Skipped {
		fmt.Fprintf(cmd.ErrOrStderr(), "Warning: not attached to %s; its traffic is not read\n", skipped)
	}
	fmt.Fprintf(out, "  CA: %s (SHA-1 %s, valid until %s)\n", result.CA.Cert, result.CA.SHA1, result.CA.NotAfter.Format("2006-01-02"))
	fmt.Fprintln(out, "Quit and reopen Claude and your browsers so they pick up the proxy.")
	return nil
}

func runNetdDisable(cmd *cobra.Command, args []string) error {
	if err := requireSystemNetd("disabling"); err != nil {
		return err
	}
	if err := disableNetd(); err != nil {
		if errors.Is(err, netd.ErrNotEnabled) {
			fmt.Fprintln(cmd.OutOrStdout(), "beacon-netd is not enabled.")
			return nil
		}
		return err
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
	fmt.Fprintf(out, "  CA:       %s, SHA-1 %s, valid until %s\n", trustedWord(status.CATrusted), status.State.CA.SHA1,
		status.State.CA.NotAfter.Format("2006-01-02"))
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
	if !status.CATrusted {
		problems = append(problems, "its CA is not trusted")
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
