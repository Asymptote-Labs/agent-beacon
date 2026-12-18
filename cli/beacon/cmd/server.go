package cmd

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/selfhost"
)

// `beacon server` runs a self-hosted Beacon service: the server side of everything the CLI can
// send to Beacon Cloud, for someone who wants their machines to share one history and one memory
// on a host of their own. It is a proof of concept (internal/selfhost).

var serverOpts struct {
	addr        string
	dataDir     string
	publicURL   string
	tlsCert     string
	tlsKey      string
	email       string
	name        string
	logArchives int
}

var serverCmd = &cobra.Command{
	Use:   "server",
	Short: "Run a self-hosted Beacon server (proof of concept)",
	Long: `Run a self-hosted Beacon server (proof of concept).

The server takes what Beacon Cloud takes, from machines pointed at it with the flags the CLI
already has:

  beacon login --auth-url https://beacon.example.com
  beacon endpoint connect
  beacon mcp connect

It keeps one runtime log and one memory store for every connected machine, serves the dashboard
over them, publishes shared traces, and offers Beacon Cloud MCP's tools at /mcp. One account owns
it: whoever holds the admin secret approves sign-ins, devices and MCP clients in the browser.

The CLI refuses plain http to anything but loopback, so machines other than the server's own
need https: pass --tls-cert and --tls-key, or put the server behind a proxy that terminates TLS.`,
}

var serverServeCmd = &cobra.Command{
	Use:   "serve",
	Short: "Serve the self-hosted Beacon server",
	Long: `Serve the self-hosted Beacon server.

Pending sign-ins, enrollments and recent OAuth registrations are limited by the
connecting address. Clients behind a reverse proxy share that address and its
limits. Apply per-client rate limits at the proxy as well.

The server keeps up to 1,000 anonymous feedback reports or 64 MiB, whichever
comes first. New reports replace the oldest anonymous reports. This includes
reports from CLI sign-ins without feedback:write. Attributed reports are kept.`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, _ []string) error {
		dataDir, err := serverDataDir()
		if err != nil {
			return err
		}
		if (serverOpts.tlsCert == "") != (serverOpts.tlsKey == "") {
			return errors.New("--tls-cert and --tls-key go together")
		}
		publicURL := serverOpts.publicURL
		if publicURL == "" {
			host, port, err := net.SplitHostPort(serverOpts.addr)
			if err != nil {
				return fmt.Errorf("--addr: %w", err)
			}
			ip := net.ParseIP(host)
			if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
				return errors.New("--public-url is required when --addr is not loopback: it is the https address machines reach the server at")
			}
			scheme := "http"
			if serverOpts.tlsCert != "" {
				scheme = "https"
			}
			// The advertised address must be the one bound: the CLI accepts plain http to
			// localhost, 127.0.0.1 and ::1, and any other loopback address needs --public-url.
			if ip != nil && !ip.Equal(net.IPv4(127, 0, 0, 1)) && !ip.Equal(net.IPv6loopback) {
				return fmt.Errorf("--public-url is required for --addr %s: without it the server is advertised at localhost, 127.0.0.1 or [::1] only", serverOpts.addr)
			}
			publicURL = scheme + "://" + net.JoinHostPort(host, port)
		}
		// Bind before creating the first admin secret. A failed listen must
		// leave the next start able to show the operator that secret.
		ln, err := net.Listen("tcp", serverOpts.addr)
		if err != nil {
			return err
		}
		defer ln.Close()
		server, adminSecret, err := selfhost.New(selfhost.Options{
			DataDir:     dataDir,
			PublicURL:   publicURL,
			Email:       serverOpts.email,
			Name:        serverOpts.name,
			LogArchives: serverOpts.logArchives,
		})
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		out := cmd.ErrOrStderr()
		fmt.Fprintf(out, "Beacon server listening on %s\n", ln.Addr())
		fmt.Fprintf(out, "  Address for machines and browsers: %s\n", server.PublicURL())
		fmt.Fprintf(out, "  Data directory:                    %s\n", dataDir)
		if adminSecret != "" {
			fmt.Fprintf(out, "\nAdmin secret (shown once, kept only as a hash):\n\n  %s\n\n", adminSecret)
			fmt.Fprintln(out, "You sign in to the server's pages with it. `beacon server reset-admin-secret` makes a new one.")
		}
		fmt.Fprintf(out, "\nOn each machine:\n  beacon login --auth-url %s\n  beacon endpoint connect\n  beacon mcp connect\n", server.PublicURL())
		return server.Serve(ctx, ln, serverOpts.tlsCert, serverOpts.tlsKey)
	},
}

var serverResetAdminSecretCmd = &cobra.Command{
	Use:          "reset-admin-secret",
	Short:        "Replace the server's admin secret and print the new one",
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, _ []string) error {
		dataDir, err := serverDataDir()
		if err != nil {
			return err
		}
		secret, err := selfhost.ResetAdminSecret(dataDir)
		if err != nil {
			return err
		}
		fmt.Fprintln(cmd.ErrOrStderr(), "New admin secret (shown once). It replaces the old one at once, on a running server too, and ends every browser session signed in with the old one.")
		fmt.Fprintln(cmd.OutOrStdout(), secret)
		return nil
	},
}

func serverDataDir() (string, error) {
	if serverOpts.dataDir != "" {
		return filepath.Abs(serverOpts.dataDir)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find the home directory for the default --data-dir: %w", err)
	}
	return filepath.Join(home, ".beacon", "server"), nil
}

func init() {
	for _, c := range []*cobra.Command{serverServeCmd, serverResetAdminSecretCmd} {
		c.Flags().StringVar(&serverOpts.dataDir, "data-dir", "", "Directory for the server's state, logs and memory (default ~/.beacon/server)")
	}
	flags := serverServeCmd.Flags()
	flags.StringVar(&serverOpts.addr, "addr", "127.0.0.1:8787", "Address to listen on")
	flags.StringVar(&serverOpts.publicURL, "public-url", "", "Address machines and browsers reach the server at, such as https://beacon.example.com (default: the loopback address)")
	flags.StringVar(&serverOpts.tlsCert, "tls-cert", "", "TLS certificate file, to serve https directly")
	flags.StringVar(&serverOpts.tlsKey, "tls-key", "", "TLS private key file")
	flags.StringVar(&serverOpts.email, "email", "", "Email of the server's one account (default admin@<host>)")
	flags.StringVar(&serverOpts.name, "name", "", "Name of the server's one account")
	flags.IntVar(&serverOpts.logArchives, "log-archives", selfhost.DefaultLogArchives, fmt.Sprintf("Rotated runtime log archives to keep, 1 to %d (256 MB each, the most the dashboard, search and MCP read); the oldest history is deleted past them", selfhost.MaxLogArchives))
	serverCmd.AddCommand(serverServeCmd, serverResetAdminSecretCmd)
	rootCmd.AddCommand(serverCmd)
}
