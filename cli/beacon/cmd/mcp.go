package cmd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/activity"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/dashboard"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/mcpserver"
)

const defaultMCPHTTPAddr = "127.0.0.1:8766"

var mcpOpts struct {
	userMode   bool
	systemMode bool
	logPath    string
	transport  string
	addr       string
	tokenEnv   string
}

var mcpCmd = &cobra.Command{
	Use:   "mcp",
	Short: "Expose Beacon activity through MCP",
	Long: `Expose Beacon activity through MCP.

serve and doctor run and check the local "beacon" server, which reads this machine's runtime
log. connect, disconnect and status manage the "beacon-managed" entry that points your harnesses
at Beacon Cloud MCP, which searches the session history this endpoint forwards. managed pushes
MCP servers an administrator chooses to every Claude Code and Codex user on the machine.`,
}

var mcpServeCmd = &cobra.Command{
	Use:          "serve",
	Short:        "Run the local Beacon MCP server",
	SilenceUsage: true,
	RunE:         runMCPServe,
}

var mcpDoctorCmd = &cobra.Command{
	Use:          "doctor",
	Short:        "Validate local Beacon MCP setup",
	SilenceUsage: true,
	RunE:         runMCPDoctor,
}

func init() {
	rootCmd.AddCommand(mcpCmd)
	mcpCmd.AddCommand(mcpServeCmd)
	mcpCmd.AddCommand(mcpDoctorCmd)
	for _, c := range []*cobra.Command{mcpServeCmd, mcpDoctorCmd} {
		c.Flags().BoolVar(&mcpOpts.userMode, "user", true, "Use per-user endpoint paths")
		c.Flags().BoolVar(&mcpOpts.systemMode, "system", false, "Use system endpoint paths")
		c.Flags().StringVar(&mcpOpts.logPath, "log-path", "", "Runtime JSONL log path")
		c.Flags().StringVar(&mcpOpts.transport, "transport", mcpserver.TransportStdio, "MCP transport: stdio or http (HTTP JSON-RPC)")
		c.Flags().StringVar(&mcpOpts.addr, "addr", defaultMCPHTTPAddr, "Loopback HTTP JSON-RPC listen address for --transport http")
	}
	mcpServeCmd.Flags().StringVar(&mcpOpts.tokenEnv, "token-env", "", "For --transport http: read the bearer token clients must send from this environment variable instead of generating one for this run")
}

func runMCPServe(cmd *cobra.Command, args []string) error {
	if err := mcpserver.ValidateTransport(mcpOpts.transport); err != nil {
		return err
	}
	if mcpOpts.tokenEnv != "" && normalizedTransport() != mcpserver.TransportHTTP {
		return errors.New("--token-env applies only to --transport http")
	}
	runtimeLog := resolveMCPRuntimeLog()
	server := mcpserver.New(mcpserver.Options{LogPath: runtimeLog.EffectiveLogPath})
	switch normalizedTransport() {
	case mcpserver.TransportStdio:
		return server.ServeStdio(cmd.Context(), os.Stdin, os.Stdout)
	case mcpserver.TransportHTTP:
		if err := dashboard.ValidateLoopbackAddr(mcpOpts.addr); err != nil {
			return err
		}
		token, generated, err := mcpHTTPToken(mcpOpts.tokenEnv, os.Getenv)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Beacon MCP server: http://%s/mcp\n", mcpOpts.addr)
		fmt.Fprintf(os.Stderr, "Runtime log: %s\n", runtimeLog.EffectiveLogPath)
		if generated {
			// Printed once, here, for the person who started the server; never written to a file or
			// the runtime log. It changes on every run: use --token-env for a stable value.
			fmt.Fprintf(os.Stderr, "Authorization: Bearer %s\n", token)
		} else {
			fmt.Fprintf(os.Stderr, "Authorization: Bearer token from $%s\n", mcpOpts.tokenEnv)
		}
		ctx := cmd.Context()
		httpServer := &http.Server{
			Addr:              mcpOpts.addr,
			Handler:           mcpHTTPHandler(server, token),
			ReadHeaderTimeout: 5 * time.Second,
			BaseContext:       func(_ net.Listener) context.Context { return ctx },
		}
		go func() {
			<-ctx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			httpServer.Shutdown(shutdownCtx)
		}()
		err = httpServer.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	default:
		return fmt.Errorf("unsupported transport %q", mcpOpts.transport)
	}
}

// mcpHTTPHandler is what --transport http serves: loopback Host names only, and a bearer token on
// /mcp. Loopback keeps other machines out but not other accounts on this one, and every tool reads
// the serving account's runtime log and approved memory.
func mcpHTTPHandler(server *mcpserver.Server, token string) http.Handler {
	return dashboard.RequireLoopbackHost(mcpserver.RequireBearer(token, server.HTTPHandler()))
}

// mcpHTTPToken returns the bearer token for --transport http: the value of the environment
// variable --token-env names, or a fresh 256-bit secret for this run (generated true).
func mcpHTTPToken(envName string, getenv func(string) string) (token string, generated bool, err error) {
	envName = strings.TrimSpace(envName)
	if envName == "" {
		token, err = dashboard.NewToken()
		if err != nil {
			return "", false, fmt.Errorf("generate MCP HTTP token: %w", err)
		}
		return token, true, nil
	}
	token = strings.TrimSpace(getenv(envName))
	if token == "" {
		return "", false, fmt.Errorf("--token-env %s: the environment variable is not set or is empty", envName)
	}
	if len(token) < mcpserver.MinHTTPTokenLength {
		return "", false, fmt.Errorf("--token-env %s: the token must be at least %d characters (for example, openssl rand -hex 32)", envName, mcpserver.MinHTTPTokenLength)
	}
	return token, false, nil
}

func runMCPDoctor(cmd *cobra.Command, args []string) error {
	if err := mcpserver.ValidateTransport(mcpOpts.transport); err != nil {
		return err
	}
	runtimeLog := resolveMCPRuntimeLog()
	fmt.Println("Beacon MCP doctor")
	fmt.Println()
	fmt.Printf("Transport: %s\n", normalizedTransport())
	if normalizedTransport() == mcpserver.TransportHTTP {
		if err := dashboard.ValidateLoopbackAddr(mcpOpts.addr); err != nil {
			return err
		}
		fmt.Printf("HTTP address: %s\n", mcpOpts.addr)
		if err := checkCanListen(mcpOpts.addr); err != nil {
			return err
		}
		fmt.Println("HTTP bind check: ok")
	}
	fmt.Printf("Runtime log: %s\n", runtimeLog.EffectiveLogPath)
	fmt.Printf("Runtime log source: %s\n", runtimeLog.Reason)
	if runtimeLog.Warning != "" {
		fmt.Printf("Runtime log warning: %s\n", runtimeLog.Warning)
	}
	if _, statErr := os.Stat(runtimeLog.EffectiveLogPath); statErr != nil && os.IsNotExist(statErr) {
		fmt.Println("Runtime log check: no log file yet")
		fmt.Println("Beacon MCP can still start, but activity answers will be empty until endpoint telemetry writes events.")
	}
	sampled, malformed, archives, err := activity.InspectLog(runtimeLog.EffectiveLogPath)
	if err != nil {
		return err
	}
	if _, statErr := os.Stat(runtimeLog.EffectiveLogPath); statErr == nil {
		fmt.Println("Runtime log check: ok")
	}
	fmt.Printf("Sampled events: %d\n", sampled)
	fmt.Printf("Malformed lines: %d\n", malformed)
	fmt.Printf("Readable archives: %d\n", len(archives))
	server := mcpserver.New(mcpserver.Options{LogPath: runtimeLog.EffectiveLogPath})
	if err := server.HasExpectedTools(); err != nil {
		return err
	}
	fmt.Printf("MCP tools: %s\n", strings.Join(server.ToolNames(), ", "))
	if normalizedTransport() == mcpserver.TransportStdio {
		fmt.Println()
		fmt.Println("MCP client config:")
		fmt.Println(`{`)
		fmt.Println(`  "mcpServers": {`)
		fmt.Println(`    "beacon": {`)
		fmt.Println(`      "command": "beacon",`)
		fmt.Println(`      "args": ["mcp", "serve", "--transport", "stdio"]`)
		fmt.Println(`    }`)
		fmt.Println(`  }`)
		fmt.Println(`}`)
		fmt.Println()
		fmt.Println(`"beacon" is the local server: it reads this machine's runtime log and approved memory.`)
		fmt.Println(`For session history forwarded to Beacon Cloud, run ` + "`beacon mcp connect`" + `, which registers`)
		fmt.Println(`the separate "beacon-managed" server in your harnesses. The two names never overwrite each other.`)
	}
	return nil
}

func resolveMCPRuntimeLog() lifecycle.RuntimeLogSource {
	return lifecycle.ResolveRuntimeLog(mcpUserMode(), mcpOpts.logPath)
}

func mcpUserMode() bool {
	return flagsUserMode(mcpOpts.userMode, mcpOpts.systemMode)
}

func normalizedTransport() string {
	if mcpOpts.transport == "" {
		return mcpserver.TransportStdio
	}
	return mcpOpts.transport
}

func checkCanListen(addr string) error {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("HTTP bind check failed for %s: %w", addr, err)
	}
	return listener.Close()
}
