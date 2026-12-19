package cmd

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/selfhost"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func TestServerFirstStartFailureKeepsSecretForRetry(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	t.Setenv(config.HistoryStoreEnv, "")
	saved := serverOpts
	t.Cleanup(func() { serverOpts = saved })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, failure := range []string{"occupied port", "invalid logs directory"} {
		t.Run(failure, func(t *testing.T) {
			dir := t.TempDir()
			serverOpts.addr, serverOpts.dataDir = ln.Addr().String(), dir
			logs := filepath.Join(dir, "logs")
			if failure == "invalid logs directory" {
				serverOpts.addr = "127.0.0.1:0"
				if err := os.WriteFile(logs, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := &cobra.Command{}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			cmd.SetContext(ctx)
			cmd.SetErr(io.Discard)
			if err := serverServeCmd.RunE(cmd, nil); err == nil {
				t.Fatal("expected the first start to fail")
			}
			if failure == "invalid logs directory" {
				if err := os.Remove(logs); err != nil {
					t.Fatal(err)
				}
			}
			s, secret, err := selfhost.New(selfhost.Options{DataDir: dir, PublicURL: "http://127.0.0.1:8787"})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if secret == "" {
				t.Fatal("the failed start consumed the one-time admin secret")
			}
		})
	}
}
