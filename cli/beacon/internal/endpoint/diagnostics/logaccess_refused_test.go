package diagnostics

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/localingest"
)

// A refused connection is told apart from a collector that does not answer, and a refusal of a
// network sign-in, which the Windows pipe refuses by design, is not reported as a broken endpoint.
func TestLogAccessRefusedProbe(t *testing.T) {
	prevProbe, prevNetwork, prevMarked := probeIngest, signedInOverNetwork, logMarkedRestricted
	t.Cleanup(func() { probeIngest, signedInOverNetwork, logMarkedRestricted = prevProbe, prevNetwork, prevMarked })
	logMarkedRestricted = func(string) bool { return true }
	denied := &os.PathError{Op: "open", Path: localingest.DefaultSocketPath, Err: fs.ErrPermission}
	probeIngest = func(localingest.Client) error { return denied }
	cfg := endpointconfig.Config{LogPath: filepath.Join(t.TempDir(), "runtime.jsonl"), LogAccess: "restricted"}

	tests := []struct {
		name     string
		network  bool
		status   string
		evidence string
	}{
		{"network sign-in", true, StatusUnknown, "ingest_socket_network_signin"},
		{"local account refused", false, StatusFail, "ingest_socket_refused"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signedInOverNetwork = func() bool { return tt.network }
			c := checkLogAccess(cfg, localingest.Deliverer{})
			if c.Status != tt.status || c.Evidence != tt.evidence {
				t.Fatalf("check = %s/%s (%s), want %s/%s", c.Status, c.Evidence, c.Message, tt.status, tt.evidence)
			}
		})
	}

	t.Run("collector that does not answer", func(t *testing.T) {
		signedInOverNetwork = func() bool { return true }
		probeIngest = func(localingest.Client) error { return os.ErrDeadlineExceeded }
		if c := checkLogAccess(cfg, localingest.Deliverer{}); c.Evidence != "ingest_socket_unresponsive" {
			t.Fatalf("evidence = %s (%s), want ingest_socket_unresponsive", c.Evidence, c.Message)
		}
	})
}
