package vectorforwarder

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// End-to-end verification against real Vector (0.56+):
//  1. Preflight and Install validate a customer-supplied vector.toml with real `vector validate`.
//  2. An invalid custom config is rejected by real Vector without touching the installed config.
//  3. Real Vector runs the installed copy verbatim, tails a Beacon runtime.jsonl, executes a custom
//     VRL transform (suppressing prompt text and adding a custom tag), and delivers transformed
//     events over HTTP.
//  4. Reconcile validates with real Vector and preserves the custom vector.toml byte-for-byte.
//
// Set BEACON_TEST_VECTOR_BIN to run (e.g. /opt/homebrew/opt/beacon-vector/libexec/vector).
func TestCustomVectorConfigE2EWithRealVector(t *testing.T) {
	vectorBin := os.Getenv("BEACON_TEST_VECTOR_BIN")
	if vectorBin == "" {
		t.Skip("set BEACON_TEST_VECTOR_BIN to run the custom Vector forwarder against real Vector")
	}

	var (
		mu       sync.Mutex
		received []map[string]any
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		scanner := bufio.NewScanner(strings.NewReader(string(body)))
		mu.Lock()
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			var obj map[string]any
			if err := json.Unmarshal([]byte(line), &obj); err == nil {
				received = append(received, obj)
			}
		}
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	work := t.TempDir()
	dataDir := filepath.Join(work, "vector-data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runtimeLog := filepath.Join(work, "runtime.jsonl")

	// Customer-supplied vector.toml with custom VRL (e.g. suppressing prompt text for a downstream
	// sink while keeping metadata).
	customTOML := fmt.Sprintf(`data_dir = %q

[sources.beacon_runtime]
type = "file"
include = [%q]
read_from = "beginning"

[transforms.custom_suppress_prompt]
type = "remap"
inputs = ["beacon_runtime"]
source = '''
. = parse_json!(.message)
if exists(.prompt.text) {
  .prompt.text = "[SUPPRESSED]"
}
.custom_forwarded = true
'''

[sinks.custom_http]
type = "http"
inputs = ["custom_suppress_prompt"]
uri = %q
encoding.codec = "json"
framing.method = "newline_delimited"
batch.max_events = 1
batch.timeout_secs = 1
`, dataDir, runtimeLog, server.URL)

	srcConfig := filepath.Join(work, "tower-custom.toml")
	if err := os.WriteFile(srcConfig, []byte(customTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(srcConfig, 0o600); err != nil {
		t.Fatal(err)
	}

	// Keep real findVector and validateVector; stub only the service manager and forwarder dir so
	// the test never touches host launchd/systemd or /etc/beacon.
	svc := &fakeService{supported: true}
	oldSvc, oldCheck, oldDir := newForwarderService, checkSystemProgram, ForwarderDir
	newForwarderService = func(bool) forwarderService { return svc }
	checkSystemProgram = func(bool, string) error { return nil }
	stateDir := filepath.Join(work, "state", "forwarders", "custom")
	ForwarderDir = func(bool) string { return stateDir }
	t.Cleanup(func() {
		newForwarderService, checkSystemProgram, ForwarderDir = oldSvc, oldCheck, oldDir
	})

	// 1. Preflight + Install with real Vector validation.
	if err := Preflight(InstallOptions{ConfigPath: srcConfig, VectorBin: vectorBin}); err != nil {
		t.Fatalf("Preflight(valid custom config): %v", err)
	}
	res, err := Install(InstallOptions{ConfigPath: srcConfig, VectorBin: vectorBin})
	if err != nil {
		t.Fatalf("Install(valid custom config): %v", err)
	}
	storedBytes, err := os.ReadFile(res.Config)
	if err != nil || string(storedBytes) != customTOML {
		t.Fatalf("stored config does not match custom TOML verbatim: err=%v", err)
	}

	// 2. Broken custom config must be rejected by real Vector without clobbering the working copy.
	brokenSrc := filepath.Join(work, "broken.toml")
	if err := os.WriteFile(brokenSrc, []byte("[sinks.bad]\ntype = \"not_a_real_sink\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(brokenSrc, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Preflight(InstallOptions{ConfigPath: brokenSrc, VectorBin: vectorBin}); err == nil {
		t.Fatal("Preflight accepted an invalid Vector config")
	}
	if _, err := Install(InstallOptions{ConfigPath: brokenSrc, VectorBin: vectorBin}); err == nil {
		t.Fatal("Install accepted an invalid Vector config")
	}
	stillGood, err := os.ReadFile(res.Config)
	if err != nil || string(stillGood) != customTOML {
		t.Fatalf("rejected install clobbered working config: err=%v", err)
	}

	// 3. Write Beacon events to runtime.jsonl and run real Vector with the installed config copy.
	eventLine, _ := json.Marshal(map[string]any{
		"timestamp": time.Now().UTC().Format(time.RFC3339Nano),
		"vendor":    "beacon",
		"product":   "endpoint-agent",
		"event":     map[string]any{"id": "evt-custom-e2e-1", "action": "prompt.submitted"},
		"prompt":    map[string]any{"text": "secret trading strategy prompt"},
	})
	if err := os.WriteFile(runtimeLog, append(eventLine, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(vectorBin, "--config", res.Config, "--graceful-shutdown-limit-secs", "5")
	var vectorOut strings.Builder
	cmd.Stdout, cmd.Stderr = &vectorOut, &vectorOut
	if err := cmd.Start(); err != nil {
		t.Fatalf("start real Vector: %v", err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Signal(os.Interrupt)
			done := make(chan struct{})
			go func() { _ = cmd.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				_ = cmd.Process.Kill()
				<-done
			}
		}
		if t.Failed() {
			t.Logf("vector output:\n%s", vectorOut.String())
		}
	})

	deadline := time.Now().Add(30 * time.Second)
	var got map[string]any
	for time.Now().Before(deadline) {
		mu.Lock()
		if len(received) > 0 {
			got = received[0]
		}
		mu.Unlock()
		if got != nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if got == nil {
		t.Fatalf("timed out waiting for real Vector to forward event to mock HTTP server")
	}
	if got["custom_forwarded"] != true {
		t.Fatalf("custom_forwarded = %v, want true (full event: %+v)", got["custom_forwarded"], got)
	}
	prompt, _ := got["prompt"].(map[string]any)
	if prompt["text"] != "[SUPPRESSED]" {
		t.Fatalf("prompt.text = %v, want [SUPPRESSED]", prompt["text"])
	}

	// 4. Reconcile validates with real Vector and keeps the custom config untouched.
	svc.unitCurrent = true
	rec, err := Reconcile(ReconcileOptions{Restart: true})
	if err != nil || !rec.Restarted || rec.Warning != "" {
		t.Fatalf("Reconcile = %+v, err=%v", rec, err)
	}
	afterReconcile, err := os.ReadFile(res.Config)
	if err != nil || string(afterReconcile) != customTOML {
		t.Fatalf("Reconcile modified custom config: err=%v", err)
	}
}
