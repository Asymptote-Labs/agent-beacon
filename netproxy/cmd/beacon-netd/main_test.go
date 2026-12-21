package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/netproxy/ca"
	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

func writeConfig(t *testing.T, c any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "netd.json")
	data, _ := json.Marshal(c)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConfigRefusesWhatItCannotRunFrom(t *testing.T) {
	// An absolute path on every platform ("/x" is not one on Windows).
	x := t.TempDir()
	good := map[string]any{"hosts": []string{"claude.ai"}, "ca_dir": filepath.Join(x, "ca"), "log_path": filepath.Join(x, "runtime.jsonl"), "launchd_socket": "Listener"}
	c, err := loadConfig(writeConfig(t, good))
	if err != nil || c.RotateBytes != defaultRotateBytes {
		t.Fatalf("loadConfig = %+v, %v", c, err)
	}
	for name, change := range map[string]func(map[string]any){
		"unknown field":   func(m map[string]any) { m["content"] = "metadata" },
		"no hosts":        func(m map[string]any) { delete(m, "hosts") },
		"relative ca_dir": func(m map[string]any) { m["ca_dir"] = "ca" },
		"no log":          func(m map[string]any) { delete(m, "log_path") },
		"no listener":     func(m map[string]any) { delete(m, "launchd_socket") },
	} {
		m := map[string]any{}
		for k, v := range good {
			m[k] = v
		}
		change(m)
		if _, err := loadConfig(writeConfig(t, m)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// syncBuffer is a bytes.Buffer safe to read while the daemon writes its log to it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// The installed daemon, run from a settings file: init creates the CA the CLI trusts and names it,
// the daemon serves the PAC file, and what it records goes to the runtime log. A client that
// refuses the proxy's certificate is the record here: it needs no server on the other side.
func TestInstalledDaemonWritesToTheRuntimeLog(t *testing.T) {
	dir := t.TempDir()
	caDir := filepath.Join(dir, "ca")
	logPath := filepath.Join(dir, "logs", "runtime.jsonl")
	config := writeConfig(t, map[string]any{
		"hosts": []string{"claude.ai"}, "ca_dir": caDir, "log_path": logPath, "listen": "127.0.0.1:0",
	})

	var out bytes.Buffer
	if err := run(context.Background(), []string{"init", "--config", config}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var info CAInfo
	if err := json.Unmarshal(out.Bytes(), &info); err != nil {
		t.Fatalf("init printed %q: %v", out.String(), err)
	}
	pemBytes, err := os.ReadFile(info.Cert)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemBytes)
	sum := sha1.Sum(block.Bytes)
	cert, _ := x509.ParseCertificate(block.Bytes)
	if info.SHA1 != strings.ToUpper(hex.EncodeToString(sum[:])) || cert.Subject.CommonName != caName ||
		!info.NotAfter.Equal(cert.NotAfter.UTC()) {
		t.Fatalf("init printed %+v for a certificate named %q", info, cert.Subject.CommonName)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var stderr syncBuffer
	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"--config", config}, io.Discard, &stderr) }()
	addr := ""
	re := regexp.MustCompile(`addr=(127\.0\.0\.1:\d+)`)
	for deadline := time.Now().Add(5 * time.Second); addr == "" && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if m := re.FindStringSubmatch(stderr.String()); m != nil {
			addr = m[1]
		}
	}
	if addr == "" {
		cancel()
		t.Fatalf("daemon did not start: %s", stderr.String())
	}
	resp, err := http.Get("http://" + addr + "/proxy.pac")
	if err != nil {
		t.Fatal(err)
	}
	pac, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(pac), `"PROXY `+addr+`; DIRECT"`) {
		t.Fatalf("PAC file:\n%s", pac)
	}

	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(c, "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n")
	br := bufio.NewReader(c)
	if r, err := http.ReadResponse(br, nil); err != nil || r.StatusCode != 200 {
		t.Fatalf("CONNECT: %v %v", r, err)
	}
	tc := tls.Client(c, &tls.Config{ServerName: "claude.ai", RootCAs: x509.NewCertPool()})
	if err := tc.Handshake(); err == nil {
		t.Fatal("a client that trusts nothing accepted the proxy's certificate")
	}
	c.Close()

	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(stderr.String(), "refused the proxy's certificate") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("daemon: %v", err)
	}
	// Linux peer attribution identifies only the socket owner (UID), not the program (Executable),
	// so certificate refusal must not record a shared persistent bypass.
	if runtime.GOOS == "linux" {
		if !strings.Contains(stderr.String(), "not adding a shared bypass") {
			t.Fatalf("expected unidentified-client bypass refusal warning on Linux, got:\n%s", stderr.String())
		}
		if data, err := os.ReadFile(logPath); err == nil && len(bytes.TrimSpace(data)) > 0 {
			t.Fatalf("Linux bypass refusal wrote unexpected runtime log event: %s", data)
		}
		return
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var ev obs.Event
	if err := json.Unmarshal(bytes.TrimSpace(data), &ev); err != nil {
		t.Fatalf("runtime log holds %q: %v", data, err)
	}
	self, _ := os.Executable()
	if ev.Event.Action != obs.ActionProxyBypassed || ev.Harness.Name != "claude_web" || ev.Event.ID == "" {
		t.Fatalf("runtime log event: %s", data)
	}
	if runtime.GOOS == "darwin" && ev.Harness.ExecutablePath != self {
		t.Fatalf("bypass attributed to %q, want this test, %s", ev.Harness.ExecutablePath, self)
	}
}

// The development build replaces a CA from an earlier run that no longer fits the hosts (a newer
// build decrypts more); the installed daemon refuses it instead, since the CLI decides which CA is
// trusted.
func TestOnlyTheDevelopmentBuildReplacesACAThatNoLongerFits(t *testing.T) {
	dir := t.TempDir()
	caDir := filepath.Join(dir, "netd-dev")
	if _, err := ca.LoadOrCreate(caDir, devCAName, caValidity, []string{"claude.ai"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stderr syncBuffer
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{"-ca-dir", caDir, "-hosts", "claude.ai,chatgpt.com", "-listen", "127.0.0.1:0", "-events", filepath.Join(dir, "events.jsonl")}, io.Discard, &stderr)
	}()
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(stderr.String(), "listening") && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
	}
	if !strings.Contains(stderr.String(), "replaced the development CA") {
		cancel()
		t.Fatalf("the development build did not replace its CA:\n%s", stderr.String())
	}
	cancel()
	<-done
	matches, _ := filepath.Glob(caDir + ".replaced-*")
	if len(matches) != 1 {
		t.Fatalf("old CA set aside as %v", matches)
	}

	installed := filepath.Join(dir, "installed-ca")
	if _, err := ca.LoadOrCreate(installed, caName, caValidity, []string{"claude.ai"}); err != nil {
		t.Fatal(err)
	}
	config := writeConfig(t, map[string]any{
		"hosts": []string{"claude.ai", "chatgpt.com"}, "ca_dir": installed, "log_path": filepath.Join(dir, "runtime.jsonl"), "listen": "127.0.0.1:0",
	})
	if err := run(context.Background(), []string{"init", "--config", config}, io.Discard, io.Discard); !errors.Is(err, ca.ErrUnfit) {
		t.Fatalf("installed init with a CA that does not fit: %v", err)
	}
}
