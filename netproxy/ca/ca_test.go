package ca

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestLeafVerifiesForItsHostOnly(t *testing.T) {
	a, err := New("Test CA", time.Hour*24*30)
	if err != nil {
		t.Fatal(err)
	}
	c, err := a.Leaf("Claude.AI.")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(a.Certificate())
	opts := x509.VerifyOptions{Roots: roots, DNSName: "claude.ai", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if _, err := c.Leaf.Verify(opts); err != nil {
		t.Fatalf("leaf does not verify for its host: %v", err)
	}
	opts.DNSName = "example.com"
	if _, err := c.Leaf.Verify(opts); err == nil {
		t.Fatal("leaf verifies for a host it was not minted for")
	}
	if len(c.Certificate) != 2 {
		t.Fatalf("chain has %d certificates, want leaf and CA", len(c.Certificate))
	}
}

func TestLeafIsCachedUntilHalfItsLife(t *testing.T) {
	a, err := New("Test CA", time.Hour*24*30)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	a.now = func() time.Time { return now }
	first, _ := a.Leaf("claude.ai")
	again, _ := a.Leaf("claude.ai")
	if first != again {
		t.Fatal("second request minted a new certificate")
	}
	now = now.Add(leafValidity/2 + time.Minute)
	later, _ := a.Leaf("claude.ai")
	if later == first {
		t.Fatal("certificate past half its life was reused")
	}
}

func TestLeafNeverOutlivesTheCA(t *testing.T) {
	a, err := New("Test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := a.Leaf("claude.ai")
	if c.Leaf.NotAfter.After(a.Certificate().NotAfter) {
		t.Fatalf("leaf valid until %v, CA until %v", c.Leaf.NotAfter, a.Certificate().NotAfter)
	}
}

func TestParseRoundTripAndMismatch(t *testing.T) {
	a, _ := New("A", time.Hour)
	b, _ := New("B", time.Hour)
	keyA, _ := a.KeyPEM()
	keyB, _ := b.KeyPEM()
	if _, err := Parse(a.CertPEM(), keyA); err != nil {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := Parse(a.CertPEM(), keyB); err == nil {
		t.Fatal("a key that does not match the certificate was accepted")
	}
	leaf, _ := a.Leaf("claude.ai")
	leafPEM := pemCert(leaf.Certificate[0])
	if _, err := Parse(leafPEM, keyA); err == nil {
		t.Fatal("a leaf certificate was accepted as a CA")
	}
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestLoadOrCreateKeepsTheKeyPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "netd")
	a, err := LoadOrCreate(dir, "Test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreate(dir, "Test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Certificate().Equal(b.Certificate()) {
		t.Fatal("second load created a new CA")
	}
	if runtime.GOOS == "windows" {
		return
	}
	for path, want := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, KeyFile): 0o600} {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := st.Mode().Perm(); got != want {
			t.Errorf("%s mode %v, want %v", path, got, want)
		}
	}
	if err := os.Chmod(filepath.Join(dir, KeyFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(dir, "Test CA", time.Hour); err == nil {
		t.Fatal("a key readable by other accounts was loaded")
	}
}
