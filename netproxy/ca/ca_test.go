package ca

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestLeafVerifiesForItsHostOnly(t *testing.T) {
	a, err := New("Test CA", time.Hour*24*30, nil)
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
	a, err := New("Test CA", time.Hour*24*30, nil)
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
	a, err := New("Test CA", time.Hour, nil)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := a.Leaf("claude.ai")
	if c.Leaf.NotAfter.After(a.Certificate().NotAfter) {
		t.Fatalf("leaf valid until %v, CA until %v", c.Leaf.NotAfter, a.Certificate().NotAfter)
	}
}

func TestParseRoundTripAndMismatch(t *testing.T) {
	a, _ := New("A", time.Hour, nil)
	b, _ := New("B", time.Hour, nil)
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

const month = 30 * 24 * time.Hour

var testDomains = []string{"claude.ai"}

func TestLoadOrCreateKeepsTheKeyPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "netd")
	a, err := LoadOrCreate(dir, "Test CA", month, testDomains)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreate(dir, "Test CA", month, testDomains)
	if err != nil {
		t.Fatal(err)
	}
	if !a.Certificate().Equal(b.Certificate()) {
		t.Fatal("second load created a new CA")
	}
	if runtime.GOOS == "windows" {
		return
	}
	for path, want := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, KeyFile): 0o600, filepath.Join(dir, CertFile): 0o644} {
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
	if _, err := LoadOrCreate(dir, "Test CA", month, testDomains); err == nil {
		t.Fatal("a key readable by other accounts was loaded")
	}
}

// A directory someone else could write to (another account made it first, as with a shared
// path under /tmp) is refused before anything is written into it.
func TestLoadOrCreateRefusesADirectoryOthersCanReach(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix modes")
	}
	dir := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(dir, "Test CA", month, testDomains); err == nil {
		t.Fatal("a directory writable by everyone was used")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("wrote %d files into the refused directory", len(entries))
	}
}

func TestLoadOrCreateRefusesLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges")
	}
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if _, err := LoadOrCreate(real, "Test CA", month, testDomains); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(link, "Test CA", month, testDomains); err == nil {
		t.Fatal("a linked directory was used")
	}
	other := filepath.Join(base, "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(real, KeyFile), filepath.Join(other, KeyFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(other, "Test CA", month, testDomains); err == nil {
		t.Fatal("a linked key was loaded")
	}
}

// Creation that stopped after the certificate leaves no key, so the next start creates a whole
// new CA instead of failing.
func TestLoadOrCreateRecoversFromAnInterruptedCreation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "netd")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, CertFile), []byte("half written"), 0o644); err != nil {
		t.Fatal(err)
	}
	a, err := LoadOrCreate(dir, "Test CA", month, testDomains)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _ := os.ReadFile(filepath.Join(dir, CertFile))
	if !bytes.Equal(certPEM, a.CertPEM()) {
		t.Fatal("the stale certificate was not replaced")
	}
}

func TestLoadOrCreateRefusesAnExpiringCA(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "netd")
	if _, err := LoadOrCreate(dir, "Test CA", time.Hour, testDomains); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(dir, "Test CA", time.Hour, testDomains); !errors.Is(err, ErrUnfit) {
		t.Fatalf("a CA expiring within the day: %v, want ErrUnfit", err)
	}
}

// A constrained CA signs certificates that verify for its domains and the hosts under them, and a
// certificate it signs for any other host does not verify, even though it can be minted.
func TestNameConstraintsLimitWhatTheCACanSignFor(t *testing.T) {
	a, err := New("Test CA", month, []string{"claude.ai", "api.granola.ai"})
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(a.Certificate())
	for host, want := range map[string]bool{
		"claude.ai":         true,
		"ws.api.granola.ai": true,
		"granola.ai":        false,
		"example.com":       false,
		"notclaude.ai":      false,
	} {
		if got := a.Permits(host); got != want {
			t.Errorf("Permits(%q) = %v, want %v", host, got, want)
		}
		c, err := a.Leaf(host)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: host})
		if (err == nil) != want {
			t.Errorf("leaf for %q: verify error %v, want verified %v", host, err, want)
		}
	}
}

func TestLoadOrCreateRefusesACAThatDoesNotCoverTheHosts(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "netd")
	if _, err := LoadOrCreate(dir, "Test CA", month, []string{"claude.ai", "chatgpt.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(dir, "Test CA", month, []string{"claude.ai"}); err != nil {
		t.Fatalf("a narrower host list was refused: %v", err)
	}
	if _, err := LoadOrCreate(dir, "Test CA", month, []string{"claude.ai", "granola.ai"}); !errors.Is(err, ErrUnfit) {
		t.Fatalf("a CA that cannot sign for a listed host: %v, want ErrUnfit", err)
	}
}

// A constraint on DNS names alone would leave IP addresses open; a certificate the key signs for
// any address must not verify.
func TestConstrainedCACannotSignForAnIPAddress(t *testing.T) {
	a, err := New("Test CA", month, []string{"claude.ai"})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, ip := range []string{"1.1.1.1", "192.168.1.1", "2606:4700::1111"} {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(7),
			IPAddresses:  []net.IP{net.ParseIP(ip)},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, key.Public(), a.key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, _ := x509.ParseCertificate(der)
		roots := x509.NewCertPool()
		roots.AddCert(a.cert)
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: ip}); err == nil {
			t.Errorf("a certificate for %s verified under the constrained CA", ip)
		}
	}
}

// LoadOrCreate makes and keeps only constrained CAs: an empty host list is refused, and so is an
// unconstrained CA already in the directory (one an earlier build wrote).
func TestLoadOrCreateKeepsOnlyConstrainedCAs(t *testing.T) {
	if _, err := LoadOrCreate(filepath.Join(t.TempDir(), "netd"), "Test CA", month, nil); err == nil {
		t.Fatal("a CA was created with no domains to constrain it to")
	}
	dir := filepath.Join(t.TempDir(), "netd")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	old, _ := New("Old CA", month, nil)
	keyPEM, _ := old.KeyPEM()
	if err := writeAtomic(dir, filepath.Join(dir, CertFile), old.CertPEM(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(dir, filepath.Join(dir, KeyFile), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(dir, "Test CA", month, testDomains); !errors.Is(err, ErrUnfit) {
		t.Fatalf("an unconstrained CA: %v, want ErrUnfit", err)
	}
}
