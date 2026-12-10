// Package ca is the proxy's certificate authority: a private CA created on this machine, and the
// short-lived certificates it signs for each host the proxy decrypts.
//
// An app accepts the proxy's side of an intercepted connection only because macOS trusts this
// CA. Anyone holding its key could impersonate any site to this machine, so the key is created
// here, written only to a directory nobody else can read, and never leaves the machine.
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// CertFile and KeyFile are the names LoadOrCreate uses inside its directory.
	CertFile = "ca.pem"
	KeyFile  = "ca.key"

	// leafValidity is how long a minted certificate is valid. Apps never see one for long: the
	// cache re-mints after half of it.
	leafValidity = 24 * time.Hour
	// backdate covers clocks that are a little behind the proxy's.
	backdate = time.Hour
	// maxCached bounds the leaf cache. The proxy decrypts a short list of hosts, so reaching it
	// means something is asking for names it should not; the cache is then emptied.
	maxCached = 256
)

// Authority signs leaf certificates. It is safe for concurrent use.
type Authority struct {
	cert *x509.Certificate
	key  crypto.Signer

	mu    sync.Mutex
	leafs map[string]*tls.Certificate
	now   func() time.Time
}

// allIPs excludes every IPv4 and IPv6 address.
var allIPs = []*net.IPNet{
	{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
	{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
}

// New creates a new CA valid for validity, with a fresh P-256 key. When domains are given, the CA
// carries them as critical name constraints: it can sign only for those domains and the hosts
// under them, and for no IP address, so its key is useless for impersonating any other site.
func New(name string, validity time.Duration, domains []string) (*Authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := serialNumber()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name, Organization: []string{"Beacon"}},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(validity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		// Good for TLS server certificates only, so its key cannot sign for code or mail.
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if len(domains) > 0 {
		tmpl.PermittedDNSDomains = domains
		tmpl.PermittedDNSDomainsCritical = true
		// A constraint on DNS names leaves IP addresses open, so every address is excluded:
		// the proxy never decrypts a host reached by address.
		tmpl.ExcludedIPRanges = allIPs
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return newAuthority(cert, key), nil
}

// Parse loads a CA from its PEM certificate and PEM PKCS#8 or SEC 1 private key.
func Parse(certPEM, keyPEM []byte) (*Authority, error) {
	cb, _ := pem.Decode(certPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, errors.New("ca: no certificate in PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("ca: certificate: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("ca: certificate is not a CA")
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, errors.New("ca: no private key in PEM")
	}
	key, err := parseKey(kb)
	if err != nil {
		return nil, err
	}
	pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(cert.PublicKey) {
		return nil, errors.New("ca: private key does not match certificate")
	}
	return newAuthority(cert, key), nil
}

func parseKey(b *pem.Block) (crypto.Signer, error) {
	switch b.Type {
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(b.Bytes)
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("ca: private key: %w", err)
		}
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, errors.New("ca: private key cannot sign")
		}
		return s, nil
	}
	return nil, fmt.Errorf("ca: unsupported key type %q", b.Type)
}

// LoadOrCreate loads the CA kept in dir, or creates one there. The directory must be a real
// directory owned by the running account with no access for anyone else, and the files in it must
// be regular files owned by that account, so no other account can plant a CA certificate or key
// for this one to trust or load. On Windows "the running account" also admits SYSTEM and the
// Administrators group, which own what an administrator creates, and the directory is created
// with, and must keep, a protected access list naming only them and the running account. A new CA is constrained to domains (see New), which must not be
// empty. A stored CA that has expired or will within a day, that is not constrained, or whose
// constraints leave out one of domains, is refused.
func LoadOrCreate(dir, name string, validity time.Duration, domains []string) (*Authority, error) {
	if len(domains) == 0 {
		return nil, errors.New("ca: no domains to constrain the CA to")
	}
	if err := makePrivateDir(dir); err != nil {
		return nil, err
	}
	if err := checkOwned(dir, true); err != nil {
		return nil, err
	}
	certPath, keyPath := filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile)
	switch err := checkOwned(keyPath, false); {
	case err == nil:
		return load(certPath, keyPath, domains)
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	a, err := New(name, validity, domains)
	if err != nil {
		return nil, err
	}
	keyPEM, err := a.KeyPEM()
	if err != nil {
		return nil, err
	}
	// The key is put in place last, so a key on disk always has its certificate beside it; an
	// interrupted creation leaves at most a certificate, which the next creation replaces.
	if err := writeAtomic(dir, certPath, a.CertPEM(), 0o644); err != nil {
		return nil, err
	}
	if err := writeAtomic(dir, keyPath, keyPEM, 0o600); err != nil {
		return nil, err
	}
	return a, nil
}

func load(certPath, keyPath string, domains []string) (*Authority, error) {
	if err := checkOwned(certPath, false); err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	a, err := Parse(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	if exp := a.cert.NotAfter; time.Now().Add(leafValidity).After(exp) {
		return nil, fmt.Errorf("%w: the CA in %s expires %s; remove the directory, and the CA from the system's trusted certificates, to create a new one",
			ErrUnfit, filepath.Dir(certPath), exp.Format(time.RFC3339))
	}
	if !a.constrained() {
		return nil, fmt.Errorf("%w: the CA in %s is not limited to the hosts it decrypts; remove the directory, and the CA from the system's trusted certificates, to create one that is",
			ErrUnfit, filepath.Dir(certPath))
	}
	for _, d := range domains {
		if !a.Permits(d) {
			return nil, fmt.Errorf("%w: the CA in %s can sign only for %s, not %s; remove the directory, and the CA from the system's trusted certificates, to create one for the current hosts",
				ErrUnfit, filepath.Dir(certPath), strings.Join(a.cert.PermittedDNSDomains, ", "), d)
		}
	}
	return a, nil
}

// ErrUnfit is LoadOrCreate's refusal of a stored CA that is sound but cannot serve: it is about to
// expire, lacks the name constraints, or does not cover a listed host. A new one is the remedy.
var ErrUnfit = errors.New("ca: the stored CA does not fit")

// constrained reports whether the CA carries the constraints New gives it: permitted DNS domains,
// marked critical, and every IP address excluded.
func (a *Authority) constrained() bool {
	c := a.cert
	if len(c.PermittedDNSDomains) == 0 || !c.PermittedDNSDomainsCritical {
		return false
	}
	var v4, v6 bool
	for _, r := range c.ExcludedIPRanges {
		ones, bits := r.Mask.Size()
		v4 = v4 || ones == 0 && bits == 32
		v6 = v6 || ones == 0 && bits == 128
	}
	return v4 && v6
}

// Permits reports whether the CA's name constraints allow it to sign for host. A CA without
// constraints permits every host.
func (a *Authority) Permits(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if len(a.cert.PermittedDNSDomains) == 0 {
		return true
	}
	for _, d := range a.cert.PermittedDNSDomains {
		d = strings.ToLower(d)
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

// checkOwned refuses a path that is a link, is not a directory (dir) or regular file, is owned by
// another account, or (for a directory or the key) is accessible to anyone else. A certificate may
// be readable by others, but not writable.
func checkOwned(path string, dir bool) error {
	return checkPrivate(path, dir, dir || filepath.Base(path) == KeyFile)
}

// notPlain is checkPrivate's refusal of a path that is not a plain directory (dir) or file.
func notPlain(path string, dir bool) error {
	return fmt.Errorf("ca: %s is not a plain %s", path, map[bool]string{true: "directory", false: "file"}[dir])
}

// writeAtomic writes data to a new file in dir and renames it over path, which replaces a link
// there rather than following it.
func writeAtomic(dir, path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := setOwner(tmp); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func newAuthority(cert *x509.Certificate, key crypto.Signer) *Authority {
	return &Authority{cert: cert, key: key, leafs: map[string]*tls.Certificate{}, now: time.Now}
}

// Certificate is the CA certificate.
func (a *Authority) Certificate() *x509.Certificate { return a.cert }

// CertPEM is the CA certificate in PEM, the file macOS is told to trust.
func (a *Authority) CertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw})
}

// KeyPEM is the CA private key in PEM (PKCS#8).
func (a *Authority) KeyPEM() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(a.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// Leaf returns a certificate for host signed by the CA, minting one when the cache has none that
// is still fresh. The chain carries the CA certificate after the leaf.
func (a *Authority) Leaf(host string) (*tls.Certificate, error) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return nil, errors.New("ca: empty host")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if c, ok := a.leafs[host]; ok && now.Before(c.Leaf.NotAfter.Add(-leafValidity/2)) {
		return c, nil
	}
	c, err := a.mint(host, now)
	if err != nil {
		return nil, err
	}
	if len(a.leafs) >= maxCached {
		clear(a.leafs)
	}
	a.leafs[host] = c
	return c, nil
}

func (a *Authority) mint(host string, now time.Time) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := serialNumber()
	if err != nil {
		return nil, err
	}
	notAfter := now.Add(leafValidity)
	if notAfter.After(a.cert.NotAfter) {
		notAfter = a.cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    now.Add(-backdate),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, key.Public(), a.key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der, a.cert.Raw}, PrivateKey: key, Leaf: leaf}, nil
}

func serialNumber() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}
