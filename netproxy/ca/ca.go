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

// New creates a new CA valid for validity, with a fresh P-256 key.
func New(name string, validity time.Duration) (*Authority, error) {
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

// LoadOrCreate loads the CA kept in dir, or creates one there. The directory is made 0700 and the
// key file 0600; an existing key readable or writable by anyone else is refused.
func LoadOrCreate(dir, name string, validity time.Duration) (*Authority, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	certPath, keyPath := filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile)
	keyPEM, err := os.ReadFile(keyPath)
	switch {
	case err == nil:
		if err := privateFile(keyPath); err != nil {
			return nil, err
		}
		certPEM, err := os.ReadFile(certPath)
		if err != nil {
			return nil, err
		}
		return Parse(certPEM, keyPEM)
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	a, err := New(name, validity)
	if err != nil {
		return nil, err
	}
	keyPEM, err = a.KeyPEM()
	if err != nil {
		return nil, err
	}
	if err := writeExclusive(keyPath, keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(certPath, a.CertPEM(), 0o644); err != nil {
		return nil, err
	}
	return a, nil
}

func privateFile(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("ca: %s is accessible to other accounts (mode %v)", path, st.Mode().Perm())
	}
	return nil
}

func writeExclusive(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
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
