package netd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/template"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
)

// An MDM kit is how a fleet of Macs runs beacon-netd without a person at each one. Since Big Sur no
// program on a Mac can trust a certificate authority without someone at the console approving it;
// only a configuration profile installed by an MDM is trusted silently. And no MDM can install a
// different CA on each Mac without per-device work. So the kit holds one CA for the organization,
// constrained like the one Enable creates to exactly the chosen apps' hosts, and three ways to
// deliver it:
//
//   - a configuration profile that trusts the CA and points the Mac's proxy at beacon-netd's PAC
//     file, which the admin uploads to the MDM;
//   - a script carrying the CA's key, which the MDM runs as root on each Mac: it stages the CA in
//     KitDir and turns beacon-netd on (`enable --managed`) when Beacon is installed;
//   - the certificate and key as files, kept by the admin.
//
// The three arrive in any order. The package's postinstall (Reconcile) turns beacon-netd on when
// the script got there first; until the profile arrives the Mac's proxy is unset and nothing is
// read.

// KitValidity is how long a kit's CA is valid. A new kit replaces it.
const KitValidity = 3 * 365 * 24 * time.Hour

// Kit file names, as `beacon endpoint proxy mdm-kit` writes them.
const (
	KitProfileFile = "BeaconProxy.mobileconfig"
	KitScriptFile  = "install-beacon-proxy.sh"
	KitCertFile    = "beacon-proxy-ca.pem"
	KitKeyFile     = "beacon-proxy-ca-key.pem"
)

// kitDirName is the directory beside the state directory where the script stages a kit.
const kitDirName = "netd-kit"

// Files the script stages in KitDir.
const (
	stagedCert     = "ca.pem"
	stagedKey      = "ca.key"
	stagedSettings = "kit.json"
)

// KitDir is where the script stages a kit on a Mac. The script names it from DarwinSystemBaseDir,
// so it must stay beside Dir.
var KitDir = func() string { return filepath.Join(filepath.Dir(Dir()), kitDirName) }

// Kit is an organization's CA for beacon-netd and the files that deliver it.
type Kit struct {
	Apps     []string  `json:"apps"`
	Hosts    []string  `json:"hosts"`
	SHA1     string    `json:"sha1"`
	SHA256   string    `json:"sha256"`
	NotAfter time.Time `json:"not_after"`
	// CertDER and KeyPEM are the CA; the profile and script are built from them.
	CertDER []byte `json:"-"`
	KeyPEM  []byte `json:"-"`
}

// kitSettings is kit.json, what the script stages beside the CA.
type kitSettings struct {
	Apps   []string `json:"apps"`
	SHA256 string   `json:"sha256"`
	// NotAfter is when the kit's CA expires, in Unix seconds, for the script of another kit to
	// compare with its own: an older kit's script leaves a newer kit alone.
	NotAfter int64 `json:"not_after"`
}

// NewKit creates a CA for apps, constrained as `beacon-netd init` constrains the CA it creates
// (netproxy/ca): it can sign only for the apps' hosts and the hosts under them, for TLS servers
// only, and for no IP address.
func NewKit(apps []string, now time.Time) (Kit, error) {
	apps, err := ParseApps(apps)
	if err != nil {
		return Kit{}, err
	}
	hosts := HostsFor(apps)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Kit{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return Kit{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Beacon Proxy CA " + now.UTC().Format("2006-01-02"),
			Organization: []string{"Beacon"},
		},
		NotBefore:                   now.Add(-time.Hour),
		NotAfter:                    now.Add(KitValidity),
		IsCA:                        true,
		BasicConstraintsValid:       true,
		MaxPathLenZero:              true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		PermittedDNSDomains:         hosts,
		PermittedDNSDomainsCritical: true,
		ExcludedIPRanges: []*net.IPNet{
			{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return Kit{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return Kit{}, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return Kit{}, err
	}
	s1, s256 := sha1.Sum(der), sha256.Sum256(der)
	return Kit{
		Apps: apps, Hosts: hosts,
		SHA1:     strings.ToUpper(hex.EncodeToString(s1[:])),
		SHA256:   strings.ToUpper(hex.EncodeToString(s256[:])),
		NotAfter: cert.NotAfter.UTC(),
		CertDER:  der,
		KeyPEM:   pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}, nil
}

// CertPEM is the kit's CA certificate in PEM.
func (k Kit) CertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: k.CertDER})
}

// profileID names the kit's profile. It carries the CA's fingerprint, so the profile of a new kit
// is a different profile, and the MDM can keep both on a Mac while it moves to the new one.
func (k Kit) profileID() string {
	return "com.beacon.endpoint.netd." + strings.ToLower(k.SHA256[:16])
}

// payloadUUID is a stable UUID for one payload of the kit's profile, so the same kit always writes
// the same profile.
func (k Kit) payloadUUID(name string) string {
	sum := sha256.Sum256([]byte("beacon-netd mdm-kit\x00" + k.SHA256 + "\x00" + name))
	b := sum[:16]
	b[6] = b[6]&0x0f | 0x50 // version 5 (name-based)
	b[8] = b[8]&0x3f | 0x80 // RFC 4122 variant
	h := strings.ToUpper(hex.EncodeToString(b))
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

var profileTemplate = template.Must(template.New("profile").Funcs(template.FuncMap{"x": xmlText}).Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadCertificateFileName</key>
			<string>beacon-proxy-ca.cer</string>
			<key>PayloadContent</key>
			<data>
{{.CertBase64}}
			</data>
			<key>PayloadDescription</key>
			<string>{{x .CADescription}}</string>
			<key>PayloadDisplayName</key>
			<string>Beacon proxy CA</string>
			<key>PayloadIdentifier</key>
			<string>{{x .ID}}.ca</string>
			<key>PayloadType</key>
			<string>com.apple.security.root</string>
			<key>PayloadUUID</key>
			<string>{{.CAUUID}}</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
		</dict>
		<dict>
			<key>PayloadDescription</key>
			<string>Sends the recorded apps' hosts to beacon-netd on this Mac through its proxy auto-configuration file. Every other site connects directly, and so does every site while beacon-netd is not running.</string>
			<key>PayloadDisplayName</key>
			<string>Beacon proxy</string>
			<key>PayloadIdentifier</key>
			<string>{{x .ID}}.proxy</string>
			<key>PayloadType</key>
			<string>com.apple.SystemConfiguration</string>
			<key>PayloadUUID</key>
			<string>{{.ProxyUUID}}</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
			<key>Proxies</key>
			<dict>
				<key>FallBackAllowed</key>
				<integer>1</integer>
				<key>ProxyAutoConfigEnable</key>
				<integer>1</integer>
				<key>ProxyAutoConfigURLString</key>
				<string>{{x .PACURL}}</string>
				<key>ProxyCaptiveLoginAllowed</key>
				<integer>1</integer>
			</dict>
		</dict>
	</array>
	<key>PayloadDescription</key>
	<string>{{x .Description}}</string>
	<key>PayloadDisplayName</key>
	<string>Beacon network proxy</string>
	<key>PayloadIdentifier</key>
	<string>{{x .ID}}</string>
	<key>PayloadOrganization</key>
	<string>Beacon</string>
	<key>PayloadScope</key>
	<string>System</string>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>{{.UUID}}</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
`))

// xmlText escapes s for XML character data.
func xmlText(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// Profile is the configuration profile the admin uploads to the MDM: the CA as a trusted root, and
// beacon-netd's PAC file as the Mac's proxy configuration. Fallback is on, since a managed Mac
// otherwise defaults it off, and a Mac whose beacon-netd is not running would lose the web.
func (k Kit) Profile() []byte {
	b64 := base64.StdEncoding.EncodeToString(k.CertDER)
	var lines []string
	for len(b64) > 64 {
		lines = append(lines, "\t\t\t"+b64[:64])
		b64 = b64[64:]
	}
	lines = append(lines, "\t\t\t"+b64)
	titles := strings.Join(Titles(k.Apps), ", ")
	var out bytes.Buffer
	err := profileTemplate.Execute(&out, map[string]string{
		"CertBase64": strings.Join(lines, "\n"),
		"CADescription": "The certificate authority beacon-netd uses to read the chats of " + titles +
			". It can sign only for " + strings.Join(k.Hosts, ", ") + ".",
		"Description": "Lets beacon-netd record " + titles + " on this Mac: trusts its certificate authority, " +
			"which can sign only for " + strings.Join(k.Hosts, ", ") + ", and sends those hosts to it. " +
			"CA SHA-256 " + k.SHA256 + ".",
		"ID":        k.profileID(),
		"UUID":      k.payloadUUID("profile"),
		"CAUUID":    k.payloadUUID("ca"),
		"ProxyUUID": k.payloadUUID("proxy"),
		"PACURL":    PACURL(),
	})
	if err != nil {
		panic(err) // the template and its data are fixed
	}
	return out.Bytes()
}

var scriptTemplate = template.Must(template.New("script").Parse(`#!/bin/sh
# Stages beacon-netd's certificate authority for {{.Titles}} on this Mac and turns beacon-netd on.
# Written by ` + "`beacon endpoint proxy mdm-kit`" + ` for CA SHA-256 {{.SHA256}},
# valid until {{.NotAfter}}. Run it as root from your MDM on every Mac that gets the Beacon package
# and {{.Profile}}, in any order: when Beacon is not installed yet, the package turns
# beacon-netd on when it installs.
#
# This script carries the CA's private key. Anyone who has it can impersonate {{.Hosts}}
# to every Mac that trusts the CA, so keep the script where only MDM administrators can read it.
set -eu

if [ "$(id -u)" != 0 ]; then
	echo "install-beacon-proxy.sh must run as root" >&2
	exit 1
fi
if [ "$(uname -s)" != Darwin ]; then
	echo "install-beacon-proxy.sh is for macOS" >&2
	exit 1
fi

CA_KEY_B64='{{.KeyBase64}}'

base='{{.BaseDir}}'
kit="$base/{{.KitDir}}"
umask 022
mkdir -p "$base"
umask 077
if [ -L "$kit" ]; then
	rm -f "$kit"
fi
mkdir -p "$kit"
chown root:wheel "$kit"
chmod 700 "$kit"

# A newer kit stays: this script can run after a newer kit's (a Mac enrolled while both are
# deployed, an MDM that runs scripts again), and its CA would replace one the Mac moved on to.
not_after={{.NotAfterUnix}}
staged=$(/usr/bin/plutil -extract not_after raw -o - "$kit/{{.SettingsName}}" 2>/dev/null || true)
case $staged in
''|*[!0-9]*) ;;
*)
	if [ "$staged" -gt "$not_after" ]; then
		echo "A newer beacon-netd MDM kit is already on this Mac, so this one changes nothing; remove this kit's script and profile from your MDM."
		exit 0
	fi
	;;
esac
stage=$(mktemp -d "$kit/.stage.XXXXXX")
trap 'rm -rf "$stage"' EXIT

cat >"$stage/{{.CertName}}" <<'BEACON_CA_CERT'
{{.CertPEM}}BEACON_CA_CERT
printf '%s' "$CA_KEY_B64" | /usr/bin/base64 -D >"$stage/{{.KeyName}}"
cat >"$stage/{{.SettingsName}}" <<'BEACON_KIT'
{{.Settings}}
BEACON_KIT
chmod 600 "$stage/{{.CertName}}" "$stage/{{.KeyName}}" "$stage/{{.SettingsName}}"
# The key is moved last, so a staged key always has its certificate and settings beside it.
mv -f "$stage/{{.CertName}}" "$kit/{{.CertName}}"
mv -f "$stage/{{.SettingsName}}" "$kit/{{.SettingsName}}"
mv -f "$stage/{{.KeyName}}" "$kit/{{.KeyName}}"

beacon=/opt/beacon/bin/beacon
if [ -x "$beacon" ]; then
	"$beacon" endpoint proxy enable --system --managed --yes
else
	echo "Staged beacon-netd's CA. Beacon is not installed yet; its package turns beacon-netd on when it installs."
fi
`))

// Script is the script the MDM runs as root on each Mac. It carries the CA's key as one base64
// line (CA_KEY_B64), which an MDM's secret variables can replace.
func (k Kit) Script() []byte {
	settings, _ := json.Marshal(kitSettings{Apps: k.Apps, SHA256: k.SHA256, NotAfter: k.NotAfter.Unix()})
	var out bytes.Buffer
	err := scriptTemplate.Execute(&out, map[string]string{
		"Titles":       strings.Join(Titles(k.Apps), ", "),
		"SHA256":       k.SHA256,
		"NotAfter":     k.NotAfter.Format("2006-01-02"),
		"NotAfterUnix": strconv.FormatInt(k.NotAfter.Unix(), 10),
		"Profile":      KitProfileFile,
		"Hosts":        strings.Join(k.Hosts, ", "),
		"KeyBase64":    base64.StdEncoding.EncodeToString(k.KeyPEM),
		"BaseDir":      config.DarwinSystemBaseDir,
		"KitDir":       kitDirName,
		"CertName":     stagedCert,
		"KeyName":      stagedKey,
		"SettingsName": stagedSettings,
		"CertPEM":      string(k.CertPEM()),
		"Settings":     string(settings),
	})
	if err != nil {
		panic(err) // the template and its data are fixed
	}
	return out.Bytes()
}

// WriteKit writes the kit's four files into dir, creating it readable only by its owner when it
// does not exist. It never replaces a file: a kit's key is the only copy outside the Macs.
func WriteKit(dir string, k Kit) ([]string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	files := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{KitProfileFile, k.Profile(), 0o644},
		{KitScriptFile, k.Script(), 0o700},
		{KitCertFile, k.CertPEM(), 0o644},
		{KitKeyFile, k.KeyPEM, 0o600},
	}
	// The kit holds the CA's private key, so it goes only in a directory of its own: never beside
	// other files (a checkout, a synced folder), and never over another kit.
	if entries, err := os.ReadDir(dir); err != nil {
		return nil, err
	} else if len(entries) > 0 {
		return nil, fmt.Errorf("%s is not empty; name a new or empty directory for the kit, which holds the CA's private key", dir)
	}
	var written []string
	for _, f := range files {
		path := filepath.Join(dir, f.name)
		fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, f.mode)
		if err == nil {
			_, err = fh.Write(f.data)
			if cerr := fh.Close(); err == nil {
				err = cerr
			}
		}
		if err != nil {
			for _, w := range written {
				_ = os.Remove(w)
			}
			_ = os.Remove(path)
			return nil, err
		}
		written = append(written, path)
	}
	return written, nil
}

// stagedKit is a kit the script staged on this Mac.
type stagedKit struct {
	apps    []string
	certPEM []byte
	keyPEM  []byte
	cert    *x509.Certificate
	sha1    string
	sha256  string
}

// KitStaged reports whether a kit is staged on this Mac.
func KitStaged() bool {
	_, err := os.Lstat(filepath.Join(KitDir(), stagedKey))
	return err == nil
}

// StagedKitApps are the apps the staged kit records, for the consent text.
func StagedKitApps() ([]string, error) {
	k, err := readStagedKit()
	if err != nil {
		return nil, err
	}
	return k.apps, nil
}

// readStagedKit reads and checks the kit the script staged. Like beacon-netd's own CA directory,
// the directory and key must be owned by the running account (root) and closed to everyone else,
// and none of it a link, so no other account can plant a CA for beacon-netd to load. The CA must be
// what `mdm-kit` makes: constrained, not about to expire, covering the kit's apps.
func readStagedKit() (stagedKit, error) {
	dir := KitDir()
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return stagedKit{}, fmt.Errorf("no MDM kit is staged on this Mac (%s); run the kit's %s as root, from your MDM", dir, KitScriptFile)
	}
	if err := checkPrivate(dir, true, true); err != nil {
		return stagedKit{}, err
	}
	read := func(name string, private bool) ([]byte, error) {
		path := filepath.Join(dir, name)
		if err := checkPrivate(path, false, private); err != nil {
			return nil, err
		}
		return os.ReadFile(path)
	}
	var k stagedKit
	var err error
	if k.certPEM, err = read(stagedCert, false); err != nil {
		return stagedKit{}, err
	}
	if k.keyPEM, err = read(stagedKey, true); err != nil {
		return stagedKit{}, err
	}
	settingsJSON, err := read(stagedSettings, false)
	if err != nil {
		return stagedKit{}, err
	}
	var settings kitSettings
	if err := json.Unmarshal(settingsJSON, &settings); err != nil {
		return stagedKit{}, fmt.Errorf("the staged kit's %s: %w", stagedSettings, err)
	}
	if k.apps, err = ParseApps(settings.Apps); err != nil {
		return stagedKit{}, fmt.Errorf("the staged kit's apps: %w", err)
	}
	cb, _ := pem.Decode(k.certPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return stagedKit{}, errors.New("the staged kit has no certificate")
	}
	if k.cert, err = x509.ParseCertificate(cb.Bytes); err != nil {
		return stagedKit{}, fmt.Errorf("the staged kit's certificate: %w", err)
	}
	kb, _ := pem.Decode(k.keyPEM)
	if kb == nil || kb.Type != "PRIVATE KEY" {
		return stagedKit{}, errors.New("the staged kit has no PKCS#8 private key")
	}
	key, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return stagedKit{}, fmt.Errorf("the staged kit's key: %w", err)
	}
	pub, ok := key.(*ecdsa.PrivateKey)
	if !ok || !pub.PublicKey.Equal(k.cert.PublicKey) {
		return stagedKit{}, errors.New("the staged kit's key does not match its certificate")
	}
	s1, s256 := sha1.Sum(k.cert.Raw), sha256.Sum256(k.cert.Raw)
	k.sha1 = strings.ToUpper(hex.EncodeToString(s1[:]))
	k.sha256 = strings.ToUpper(hex.EncodeToString(s256[:]))
	if !strings.EqualFold(settings.SHA256, k.sha256) {
		return stagedKit{}, errors.New("the staged kit's certificate is not the one its settings name; run the kit's script again")
	}
	if err := checkKitCA(k.cert, k.apps, now()); err != nil {
		return stagedKit{}, err
	}
	return k, nil
}

// checkKitCA refuses a CA beacon-netd would refuse (netproxy/ca): not a CA, about to expire, not
// constrained to DNS names with every IP address excluded, or not covering the apps' hosts.
func checkKitCA(cert *x509.Certificate, apps []string, at time.Time) error {
	if !cert.IsCA || !cert.BasicConstraintsValid {
		return errors.New("the staged kit's certificate is not a certificate authority")
	}
	if at.Add(24 * time.Hour).After(cert.NotAfter) {
		return fmt.Errorf("the staged kit's CA expires %s; make a new kit with `beacon endpoint proxy mdm-kit`", cert.NotAfter.Format("2006-01-02"))
	}
	var v4, v6 bool
	for _, r := range cert.ExcludedIPRanges {
		ones, bits := r.Mask.Size()
		v4 = v4 || ones == 0 && bits == 32
		v6 = v6 || ones == 0 && bits == 128
	}
	if len(cert.PermittedDNSDomains) == 0 || !cert.PermittedDNSDomainsCritical || !v4 || !v6 {
		return errors.New("the staged kit's CA is not limited to the hosts beacon-netd decrypts; make a kit with `beacon endpoint proxy mdm-kit`")
	}
	for _, host := range HostsFor(apps) {
		if !permits(cert.PermittedDNSDomains, host) {
			return fmt.Errorf("the staged kit's CA can sign only for %s, not %s; make a new kit for these apps with `beacon endpoint proxy mdm-kit`",
				strings.Join(cert.PermittedDNSDomains, ", "), host)
		}
	}
	return nil
}

// permits reports whether one of the permitted domains covers host, as name constraints do.
func permits(domains []string, host string) bool {
	host = strings.ToLower(host)
	for _, d := range domains {
		d = strings.ToLower(d)
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}
