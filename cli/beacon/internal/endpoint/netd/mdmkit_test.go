package netd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

var kitTime = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

func newTestKit(t *testing.T, apps ...string) Kit {
	t.Helper()
	k, err := NewKit(apps, kitTime)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func kitCert(t *testing.T, k Kit) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(k.CertDER)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestKitCAIsConstrainedLikeTheDaemonsOwn: the kit's CA can sign only for the apps' hosts, for TLS
// servers, for no IP address, as `beacon-netd init` makes its own (netproxy/ca).
func TestKitCAIsConstrainedLikeTheDaemonsOwn(t *testing.T) {
	k := newTestKit(t, "claude", "gemini")
	c := kitCert(t, k)
	if !c.IsCA || !c.BasicConstraintsValid || c.MaxPathLen != 0 || !c.MaxPathLenZero {
		t.Fatalf("not a CA with no intermediates: IsCA=%v MaxPathLen=%d", c.IsCA, c.MaxPathLen)
	}
	if c.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign || !slices.Equal(c.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
		t.Fatalf("key usage %v, extended %v", c.KeyUsage, c.ExtKeyUsage)
	}
	if want := HostsFor([]string{"claude", "gemini"}); !slices.Equal(c.PermittedDNSDomains, want) || !c.PermittedDNSDomainsCritical {
		t.Fatalf("permitted %v (critical %v), want %v", c.PermittedDNSDomains, c.PermittedDNSDomainsCritical, want)
	}
	if len(c.ExcludedIPRanges) != 2 {
		t.Fatalf("excluded IP ranges %v", c.ExcludedIPRanges)
	}
	if !c.NotAfter.Equal(kitTime.Add(KitValidity).Truncate(time.Second)) || !k.NotAfter.Equal(c.NotAfter) {
		t.Fatalf("not after %v, kit says %v", c.NotAfter, k.NotAfter)
	}
	if !slices.Equal(k.Apps, []string{"claude", "gemini"}) || !strings.HasPrefix(c.Subject.CommonName, "Beacon Proxy CA ") {
		t.Fatalf("apps %v, subject %q", k.Apps, c.Subject.CommonName)
	}
	if err := checkKitCA(c, k.Apps, kitTime); err != nil {
		t.Fatal(err)
	}

	// The constraints hold for a client: a leaf for a listed host verifies, one for any other host
	// or an IP address does not.
	block, _ := pem.Decode(k.KeyPEM)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(c)
	leaf := func(dns string, ip net.IP) error {
		lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: dns},
			NotBefore: kitTime, NotAfter: kitTime.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		name := dns
		if ip != nil {
			tmpl.IPAddresses, name = []net.IP{ip}, ip.String()
		} else {
			tmpl.DNSNames = []string{dns}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, c, lk.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		l, _ := x509.ParseCertificate(der)
		_, err = l.Verify(x509.VerifyOptions{DNSName: name, Roots: roots, CurrentTime: kitTime.Add(time.Minute)})
		return err
	}
	if err := leaf("claude.ai", nil); err != nil {
		t.Errorf("claude.ai: %v", err)
	}
	if err := leaf("geminiweb-pa.clients6.google.com", nil); err != nil {
		t.Errorf("geminiweb-pa: %v", err)
	}
	if err := leaf("www.example-bank.com", nil); err == nil {
		t.Error("a leaf for an unlisted host verified")
	}
	if err := leaf("", net.ParseIP("10.0.0.1")); err == nil {
		t.Error("a leaf for an IP address verified")
	}
}

func TestNewKitRefusesUnknownApps(t *testing.T) {
	if _, err := NewKit([]string{"claude", "nope"}, kitTime); err == nil {
		t.Fatal("made a kit for an unknown app")
	}
	if _, err := NewKit([]string{}, kitTime); err == nil {
		t.Fatal("made a kit for no app")
	}
}

// profilePayloads decodes the profile and returns its payloads by type, with each data element's
// bytes, which decodePlist leaves out.
func profilePayloads(t *testing.T, profile []byte) (map[string]any, map[string][]map[string]any, [][]byte) {
	t.Helper()
	v, err := decodePlist(profile)
	if err != nil {
		t.Fatal(err)
	}
	top := v.(map[string]any)
	byType := map[string][]map[string]any{}
	for _, p := range top["PayloadContent"].([]any) {
		m := p.(map[string]any)
		byType[m["PayloadType"].(string)] = append(byType[m["PayloadType"].(string)], m)
	}
	var data [][]byte
	rest := string(profile)
	for {
		_, after, ok := strings.Cut(rest, "<data>")
		if !ok {
			break
		}
		body, tail, _ := strings.Cut(after, "</data>")
		raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(body), ""))
		if err != nil {
			t.Fatal(err)
		}
		data, rest = append(data, raw), tail
	}
	return top, byType, data
}

func TestKitProfileTrustsTheCAAndSetsTheProxy(t *testing.T) {
	k := newTestKit(t, "claude", "chatgpt")
	profile := k.Profile()
	top, byType, data := profilePayloads(t, profile)

	if top["PayloadType"] != "Configuration" || top["PayloadScope"] != "System" || top["PayloadIdentifier"] != k.profileID() {
		t.Fatalf("profile header %v", top)
	}
	if len(byType) != 2 || len(byType["com.apple.security.root"]) != 1 || len(byType["com.apple.SystemConfiguration"]) != 1 {
		t.Fatalf("payloads %v", byType)
	}
	if len(data) != 1 || !bytes.Equal(data[0], k.CertDER) {
		t.Fatal("the root payload does not carry exactly the kit's certificate")
	}
	proxies := byType["com.apple.SystemConfiguration"][0]["Proxies"].(map[string]any)
	want := map[string]any{
		"ProxyAutoConfigEnable":    int64(1),
		"ProxyAutoConfigURLString": "http://127.0.0.1:8899/proxy.pac",
		"FallBackAllowed":          int64(1),
		"ProxyCaptiveLoginAllowed": int64(1),
	}
	if len(proxies) != len(want) {
		t.Fatalf("proxies %v", proxies)
	}
	for key, v := range want {
		if proxies[key] != v {
			t.Errorf("Proxies %s = %v, want %v", key, proxies[key], v)
		}
	}
	// Every UUID is distinct, and the same kit always writes the same profile.
	uuids := map[string]bool{top["PayloadUUID"].(string): true}
	for _, ps := range byType {
		uuids[ps[0]["PayloadUUID"].(string)] = true
	}
	if len(uuids) != 3 {
		t.Fatalf("UUIDs %v", uuids)
	}
	if !bytes.Equal(profile, k.Profile()) {
		t.Fatal("the profile is not the same twice")
	}
	if other := newTestKit(t, "claude", "chatgpt"); other.profileID() == k.profileID() {
		t.Fatal("two kits' profiles share an identifier, so an MDM could not hold both while moving to a new one")
	}
	if _, err := exec.LookPath("plutil"); err == nil && runtime.GOOS == "darwin" {
		path := filepath.Join(t.TempDir(), KitProfileFile)
		if err := os.WriteFile(path, profile, 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("plutil", "-lint", path).CombinedOutput(); err != nil {
			t.Fatalf("plutil -lint: %v: %s", err, out)
		}
	}
}

func TestWriteKitNeverReplacesAFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "kit")
	k := newTestKit(t, "claude")
	files, err := WriteKit(dir, k)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 4 {
		t.Fatalf("files %v", files)
	}
	if testenv.HasPOSIXFileModes() {
		for name, mode := range map[string]os.FileMode{KitKeyFile: 0o600, KitScriptFile: 0o700, KitProfileFile: 0o644, KitCertFile: 0o644} {
			fi, err := os.Stat(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm()&^mode != 0 {
				t.Errorf("%s is %v, want at most %v", name, fi.Mode().Perm(), mode)
			}
		}
		if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
			t.Errorf("the kit directory is %v", fi.Mode().Perm())
		}
	}
	key, _ := os.ReadFile(filepath.Join(dir, KitKeyFile))
	if !bytes.Equal(key, k.KeyPEM) {
		t.Fatal("the key file is not the kit's key")
	}
	if _, err := WriteKit(dir, newTestKit(t, "claude")); err == nil {
		t.Fatal("wrote a second kit over the first")
	}
	if again, _ := os.ReadFile(filepath.Join(dir, KitKeyFile)); !bytes.Equal(again, k.KeyPEM) {
		t.Fatal("the first kit's key was replaced")
	}
	// A directory that holds anything (a checkout, a synced folder) is refused before anything is
	// written, since the kit holds the CA's key.
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "README.md"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteKit(other, k); err == nil {
		t.Fatal("wrote a kit into a directory that holds other files")
	}
	if entries, _ := os.ReadDir(other); len(entries) != 1 {
		t.Fatalf("a refused kit left files: %v", entries)
	}
}

// runKitScript runs the kit's script as a test can: staging into base instead of the system base
// directory, without the root and macOS checks or chown, and with no Beacon to run.
func runKitScript(t *testing.T, k Kit, base string) string {
	t.Helper()
	testenv.RequirePOSIXExecutableFixtures(t)
	script := string(k.Script())
	for old, new := range map[string]string{
		`if [ "$(id -u)" != 0 ]; then`:              `if false; then`,
		`if [ "$(uname -s)" != Darwin ]; then`:      `if false; then`,
		"base='" + config.DarwinSystemBaseDir + "'": "base='" + base + "'",
		`chown root:wheel "$kit"`:                   `:`,
		"beacon=/opt/beacon/bin/beacon":             "beacon=" + filepath.Join(base, "no-beacon"),
	} {
		if !strings.Contains(script, old) {
			t.Fatalf("the script no longer has %q", old)
		}
		script = strings.Replace(script, old, new, 1)
	}
	if runtime.GOOS != "darwin" {
		script = strings.Replace(script, "/usr/bin/base64 -D", "base64 -d", 1)
	}
	path := filepath.Join(t.TempDir(), KitScriptFile)
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("/bin/sh", path).CombinedOutput()
	if err != nil {
		t.Fatalf("the kit's script: %v: %s", err, out)
	}
	return string(out)
}

// TestKitScriptStagesWhatEnableReads: what the script stages is the kit, and passes the checks
// `enable --managed` makes before it uses it.
func TestKitScriptStagesWhatEnableReads(t *testing.T) {
	root := t.TempDir()
	oldDir := Dir
	Dir = func() string { return filepath.Join(root, "netd") }
	t.Cleanup(func() { Dir = oldDir })
	k := newTestKit(t, "claude", "chatgpt", "perplexity")
	if out := runKitScript(t, k, root); !strings.Contains(out, "Beacon is not installed yet") {
		t.Fatalf("the script said %q", out)
	}

	if !KitStaged() {
		t.Fatal("no kit staged")
	}
	staged, err := readStagedKit()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(staged.apps, k.Apps) || staged.sha256 != k.SHA256 || staged.sha1 != k.SHA1 || !bytes.Equal(staged.keyPEM, k.KeyPEM) {
		t.Fatalf("staged %v %s, kit %v %s", staged.apps, staged.sha256, k.Apps, k.SHA256)
	}
	if testenv.HasPOSIXFileModes() {
		for _, name := range []string{"", stagedCert, stagedKey, stagedSettings} {
			fi, err := os.Stat(filepath.Join(KitDir(), name))
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s is %v", filepath.Join(KitDir(), name), fi.Mode().Perm())
			}
		}
	}
	if entries, _ := os.ReadDir(KitDir()); len(entries) != 3 {
		t.Fatalf("the script left %v", entries)
	}
	// The staged certificate is the kit's file byte for byte: the docs' Fleet policy finds a Mac
	// the script ran on by the SHA-256 of beacon-proxy-ca.pem.
	if got, _ := os.ReadFile(filepath.Join(KitDir(), stagedCert)); !bytes.Equal(got, k.CertPEM()) {
		t.Fatalf("staged certificate %q differs from %s", got, KitCertFile)
	}
	// Running it again with a new kit replaces the staged one.
	k2 := newTestKit(t, "claude")
	runKitScript(t, k2, root)
	if staged, err = readStagedKit(); err != nil || staged.sha256 != k2.SHA256 {
		t.Fatalf("after a second kit: %v %v", staged.sha256, err)
	}
	// An older kit's script, run after it, leaves it (plutil, which reads kit.json, is macOS's).
	if runtime.GOOS != "darwin" {
		return
	}
	older, err := NewKit([]string{"chatgpt"}, kitTime.Add(-30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if out := runKitScript(t, older, root); !strings.Contains(out, "A newer beacon-netd MDM kit is already on this Mac") {
		t.Fatalf("the older kit's script said %q", out)
	}
	if staged, err = readStagedKit(); err != nil || staged.sha256 != k2.SHA256 {
		t.Fatalf("after an older kit: %v %v", staged.sha256, err)
	}
}

// stageKit puts a kit where the script would, as Go writes it, for the tests of enable --managed.
func stageKit(t *testing.T, k Kit, apps []string) {
	t.Helper()
	dir := KitDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	settings, _ := json.Marshal(kitSettings{Apps: apps, SHA256: k.SHA256, NotAfter: k.NotAfter.Unix()})
	for name, data := range map[string][]byte{stagedCert: k.CertPEM(), stagedKey: k.KeyPEM, stagedSettings: settings} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReadStagedKitRefusesWhatBeaconNetdWouldNotLoad(t *testing.T) {
	testenv.RequirePOSIXFileModes(t)
	root := t.TempDir()
	oldDir, oldNow := Dir, now
	Dir = func() string { return filepath.Join(root, "netd") }
	now = func() time.Time { return kitTime }
	t.Cleanup(func() { Dir, now = oldDir, oldNow })

	if _, err := readStagedKit(); err == nil || !strings.Contains(err.Error(), "no MDM kit is staged") {
		t.Fatalf("nothing staged: %v", err)
	}
	k := newTestKit(t, "claude")
	cases := map[string]func(){
		"apps outside the CA's hosts": func() { stageKit(t, k, []string{"claude", "gemini"}) },
		"a key open to others": func() {
			stageKit(t, k, []string{"claude"})
			_ = os.Chmod(filepath.Join(KitDir(), stagedKey), 0o644)
		},
		"a directory open to others": func() {
			stageKit(t, k, []string{"claude"})
			_ = os.Chmod(KitDir(), 0o755)
		},
		"a key that is a link": func() {
			stageKit(t, k, []string{"claude"})
			key := filepath.Join(KitDir(), stagedKey)
			_ = os.Rename(key, filepath.Join(root, "elsewhere"))
			_ = os.Symlink(filepath.Join(root, "elsewhere"), key)
		},
		"settings naming another certificate": func() {
			stageKit(t, newTestKit(t, "claude"), []string{"claude"})
			_ = os.WriteFile(filepath.Join(KitDir(), stagedCert), k.CertPEM(), 0o600)
		},
		"another kit's key": func() {
			stageKit(t, k, []string{"claude"})
			_ = os.WriteFile(filepath.Join(KitDir(), stagedKey), newTestKit(t, "claude").KeyPEM, 0o600)
		},
		"an expiring CA": func() {
			stageKit(t, k, []string{"claude"})
			now = func() time.Time { return k.NotAfter.Add(-time.Hour) }
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			_ = os.RemoveAll(KitDir())
			now = func() time.Time { return kitTime }
			setup()
			if _, err := readStagedKit(); err == nil {
				t.Fatal("read a kit beacon-netd would refuse")
			}
		})
	}
	_ = os.RemoveAll(KitDir())
	now = func() time.Time { return kitTime }
	stageKit(t, k, []string{"claude"})
	if _, err := readStagedKit(); err != nil {
		t.Fatalf("a good kit: %v", err)
	}
}
