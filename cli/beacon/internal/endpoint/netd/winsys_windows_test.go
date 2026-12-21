//go:build windows

package netd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"os"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

// These run the real registry, Root store and TCP table. Only reads run by default; what changes
// the machine needs BEACON_TEST_NETD_WINDOWS_SYSTEM=1 and an elevated shell, and is never set in
// CI.

func requireSystemTests(t *testing.T) {
	t.Helper()
	if os.Getenv("BEACON_TEST_NETD_WINDOWS_SYSTEM") != "1" {
		t.Skip("set BEACON_TEST_NETD_WINDOWS_SYSTEM=1 in an elevated shell to change this machine's registry and Root store")
	}
}

func TestSystemRegistryReads(t *testing.T) {
	r := systemRegistry{}
	hives, err := r.subkeys("HKU")
	if err != nil || !slices.Contains(hives, ".DEFAULT") {
		t.Fatalf("HKU subkeys = %v, %v", hives, err)
	}
	if _, ok, err := r.value(internetSettingsKey, "beacon-netd-test-no-such-value"); ok || err != nil {
		t.Fatalf("a missing value = %v, %v", ok, err)
	}
	if _, ok, err := r.value(`HKLM\SOFTWARE\beacon-netd-test-no-such-key`, "x"); ok || err != nil {
		t.Fatalf("a missing key = %v, %v", ok, err)
	}
	// What status reads works without privileges.
	if _, err := (windowsPlatform{reg: r, certs: rootStore{}}).readProxy(machineTarget); err != nil {
		t.Fatal(err)
	}
}

func TestRootStoreReadOnly(t *testing.T) {
	ok, err := rootStore{}.contains(bytes.Repeat([]byte{0xAB}, 20))
	if ok || err != nil {
		t.Fatalf("contains = %v, %v", ok, err)
	}
}

func TestListeningPIDsFindsThisProcess(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := l.Addr().(*net.TCPAddr).Port
	pids, err := listeningPIDs(port)
	if err != nil || !slices.Contains(pids, uint32(os.Getpid())) {
		t.Fatalf("listeners on %d = %v, %v; want %d", port, pids, err, os.Getpid())
	}
	if got := describeProcess(uint32(os.Getpid())); got == "" {
		t.Fatal("no description")
	}
}

func TestSystemRegistryWritesExactly(t *testing.T) {
	requireSystemTests(t)
	const key = `HKLM\SOFTWARE\Beacon\netd-test`
	t.Cleanup(func() {
		_ = registry.DeleteKey(registry.LOCAL_MACHINE, `SOFTWARE\Beacon\netd-test`)
	})
	r := systemRegistry{}
	for _, v := range []regValue{
		{Type: regBinary, Data: []byte{0x46, 0, 0, 0, 1, 2, 3}},
		{Type: regSZ, Data: szData(PACURL())},
		{Type: regDWORD, Data: dwordData(0)},
		{Type: regBinary, Data: nil},
	} {
		if err := r.setValue(key, "v", v); err != nil {
			t.Fatal(err)
		}
		got, ok, err := r.value(key, "v")
		if err != nil || !ok || got.Type != v.Type || !bytes.Equal(got.Data, v.Data) {
			t.Fatalf("wrote %+v, read %+v %v %v", v, got, ok, err)
		}
	}
	if err := r.deleteValue(key, "v"); err != nil {
		t.Fatal(err)
	}
	if err := r.deleteValue(key, "v"); err != nil {
		t.Fatalf("deleting a missing value: %v", err)
	}
}

func TestRootStoreAddsAndRemoves(t *testing.T) {
	requireSystemTests(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "beacon-netd test CA"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha1.Sum(der)
	s := rootStore{}
	t.Cleanup(func() { _ = s.remove(sum[:]) })
	if err := s.add(der); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.contains(sum[:]); !ok || err != nil {
		t.Fatalf("after add: %v %v", ok, err)
	}
	if err := s.remove(sum[:]); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.contains(sum[:]); ok || err != nil {
		t.Fatalf("after remove: %v %v", ok, err)
	}
	if err := s.remove(sum[:]); err != nil {
		t.Fatalf("removing a missing certificate: %v", err)
	}
}

func TestPersistentTCPPortReservationLifecycle(t *testing.T) {
	requireSystemTests(t)
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(probe.Addr().(*net.TCPAddr).Port)
	addr := probe.Addr().String()
	probe.Close()

	t.Cleanup(func() { _ = releasePersistentTCPPort(port) })
	created, err := reservePersistentTCPPort(port)
	if err != nil || !created {
		t.Fatalf("first reservePersistentTCPPort(%d) = %v, %v; want true, nil", port, created, err)
	}
	createdAgain, err := reservePersistentTCPPort(port)
	if err != nil || createdAgain {
		t.Fatalf("second reservePersistentTCPPort(%d) = %v, %v; want false, nil", port, createdAgain, err)
	}
	if stolen, err := net.Listen("tcp", addr); err == nil {
		stolen.Close()
		t.Fatalf("unassociated net.Listen bound reserved port %s", addr)
	}
	if err := probePortFree(int(port)); err != nil {
		t.Fatalf("probePortFree on our own reserved port failed: %v", err)
	}
	if err := releasePersistentTCPPort(port); err != nil {
		t.Fatalf("releasePersistentTCPPort(%d): %v", port, err)
	}
	if err := releasePersistentTCPPort(port); err != nil {
		t.Fatalf("releasing missing reservation: %v", err)
	}
	rebound, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("net.Listen after release failed: %v", err)
	}
	rebound.Close()
}
