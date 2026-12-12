package netd

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

// blobHex builds a DefaultConnectionSettings fixture from hex words, with spaces for reading.
func blobHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// What Windows 10 and 11 write for a connection with "Automatically detect settings" on and nothing
// else: version 0x46, a counter, flags 0x09 (direct, auto-detect), three empty strings, then the
// last auto-detection's record (a flag, a timestamp, the address it ran from), kept byte for byte.
const win11Default = `46000000 1a000000 09000000 00000000 00000000 00000000
	01000000 00000000 c0e333bbeac1d201 01000000 c0a8016400000000 0000000000000000 0000000000000000`

// A proxy server with a bypass list, as the Internet Options dialog writes it on an older Windows
// (version 0x3C), and a PAC URL set and turned off.
const corpProxy = `3c000000 07000000 03000000
	17000000 70726f78792e636f72702e6578616d706c653a38303830
	16000000 2a2e636f72702e6578616d706c653b3c6c6f63616c3e
	22000000 687474703a2f2f7770616466696c652e636f72702e6578616d706c652f702e706163
	0000000000000000000000000000000000000000000000000000000000000000`

func TestConnectionSettingsRoundTrip(t *testing.T) {
	for name, fixture := range map[string]string{"windows 11 default": win11Default, "corporate proxy": corpProxy} {
		data := blobHex(t, fixture)
		c, err := decodeConnectionSettings(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := c.encode(); !bytes.Equal(got, data) {
			t.Errorf("%s: encode(decode(x)) = %x, want %x", name, got, data)
		}
	}
	c, _ := decodeConnectionSettings(blobHex(t, corpProxy))
	if c.Version != 0x3c || c.Counter != 7 || c.Flags != proxyTypeDirect|proxyTypeProxy ||
		c.Proxy != "proxy.corp.example:8080" || c.Bypass != "*.corp.example;<local>" || c.AutoURL != "http://wpadfile.corp.example/p.pac" || len(c.Trailing) != 32 {
		t.Fatalf("decoded %+v", c)
	}
}

// Pointing a value at the PAC file sets exactly direct and the PAC URL, clears auto-detection, moves
// the counter on, and keeps what follows the strings.
func TestConnectionSettingsWithPAC(t *testing.T) {
	data := blobHex(t, win11Default)
	c, _ := decodeConnectionSettings(data)
	ours := c.withPAC()
	if ours.Flags != 0x05 || ours.AutoURL != PACURL() || ours.Counter != c.Counter+1 || ours.Version != 0x46 ||
		!bytes.Equal(ours.Trailing, c.Trailing) || !ours.ours() {
		t.Fatalf("withPAC %+v", ours)
	}
	again, err := decodeConnectionSettings(ours.encode())
	if err != nil || !again.ours() || !bytes.Equal(again.Trailing, c.Trailing) {
		t.Fatalf("decoded back %+v, %v", again, err)
	}
	cleared := again.withoutPAC()
	if cleared.ours() || cleared.AutoURL != "" || cleared.Flags&proxyTypeAutoURL != 0 || cleared.Flags&proxyTypeDirect == 0 {
		t.Fatalf("withoutPAC %+v", cleared)
	}
	if n := newConnectionSettings(); n.Version != 0x46 || n.Flags != proxyTypeDirect {
		t.Fatalf("new %+v", n)
	}
}

func TestConnectionSettingsRefusesACorruptValue(t *testing.T) {
	data := blobHex(t, corpProxy)
	for _, cut := range []int{0, 3, 11, 14, 30} {
		if _, err := decodeConnectionSettings(data[:cut]); err == nil {
			t.Errorf("a value cut to %d bytes decoded", cut)
		}
	}
	// A length that runs past the end.
	bad := append([]byte(nil), data...)
	bad[12] = 0xff
	if _, err := decodeConnectionSettings(bad); err == nil {
		t.Error("a string longer than the value decoded")
	}
}
