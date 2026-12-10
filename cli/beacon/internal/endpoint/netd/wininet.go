package netd

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// WinINet keeps a connection's proxy settings as one binary value, DefaultConnectionSettings (and
// a copy, SavedLegacySettings), under Internet Settings\Connections. Its layout, which Windows has
// kept since IE 5 and every proxy tool reads:
//
//	uint32 version     0x46 on current Windows, 0x3C on older
//	uint32 counter     incremented on every change; WinINet rereads the value when it moves
//	uint32 flags       PROXY_TYPE_* below
//	uint32 n, n bytes  proxy server ("host:port" or "http=host:port;https=...")
//	uint32 n, n bytes  bypass list
//	uint32 n, n bytes  automatic configuration (PAC) URL
//	...                more that this package does not read (the last auto-detection result and
//	                   such), kept byte for byte
//
// Strings are ANSI, with no terminator.
const (
	proxyTypeDirect     = 0x01 // PROXY_TYPE_DIRECT: connect directly when nothing else applies
	proxyTypeProxy      = 0x02 // PROXY_TYPE_PROXY: use the proxy server
	proxyTypeAutoURL    = 0x04 // PROXY_TYPE_AUTO_PROXY_URL: use the PAC file at the URL
	proxyTypeAutoDetect = 0x08 // PROXY_TYPE_AUTO_DETECT: discover a PAC file with WPAD

	// connectionSettingsVersion is what Windows 7 and later write in a value they create.
	connectionSettingsVersion = 0x46
	// maxConnectionString bounds one string, so a corrupt length is refused rather than trusted.
	maxConnectionString = 64 << 10
)

// connectionSettings is one decoded DefaultConnectionSettings value.
type connectionSettings struct {
	Version  uint32
	Counter  uint32
	Flags    uint32
	Proxy    string
	Bypass   string
	AutoURL  string
	Trailing []byte
}

var errShortConnectionSettings = errors.New("WinINet connection settings are cut short")

// decodeConnectionSettings decodes a DefaultConnectionSettings value.
func decodeConnectionSettings(data []byte) (connectionSettings, error) {
	var c connectionSettings
	r := data
	u32 := func() (uint32, error) {
		if len(r) < 4 {
			return 0, errShortConnectionSettings
		}
		v := binary.LittleEndian.Uint32(r)
		r = r[4:]
		return v, nil
	}
	str := func() (string, error) {
		n, err := u32()
		if err != nil {
			return "", err
		}
		if n > maxConnectionString || int(n) > len(r) {
			return "", fmt.Errorf("WinINet connection settings hold a string of %d bytes where %d remain", n, len(r))
		}
		s := string(r[:n])
		r = r[n:]
		return s, nil
	}
	var err error
	if c.Version, err = u32(); err != nil {
		return c, err
	}
	if c.Counter, err = u32(); err != nil {
		return c, err
	}
	if c.Flags, err = u32(); err != nil {
		return c, err
	}
	if c.Proxy, err = str(); err != nil {
		return c, err
	}
	if c.Bypass, err = str(); err != nil {
		return c, err
	}
	if c.AutoURL, err = str(); err != nil {
		return c, err
	}
	c.Trailing = append([]byte(nil), r...)
	return c, nil
}

// encode writes the value back in the same layout, with the trailing bytes as they were.
func (c connectionSettings) encode() []byte {
	out := make([]byte, 0, 24+len(c.Proxy)+len(c.Bypass)+len(c.AutoURL)+len(c.Trailing))
	out = binary.LittleEndian.AppendUint32(out, c.Version)
	out = binary.LittleEndian.AppendUint32(out, c.Counter)
	out = binary.LittleEndian.AppendUint32(out, c.Flags)
	for _, s := range []string{c.Proxy, c.Bypass, c.AutoURL} {
		out = binary.LittleEndian.AppendUint32(out, uint32(len(s)))
		out = append(out, s...)
	}
	return append(out, c.Trailing...)
}

// newConnectionSettings is a value as Windows creates one: direct, with nothing else set.
func newConnectionSettings() connectionSettings {
	return connectionSettings{Version: connectionSettingsVersion, Flags: proxyTypeDirect, Trailing: make([]byte, 32)}
}

// withPAC is c pointed at beacon-netd's PAC file: direct otherwise, auto-detection off (a WPAD
// answer would take precedence), the counter moved on so WinINet rereads it.
func (c connectionSettings) withPAC() connectionSettings {
	c.Counter++
	c.Flags = proxyTypeDirect | proxyTypeAutoURL
	c.AutoURL = PACURL()
	return c
}

// withoutPAC is c with beacon-netd's PAC URL taken out, and the automatic configuration flag with
// it, as clearPACURLs leaves a value that still names it.
func (c connectionSettings) withoutPAC() connectionSettings {
	c.Counter++
	c.Flags = (c.Flags &^ proxyTypeAutoURL) | proxyTypeDirect
	c.AutoURL = ""
	return c
}

// ours reports whether c points at beacon-netd's PAC file.
func (c connectionSettings) ours() bool {
	return c.Flags&proxyTypeAutoURL != 0 && c.AutoURL == PACURL()
}
