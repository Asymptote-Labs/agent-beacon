package netd

import "errors"

// platform is what Enable, Disable, Reconcile and ReadStatus need from the operating system: trust
// for beacon-netd's CA, and the proxy settings that send traffic to it.
//
// Proxy settings are set per proxy target, named by a string: on macOS a target is a network
// service as networksetup names it. State records targets by that name (State.Services,
// State.Skipped), so a name must stay the same from one run to the next.
type platform interface {
	// proxyTargets lists the targets whose proxy settings Enable points at the PAC file.
	proxyTargets() ([]string, error)
	// readProxy reads one target's proxy settings. An error for a target Enable recorded that
	// proxyTargets no longer lists means it is gone, and Disable has nothing to put back there; for
	// one still listed, Disable keeps its record so running it again finishes.
	readProxy(target string) (proxySettings, error)
	// setPAC points a target's automatic proxy configuration at PACURL and turns it on. Some
	// targets refuse; Enable reports and skips them.
	setPAC(target string) error
	// restorePAC puts back a target's automatic proxy configuration as Enable recorded it.
	restorePAC(target string, prior PriorProxy) error
	// restoreLeftover puts back what Enable set on a target that no longer points at the PAC file
	// as a whole but still holds some of what Enable wrote (on Windows, the policy that keeps every
	// account on the machine's settings). macOS has nothing of the kind.
	restoreLeftover(target string, prior PriorProxy) error
	// clearPACURLs removes PACURL from every target that still names it with its automatic proxy
	// configuration off (what restorePAC may leave on macOS, where an empty address is refused).
	clearPACURLs() error

	// trustCA trusts the certificate file as a root for TLS servers only. It may need a person at
	// the machine to approve it, which is why only Enable calls it.
	trustCA(cert string) error
	// untrustCA removes the CA's trust and the certificate. ca.Cert may be empty, when only the
	// SHA-1 still names the certificate; ca.SHA1 may be empty, when it is unknown.
	untrustCA(ca CA) error
	// caTrusted reports whether the CA with this SHA-1 (upper-case hex) is trusted. It must work
	// without privileges, for status and doctor.
	caTrusted(sha1 string) (bool, error)

	// text is what messages call the platform's proxy targets and how they say to restore them.
	text() platformText
}

// platformText is the wording of messages that name a platform's proxy targets.
type platformText struct {
	// noTargets is Enable's error when there is no target.
	noTargets string
	// conflicts leads Enable's refusal, before what conflict names for each target.
	conflicts string
	// conflict names one target's other proxy.
	conflict func(target, why string) string
	// noneTook leads Enable's error when no target took the configuration.
	noneTook string
	// lost names the targets that no longer use the PAC file, or leads their list when it ends in
	// ": ".
	lost string
	// enableHint says how to put back what only Enable sets.
	enableHint string
}

// errUnsupported is what Enable returns on an operating system with no platform.
var errUnsupported = errors.New("beacon-netd runs on macOS, Windows and systemd Linux only")

// platformFor returns the platform for an operating system (runtime.GOOS), or false where
// beacon-netd does not run.
func platformFor(goos string) (platform, bool) {
	switch goos {
	case "linux":
		return linuxTarget(), true
	case "darwin":
		return macOS{}, true
	case "windows":
		return windowsPlatform{reg: winReg(), certs: winCerts(), notify: winNotify}, true
	}
	return nil, false
}

// proxySettings is one target's proxy configuration.
type proxySettings struct {
	autoURL     string
	autoEnabled bool
	web         bool // HTTP proxy
	secureWeb   bool // HTTPS proxy
	socks       bool
	discovery   bool // automatic proxy discovery (WPAD)
	// win is what Windows reads beyond these; nil on macOS.
	win *windowsProxy
}

// ours reports whether the target already points at beacon-netd's PAC file.
func (p proxySettings) ours() bool {
	if p.win != nil {
		return p.win.ours
	}
	return p.autoEnabled && p.autoURL == PACURL()
}

// pointed reports whether Enable's settings are in place on the target: on Windows the policy and
// LAN settings, even when a connection added since does not name the PAC file yet. Enable and
// Disable decide by it; ours, which needs every connection, is what status reports.
func (p proxySettings) pointed() bool {
	if p.win != nil {
		return p.win.pointed
	}
	return p.ours()
}

// prior is what Enable records about a target it is about to change.
func (p proxySettings) prior() PriorProxy {
	prior := PriorProxy{URL: p.autoURL, Enabled: p.autoEnabled}
	if p.win != nil {
		prior.Windows = p.win.prior
	}
	return prior
}

// conflict names the other proxy a target uses, or is "" when beacon-netd can take it.
func (p proxySettings) conflict() string {
	if p.win != nil {
		return p.win.conflict
	}
	switch {
	case p.autoEnabled && !p.ours():
		return "uses the proxy configuration at " + p.autoURL
	case p.web:
		return "uses an HTTP proxy"
	case p.secureWeb:
		return "uses an HTTPS proxy"
	case p.socks:
		return "uses a SOCKS proxy"
	case p.discovery:
		return "discovers its proxy automatically"
	}
	return ""
}
