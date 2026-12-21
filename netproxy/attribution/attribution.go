// Package attribution names the account and program behind each connection an app opens to the
// proxy, from the kernel's own record of the client's socket.
//
// The proxy listens on loopback, so the client end of every connection is a socket on this
// machine. peercred reads who owns it and which process uses it while the connection is open; the
// process's program then says which app it is. Nothing here is the app's own claim, though a
// program's path says only where it was started from.
package attribution

import (
	"net"
	"strings"

	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/peercred"
)

// Identify is a proxy.Config.Identify: the account and process that own the client end of the
// connection from client to local, and the process's program (and, on Windows, its package). What
// cannot be learned is empty.
func Identify(client, local net.Addr) proxy.Peer {
	c, ok := client.(*net.TCPAddr)
	if !ok {
		return proxy.Peer{}
	}
	l, ok := local.(*net.TCPAddr)
	if !ok {
		return proxy.Peer{}
	}
	owner, err := peercred.Lookup(c, l)
	if err != nil {
		return proxy.Peer{}
	}
	peer := proxy.Peer{UID: owner.UID, PID: owner.PID}
	if owner.PID > 0 {
		peer.Executable, peer.Package = program(owner.PID, func() bool {
			again, err := peercred.Lookup(c, l)
			return err == nil && again.PID == owner.PID
		})
	}
	return peer
}

// App is the name of the desktop application the program behind a connection belongs to, or ""
// for a program that is not part of one Beacon knows (a browser, a command-line tool). Callers
// compare it with an app's name, which is the same on every platform.
//
// On macOS it is the outermost "Name.app" in the program's path, without ".app". A helper process
// inside an app counts as the app, so
// "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper" is
// "Claude".
//
// On Windows it is decided by the program's path (windowsApp): a program inside an MSIX package's
// install directory is that package's app (packageApps, packageNameApps), and the process's package
// family, when it has one, must be that same package. The package alone never names the app: a
// program the app starts (a browser opened to sign in, an MCP server, a shell) inherits its
// package identity but runs from somewhere else.
func App(peer proxy.Peer) string {
	if isWindowsPath(peer.Executable) {
		return windowsApp(peer.Executable, peer.Package)
	}
	return bundleApp(peer.Executable)
}

// Scope names the authenticated local owner and application context of a connection, for
// partitioning cross-request adapter state. It returns "" when the peer's OS account is unknown,
// so unidentified peers are never merged into one shared identity.
func Scope(peer proxy.Peer, harness string) string {
	if peer.UID == "" {
		return ""
	}
	if app := App(peer); app != "" {
		return "app\x00" + peer.UID + "\x00" + harness + "\x00" + app
	}
	return "exe\x00" + peer.UID + "\x00" + harness + "\x00" + peer.Executable + "\x00" + peer.Package
}

// bundleApp is the macOS rule: the outermost application bundle in a program's path.
func bundleApp(program string) string {
	for _, part := range strings.Split(program, "/") {
		if name, ok := strings.CutSuffix(part, ".app"); ok && name != "" {
			return name
		}
	}
	return ""
}

// packageApps names apps installed as MSIX packages by their package family name (the package
// name, "_", and the hash of its publisher), in lower case: Windows compares them without regard to
// case. Every process of a package, its helpers included, runs with the package's identity.
var packageApps = map[string]string{
	// Claude desktop, from claude.ai/download or the Microsoft Store.
	"claude_pzs8sxrjxfjjc": "Claude",
}

// packageNameApps names apps by package name alone, whatever the publisher hash, for packages whose
// hash has not been confirmed on a real install. Assumption, to verify on a Windows machine: the
// ChatGPT app from the Microsoft Store is the package "OpenAI.ChatGPT-Desktop" (now called ChatGPT
// Classic; reported with publisher hash 2p2nqsd0c76g0), and the unified ChatGPT app that replaced
// it, which opens into Codex as the macOS ChatGPT.app does, installs the package "OpenAI.Codex".
var packageNameApps = map[string]string{
	"openai.chatgpt-desktop": "ChatGPT",
	"openai.codex":           "ChatGPT",
}

// agentDirs are directories that hold a coding agent Beacon records on its own, never the desktop
// app it sits beside. Claude desktop keeps the Claude Code it runs (also a claude.exe) under a
// "claude-code" directory ("%APPDATA%\Claude\claude-code", "...\Claude-3p\claude-code", or the
// package's own data). Those lie outside the package's install directory, which already keeps them
// from being the app; this also holds should one ever ship inside it.
var agentDirs = []string{"claude-code"}

// packageApp is the app a package family names, unless the program is an agent inside it. The
// family is the one the program's install directory names (windowsApp).
func packageApp(family, program string) string {
	if family == "" || inAgentDir(program) {
		return ""
	}
	family = strings.ToLower(family)
	if app, ok := packageApps[family]; ok {
		return app
	}
	i := strings.LastIndex(family, "_")
	if i <= 0 || i == len(family)-1 {
		return ""
	}
	return packageNameApps[family[:i]]
}

// windowsApp is the app a Windows program's path names, given the package family of its process
// ("" when it has none or it was not learned):
//   - a program inside an MSIX package's install directory,
//     `C:\Program Files\WindowsApps\<name>_<version>_<arch>_<resource>_<publisher>\...`, is that
//     package's app, unless the process belongs to another package;
//   - Claude desktop from its older (Squirrel) installer runs as
//     `%LOCALAPPDATA%\AnthropicClaude\app-<version>\claude.exe`.
func windowsApp(program, family string) string {
	parts := splitPath(program)
	for i, part := range parts {
		if strings.EqualFold(part, "WindowsApps") && i+1 < len(parts) {
			dir := familyOf(parts[i+1])
			if family != "" && !strings.EqualFold(family, dir) {
				return ""
			}
			return packageApp(dir, program)
		}
	}
	n := len(parts)
	if n >= 3 && strings.EqualFold(parts[n-3], "AnthropicClaude") &&
		len(parts[n-2]) > len("app-") && strings.EqualFold(parts[n-2][:len("app-")], "app-") &&
		strings.EqualFold(parts[n-1], "claude.exe") {
		return "Claude"
	}
	return ""
}

// familyOf is the package family name of a package full name,
// "<name>_<version>_<arch>_<resource id>_<publisher>": the name and the publisher hash. It is ""
// for anything else.
func familyOf(fullName string) string {
	f := strings.Split(fullName, "_")
	if len(f) != 5 || f[0] == "" || f[4] == "" {
		return ""
	}
	return f[0] + "_" + f[4]
}

func inAgentDir(program string) bool {
	for _, part := range splitPath(program) {
		for _, dir := range agentDirs {
			if strings.EqualFold(part, dir) {
				return true
			}
		}
	}
	return false
}

// isWindowsPath reports whether program is a Windows path: one that starts with a drive letter,
// or a UNC or device path. A macOS path never does, so the macOS rule applies to it unchanged.
func isWindowsPath(program string) bool {
	if strings.HasPrefix(program, `\\`) {
		return true
	}
	if len(program) < 3 || program[1] != ':' || (program[2] != '\\' && program[2] != '/') {
		return false
	}
	letter := program[0] | 0x20
	return letter >= 'a' && letter <= 'z'
}

// splitPath splits a path on both Windows separators.
func splitPath(program string) []string {
	return strings.FieldsFunc(program, func(r rune) bool { return r == '\\' || r == '/' })
}
