package attribution

import (
	"net"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

func TestAppIsTheOutermostBundle(t *testing.T) {
	for program, want := range map[string]string{
		"/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper":       "Claude",
		"/Applications/Grok Bot.app/Contents/Frameworks/Grok Bot Helper.app/Contents/MacOS/Grok Bot Helper": "Grok Bot",
		"/Users/a/Applications/Granola.app/Contents/MacOS/Granola":                                          "Granola",
		"/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/" +
			"com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking": "",
		"/usr/bin/curl": "",
		"":              "",
		"/odd/.app/x":   "",
		// The Claude Code agent beside a macOS app is still decided by the bundle rule alone.
		"/Users/a/Library/Application Support/Claude/claude-code/2.1.0/claude": "",
	} {
		if got := App(proxy.Peer{Executable: program}); got != want {
			t.Errorf("App(%q) = %q, want %q", program, got, want)
		}
	}
}

// On Windows a program's path names the app, and a package family, when known, must agree with it.
// A program the app starts inherits its package identity, so the package alone names nothing: the
// Claude Code agent (a different claude.exe that Claude desktop keeps beside it), a browser opened
// to sign in, or a shell is never the Claude app.
func TestAppOnWindows(t *testing.T) {
	const (
		msix      = `C:\Program Files\WindowsApps\Claude_1.0.3218.0_x64__pzs8sxrjxfjjc\app\claude.exe`
		squirrel  = `C:\Users\a\AppData\Local\AnthropicClaude\app-0.14.10\claude.exe`
		agent3p   = `C:\Users\a\AppData\Local\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude-3p\claude-code\2.1.0\claude.exe`
		agentRoam = `C:\Users\a\AppData\Roaming\Claude\claude-code\2.1.0\claude.exe`
		chrome    = `C:\Program Files\Google\Chrome\Application\chrome.exe`
	)
	for _, c := range []struct {
		name string
		peer proxy.Peer
		want string
	}{
		{"msix by package", proxy.Peer{Executable: msix, Package: "Claude_pzs8sxrjxfjjc"}, "Claude"},
		{"package case", proxy.Peer{Executable: msix, Package: "CLAUDE_PZS8SXRJXFJJC"}, "Claude"},
		{"msix by path", proxy.Peer{Executable: msix}, "Claude"},
		{"msix path, forward slashes", proxy.Peer{Executable: strings.ReplaceAll(msix, `\`, "/")}, "Claude"},
		{"msix arm64 by path", proxy.Peer{Executable: `C:\Program Files\WindowsApps\Claude_1.0.3218.0_arm64__pzs8sxrjxfjjc\app\claude.exe`}, "Claude"},
		{"another publisher's Claude package", proxy.Peer{Executable: `C:\x\claude.exe`, Package: "Claude_aaaaaaaaaaaaa"}, ""},
		{"another publisher's Claude path", proxy.Peer{Executable: `C:\Program Files\WindowsApps\Claude_1.0.0.0_x64__aaaaaaaaaaaaa\app\claude.exe`}, ""},
		{"squirrel", proxy.Peer{Executable: squirrel}, "Claude"},
		{"squirrel, other case", proxy.Peer{Executable: `c:\users\a\appdata\local\anthropicclaude\APP-1.0.0\CLAUDE.EXE`}, "Claude"},
		{"squirrel updater", proxy.Peer{Executable: `C:\Users\a\AppData\Local\AnthropicClaude\claude.exe`}, ""},
		{"squirrel without a version", proxy.Peer{Executable: `C:\Users\a\AppData\Local\AnthropicClaude\app-\claude.exe`}, ""},
		{"squirrel, not claude.exe", proxy.Peer{Executable: `C:\Users\a\AppData\Local\AnthropicClaude\app-1.0.0\Update.exe`}, ""},
		{"agent with the package", proxy.Peer{Executable: agent3p, Package: "Claude_pzs8sxrjxfjjc"}, ""},
		{"agent without the package", proxy.Peer{Executable: agent3p}, ""},
		{"agent in roaming", proxy.Peer{Executable: agentRoam}, ""},
		{"agent in roaming with the package", proxy.Peer{Executable: agentRoam, Package: "Claude_pzs8sxrjxfjjc"}, ""},
		{"chatgpt classic", proxy.Peer{Executable: `C:\Program Files\WindowsApps\OpenAI.ChatGPT-Desktop_1.2024.285.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe`, Package: "OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0"}, "ChatGPT"},
		{"chatgpt classic by path", proxy.Peer{Executable: `C:\Program Files\WindowsApps\OpenAI.ChatGPT-Desktop_1.2024.285.0_x64__2p2nqsd0c76g0\app\ChatGPT.exe`}, "ChatGPT"},
		{"chatgpt", proxy.Peer{Executable: `C:\Program Files\WindowsApps\OpenAI.Codex_26.1.0.0_x64__2p2nqsd0c76g0\app\Codex.exe`, Package: "OpenAI.Codex_2p2nqsd0c76g0"}, "ChatGPT"},
		{"chatgpt without a publisher", proxy.Peer{Package: "OpenAI.Codex_"}, ""},
		{"package without a program", proxy.Peer{Package: "Claude_pzs8sxrjxfjjc"}, ""},
		{"browser started by the app", proxy.Peer{Executable: chrome, Package: "Claude_pzs8sxrjxfjjc"}, ""},
		{"mcp server started by the app", proxy.Peer{Executable: `C:\Program Files\nodejs\node.exe`, Package: "Claude_pzs8sxrjxfjjc"}, ""},
		{"shell started by chatgpt", proxy.Peer{Executable: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, Package: "OpenAI.Codex_2p2nqsd0c76g0"}, ""},
		{"claude's install directory, another package", proxy.Peer{Executable: msix, Package: "Microsoft.WindowsTerminal_8wekyb3d8bbwe"}, ""},
		{"unknown package", proxy.Peer{Executable: `C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.0.0.0_x64__8wekyb3d8bbwe\wt.exe`, Package: "Microsoft.WindowsTerminal_8wekyb3d8bbwe"}, ""},
		{"WindowsApps, not a package directory", proxy.Peer{Executable: `C:\Program Files\WindowsApps\claude.exe`}, ""},
		{"browser", proxy.Peer{Executable: chrome}, ""},
		{"a .app directory on Windows is no bundle", proxy.Peer{Executable: `C:\Tools\Claude.app\claude.exe`}, ""},
		{"unc", proxy.Peer{Executable: `\\server\share\AnthropicClaude\app-1.0.0\claude.exe`}, "Claude"},
	} {
		if got := App(c.peer); got != c.want {
			t.Errorf("%s: App(%+v) = %q, want %q", c.name, c.peer, got, c.want)
		}
	}
}

// The account and program behind a real loopback connection are this test's own.
func TestIdentifyNamesTheProgramBehindALoopbackConnection(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("the process behind a socket is known on macOS and Windows")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server := <-accepted
	defer server.Close()

	peer := Identify(server.RemoteAddr(), server.LocalAddr())
	self, _ := os.Executable()
	if peer.PID != os.Getpid() || !sameProgram(peer.Executable, self) || peer.UID == "" {
		t.Fatalf("Identify = %+v; want pid %d, program %s and an account", peer, os.Getpid(), self)
	}
	if peer.Package != "" {
		t.Fatalf("Identify named the package %q for a test binary, which has none", peer.Package)
	}
	if runtime.GOOS == "windows" && !strings.EqualFold(peer.Executable[len(peer.Executable)-len(".exe"):], ".exe") {
		t.Fatalf("Identify named %q, not an .exe", peer.Executable)
	}
	other := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: server.LocalAddr().(*net.TCPAddr).Port + 1}
	if got := Identify(server.RemoteAddr(), other); got != (proxy.Peer{}) {
		t.Fatalf("Identify of a connection that does not exist = %+v", got)
	}
}

// sameProgram compares a program path with os.Executable. On Windows the two may spell the same
// file differently (case, or a short 8.3 name in the temp directory), so the files are compared.
func sameProgram(got, want string) bool {
	if got == want {
		return true
	}
	if runtime.GOOS != "windows" || got == "" {
		return false
	}
	a, err := os.Stat(got)
	if err != nil {
		return false
	}
	b, err := os.Stat(want)
	return err == nil && os.SameFile(a, b)
}

func TestScopePartitionsByOwnerAndAppAndNeverMergesUnidentified(t *testing.T) {
	const (
		claudeMain   = "/Applications/Claude.app/Contents/MacOS/Claude"
		claudeHelper = "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"
		chrome       = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
		webkit       = "/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.Networking"
	)
	if got := Scope(proxy.Peer{Executable: claudeMain}, "claude_desktop"); got != "" {
		t.Fatalf("unidentified peer got scope %q, want empty", got)
	}
	if got := Scope(proxy.Peer{}, "claude_web"); got != "" {
		t.Fatalf("empty peer got scope %q, want empty", got)
	}
	sMain := Scope(proxy.Peer{UID: "501", Executable: claudeMain}, "claude_desktop")
	sHelper := Scope(proxy.Peer{UID: "501", Executable: claudeHelper}, "claude_desktop")
	if sMain == "" || sMain != sHelper {
		t.Fatalf("main and helper of same app/account should share scope: %q vs %q", sMain, sHelper)
	}
	sOtherUID := Scope(proxy.Peer{UID: "502", Executable: claudeMain}, "claude_desktop")
	if sMain == sOtherUID {
		t.Fatalf("different OS accounts must not share scope: %q", sMain)
	}
	sChrome := Scope(proxy.Peer{UID: "501", Executable: chrome}, "claude_web")
	sWebKit := Scope(proxy.Peer{UID: "501", Executable: webkit}, "claude_web")
	if sMain == sChrome || sChrome == sWebKit {
		t.Fatalf("different apps for same account must not share scope: desktop=%q chrome=%q webkit=%q", sMain, sChrome, sWebKit)
	}
	// Linux has UID without executable: still distinct per account and harness.
	sLinux1 := Scope(proxy.Peer{UID: "1000"}, "claude_web")
	sLinux2 := Scope(proxy.Peer{UID: "1001"}, "claude_web")
	if sLinux1 == "" || sLinux1 == sLinux2 {
		t.Fatalf("linux peers: %q vs %q", sLinux1, sLinux2)
	}
}
