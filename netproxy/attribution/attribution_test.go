package attribution

import (
	"net"
	"os"
	"runtime"
	"testing"

	"github.com/asymptote-labs/agent-beacon/netproxy/proxy"
)

func TestAppIsTheOutermostBundle(t *testing.T) {
	for program, want := range map[string]string{
		"/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper": "Claude",
		"/Users/a/Applications/Granola.app/Contents/MacOS/Granola":                                    "Granola",
		"/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/" +
			"com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking": "",
		"/usr/bin/curl": "",
		"":              "",
		"/odd/.app/x":   "",
	} {
		if got := App(program); got != want {
			t.Errorf("App(%q) = %q, want %q", program, got, want)
		}
	}
}

// The account and program behind a real loopback connection are this test's own.
func TestIdentifyNamesTheProgramBehindALoopbackConnection(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("the process behind a socket is known on macOS")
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
	if peer.PID != os.Getpid() || peer.Executable != self || peer.UID == "" {
		t.Fatalf("Identify = %+v; want pid %d, program %s and an account", peer, os.Getpid(), self)
	}
	other := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: server.LocalAddr().(*net.TCPAddr).Port + 1}
	if got := Identify(server.RemoteAddr(), other); got != (proxy.Peer{}) {
		t.Fatalf("Identify of a connection that does not exist = %+v", got)
	}
}
