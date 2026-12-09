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
// connection from client to local, and the process's program. What cannot be learned is empty.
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
		peer.Executable = executable(owner.PID)
	}
	return peer
}

// App is the name of the macOS application a program belongs to: the outermost "Name.app" in its
// path, without ".app". A helper process inside an app counts as the app, so
// "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper" is
// "Claude". It is "" for a program outside any application bundle.
func App(program string) string {
	for _, part := range strings.Split(program, "/") {
		if name, ok := strings.CutSuffix(part, ".app"); ok && name != "" {
			return name
		}
	}
	return ""
}
