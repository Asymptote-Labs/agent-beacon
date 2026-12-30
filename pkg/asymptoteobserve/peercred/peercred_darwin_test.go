//go:build darwin

package peercred

import (
	"bufio"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
)

// so_uid is the effective uid of the credential that created the socket.
func currentOwner(t *testing.T) string {
	t.Helper()
	return strconv.Itoa(os.Geteuid())
}

// The live table parses as a whole: whatever the running kernel writes, the parser reaches the
// closing record without calling it malformed.
func TestLivePCBListParses(t *testing.T) {
	buf, err := readPCBList()
	if err != nil {
		t.Fatalf("read %s: %v", pcbListSysctl, err)
	}
	nowhere := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	if _, err := pcbListUID(buf, nowhere, nowhere); err != nil && !errors.Is(err, ErrNotFound) {
		t.Fatalf("live table: %v", err)
	}
}

// Another program's connection is named even when the table holds none of them, as macOS 27 gives it
// to some programs that are not root.
func TestAConnectionTheTableLeavesOutIsStillNamed(t *testing.T) {
	previous := readPCBList
	t.Cleanup(func() { readPCBList = previous })
	readPCBList = func() ([]byte, error) {
		empty := make([]byte, xinpgenLen) // the opening xinpgen, with a count of 0
		binary.LittleEndian.PutUint32(empty, xinpgenLen)
		return empty, nil
	}
	for network, listen := range map[string]string{"tcp4": "127.0.0.1:0", "tcp6": "[::1]:0"} {
		t.Run(network, func(t *testing.T) {
			ln, err := net.Listen(network, listen)
			if err != nil {
				t.Skipf("no %s loopback: %v", network, err)
			}
			defer ln.Close()
			host, port, _ := net.SplitHostPort(ln.Addr().String())
			client := exec.Command("/usr/bin/nc", host, port)
			stdin, err := client.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := client.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = client.Process.Kill(); _ = client.Wait() }()
			server, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			if _, err := stdin.Write([]byte("hello\n")); err != nil {
				t.Fatal(err)
			}
			if _, err := bufio.NewReader(server).ReadString('\n'); err != nil {
				t.Fatal(err)
			}

			remote, local := server.RemoteAddr().(*net.TCPAddr), server.LocalAddr().(*net.TCPAddr)
			want := Owner{UID: currentOwner(t), PID: client.Process.Pid}
			if owner, err := Lookup(remote, local); err != nil || owner != want {
				t.Fatalf("Lookup = %+v, %v; want %+v", owner, err, want)
			}
			other := &net.TCPAddr{IP: local.IP, Port: local.Port + 1}
			if owner, err := Lookup(remote, other); !errors.Is(err, ErrNotFound) {
				t.Fatalf("a connection that does not exist = %+v, %v; want ErrNotFound", owner, err)
			}
		})
	}
}

func BenchmarkProcSocketOwner(b *testing.B) {
	nowhere := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
	for b.Loop() {
		if _, err := procSocketOwner(nowhere, nowhere); !errors.Is(err, ErrNotFound) {
			b.Fatal(err)
		}
	}
}
