package netd

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
)

// windowsPackagedBinary is where the MSI installs beacon-netd: beside beacon.exe in
// %ProgramFiles%\Beacon\bin (packaging/windows/beacon.wxs).
func windowsPackagedBinary() string {
	programFiles := os.Getenv("ProgramFiles")
	if programFiles == "" {
		programFiles = `C:\Program Files`
	}
	return filepath.Join(programFiles, "Beacon", "bin", windowsBinaryName)
}

// Windows names the process listening on the daemon's port from the tables GetExtendedTcpTable
// returns with TCP_TABLE_OWNER_PID_LISTENER: a DWORD count, then MIB_TCPROW_OWNER_PID rows of 24
// bytes (state, local address, local port in network byte order in its first two bytes, remote
// address, remote port, owning PID) or MIB_TCP6ROW_OWNER_PID rows of 56 (local address, scope,
// port at 20, remote address, scope, port, state, owning PID at 52). They are parsed here, apart
// from the call, so the parsing is tested on every OS.

// listeners4 returns the owners of IPv4 listeners on port on 127.0.0.1 or 0.0.0.0, which are the
// ones that take connections to 127.0.0.1:port.
func listeners4(buf []byte, port int) []uint32 {
	return listenerRows(buf, 24, func(row []byte) (bool, uint32) {
		addr := row[4:8]
		on := bytes.Equal(addr, []byte{127, 0, 0, 1}) || bytes.Equal(addr, []byte{0, 0, 0, 0})
		return on && int(binary.BigEndian.Uint16(row[8:])) == port, binary.LittleEndian.Uint32(row[20:])
	})
}

// listeners6 returns the owners of IPv6 listeners on port on every address (::), which a dual-stack
// socket also takes IPv4 connections on.
func listeners6(buf []byte, port int) []uint32 {
	return listenerRows(buf, 56, func(row []byte) (bool, uint32) {
		on := bytes.Equal(row[0:16], make([]byte, 16))
		return on && int(binary.BigEndian.Uint16(row[20:])) == port, binary.LittleEndian.Uint32(row[52:])
	})
}

// allListeners4 returns the owners of IPv4 listeners on port on any local address, since a Windows
// persistent TCP port reservation covers the port across every address.
func allListeners4(buf []byte, port int) []uint32 {
	return listenerRows(buf, 24, func(row []byte) (bool, uint32) {
		return int(binary.BigEndian.Uint16(row[8:])) == port, binary.LittleEndian.Uint32(row[20:])
	})
}

// allListeners6 returns the owners of IPv6 listeners on port on any local address (including ::1
// and interface-specific addresses).
func allListeners6(buf []byte, port int) []uint32 {
	return listenerRows(buf, 56, func(row []byte) (bool, uint32) {
		return int(binary.BigEndian.Uint16(row[20:])) == port, binary.LittleEndian.Uint32(row[52:])
	})
}

func listenerRows(buf []byte, size int, match func([]byte) (bool, uint32)) []uint32 {
	if len(buf) < 4 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(buf))
	if n < 0 || n > (len(buf)-4)/size {
		return nil
	}
	var pids []uint32
	for i := 0; i < n; i++ {
		row := buf[4+i*size : 4+(i+1)*size]
		if ok, pid := match(row); ok && !slices.Contains(pids, pid) {
			pids = append(pids, pid)
		}
	}
	return pids
}
