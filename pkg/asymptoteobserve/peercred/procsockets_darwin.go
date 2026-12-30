//go:build darwin

package peercred

import (
	"encoding/binary"
	"net"
	"strconv"
	"unsafe"

	"golang.org/x/sys/unix"
)

// From macOS 27 the socket table can leave out every connection but the caller's own, with no error,
// when the caller is not root. Which programs it does this to is not documented: on 27.3.1 it was the
// ones whose code signing identifier, or whose parent's, has no dot in it, and a signed release's is
// "beacon-otelcol". So a connection the table does not have is looked for again here, among the open
// files of each process, as lsof(8) does. Without privileges that covers the caller's own account's
// processes, which are the ones that export to a user-mode collector.
//
// The calls are the ones libproc makes (proc_listpids, proc_pidinfo, proc_pidfdinfo), made directly
// because the collector is built without cgo. The layouts are xnu's bsd/sys/proc_info.h.
const (
	procInfoListPIDs  = 1 // PROC_INFO_CALL_LISTPIDS
	procInfoPIDInfo   = 2 // PROC_INFO_CALL_PIDINFO
	procInfoPIDFDInfo = 3 // PROC_INFO_CALL_PIDFDINFO

	procAllPIDs        = 1  // PROC_ALL_PIDS
	procListFDs        = 1  // PROC_PIDLISTFDS
	procShortInfo      = 13 // PROC_PIDT_SHORTBSDINFO
	procShortInfoLen   = 64 // sizeof(struct proc_bsdshortinfo)
	procShortInfoUID   = 36 // pbsi_uid: the process's effective uid
	procFDSocketInfo   = 3  // PROC_PIDFDSOCKETINFO
	fdTypeSocket       = 2  // PROX_FDTYPE_SOCKET
	fdInfoLen          = 8  // sizeof(struct proc_fdinfo): int32 proc_fd, uint32 proc_fdtype
	socketInfoTCP      = 2  // SOCKINFO_TCP
	procSocketInfoLen  = 792
	procSocketKind     = 256 // psi.soi_kind
	procSocketFPort    = 264 // tcpsi_ini.insi_fport: an int whose first two bytes are the port, network order
	procSocketLPort    = 268 // tcpsi_ini.insi_lport, the same
	procSocketVFlag    = 288 // tcpsi_ini.insi_vflag, as inp_vflag
	procSocketFAddr    = 296 // tcpsi_ini.insi_faddr, as inp_dependfaddr
	procSocketLAddr    = 312 // tcpsi_ini.insi_laddr
	procSocketTCPState = 344 // tcpsi_state, as t_state
)

// procInfo fills buf by one proc_info call and returns how many bytes it wrote, or, with no buf, how
// many it would need. 0 is a process that is gone or that this account may not look at.
func procInfo(call, pid, flavor, arg int, buf []byte) int {
	var p unsafe.Pointer
	if len(buf) > 0 {
		p = unsafe.Pointer(&buf[0])
	}
	n, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, uintptr(call), uintptr(pid), uintptr(flavor), uintptr(arg), uintptr(p), uintptr(len(buf)))
	if errno != 0 {
		return 0
	}
	return int(n)
}

// procSocketOwner is the owner of the client end of client -> server, from the processes that have it
// open. A process that exits or closes a file while this reads is passed over. The account is the
// process's: the kernel leaves the socket's own (soi_stat.vst_uid) at 0, which would read as root.
func procSocketOwner(client, server *net.TCPAddr) (Owner, error) {
	le := binary.LittleEndian
	var found Owner
	// Room for the processes and files that appear between asking for a size and reading.
	pids := make([]byte, procInfo(procInfoListPIDs, procAllPIDs, 0, 0, nil)+64*4)
	pids = pids[:procInfo(procInfoListPIDs, procAllPIDs, 0, 0, pids)]
	fds := make([]byte, 512*fdInfoLen)
	socket := make([]byte, procSocketInfoLen)
	process := make([]byte, procShortInfoLen)
	for ; len(pids) >= 4; pids = pids[4:] {
		pid := int(int32(le.Uint32(pids)))
		if pid <= 0 {
			continue
		}
		need := procInfo(procInfoPIDInfo, pid, procListFDs, 0, nil)
		if need == 0 {
			continue
		}
		if need += 16 * fdInfoLen; need > len(fds) {
			fds = make([]byte, need)
		}
		open := fds[:procInfo(procInfoPIDInfo, pid, procListFDs, 0, fds)]
		for ; len(open) >= fdInfoLen; open = open[fdInfoLen:] {
			if le.Uint32(open[4:]) != fdTypeSocket {
				continue
			}
			fd := int(int32(le.Uint32(open)))
			if procInfo(procInfoPIDFDInfo, pid, procFDSocketInfo, fd, socket) != procSocketInfoLen {
				continue
			}
			if !procSocketIs(socket, client, server) {
				continue
			}
			if procInfo(procInfoPIDInfo, pid, procShortInfo, 0, process) != procShortInfoLen {
				continue
			}
			uid := strconv.FormatUint(uint64(le.Uint32(process[procShortInfoUID:])), 10)
			switch {
			case found.UID == "":
				found = Owner{UID: uid, PID: pid}
			case found.UID != uid:
				return Owner{}, ErrAmbiguous
			case found.PID != pid:
				found.PID = 0 // shared by several processes, as after a fork
			}
		}
	}
	if found.UID == "" {
		return Owner{}, ErrNotFound
	}
	return found, nil
}

// procSocketIs reports whether a socket is the live client end of client -> server, by the rules
// pcbOwner applies to the table.
func procSocketIs(info []byte, client, server *net.TCPAddr) bool {
	le, be := binary.LittleEndian, binary.BigEndian
	if le.Uint32(info[procSocketKind:]) != socketInfoTCP ||
		int(be.Uint16(info[procSocketLPort:])) != client.Port ||
		int(be.Uint16(info[procSocketFPort:])) != server.Port {
		return false
	}
	vflag := info[procSocketVFlag]
	if !pcbAddrIs(info[procSocketLAddr:procSocketLAddr+16], vflag, client.IP) ||
		!pcbAddrIs(info[procSocketFAddr:procSocketFAddr+16], vflag, server.IP) {
		return false
	}
	switch int32(le.Uint32(info[procSocketTCPState:])) {
	case tcpsClosed, tcpsListen, tcpsTimeWait:
		return false
	}
	return true
}
