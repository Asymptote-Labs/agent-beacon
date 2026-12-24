package agentproc

import (
	"bytes"

	"golang.org/x/sys/unix"
)

func inspect(pid int) (process, bool) {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return process{}, false
	}
	p := process{parent: int(info.Eproc.Ppid)}
	// kern.procargs2 is the argument count, then the path the program was executed from. The
	// arguments and environment that follow it are not read.
	if buf, err := unix.SysctlRaw("kern.procargs2", pid); err == nil && len(buf) > 4 {
		path, _, _ := bytes.Cut(buf[4:], []byte{0})
		p.executable = string(path)
	}
	return p, true
}
