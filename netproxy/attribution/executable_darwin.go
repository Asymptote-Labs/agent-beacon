//go:build darwin

package attribution

import (
	"bytes"
	"encoding/binary"

	"golang.org/x/sys/unix"
)

// program is the process's program path (see executable) and no package: macOS has none.
func program(pid int, _ func() bool) (path, pkg string) { return executable(pid), "" }

// executable reads a process's program path from kern.procargs2, which ps(1) reads: the argument
// count, then the path the program was executed from. It is readable for the caller's own
// processes, and for every process as root.
func executable(pid int) string {
	buf, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(buf) < 5 {
		return ""
	}
	_ = binary.LittleEndian.Uint32(buf) // argc
	path := buf[4:]
	if i := bytes.IndexByte(path, 0); i >= 0 {
		path = path[:i]
	}
	return string(path)
}
