//go:build !darwin && !windows

package attribution

import (
	"os"
	"strconv"
)

// program reads a process's program path where /proc has it. peercred names no process on Linux,
// so this serves only a platform that adds one. There is no package to name.
func program(pid int, _ func() bool) (path, pkg string) {
	path, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		return "", ""
	}
	return path, ""
}
