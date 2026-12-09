//go:build !darwin

package attribution

import (
	"os"
	"strconv"
)

// executable reads a process's program path where /proc has it. peercred names no process on
// Linux, so this serves only a platform that adds one.
func executable(pid int) string {
	path, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		return ""
	}
	return path
}
