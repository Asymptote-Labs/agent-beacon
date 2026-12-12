//go:build !windows

package cmd

import (
	"os/exec"
	"syscall"
)

// killProcessGroupOnCancel starts cmd in a process group of its own and kills the whole group
// when its context ends, so a child that inherited the scanner's output (TruffleHog's release
// binary runs its scan in a forked worker) cannot keep Run waiting.
func killProcessGroupOnCancel(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
