package hooks

import (
	"os"
	"os/exec"
	"syscall"
)

// cmdExeCommand runs command as Node does for `shell: true`: cmd.exe /d /s /c "<command>", with the
// command line passed on verbatim.
func cmdExeCommand(command string) *exec.Cmd {
	shell := os.Getenv("ComSpec")
	cmd := exec.Command(shell)
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `"` + shell + `" /d /s /c "` + command + `"`}
	return cmd
}
