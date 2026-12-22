//go:build !windows

package hooks

import "os/exec"

// cmdExeCommand is called only on Windows.
func cmdExeCommand(string) *exec.Cmd { panic("cmd.exe is Windows only") }
