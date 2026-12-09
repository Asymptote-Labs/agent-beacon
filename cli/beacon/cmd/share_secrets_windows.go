//go:build windows

package cmd

import "os/exec"

// killProcessGroupOnCancel leaves exec's own cancel, which kills the scanner; WaitDelay then
// bounds the wait for a child that inherited its output.
func killProcessGroupOnCancel(*exec.Cmd) {}
