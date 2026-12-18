//go:build windows

package diagnostics

import "golang.org/x/sys/windows"

// networkSignIn reports whether this process runs under a network sign-in: its token carries the
// NETWORK group, as a remote PowerShell session's (WinRM) does. A Remote Desktop session is an
// interactive sign-in and does not.
func networkSignIn() bool {
	network, err := windows.CreateWellKnownSid(windows.WinNetworkSid)
	if err != nil {
		return false
	}
	// A zero token asks about this thread's token, or a copy of the process's.
	member, err := windows.Token(0).IsMember(network)
	return err == nil && member
}
