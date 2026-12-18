//go:build !windows

package diagnostics

// networkSignIn is a Windows question: only the Windows ingest pipe refuses network sign-ins.
func networkSignIn() bool { return false }
