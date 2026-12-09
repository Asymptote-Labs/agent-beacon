// Package launchd takes over the listening sockets launchd holds for a job.
//
// A job's plist can name sockets (its Sockets key) that launchd binds as root when it loads the job
// and keeps bound for as long as the job is loaded, whether or not the program is running. The
// program asks for them by name when it starts. beacon-netd's port is one: the proxy settings of
// every account on the Mac point at it, so it must never be free for another local account to
// take, not even while beacon-netd restarts.
package launchd

import (
	"errors"
	"net"
	"os"
)

// ErrNotLaunched is returned when the process was not started by launchd with sockets of that
// name, or the platform has no launchd.
var ErrNotLaunched = errors.New("launchd: not started by launchd with sockets of that name")

// Listeners returns the listeners for the job's socket entry name. It succeeds once per process:
// launchd hands a socket over only once.
func Listeners(name string) ([]net.Listener, error) {
	files, err := activate(name)
	if err != nil {
		return nil, err
	}
	var out []net.Listener
	for _, f := range files {
		l, err := net.FileListener(f)
		f.Close() // FileListener holds its own copy of the descriptor
		if err != nil {
			for _, o := range out {
				o.Close()
			}
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

// fileFor names a descriptor launchd handed over.
func fileFor(fd int, name string) *os.File { return os.NewFile(uintptr(fd), name) }
