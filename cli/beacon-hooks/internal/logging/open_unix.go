//go:build unix

package logging

import "syscall"

// excludeOpenFlags opens .git/info/exclude without following a link at its name or waiting on a
// FIFO there.
const excludeOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
