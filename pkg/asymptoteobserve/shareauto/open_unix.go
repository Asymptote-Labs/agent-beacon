//go:build unix

package shareauto

import "syscall"

// markerOpenFlags opens a project marker without waiting on a FIFO planted at its name.
const markerOpenFlags = syscall.O_NONBLOCK
