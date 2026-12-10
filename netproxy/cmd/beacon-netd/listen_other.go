//go:build !windows

package main

import "net"

// listenConfig is the default: on Unix a port bound by one account cannot be bound by another
// while it is held, whatever options the second sets.
func listenConfig() *net.ListenConfig { return &net.ListenConfig{} }
