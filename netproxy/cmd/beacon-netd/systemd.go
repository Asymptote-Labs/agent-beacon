package main

import (
	"errors"
	"net"
	"os"
	"runtime"
	"strconv"
)

// systemd keeps the socket open across restarts. Never fall back to binding a
// different listener if activation failed or the packaged unit was overridden.
func systemdListener() (net.Listener, error) {
	if runtime.GOOS != "linux" || os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return nil, errors.New("expected one systemd socket for beacon-netd")
	}
	file := os.NewFile(3, "beacon-netd.socket")
	if file == nil {
		return nil, errors.New("missing systemd socket")
	}
	defer file.Close()
	l, err := net.FileListener(file)
	if err != nil {
		return nil, err
	}
	if l.Addr().Network() != "tcp" || l.Addr().String() != "127.0.0.1:8899" {
		l.Close()
		return nil, errors.New("systemd socket must listen on 127.0.0.1:8899")
	}
	return l, nil
}
