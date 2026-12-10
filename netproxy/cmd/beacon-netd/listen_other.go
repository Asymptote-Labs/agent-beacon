//go:build !windows

package main

import (
	"context"
	"net"
)

// listen binds addr with the defaults: on Unix a port bound by one account cannot be bound by
// another while it is held, whatever options the second sets.
func listen(ctx context.Context, addr string) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(ctx, "tcp", addr)
}
