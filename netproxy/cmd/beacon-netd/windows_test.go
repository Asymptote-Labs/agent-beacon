//go:build windows

package main

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// While the daemon holds its port, no other socket can bind the same address, not even one that
// asks to share it with SO_REUSEADDR.
func TestTheListenerHoldsItsAddressExclusively(t *testing.T) {
	l, err := listener(context.Background(), Config{Listen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	addr := l.Addr().String()

	reuse := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
	if second, err := reuse.Listen(context.Background(), "tcp", addr); err == nil {
		second.Close()
		t.Fatalf("a second socket with SO_REUSEADDR bound %s while the daemon held it", addr)
	}
	if second, err := net.Listen("tcp", addr); err == nil {
		second.Close()
		t.Fatalf("a second socket bound %s while the daemon held it", addr)
	}
	l.Close()
	again, err := listener(context.Background(), Config{Listen: addr})
	if err != nil {
		t.Fatalf("the address was not free again once the daemon closed it: %v", err)
	}
	again.Close()
}

// A restart soon after a stop finds the port in use while the old listener's connections are in
// TIME_WAIT; listen waits for it rather than failing, and gives up when the daemon is stopped.
func TestTheListenerWaitsForItsPort(t *testing.T) {
	every := bindRetryEvery
	bindRetryEvery = 20 * time.Millisecond
	defer func() { bindRetryEvery = every }()

	held, err := listen(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := held.Addr().String()
	time.AfterFunc(200*time.Millisecond, func() { held.Close() })
	l, err := listen(context.Background(), addr)
	if err != nil {
		t.Fatalf("listen did not wait for the port to be free: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	if second, err := listen(ctx, addr); err == nil || !errors.Is(err, windows.WSAEADDRINUSE) {
		if second != nil {
			second.Close()
		}
		t.Fatalf("listen with a cancelled context = %v, want the port in use", err)
	}
	l.Close()
}

// Stopping the service, or shutting down, cancels the daemon's context and waits for it to finish
// before the service reports that it ended.
func TestTheServiceStopsTheDaemon(t *testing.T) {
	for _, cmd := range []svc.Cmd{svc.Stop, svc.Shutdown} {
		started, finished := make(chan struct{}), make(chan struct{})
		h := &serviceHandler{run: func(ctx context.Context) error {
			close(started)
			<-ctx.Done()
			time.Sleep(10 * time.Millisecond) // the drain
			close(finished)
			return nil
		}}
		requests := make(chan svc.ChangeRequest)
		status := make(chan svc.Status, 16)
		type result struct {
			specific bool
			code     uint32
		}
		done := make(chan result, 1)
		go func() {
			specific, code := h.Execute(nil, requests, status)
			done <- result{specific, code}
		}()
		<-started
		requests <- svc.ChangeRequest{Cmd: svc.Interrogate, CurrentStatus: svc.Status{State: svc.Running}}
		requests <- svc.ChangeRequest{Cmd: cmd}
		var r result
		select {
		case r = <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%v: the service did not end", cmd)
		}
		select {
		case <-finished:
		default:
			t.Fatalf("%v: the service ended before the daemon finished", cmd)
		}
		if r.specific || r.code != 0 || h.err != nil {
			t.Fatalf("%v: Execute = %v, %d (%v), want a clean stop", cmd, r.specific, r.code, h.err)
		}
		var states []svc.State
		for len(status) > 0 {
			states = append(states, (<-status).State)
		}
		if states[0] != svc.StartPending || states[1] != svc.Running || states[len(states)-1] != svc.StopPending {
			t.Fatalf("%v: reported states %v", cmd, states)
		}
	}
}

// A daemon that fails on its own ends the service with a service-specific error.
func TestTheServiceReportsAFailure(t *testing.T) {
	failure := errors.New("no host to decrypt")
	h := &serviceHandler{run: func(context.Context) error { return failure }}
	status := make(chan svc.Status, 16)
	specific, code := h.Execute(nil, make(chan svc.ChangeRequest), status)
	if !specific || code != 1 || !errors.Is(h.err, failure) {
		t.Fatalf("Execute = %v, %d (%v)", specific, code, h.err)
	}
}

// A test binary is not started by the service control manager, so it is not run as a service.
func TestATestIsNotAService(t *testing.T) {
	ran := false
	if service, err := runService(func(context.Context) error { ran = true; return nil }); service || err != nil || ran {
		t.Fatalf("runService = %v, %v (ran %v)", service, err, ran)
	}
}
