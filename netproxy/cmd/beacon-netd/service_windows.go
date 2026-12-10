//go:build windows

package main

import (
	"context"

	"golang.org/x/sys/windows/svc"
)

// serviceName is the name given to the service control manager's dispatcher: the name the CLI
// registers the service under, netd.WindowsService in cli/beacon/internal/endpoint/netd (this module
// cannot import the CLI's). A service that runs in its own process, as beacon-netd does, is
// dispatched whatever name it passes, but the two are kept equal so logs and errors agree.
const serviceName = "BeaconNetd"

// runService runs the daemon under the service control manager when it started it, and reports
// whether it did. Stopping the service, or shutting the machine down, cancels the daemon's
// context, which closes the proxy exactly as SIGTERM does elsewhere: the listener closes, the
// events already queued are written, and then the service reports that it has stopped.
func runService(run func(context.Context) error) (bool, error) {
	if is, err := svc.IsWindowsService(); err != nil || !is {
		return false, nil
	}
	h := &serviceHandler{run: run}
	if err := svc.Run(serviceName, h); err != nil {
		return true, err
	}
	return true, h.err
}

// serviceHandler is the svc.Handler that runs the daemon.
type serviceHandler struct {
	run func(context.Context) error
	// err is how the daemon ended.
	err error
}

// Execute starts the daemon and answers the service control manager until the daemon ends, on its
// own or because the service was stopped.
func (h *serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()
	running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	status <- running
	for {
		select {
		case err := <-done:
			return h.ended(err, status)
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				return h.ended(<-done, status)
			default:
				// Nothing else is accepted; report the current state again.
				status <- running
			}
		}
	}
}

// ended records how the daemon ended, for runService to return, and the exit code the service
// reports: a service-specific code of 1 for a failure, so the service control manager records the
// service as failed.
func (h *serviceHandler) ended(err error, status chan<- svc.Status) (bool, uint32) {
	h.err = err
	status <- svc.Status{State: svc.StopPending}
	if err != nil {
		return true, 1
	}
	return false, 0
}
