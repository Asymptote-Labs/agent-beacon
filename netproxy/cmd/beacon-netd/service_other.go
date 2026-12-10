//go:build !windows

package main

import "context"

// runService runs nothing: only Windows has a service control manager to run under. launchd and
// systemd stop the daemon with SIGTERM, which main handles.
func runService(func(context.Context) error) (bool, error) { return false, nil }
