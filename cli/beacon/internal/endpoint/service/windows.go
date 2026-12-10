package service

import (
	"fmt"
	"runtime"
	"time"
)

// scmService is one service registration with the Windows Service Control Manager: the collector,
// or a forwarder. Env holds NAME=value entries the SCM adds to the service's environment.
type scmService struct {
	Name        string
	DisplayName string
	Description string
	Program     string
	Args        []string
	Env         []string
	// OwnsEnv says the service's Environment value is Beacon's: rewritten on every registration
	// and removed when Env is empty. The collector leaves it alone, as it always has, so a value an
	// administrator set there survives an upgrade.
	OwnsEnv bool
	// NoDelayedStart turns off DelayedAutoStart, which every other Beacon service has.
	NoDelayedStart bool
}

// scmRegistration is everything createOrUpdateService registers for an scmService, as plain
// values, so what a service is registered with can be checked on every OS.
type scmRegistration struct {
	Name        string
	DisplayName string
	Description string
	Program     string
	Args        []string
	Env         []string
	// Account is the account the service runs as. LocalSystem is what the SCM uses when no account
	// is named, which is how every Beacon service is registered.
	Account string
	// StartType is "automatic": the equivalent of launchd's RunAtLoad and systemd's
	// WantedBy=multi-user.target.
	StartType string
	// DelayedAutoStart keeps the service out of the boot-time contention while the network stack
	// settles.
	DelayedAutoStart bool
	// RecoveryDelays are the restarts after the first, second and later failures.
	RecoveryDelays []time.Duration
	// RecoveryReset returns the failure count to zero after this long without one.
	RecoveryReset time.Duration
}

const (
	scmAccountLocalSystem = "LocalSystem"
	scmStartAutomatic     = "automatic"
)

// registration is what createOrUpdateService registers for s.
func (s scmService) registration() scmRegistration {
	return scmRegistration{
		Name:             s.Name,
		DisplayName:      s.DisplayName,
		Description:      s.Description,
		Program:          s.Program,
		Args:             s.Args,
		Env:              s.Env,
		Account:          scmAccountLocalSystem,
		StartType:        scmStartAutomatic,
		DelayedAutoStart: !s.NoDelayedStart,
		RecoveryDelays:   []time.Duration{5 * time.Second, 15 * time.Second, 60 * time.Second},
		RecoveryReset:    24 * time.Hour,
	}
}

// collectorService is the collector's registration.
func collectorService(program, configPath string) scmService {
	return scmService{
		Name:        WindowsServiceName,
		DisplayName: WindowsServiceDisplayName,
		Description: "Collects local AI agent telemetry and writes the Beacon endpoint log.",
		Program:     program,
		Args:        []string{"--config", configPath},
	}
}

// windowsBackend manages the collector through the Windows Service Control Manager.
//
// Mapping from the two backends it joins:
//
//	RunAtLoad / WantedBy=multi-user.target -> StartType automatic, plus an explicit Start
//	KeepAlive / Restart=always             -> SCM recovery actions: restart, with a delay
//	StandardOutPath / journal              -> the collector's own file logging; the SCM
//	                                          captures no stdout, so there is nothing to redirect
//	a plist or unit file                   -> no file at all; the definition lives in the
//	                                          registry, which unitPath reports instead
//
// The collector is registered directly, with no service host in front of it. That is possible
// because the builder-generated main_windows.go calls svc.Run(otelcol.NewSvcHandler(params)) and
// falls back to running interactively when it is not launched by the SCM, so one binary serves
// both. Whether it really speaks the control protocol is not taken on trust -- the Windows sandbox
// registers a scratch service and polls for RUNNING before this backend is relied on.
//
// System mode only. Manager routes user mode to the supervised backend, because Windows has no
// per-user service manager to route it to.
type windowsBackend struct{}

func (windowsBackend) kind() Kind { return KindWindowsService }

func (windowsBackend) available() bool {
	return runtime.GOOS == "windows"
}

func (windowsBackend) unsupportedReason() string {
	if runtime.GOOS != "windows" {
		return "Windows service management is available only on Windows"
	}
	// Reaching the SCM needs administrator rights. Reported as a reason rather than surfacing
	// "Access is denied" from three call sites, since the fix is the same for all of them.
	return "the Windows Service Control Manager could not be opened; run this from an elevated shell"
}

// label is the SCM service name. Both scopes report the same name because only system mode reaches
// this backend at all -- user mode is routed to supervised before it gets here.
func (windowsBackend) label(userMode bool) string { return WindowsServiceName }

// unitPath reports the registry key that holds the service definition.
//
// There is no unit file to point at, and callers show this to a human, so naming where the
// definition actually lives beats returning an error or an empty string. The supervised backend
// makes the same trade by reporting its pidfile.
func (windowsBackend) unitPath(userMode bool) (string, error) {
	return `HKLM\SYSTEM\CurrentControlSet\Services\` + WindowsServiceName, nil
}

func (b windowsBackend) writeUnit(userMode bool, program, configPath string) (string, error) {
	if !b.available() {
		return "", fmt.Errorf("%s", b.unsupportedReason())
	}
	if err := createOrUpdateService(collectorService(program, configPath)); err != nil {
		return "", err
	}
	return b.unitPath(userMode)
}

func (b windowsBackend) load(userMode bool) error {
	if !b.available() {
		return fmt.Errorf("%s", b.unsupportedReason())
	}
	return startService(WindowsServiceName)
}

// unload stops and deletes the service, tolerating its absence.
//
// Uninstall and repair both call this speculatively, so a missing service is success rather than
// an error -- the same contract the launchd and systemd backends keep.
func (b windowsBackend) unload(userMode bool) error {
	if !b.available() {
		return nil
	}
	return removeService(WindowsServiceName, serviceStopTimeout, false)
}

func (b windowsBackend) restart(userMode bool) error {
	if !b.available() {
		return fmt.Errorf("%s", b.unsupportedReason())
	}
	return restartService(WindowsServiceName, serviceStopTimeout, false)
}

func (b windowsBackend) status(userMode bool) Status {
	status := Status{Label: WindowsServiceName}
	if !b.available() {
		status.Message = b.unsupportedReason()
		return status
	}
	return queryService(WindowsServiceName)
}
