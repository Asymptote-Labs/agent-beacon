// Package service manages the long-running collector as an operating-system service.
//
// Manager keeps its value-struct shape so existing call sites are unaffected, but dispatches
// to a platform backend chosen at construction time:
//
//	launchd     macOS, the original and still the default there
//	systemd     Linux with systemd as PID 1 (servers, workstations, VMs)
//	supervised  anything else -- a detached child process with a pidfile, which is what
//	            containers and CI actually want, and what `beacon ci` has always done
//
// Auto-detection covers the common cases so one `beacon endpoint install` works everywhere;
// Kind can be set explicitly when detection would guess wrong.
package service

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
)

const (
	SystemLabel = "com.beacon.endpoint.collector"
	UserLabel   = "com.beacon.endpoint.collector.user"

	// SystemdSystemUnit and SystemdUserUnit are the Linux unit names. Systemd convention is
	// short lowercase names rather than launchd's reverse-DNS labels.
	SystemdSystemUnit = "beacon-collector.service"
	SystemdUserUnit   = "beacon-collector.service"

	// WindowsServiceName is the SCM service name. Windows convention is a short PascalCase
	// identifier rather than launchd's reverse-DNS label or systemd's unit filename.
	WindowsServiceName = "BeaconCollector"
	// WindowsServiceDisplayName is what an operator sees in services.msc, where the terse
	// service name is not the column people read.
	WindowsServiceDisplayName = "Beacon endpoint collector"
)

// Kind identifies which service manager backs a Manager.
type Kind string

const (
	// KindAuto asks for detection. This is the zero value, so an unset Manager behaves
	// sensibly on every platform.
	KindAuto Kind = ""
	// KindLaunchd is macOS launchd.
	KindLaunchd Kind = "launchd"
	// KindSystemd is Linux systemd.
	KindSystemd Kind = "systemd"
	// KindSupervised is a detached child process tracked by a pidfile. No OS service
	// manager is involved, so it works in containers, CI, and on systems without systemd.
	KindSupervised Kind = "none"
	// KindWindowsService is the Windows Service Control Manager.
	KindWindowsService Kind = "windows-service"
)

// ManagedKinds is every concrete backend a Beacon install could be running under.
//
// Uninstall and repair unload all of them rather than only the one detection picks right now, so an
// endpoint installed under one manager and removed under another leaves nothing registered. The
// list lives here, beside the kinds themselves, because the bug it prevents is silent at the call
// site: a backend added without being added to the caller's own list leaves a service running after
// an uninstall that reported success, and nothing surfaces it until the machine is rebooted and the
// collector comes back from the dead.
func ManagedKinds() []Kind {
	return []Kind{KindLaunchd, KindSystemd, KindSupervised, KindWindowsService}
}

// ParseKind validates a user-supplied service kind.
func ParseKind(s string) (Kind, error) {
	switch Kind(strings.ToLower(strings.TrimSpace(s))) {
	case KindAuto, "auto":
		return KindAuto, nil
	case KindLaunchd:
		return KindLaunchd, nil
	case KindSystemd:
		return KindSystemd, nil
	case KindSupervised, "supervised":
		return KindSupervised, nil
	case KindWindowsService, "scm", "windows":
		return KindWindowsService, nil
	default:
		return "", fmt.Errorf("unsupported service kind %q; want auto, launchd, systemd, windows-service, or none", s)
	}
}

// LingerOutcome is the result of the optional logout-persistence step of a service install.
//
// Applicable says whether linger is a question on this host at all -- it is false in system mode
// and on every backend but systemd. That used to be encoded as an empty Detail, which meant a
// caller could not distinguish "we did not try" from "we tried and said nothing", and made the
// one outcome worth recording the one most easily dropped. Enabled is the state read back from
// logind afterwards, not the exit status of the attempt. Remediation is set only when linger is
// applicable and off: the exact command that closes the gap, ready to print.
type LingerOutcome struct {
	Applicable  bool
	Enabled     bool
	Detail      string
	Remediation string
}

// EnableLingerIfNeeded makes a systemd --user unit survive logout, where that applies.
//
// launchd needs no equivalent: its gui/<uid> domain persists for the login session by itself.
func (m Manager) EnableLingerIfNeeded() LingerOutcome {
	if !m.UserMode || m.resolvedKind() != KindSystemd {
		return LingerOutcome{}
	}
	u, err := user.Current()
	if err != nil || u.Username == "" {
		return LingerOutcome{
			Applicable: true,
			Detail:     "could not determine the current user, so logout persistence is unverified",
		}
	}
	if LingerEnabled(u.Username) {
		return LingerOutcome{Applicable: true, Enabled: true, Detail: "linger already enabled for " + u.Username}
	}
	enabled, detail := EnableLinger(u.Username)
	outcome := LingerOutcome{Applicable: true, Enabled: enabled, Detail: detail}
	if !enabled {
		outcome.Remediation = LingerRemediation(u.Username)
	}
	return outcome
}

// LingerRemediation is the command that gives a user's systemd units logout persistence.
//
// Shared rather than written out at each call site: install, repair, and doctor all tell the user
// how to close this gap, and three independent copies of a command a user is meant to paste is
// how they drift apart.
func LingerRemediation(username string) string {
	return "sudo loginctl enable-linger " + username
}

// ServiceNoun names what this backend installs, for user-facing messages.
//
// Shared rather than duplicated: the install planner and the doctor fix planner both describe
// the same artifact, and the codebase already had several independently hardcoded copies of
// macOS-specific wording that had to be hunted down when systemd support landed.
func (k Kind) ServiceNoun() string {
	switch k {
	case KindLaunchd:
		return "launchd service definition"
	case KindSystemd:
		return "systemd unit definition"
	case KindWindowsService:
		return "Windows service registration"
	case KindSupervised:
		return "supervised collector state (no service manager on this host)"
	default:
		return "collector service definition"
	}
}

// Manager controls the collector service.
type Manager struct {
	UserMode bool
	// Kind selects the backend. The zero value auto-detects.
	Kind Kind
}

// Status describes the service as the OS currently sees it.
type Status struct {
	Label   string `json:"label"`
	Loaded  bool   `json:"loaded"`
	Running bool   `json:"running"`
	Message string `json:"message,omitempty"`
	// Unknown is true when this account lacked the permission to ask, so Loaded and Running are
	// false only because nothing could be read. Message carries the reason.
	Unknown bool `json:"unknown,omitempty"`
	// Kind records which backend produced this status, so `status --json` and doctor output
	// are interpretable on a mixed fleet.
	Kind string `json:"kind,omitempty"`
}

// UnknownIfDenied reports whether err says this account lacks the permission to ask, which leaves
// status unread rather than negative. It then clears Loaded and Running, sets Unknown, and puts
// the failure in Message.
func (s *Status) UnknownIfDenied(err error) bool {
	if !errors.Is(err, fs.ErrPermission) {
		return false
	}
	s.Loaded, s.Running, s.Unknown = false, false, true
	s.Message = strings.TrimSpace(err.Error())
	return true
}

// backend is the per-platform implementation. Methods take userMode rather than closing over
// it so a backend value stays stateless and cheap to construct.
type backend interface {
	kind() Kind
	// label is the service identifier: a launchd label, a systemd unit name, or a pidfile
	// basename.
	label(userMode bool) string
	// unitPath is where the service definition lives on disk. Supervised mode has no unit
	// file and reports its pidfile instead, so callers get something meaningful to show.
	unitPath(userMode bool) (string, error)
	// writeUnit renders and installs the service definition.
	writeUnit(userMode bool, program, configPath string) (string, error)
	load(userMode bool) error
	unload(userMode bool) error
	restart(userMode bool) error
	status(userMode bool) Status
	// available reports whether this backend can actually manage services here.
	available() bool
	// unsupportedReason explains why not, for actionable errors.
	unsupportedReason() string
}

// DetectKind picks a backend for this host.
//
// Ordering is deliberate: a real service manager is preferred when present, because a
// persistent endpoint install should survive logout and reboot. Supervised mode is the
// fallback rather than the default so containers work without configuration while a
// workstation still gets a proper service.
func DetectKind() Kind {
	switch runtime.GOOS {
	case "darwin":
		return KindLaunchd
	case "linux":
		if systemdIsInit() {
			return KindSystemd
		}
		return KindSupervised
	case "windows":
		return KindWindowsService
	default:
		return KindSupervised
	}
}

func (m Manager) resolvedKind() Kind {
	if m.Kind != KindAuto {
		return m.Kind
	}
	return DetectKind()
}

func (m Manager) backend() backend {
	switch m.resolvedKind() {
	case KindLaunchd:
		return launchdBackend{}
	case KindSystemd:
		return systemdBackend{}
	case KindWindowsService:
		// User mode falls back to supervised, because Windows has no per-user service manager:
		// there is no equivalent of `systemctl --user` or launchd's gui/<uid> domain. Reported
		// honestly by the supervised backend's status rather than pretended around -- a user-mode
		// collector there does not survive logout, and saying so is the whole point of having the
		// supervised backend be a real answer instead of a failure.
		if m.UserMode {
			return supervisedBackend{}
		}
		return windowsBackend{}
	default:
		return supervisedBackend{}
	}
}

// ResolvedKind reports the backend in use, for status output and diagnostics.
func (m Manager) ResolvedKind() Kind { return m.resolvedKind() }

// Available reports whether the resolved backend can manage services on this host.
func (m Manager) Available() bool { return m.backend().available() }

// UnsupportedReason explains why Available is false.
func (m Manager) UnsupportedReason() string { return m.backend().unsupportedReason() }

func (m Manager) Label() string { return m.backend().label(m.UserMode) }

// UnitPath is the on-disk service definition: a launchd plist, a systemd unit, or (in
// supervised mode, which has no unit file) the pidfile.
func (m Manager) UnitPath() (string, error) { return m.backend().unitPath(m.UserMode) }

// WriteUnit installs the service definition and returns its path.
func (m Manager) WriteUnit(program, configPath string) (string, error) {
	b := m.backend()
	if !b.available() {
		return "", fmt.Errorf("%s", b.unsupportedReason())
	}
	if err := checkSystemProgram(m.UserMode, program); err != nil {
		return "", err
	}
	return b.writeUnit(m.UserMode, program, configPath)
}

// Load registers and starts the service.
func (m Manager) Load() error {
	b := m.backend()
	if !b.available() {
		return fmt.Errorf("%s", b.unsupportedReason())
	}
	return b.load(m.UserMode)
}

// Unload stops and deregisters the service. Missing services are not an error, so this is
// safe to call during uninstall and repair.
func (m Manager) Unload() error {
	b := m.backend()
	if !b.available() {
		// Nothing to unload if the backend cannot run here; uninstall should still proceed.
		return nil
	}
	return b.unload(m.UserMode)
}

// Restart restarts the service, starting it if it is not loaded.
func (m Manager) Restart() error {
	b := m.backend()
	if !b.available() {
		return fmt.Errorf("%s", b.unsupportedReason())
	}
	return b.restart(m.UserMode)
}

// Status reports the current service state.
func (m Manager) Status() Status {
	b := m.backend()
	if !b.available() {
		return Status{Label: b.label(m.UserMode), Kind: string(b.kind()), Message: b.unsupportedReason()}
	}
	s := b.status(m.UserMode)
	s.Kind = string(b.kind())
	return s
}

// CollectorLog says where the collector's stderr goes under this backend, so a collector that
// exits during an install's readiness wait can be reported with its own reason rather than a
// generic "not listening" (#447).
//
// Path is set when the output lands in a file Beacon can read back: launchd's StandardErrorPath
// and the supervised backend's log. Hint says where to look for the backends whose output is not a
// file: a journalctl command for systemd, and the event log for the Windows service, whose SCM
// captures no stdout at all.
type CollectorLog struct {
	Path string
	Hint string
}

// CollectorLog reports where the collector's own error output can be found.
func (m Manager) CollectorLog() CollectorLog {
	switch b := m.backend().(type) {
	case launchdBackend:
		_, stderr, err := launchdLogPaths(m.UserMode, b.label(m.UserMode))
		if err != nil {
			return CollectorLog{}
		}
		return CollectorLog{Path: stderr}
	case supervisedBackend:
		return CollectorLog{Path: supervisedLogPath(m.UserMode)}
	case systemdBackend:
		scope := ""
		if m.UserMode {
			scope = "--user "
		}
		return CollectorLog{Hint: fmt.Sprintf("journalctl %s-u %s -n 50 --no-pager", scope, b.label(m.UserMode))}
	case windowsBackend:
		return CollectorLog{Hint: "the Windows Application event log, source " + WindowsServiceName}
	default:
		return CollectorLog{}
	}
}

// stateDir is where service-owned runtime state (pidfiles) lives. Derived from the endpoint
// config so it tracks the single SystemBaseDir definition rather than duplicating it.
func stateDir(userMode bool) string { return endpointconfig.BaseDir(userMode) }

// ensureDir creates a directory for a service definition, tolerating an existing one.
func ensureDir(path string) error {
	return os.MkdirAll(filepath.Dir(path), 0o755)
}
