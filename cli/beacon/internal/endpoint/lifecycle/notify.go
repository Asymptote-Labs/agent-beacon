package lifecycle

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
)

var (
	// newNotifyJob and removeNotifyJob are the seams tests replace so enable/disable, Install,
	// Uninstall and Repair can run without touching launchd, systemd or Task Scheduler.
	newNotifyJob = func(kind service.Kind) service.ScheduledJob {
		return service.NotifyManager{Kind: kind}
	}
	removeNotifyJob = func() {
		job := newNotifyJob(service.KindAuto)
		_ = job.Unload()
		job.RemoveUnits()
	}
)

// NotifyJobOptions controls installing, updating, or removing the user-mode notification watcher.
type NotifyJobOptions struct {
	UserMode bool
	Kind     service.Kind
	Program  string
	LogPath  string
	Load     bool
}

// NotifyJobResult reports what ReconcileNotifyJob or SetNotify did.
type NotifyJobResult struct {
	Enabled  bool   `json:"enabled"`
	UnitPath string `json:"unit_path,omitempty"`
	Loaded   bool   `json:"loaded"`
	Removed  bool   `json:"removed"`
	Skipped  string `json:"skipped,omitempty"`
}

// NotifyStatus is the status view of local desktop notifications.
type NotifyStatus struct {
	Enabled bool                               `json:"enabled"`
	Events  endpointconfig.NotifyEventSettings `json:"events"`
	Job     service.Status                     `json:"job"`
}

// ReconcileNotifyJob makes the user-mode notification watcher match `notify.enabled` in the user
// endpoint config. System-mode installs never enable or install it.
func ReconcileNotifyJob(opts NotifyJobOptions) (NotifyJobResult, error) {
	if !opts.UserMode {
		return NotifyJobResult{}, nil
	}
	return reconcileNotifyJobWith(newNotifyJob(opts.Kind), opts)
}

func reconcileNotifyJobWith(job service.ScheduledJob, opts NotifyJobOptions) (NotifyJobResult, error) {
	if !opts.UserMode {
		return NotifyJobResult{}, nil
	}
	result := NotifyJobResult{Enabled: notifyEnabledFromConfigFile(endpointconfig.ConfigPath(true))}
	if !result.Enabled {
		if job.Supported() {
			_ = job.Unload()
		}
		job.RemoveUnits()
		result.Removed = true
		return result, nil
	}
	if !job.Supported() {
		result.Skipped = job.UnsupportedReason()
		return result, nil
	}
	path, err := job.WriteUnit(opts.Program, opts.LogPath)
	if err != nil {
		return result, err
	}
	result.UnitPath = path
	if opts.Load {
		if err := job.Load(); err != nil {
			return result, err
		}
		result.Loaded = true
	}
	return result, nil
}

// SetNotify turns local desktop notifications on or off in the user endpoint config, preserving
// every other config key (including any customized `notify.events` and `notify.dashboard_url`),
// and reconciles the user-mode watcher job. System-mode installs never enable notifications.
func SetNotify(opts NotifyJobOptions, enabled bool) (NotifyJobResult, error) {
	if !opts.UserMode {
		return NotifyJobResult{}, fmt.Errorf("local desktop notifications are user-mode only; system-mode installs never enable them")
	}
	path := endpointconfig.ConfigPath(true)
	notifyCfg := readNotifyFromConfigFile(path)
	notifyCfg.Enabled = enabled
	if err := setConfigFileKey(true, path, "notify", notifyCfg); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return NotifyJobResult{}, fmt.Errorf("no user-mode endpoint is installed here (%s): install it first with `beacon endpoint install --user`", path)
		}
		return NotifyJobResult{}, err
	}
	if opts.LogPath == "" {
		opts.LogPath = loadOrDefault(true, "").LogPath
	}
	return ReconcileNotifyJob(opts)
}

// GetNotifyStatus returns the current user-mode notification configuration and watcher status.
func GetNotifyStatus(logPath string) NotifyStatus {
	cfg := loadOrDefault(true, logPath)
	return NotifyStatus{
		Enabled: endpointconfig.NotifyEnabled(cfg),
		Events:  endpointconfig.NotifyEventsConfig(cfg),
		Job:     newNotifyJob(service.KindAuto).Status(),
	}
}

func notifyEnabledFromConfigFile(path string) bool {
	return readNotifyFromConfigFile(path).Enabled
}

func readNotifyFromConfigFile(path string) endpointconfig.Notify {
	data, err := os.ReadFile(path)
	if err != nil {
		return endpointconfig.Notify{}
	}
	var partial struct {
		Notify *endpointconfig.Notify `json:"notify"`
	}
	if err := json.Unmarshal(data, &partial); err != nil || partial.Notify == nil {
		return endpointconfig.Notify{}
	}
	return *partial.Notify
}
