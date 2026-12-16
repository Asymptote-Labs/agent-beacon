package vectorforwarder

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/asymptote"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/sysacl"
)

// The custom Vector forwarder: Vector running a customer-supplied config file as a Beacon-managed
// service, set up by `beacon endpoint install --vector-config <path>` (or repair, or the package
// install settings BEACON_VECTOR_CONFIG). Its state lives under `<BaseDir>/forwarders/custom` in a
// private directory, apart from config.json, and Reconcile never overwrites the custom config with
// a template.

const (
	settingsFileName = "forwarder.json"
	settingsVersion  = 1

	// maxConfigBytes bounds a custom Vector config file read into memory during install.
	maxConfigBytes = 1 << 20
)

var validConfigExtensions = []string{".toml", ".yaml", ".yml", ".json"}

// ForwarderSpec is how the custom Vector forwarder runs under each service manager.
func ForwarderSpec() service.ForwarderSpec {
	return service.ForwarderSpec{
		Label:          "com.beacon.endpoint.vector-forwarder",
		SystemdUnit:    "beacon-vector-forwarder.service",
		WindowsService: "BeaconVectorForwarder",
		Description:    "Beacon endpoint custom Vector forwarder",
		Documentation:  "https://docs.beacon.sh/concepts/vector-forwarding",
		Args:           []string{"--graceful-shutdown-limit-secs", "10"},
		StopTimeout:    30 * time.Second,
		SupervisedName: "vector-forwarder",
	}
}

// Settings is forwarder.json: metadata about the installed custom Vector config.
type Settings struct {
	Version    int    `json:"version"`
	ConfigFile string `json:"config_file"`
	// SourcePath records the path install was given, for status output only; Vector runs the copy
	// stored beside forwarder.json.
	SourcePath string `json:"source_path,omitempty"`
	// VectorBin is the Vector binary install was told to run, so reconcile keeps running it; empty
	// means the one Beacon's package installed, found again each time.
	VectorBin   string `json:"vector_bin,omitempty"`
	InstalledAt string `json:"installed_at"`
}

// InstallOptions is what `endpoint install` or `endpoint repair` passes when --vector-config is set.
type InstallOptions struct {
	UserMode   bool
	ConfigPath string
	// VectorBin names a Vector binary ahead of the usual search.
	VectorBin string
	// NoStart writes the validated config and registers the service without starting it.
	NoStart bool
}

// InstallResult reports what Install set up.
type InstallResult struct {
	Dir        string         `json:"dir"`
	Config     string         `json:"config"`
	Unit       string         `json:"unit"`
	Vector     string         `json:"vector"`
	Service    service.Status `json:"service"`
	NotStarted bool           `json:"not_started,omitempty"`
}

// Message is a one-line summary for install and repair output.
func (r InstallResult) Message() string {
	if r.NotStarted {
		return fmt.Sprintf("Custom Vector forwarder: registered, not started (%s)", r.Config)
	}
	return fmt.Sprintf("Custom Vector forwarder: %s (running=%t, config=%s)", r.Service.Label, r.Service.Running, r.Config)
}

// ReconcileOptions drives Reconcile.
type ReconcileOptions struct {
	UserMode bool
	// Restart restarts a running forwarder even when the unit did not change (for example after an
	// upgrade onto a new Vector binary, or after switching log access mode).
	Restart bool
	// NoStart registers the service without starting it.
	NoStart bool
}

// ReconcileResult reports what Reconcile did.
type ReconcileResult struct {
	Skipped    string `json:"skipped,omitempty"`
	Unchanged  bool   `json:"unchanged,omitempty"`
	Restarted  bool   `json:"restarted,omitempty"`
	NotStarted bool   `json:"not_started,omitempty"`
	Warning    string `json:"warning,omitempty"`
}

// Message is a one-line summary for install, repair and the reconcile command.
func (r ReconcileResult) Message() string {
	switch {
	case r.Skipped != "":
		return "Custom Vector forwarder: " + r.Skipped
	case r.Warning != "":
		return "Custom Vector forwarder: " + r.Warning
	case r.NotStarted:
		return "Custom Vector forwarder: registered, not started"
	case r.Unchanged:
		return "Custom Vector forwarder: running, unchanged"
	default:
		return "Custom Vector forwarder: restarted"
	}
}

// Status is what `beacon endpoint status` shows for the custom Vector forwarder.
type Status struct {
	Installed  bool           `json:"installed"`
	ConfigPath string         `json:"config_path,omitempty"`
	SourcePath string         `json:"source_path,omitempty"`
	Service    service.Status `json:"service"`
}

// forwarderService is what the forwarder needs from service.ForwarderManager.
type forwarderService interface {
	Supported() bool
	UnsupportedReason() string
	WriteUnit(vectorBin, configPath string) (string, error)
	UnitCurrent(vectorBin, configPath string) (bool, error)
	Load() error
	Unload() error
	RemoveUnits()
	Status() service.Status
}

// Seams for tests: no service manager, no real Vector, no system directory.
var (
	newForwarderService = func(userMode bool) forwarderService {
		return service.ForwarderManager{UserMode: userMode, Spec: ForwarderSpec()}
	}
	findVector         = asymptote.FindVector
	validateVector     = asymptote.ValidateVectorConfig
	checkSystemProgram = service.CheckSystemProgram
	ForwarderDir       = func(userMode bool) string {
		return filepath.Join(endpointconfig.BaseDir(userMode), "forwarders", "custom")
	}
	now = time.Now
)

// ErrNotInstalled is returned by ReadSettings when no custom Vector forwarder was set up.
var ErrNotInstalled = errors.New("no custom Vector forwarder is installed")

// ValidExtension reports whether path ends in a config extension Vector recognizes
// (.toml, .yaml, .yml, .json) and returns that lowercase extension.
func ValidExtension(path string) (string, bool) {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(path)))
	for _, allowed := range validConfigExtensions {
		if ext == allowed {
			return ext, true
		}
	}
	return ext, false
}

// ReadSource validates and reads a customer-supplied Vector config file. It refuses unknown
// extensions, empty files, oversized files, and files owned or writable by another account.
func ReadSource(path string) (ext string, data []byte, err error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", nil, errors.New("--vector-config path is empty")
	}
	ext, ok := ValidExtension(trimmed)
	if !ok {
		return "", nil, fmt.Errorf("--vector-config %s must end in .toml, .yaml, .yml, or .json (Vector detects the format from the file extension)", trimmed)
	}
	data, err = sysacl.ReadTrustedFile(trimmed, maxConfigBytes)
	if err != nil {
		return "", nil, fmt.Errorf("--vector-config: %w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return "", nil, fmt.Errorf("--vector-config %s is empty", trimmed)
	}
	return ext, data, nil
}

// Preflight checks everything Install checks (source file permissions and extension, service
// manager support, Vector binary trust/version, and `vector validate`) without modifying any file
// or service. Repair and Install call it before touching the endpoint so a rejected custom config
// never tears down or half-installs an endpoint.
func Preflight(o InstallOptions) error {
	ext, data, err := ReadSource(o.ConfigPath)
	if err != nil {
		return err
	}
	manager := newForwarderService(o.UserMode)
	if !manager.Supported() {
		return errors.New(manager.UnsupportedReason())
	}
	explicitBin := absPath(strings.TrimSpace(o.VectorBin))
	vector, err := findVector(explicitBin)
	if err != nil {
		return err
	}
	if err := checkSystemProgram(o.UserMode, vector.Path); err != nil {
		return err
	}
	scratch, err := os.MkdirTemp("", "beacon-vector-preflight-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(scratch)
	if err := os.Chmod(scratch, 0o700); err != nil {
		return err
	}
	return preflightValidate(vector.Path, scratch, ext, data)
}

// Install validates and installs a custom Vector config and registers (and optionally starts) its
// service. Nothing live changes until Vector has validated the config, so a rejected install leaves
// an existing working forwarder untouched.
func Install(o InstallOptions) (InstallResult, error) {
	ext, data, err := ReadSource(o.ConfigPath)
	if err != nil {
		return InstallResult{}, err
	}
	manager := newForwarderService(o.UserMode)
	if !manager.Supported() {
		return InstallResult{}, errors.New(manager.UnsupportedReason())
	}
	explicitBin := absPath(strings.TrimSpace(o.VectorBin))
	vector, err := findVector(explicitBin)
	if err != nil {
		return InstallResult{}, err
	}
	if err := checkSystemProgram(o.UserMode, vector.Path); err != nil {
		return InstallResult{}, err
	}
	recordedVectorBin := ""
	if explicitBin != "" || strings.TrimSpace(os.Getenv(asymptote.VectorBinEnv)) != "" {
		recordedVectorBin = vector.Path
	}

	dir := ForwarderDir(o.UserMode)
	if err := ensurePrivateDir(o.UserMode, dir); err != nil {
		return InstallResult{}, err
	}

	// Validate the exact bytes in a private temp file with the matching extension before replacing
	// any live config or unit.
	if err := preflightValidate(vector.Path, dir, ext, data); err != nil {
		return InstallResult{}, err
	}

	configFile := "vector" + ext
	configPath := filepath.Join(dir, configFile)
	if err := writePrivateFile(o.UserMode, configPath, data); err != nil {
		return InstallResult{}, fmt.Errorf("write %s: %w", configPath, err)
	}
	// If a previous install used a different extension (e.g. .yaml -> .toml), clean up the old copy.
	for _, otherExt := range validConfigExtensions {
		if otherExt == ext {
			continue
		}
		_ = os.Remove(filepath.Join(dir, "vector"+otherExt))
	}

	sourcePath := absPath(strings.TrimSpace(o.ConfigPath))
	settings := Settings{
		Version:     settingsVersion,
		ConfigFile:  configFile,
		SourcePath:  sourcePath,
		VectorBin:   recordedVectorBin,
		InstalledAt: now().UTC().Format(time.RFC3339),
	}
	settingsJSON, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return InstallResult{}, err
	}
	settingsPath := filepath.Join(dir, settingsFileName)
	if err := writePrivateFile(o.UserMode, settingsPath, append(settingsJSON, '\n')); err != nil {
		return InstallResult{}, fmt.Errorf("write %s: %w", settingsPath, err)
	}

	unit, err := manager.WriteUnit(vector.Path, configPath)
	if err != nil {
		return InstallResult{}, err
	}
	if o.NoStart {
		return InstallResult{
			Dir:        dir,
			Config:     configPath,
			Unit:       unit,
			Vector:     vector.Path,
			Service:    manager.Status(),
			NotStarted: true,
		}, nil
	}
	if err := manager.Load(); err != nil {
		_ = manager.Unload()
		return InstallResult{}, fmt.Errorf("%w; the custom Vector forwarder service was removed", err)
	}
	return InstallResult{
		Dir:     dir,
		Config:  configPath,
		Unit:    unit,
		Vector:  vector.Path,
		Service: manager.Status(),
	}, nil
}

// Reconcile keeps an installed custom Vector forwarder's service unit and running process up to
// date across repairs and package upgrades. It never overwrites the custom config file. If Vector
// rejects the stored config, it warns and leaves the existing service intact.
func Reconcile(opts ReconcileOptions) (ReconcileResult, error) {
	settings, err := ReadSettings(opts.UserMode)
	if errors.Is(err, ErrNotInstalled) {
		return ReconcileResult{Skipped: "not installed"}, nil
	}
	if err != nil {
		return ReconcileResult{Warning: err.Error()}, err
	}
	manager := newForwarderService(opts.UserMode)
	if !manager.Supported() {
		return ReconcileResult{Skipped: manager.UnsupportedReason()}, nil
	}
	vector, err := findVector(settings.VectorBin)
	if err != nil {
		return ReconcileResult{Warning: err.Error()}, err
	}
	if err := checkSystemProgram(opts.UserMode, vector.Path); err != nil {
		return ReconcileResult{Warning: err.Error()}, err
	}
	dir := ForwarderDir(opts.UserMode)
	configPath := filepath.Join(dir, settings.ConfigFile)
	if _, err := os.Stat(configPath); err != nil {
		return ReconcileResult{Warning: fmt.Sprintf("stored config %s is missing: %v", configPath, err)}, err
	}
	var rejected string
	if err := validateVector(vector.Path, configPath); err != nil {
		rejected = "Vector rejected the stored custom config: " + err.Error()
	}
	unitCurrent, _ := manager.UnitCurrent(vector.Path, configPath)
	if !unitCurrent {
		if _, err := manager.WriteUnit(vector.Path, configPath); err != nil {
			return ReconcileResult{Warning: err.Error()}, err
		}
	}
	if opts.NoStart {
		return ReconcileResult{NotStarted: true, Warning: rejected}, nil
	}
	if rejected != "" {
		return ReconcileResult{Warning: rejected}, nil
	}
	if !opts.Restart && unitCurrent && manager.Status().Running {
		return ReconcileResult{Unchanged: true}, nil
	}
	if err := manager.Load(); err != nil {
		return ReconcileResult{Warning: err.Error()}, err
	}
	return ReconcileResult{Restarted: true}, nil
}

// Remove stops and deletes the custom Vector forwarder service. keepState leaves the directory so a
// later install or MSI upgrade brings the forwarder back with its stored config.
func Remove(userMode, keepState bool) error {
	_, err := ReadSettings(userMode)
	if errors.Is(err, ErrNotInstalled) {
		return nil
	}
	manager := newForwarderService(userMode)
	if err := manager.Unload(); err != nil {
		return err
	}
	manager.RemoveUnits()
	if keepState {
		return nil
	}
	return os.RemoveAll(ForwarderDir(userMode))
}

// ReadSettings returns forwarder.json, or ErrNotInstalled.
func ReadSettings(userMode bool) (Settings, error) {
	settingsPath := filepath.Join(ForwarderDir(userMode), settingsFileName)
	data, err := os.ReadFile(settingsPath)
	if errors.Is(err, os.ErrNotExist) {
		return Settings{}, ErrNotInstalled
	}
	if err != nil {
		return Settings{}, err
	}
	var s Settings
	if err := json.Unmarshal(data, &s); err != nil {
		return Settings{}, fmt.Errorf("%s is not valid JSON: %w", settingsPath, err)
	}
	if strings.TrimSpace(s.ConfigFile) == "" || filepath.Base(s.ConfigFile) != s.ConfigFile {
		return Settings{}, fmt.Errorf("%s has an invalid config_file %q", settingsPath, s.ConfigFile)
	}
	return s, nil
}

// ReadStatus reports the custom Vector forwarder's config path and service state.
func ReadStatus(userMode bool) Status {
	settings, err := ReadSettings(userMode)
	if err != nil {
		return Status{Service: newForwarderService(userMode).Status()}
	}
	return Status{
		Installed:  true,
		ConfigPath: filepath.Join(ForwarderDir(userMode), settings.ConfigFile),
		SourcePath: settings.SourcePath,
		Service:    newForwarderService(userMode).Status(),
	}
}

func preflightValidate(vectorBin, dir, ext string, data []byte) error {
	f, err := os.CreateTemp(dir, ".validate-*"+ext)
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	defer os.Remove(tmpPath)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return validateVector(vectorBin, tmpPath)
}

func ensurePrivateDir(userMode bool, dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if userMode {
		return sysacl.SecureUserSecretDir(dir)
	}
	return sysacl.SecureSecretDir(dir)
}

func writePrivateFile(userMode bool, path string, data []byte) error {
	if userMode {
		if err := sysacl.WriteUserSecretFile(path, data); err != nil {
			return err
		}
		return nil
	}
	if err := sysacl.WriteSecretFile(path, data); err != nil {
		return err
	}
	return nil
}

func absPath(path string) string {
	if path == "" || !strings.ContainsAny(path, `/\`) {
		return path
	}
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}
