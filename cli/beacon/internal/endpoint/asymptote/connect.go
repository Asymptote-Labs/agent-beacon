package asymptote

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/atomicfile"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/auth"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/managedprivacy"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Forwarder is the service-manager surface Connect and Disconnect need. service.ForwarderManager
// is the production implementation; tests supply a fake so no launchctl or systemctl runs.
type Forwarder interface {
	Supported() bool
	UnsupportedReason() string
	Label() string
	UnitPath() (string, error)
	WriteUnit(vectorBin, configPath string) (string, error)
	UnitCurrent(vectorBin, configPath string) (bool, error)
	Load() error
	Unload() error
	RemoveUnits()
	Status() service.Status
}

// ConnectOptions drives Connect.
type ConnectOptions struct {
	UserMode bool
	// LogPath is the runtime log Vector tails; the inventory log is derived from it.
	LogPath string
	// VectorBin overrides Vector discovery.
	VectorBin string
	// Forwarder overrides the service manager; nil uses service.ForwarderManager.
	Forwarder Forwarder
	// Enroll is the browser flow; the CLI fills Device, DashboardURL, browser opener.
	Enroll EnrollOptions
	// AccountEnroll replaces the browser approval with the signed-in CLI account.
	// Connect fills Device after pinning the install id.
	AccountEnroll *AccountEnrollOptions
	// InstallID identifies this machine across re-enrollments. Empty reuses the stored
	// enrollment's id or mints a new one.
	InstallID string
	// PrivacyMode controls the Vector-side transform before managed upload.
	PrivacyMode string
	// MetadataHash is what Metadata-only forwarding writes for digests, sizes and event ids
	// (asymptoteobserve.MetadataHashPlain, Keyed or Omit; empty is plain). It is recorded in
	// Standard mode too, so a later switch to Metadata-only keeps the choice.
	MetadataHash string
	// Backfill, when set, ships recent session history on this connect, first or not. Nil ships
	// nothing recorded before the connection point.
	Backfill *ConnectBackfill
	Out      io.Writer
	// Quiet leaves the progress lines (which Vector was found, that the account authorized the
	// device) out of Out and keeps the warnings, for a caller that closes on a summary of its own.
	Quiet bool
	// Now is injectable for tests.
	Now func() time.Time
}

// ConnectBackfill is the bounded session backfill a connect ships. Neither step can fail
// the connect: a backfill that could not be staged leaves a working forwarder, and says so.
type ConnectBackfill struct {
	// Sync reads the agents' session stores into the runtime log, so the backfill covers what
	// they wrote since install. It runs before enrollment, so it never delays a step that holds a
	// freshly issued key. Nil skips it.
	Sync func() error
	// Options bounds what StageBackfill copies.
	Options BackfillOptions
}

// ConnectResult reports what Connect wrote and where telemetry now goes.
type ConnectResult struct {
	Enrollment     Enrollment     `json:"enrollment"`
	VectorConfig   string         `json:"vector_config"`
	SecretsFile    string         `json:"secrets_file"`
	UnitPath       string         `json:"unit_path"`
	Forwarder      string         `json:"forwarder"`
	ReEnrolled     bool           `json:"re_enrolled"`
	ForwarderState service.Status `json:"forwarder_state"`
	// Backfill reports the session history staged for upload; nil when none was.
	Backfill *BackfillResult `json:"backfill,omitempty"`
}

// Connect enrolls this machine and starts the forwarder.
//
// Failure ordering is deliberate: Vector is located and the forwarder config is validated
// before enrollment, so a machine whose Vector is missing or rejects the config never mints a
// key it cannot use; the key is written to the 0600 secrets file before the config that
// references it; the written config is validated before a service unit points at it; and the
// enrollment record is saved last, so status never claims a connection that did not finish.
// A re-run on an enrolled machine reuses its install id, which rotates the key in place on the
// server rather than creating a second device. That rotation is why validation comes first:
// once the server has rotated the key, a forwarder still running with the old one is failing
// every upload, so nothing that can be checked locally may fail after that point. What cannot
// be checked ahead (storing the key, writing the config and unit, starting the service) is
// covered by a pending marker written as soon as the key arrives and removed only when every step has
// succeeded: until then status reports the connect as incomplete, not as the old connection.
func Connect(ctx context.Context, opts ConnectOptions) (_ *ConnectResult, err error) {
	out := opts.Out
	if out == nil {
		out = io.Discard
	}
	progress := out
	if opts.Quiet {
		progress = io.Discard
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	// keyIssued is set once the server has handed over a key. Any failure after that point
	// is reported as an incomplete connect with the retry command.
	keyIssued, reconnect := false, false
	defer func() {
		if err != nil && keyIssued {
			err = incompleteConnectError(reconnect, err)
		}
	}()
	privacyMode, err := managedprivacy.Normalize(opts.PrivacyMode)
	if err != nil {
		return nil, err
	}
	metadataHash, err := asymptoteobserve.NormalizeMetadataHash(opts.MetadataHash)
	if err != nil {
		return nil, err
	}
	keyed := metadataHashKeyed(privacyMode, metadataHash)
	manager := opts.Forwarder
	if manager == nil {
		manager = service.ForwarderManager{UserMode: opts.UserMode}
	}
	firstConnectForwarderTouched := false
	defer func() {
		// A first connect can fail after writing or starting its forwarder but before
		// the endpoint records a complete connection. Stop that partial forwarder so
		// a later onboarding retry may safely choose local-only telemetry.
		if err == nil || !keyIssued || reconnect || !firstConnectForwarderTouched {
			return
		}
		if unloadErr := manager.Unload(); unloadErr != nil {
			err = errors.Join(err, fmt.Errorf("could not stop the incomplete forwarder: %w", unloadErr))
		}
		manager.RemoveUnits()
	}()
	if !manager.Supported() {
		return nil, errors.New(manager.UnsupportedReason())
	}
	vector, err := FindVector(opts.VectorBin)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(progress, "Using Vector %s at %s\n", vector.Version, vector.Path)

	previous, err := LoadEnrollment(opts.UserMode)
	if err != nil && !errors.Is(err, ErrNotEnrolled) {
		return nil, err
	}
	reconnect = previous != nil
	installID := opts.InstallID
	if installID == "" && previous != nil {
		installID = previous.InstallID
	}
	if installID == "" {
		installID = ReadInstallID(opts.UserMode)
	}
	if installID == "" {
		installID, err = newInstallID()
		if err != nil {
			return nil, err
		}
	}
	logPath := opts.LogPath
	if logPath == "" {
		logPath = endpointconfig.Default(opts.UserMode, "").LogPath
	}

	// Prove Vector accepts this privacy mode's config before enrollment rotates the key.
	// The ingest URL is the previous enrollment's when there is one; validate never
	// connects, so a placeholder serves a first enrollment or a record missing its URL.
	preflightURL := preflightIngestURL
	if previous != nil && IsSecureURL(previous.IngestURL) {
		preflightURL = previous.IngestURL
	}
	if err := ensureDir(opts.UserMode); err != nil {
		return nil, err
	}
	// The key is made on the first connect that needs it, before the preflight that renders it,
	// and kept afterwards: it belongs to the install id pinned below, not to this connect's key.
	keyFile, keyCreated := "", false
	if keyed {
		keyFile = MetadataHashKeyPath(opts.UserMode)
		if keyCreated, err = EnsureMetadataHashKey(opts.UserMode, logPath); err != nil {
			return nil, err
		}
	}
	if err := preflightVectorConfig(vector.Path, Dir(opts.UserMode), RenderOptions{
		LogPath:             logPath,
		IngestURL:           preflightURL,
		PrivacyMode:         privacyMode,
		MetadataHash:        metadataHash,
		MetadataHashKeyFile: keyFile,
	}); err != nil {
		return nil, err
	}

	// The session-store sweep is local and can take a while on a machine with a lot of history,
	// so it runs here, after every check that could refuse the connect and before a key exists.
	if opts.Backfill != nil && opts.Backfill.Sync != nil {
		if err := opts.Backfill.Sync(); err != nil {
			fmt.Fprintf(out, "Session backfill: %v\n", err)
		}
	}

	// Pin the id before the dashboard learns it, so a failure after approval retries as
	// the same device.
	if err := WriteInstallID(opts.UserMode, installID); err != nil {
		return nil, err
	}
	enrollOpts := opts.Enroll
	enrollOpts.Device.InstallID = installID
	if enrollOpts.Device.InstallMode == "" {
		enrollOpts.Device.InstallMode = installMode(opts.UserMode)
	}
	enrollOpts.Device.PrivacyMode = privacyMode
	if enrollOpts.Out == nil {
		enrollOpts.Out = out
	}

	var result *EnrollResult
	if opts.AccountEnroll != nil {
		accountEnroll := *opts.AccountEnroll
		accountEnroll.Device = enrollOpts.Device
		result, err = EnrollAccount(ctx, accountEnroll)
	} else {
		result, err = Enroll(ctx, enrollOpts)
	}
	if err != nil {
		return nil, err
	}
	keyIssued = true
	// The server has issued the key; on a re-connect it has rotated the one the running
	// forwarder holds. Mark the connect pending before anything else can fail, and remove the
	// marker only once every step below has succeeded. It is written here rather than before
	// enrollment so an approval that is cancelled, expires, or is interrupted with Ctrl-C
	// (which ends the process without unwinding) never flags a working connection. If the
	// marker itself cannot be written, the secrets file still holds the rotated-out key, which
	// the status credential check reports as revoked. A marker left by an earlier attempt
	// stays until a connect finishes, since that attempt's rotation still stands.
	if err := markConnectPending(opts.UserMode, now(), reconnect); err != nil {
		return nil, fmt.Errorf("could not record that connect is in progress: %w", err)
	}
	if opts.AccountEnroll != nil {
		fmt.Fprintf(progress, "Account authorized device enrollment for %s (device %s, key %s)\n", displayOrg(result), result.DeviceID, result.KeyPrefix)
	} else {
		fmt.Fprintf(progress, "Approved for %s (device %s, key %s)\n", displayOrg(result), result.DeviceID, result.KeyPrefix)
	}

	// Secrets first, then the config that references them, then the unit that runs it.
	if err := WriteSecrets(opts.UserMode, result.DeviceKey); err != nil {
		return nil, fmt.Errorf("could not store the device key: %w", err)
	}
	result.DeviceKey = ""
	dataDir := DataDir(opts.UserMode)

	// Validate the exact bytes the service will run before touching the service manager,
	// so the privacy-mode change below never stops a working forwarder for a config Vector
	// would refuse. The preflight already proved the template; what is new here is the
	// server's ingest URL and the secrets file just written. Vector refuses a data_dir that
	// does not exist, so create it first; a mode change clears and recreates it below.
	rendered, err := RenderVectorConfig(RenderOptions{
		LogPath:             logPath,
		IngestURL:           result.IngestURL,
		SecretsFile:         SecretsPath(opts.UserMode),
		DataDir:             dataDir,
		PrivacyMode:         privacyMode,
		MetadataHash:        metadataHash,
		MetadataHashKeyFile: keyFile,
	})
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	configPath := VectorConfigPath(opts.UserMode)
	if err := preValidateVectorConfig(vector.Path, configPath, []byte(rendered)); err != nil {
		return nil, err
	}

	dropStaged, rekeyed := false, false
	if previous != nil {
		previousMode, _ := managedprivacy.Normalize(previous.PrivacyMode)
		if previousMode != privacyMode {
			// Stop the forwarder before clearing its buffer so a running Vector
			// cannot keep sending or recreate old-mode buffer files.
			_ = manager.Unload()
			if err := os.RemoveAll(dataDir); err != nil && !os.IsNotExist(err) {
				return nil, fmt.Errorf("could not clear the buffer after a privacy mode change: %w", err)
			}
			if err := os.MkdirAll(dataDir, 0o700); err != nil {
				return nil, err
			}
			// The buffer held lines in the old mode; the old staged copy goes with it. It stays
			// linked until the restage below renames the new-mode copy over it, so that copy
			// always gets a new inode for the inode-fingerprinted backfill source. Removing it
			// first would free the inode for the restage to reuse.
			dropStaged = true
		}
		// Event ids change when keying starts or stops, or when the key is new: Beacon Cloud
		// and MDR deduplicate by id, so a restaged backfill would arrive a second time under
		// new ids. Nothing is restaged then, and what was forwarded keeps the ids it had.
		previousHash, _ := asymptoteobserve.NormalizeMetadataHash(previous.MetadataHash)
		rekeyed = metadataHashKeyed(previousMode, previousHash) != keyed || keyCreated
	}
	// Staged before the forwarder (re)starts, so on a first connect the runtime source's connection
	// point falls after every line staged here. A re-connect stages too: the runtime source resumes
	// from its checkpoint, and the backfill source reads the restaged file as a new one, so history
	// the agents wrote while the endpoint was not connected, or before a system endpoint could read
	// it, still arrives. Lines the forwarder already shipped carry the same deterministic event.id,
	// unless this connect changes how ids are keyed, which is why it then stages nothing.
	var backfill *BackfillResult
	switch {
	case opts.Backfill == nil:
	case rekeyed:
		fmt.Fprintln(out, "Session backfill was not staged: this connect changes how event ids are written (--metadata-hash), so history already uploaded would arrive again under new ids.")
		dropStaged = true
	default:
		staged, err := StageBackfill(logPath, opts.Backfill.Options)
		if err != nil {
			fmt.Fprintf(out, "Session backfill was not staged: %v\n", err)
		} else {
			backfill = &staged
		}
	}
	if dropStaged && (backfill == nil || backfill.Events == 0) {
		// Nothing replaced the old-mode copy, so delete it rather than ship it.
		if err := RemoveBackfill(logPath); err != nil {
			return nil, fmt.Errorf("could not remove the staged session backfill: %w", err)
		}
	}
	if err := atomicfile.Write(configPath, []byte(rendered), 0o644); err != nil {
		return nil, err
	}
	firstConnectForwarderTouched = !reconnect
	unitPath, err := manager.WriteUnit(vector.Path, configPath)
	if err != nil {
		return nil, err
	}
	if err := manager.Load(); err != nil {
		return nil, fmt.Errorf("forwarder installed at %s but could not be started: %w", unitPath, err)
	}

	dashboardURL := auth.ResolveDashboardURL(enrollOpts.DashboardURL)
	if opts.AccountEnroll != nil {
		dashboardURL = strings.TrimRight(opts.AccountEnroll.BaseURL, "/")
	}
	enrollment := Enrollment{
		InstallID:        installID,
		IngestURL:        result.IngestURL,
		DashboardURL:     dashboardURL,
		DeviceID:         result.DeviceID,
		KeyPrefix:        result.KeyPrefix,
		OrganizationID:   result.OrganizationID,
		OrganizationName: result.OrganizationName,
		Email:            result.Email,
		EnrolledAt:       now().UTC(),
		VectorBin:        vector.Path,
		VectorVersion:    vector.Version,
		PrivacyMode:      privacyMode,
		MetadataHash:     metadataHash,
	}
	if result.ExpiresAt != nil {
		enrollment.ExpiresAt = *result.ExpiresAt
	}
	if err := SaveEnrollment(opts.UserMode, enrollment); err != nil {
		return nil, err
	}
	if err := updateConfig(opts.UserMode, logPath, &endpointconfig.ManagedIngest{
		Enabled:        true,
		IngestURL:      result.IngestURL,
		DeviceID:       result.DeviceID,
		OrganizationID: result.OrganizationID,
		PrivacyMode:    privacyMode,
		MetadataHash:   metadataHash,
	}); err != nil {
		return nil, err
	}
	if err := clearConnectPending(opts.UserMode); err != nil {
		return nil, fmt.Errorf("could not record that connect finished: %w", err)
	}
	// Once per connect, a backfill of nothing included, and never a reason to fail it.
	report := BackfillReport{}
	if backfill != nil {
		report.SessionCount, report.EventCount = backfill.Sessions, backfill.Events
	}
	sendBackfillReport(ctx, opts.UserMode, result.IngestURL, report)
	return &ConnectResult{
		Enrollment:     enrollment,
		VectorConfig:   configPath,
		SecretsFile:    SecretsPath(opts.UserMode),
		UnitPath:       unitPath,
		Forwarder:      manager.Label(),
		ReEnrolled:     previous != nil,
		ForwarderState: manager.Status(),
		Backfill:       backfill,
	}, nil
}

// incompleteConnectError says that connect stopped after the key exchange and names the retry.
// The cause stays last and wrapped so the step that failed is still visible to callers.
func incompleteConnectError(reconnect bool, err error) error {
	if reconnect {
		return fmt.Errorf("re-connect incomplete: the server has already rotated this device's key, so the forwarder cannot upload until connect finishes; fix the cause and run `beacon endpoint connect` again: %w", err)
	}
	return fmt.Errorf("connect incomplete after the device was approved; fix the cause and run `beacon endpoint connect` again: %w", err)
}

// DisconnectOptions drives Disconnect.
type DisconnectOptions struct {
	UserMode bool
	LogPath  string
	// Forwarder overrides the service manager; nil uses service.ForwarderManager.
	Forwarder Forwarder
	// KeepCredentials leaves enrollment.json and the secrets file in place.
	KeepCredentials bool
	// KeepForwarderState removes only the service and leaves everything else as it is: the
	// credentials, vector.toml, Vector's checkpoints and buffer, the staged backfill and the
	// managed_ingest block, so the endpoint still reads as connected and the next install's
	// reconcile registers the service again where it left off. The Windows package's uninstall
	// step gets it (through `endpoint uninstall --keep-config`): every MSI upgrade runs that step
	// to free vector.exe, and nothing short of a re-connect, which rotates the device key, could
	// bring the connection back otherwise. Implies KeepCredentials.
	KeepForwarderState bool
}

// Disconnect stops and removes the forwarder and, unless asked to keep them, the local
// credentials. Nothing is revoked server-side: that is done from the dashboard's Beacon
// Endpoints page, and the CLI says so.
func Disconnect(opts DisconnectOptions) error {
	manager := opts.Forwarder
	if manager == nil {
		manager = service.ForwarderManager{UserMode: opts.UserMode}
	}
	var problems []error
	// Only touch the service manager when a forwarder was actually installed here. Uninstall
	// calls Disconnect unconditionally, and a bootout against the live launchd domain from
	// an endpoint that was never connected would stop a forwarder belonging to a different
	// install (or to the developer running the test suite). A directory holding only the
	// pinned install id from a cancelled connect is not a forwarder.
	if forwarderInstalled(opts.UserMode, manager) {
		if err := manager.Unload(); err != nil {
			problems = append(problems, fmt.Errorf("stop forwarder: %w", err))
		}
		manager.RemoveUnits()
	}
	if opts.KeepForwarderState {
		return errors.Join(problems...)
	}
	if err := RemoveBackfill(opts.LogPath); err != nil {
		problems = append(problems, fmt.Errorf("remove staged session backfill: %w", err))
	}
	if err := RemoveState(opts.UserMode, opts.KeepCredentials); err != nil {
		problems = append(problems, fmt.Errorf("remove %s: %w", Dir(opts.UserMode), err))
	}
	if err := updateConfig(opts.UserMode, opts.LogPath, nil); err != nil && !os.IsNotExist(err) {
		problems = append(problems, fmt.Errorf("update endpoint config: %w", err))
	}
	return errors.Join(problems...)
}

// forwarderInstalled reports whether Connect got as far as installing a forwarder: the
// rendered config, an enrollment record, or the service unit itself exists.
func forwarderInstalled(userMode bool, manager Forwarder) bool {
	if Connected(userMode) {
		return true
	}
	// Either file alone is still state to clean up: a kept enrollment record, or the config
	// a connect wrote before failing at validate or load.
	for _, path := range []string{EnrollmentPath(userMode), VectorConfigPath(userMode)} {
		if _, err := os.Stat(path); err == nil {
			return true
		}
	}
	installed, _ := unitInstalled(manager)
	return installed
}

// installedForwarder is what a forwarder whose service definition is not a file adds: the Windows
// SCM registration, whose UnitPath names a registry key os.Stat cannot see.
type installedForwarder interface {
	Installed() bool
}

// registrationRestorer is a forwarder whose missing service a reconcile registers again (see
// service.ForwarderManager.RestoresRegistration).
type registrationRestorer interface {
	RestoresRegistration() bool
}

// unitInstalled reports whether the forwarder's service definition exists, and where it is.
func unitInstalled(manager Forwarder) (bool, string) {
	path, err := manager.UnitPath()
	if err != nil {
		path = ""
	}
	if f, ok := manager.(installedForwarder); ok {
		return f.Installed(), path
	}
	if path == "" {
		return false, ""
	}
	_, err = os.Stat(path)
	return err == nil, path
}

// restoresRegistration reports whether a reconcile should register a missing service again.
func restoresRegistration(manager Forwarder) bool {
	f, ok := manager.(registrationRestorer)
	return ok && f.RestoresRegistration()
}

// stoppedStarter is a forwarder a restarting reconcile starts even when it is not running (see
// service.ForwarderManager.StartsWhenStopped).
type stoppedStarter interface {
	StartsWhenStopped() bool
}

func startsWhenStopped(manager Forwarder) bool {
	f, ok := manager.(stoppedStarter)
	return ok && f.StartsWhenStopped()
}

// updateConfig records (or clears) the non-secret managed_ingest block in config.json. A
// missing config is created with defaults so a hook-only install can still connect.
func updateConfig(userMode bool, logPath string, managed *endpointconfig.ManagedIngest) error {
	cfg, err := endpointconfig.Load(userMode)
	if err != nil {
		if managed == nil {
			// Clearing the block from a missing or unreadable config is nothing to do;
			// uninstall calls this right before removing the file anyway.
			return nil
		}
		if !os.IsNotExist(err) {
			return err
		}
		cfg = endpointconfig.Default(userMode, logPath)
	}
	if managed == nil {
		if cfg.ManagedIngest == nil {
			return nil
		}
		cfg.ManagedIngest = nil
	} else {
		cfg.ManagedIngest = managed
	}
	_, err = endpointconfig.Save(cfg)
	return err
}

func installMode(userMode bool) string {
	if userMode {
		return "user"
	}
	return "system"
}

func displayOrg(r *EnrollResult) string {
	if r.OrganizationName != "" {
		return r.OrganizationName
	}
	return r.OrganizationID
}

// newInstallID mints a random 128-bit identifier for this machine.
func newInstallID() (string, error) {
	var buf [16]byte
	if _, err := randRead(buf[:]); err != nil {
		return "", fmt.Errorf("could not generate an install id: %w", err)
	}
	return fmt.Sprintf("%x", buf), nil
}

// ForwarderStatus reports the service state of the forwarder for the selected mode.
func ForwarderStatus(userMode bool) service.Status {
	return service.ForwarderManager{UserMode: userMode}.Status()
}

// BufferBytes is the size of Vector's on-disk buffer and checkpoints.
func BufferBytes(userMode bool) int64 {
	return dirSize(filepath.Join(DataDir(userMode)))
}
