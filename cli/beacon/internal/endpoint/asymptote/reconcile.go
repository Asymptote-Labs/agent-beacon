package asymptote

import (
	"bytes"
	"fmt"
	"os"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/atomicfile"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/managedprivacy"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// ReconcileOptions drives ReconcileForwarder.
type ReconcileOptions struct {
	UserMode bool
	// LogPath is the runtime log the forwarder tails. Empty uses config.json's, then the mode's
	// default, which is what connect renders.
	LogPath string
	// Forwarder overrides the service manager; nil uses service.ForwarderManager.
	Forwarder Forwarder
	// Restart restarts a running forwarder even when its config and unit are current. Install,
	// repair and the package upgrade set it, because they may have replaced the runtime log with a
	// copy (switching to restricted log access does), and Vector, which recognizes a file by its
	// first line, keeps reading the replaced file until it restarts. After a restart it resumes in
	// the copy where it left off. A stopped forwarder is still never started.
	Restart bool
	// NoStart registers a Windows service the MSI's uninstall step removed without starting it, for
	// an install told not to start services, and restarts nothing. Only that case reaches a
	// reconcile without services started; launchd and systemd installs do not call it then.
	NoStart bool
}

// ReconcileResult reports what ReconcileForwarder did.
type ReconcileResult struct {
	VectorConfig string `json:"vector_config,omitempty"`
	PrivacyMode  string `json:"privacy_mode,omitempty"`
	MetadataHash string `json:"metadata_hash,omitempty"`
	// Skipped names why nothing was checked: the endpoint is not connected, the forwarder is not
	// installed, or the service manager cannot run it here.
	Skipped string `json:"skipped,omitempty"`
	// Unchanged is true when both the config and the service log paths are current.
	Unchanged bool `json:"unchanged,omitempty"`
	// Updated is true when a validated config replaced the old one.
	Updated bool `json:"updated,omitempty"`
	// UnitUpdated is true when a stale service unit was rewritten.
	UnitUpdated bool `json:"unit_updated,omitempty"`
	// Restarted is true when the forwarder was restarted, to load an updated config or unit or
	// because the caller asked for a restart.
	Restarted bool `json:"restarted,omitempty"`
	// Reregistered is true when a Windows service the package upgrade removed was registered again.
	// Restarted then says it was also started.
	Reregistered bool `json:"reregistered,omitempty"`
	// Warning explains a refused check/update or a failed restart. Updated and UnitUpdated
	// report any changes already written; a warning does not imply those were rolled back.
	Warning string `json:"warning,omitempty"`

	// Draining says why the config an older Beacon wrote was kept: its forwarder still has events
	// queued in its disk buffer. It is not a warning: the forwarder runs (and a removed Windows
	// service is registered again) on that config until it has sent them.
	Draining string `json:"draining,omitempty"`
	// ConnectionSettled is true when the forwarder's checkpoints were brought back in line with
	// where its connection is in the runtime log (the endpoint reads another log, the checkpoints
	// were lost, or an older Beacon's connection was recorded), with the forwarder stopped.
	ConnectionSettled bool `json:"connection_settled,omitempty"`

	// stopped is set when reconcileFiles stopped a running forwarder to settle its connection, so
	// it is started again whatever else happened.
	stopped bool
}

// Message is a one-line description of the outcome for install, repair and the package scripts.
func (r ReconcileResult) Message() string {
	switch {
	case r.Warning != "":
		return "Beacon Cloud forwarder: " + r.Warning
	case r.Draining != "":
		return "Beacon Cloud forwarder: " + r.Draining + "."
	case r.ConnectionSettled && r.Restarted:
		return "Beacon Cloud forwarder: recorded where its connection is in the runtime log and restarted it."
	case r.Reregistered && r.Restarted:
		return "Beacon Cloud forwarder service registered again and started."
	case r.Reregistered:
		return "Beacon Cloud forwarder service registered again; it starts when services are next started."
	case r.UnitUpdated:
		what := "service unit"
		if r.Updated {
			what = "config and service unit"
		}
		if r.Restarted {
			return "Beacon Cloud forwarder " + what + " updated and the forwarder restarted."
		}
		return "Beacon Cloud forwarder " + what + " updated; it takes effect when the forwarder next starts."
	case r.Updated && r.Restarted:
		return "Beacon Cloud forwarder config updated and the forwarder restarted (" + r.VectorConfig + ")."
	case r.Updated:
		return "Beacon Cloud forwarder config updated (" + r.VectorConfig + "); it takes effect when the forwarder next starts."
	case r.Unchanged && r.Restarted:
		return "Beacon Cloud forwarder config is current; the forwarder restarted so it reads the current runtime log."
	case r.Unchanged:
		return "Beacon Cloud forwarder config is current."
	case r.Skipped != "":
		return "Beacon Cloud forwarder not reconciled: " + r.Skipped
	}
	return ""
}

// ReconcileForwarder re-renders a connected endpoint's vector.toml from the pack this binary
// carries, so a pack fix (such as a Metadata-only transform that strips more fields) reaches an
// endpoint that was connected by an older version without a re-connect, which would rotate the
// device key. Install, repair and the package upgrade call it.
//
// It uses only what connect recorded: the enrollment's ingest URL, its privacy mode and metadata
// hash mode (changing either is a connect-time decision), and the endpoint's runtime log. It never
// enrolls, never reads the device key or rewrites the secrets file, and makes no network request;
// it gives the metadata hash key the runtime log's access, and makes one only where a keyed endpoint
// has lost its own. Vector's checkpoints stay as they are unless they do not cover the runtime log
// the way the connection's recorded origin says (the endpoint now reads another log, they were lost,
// or an older Beacon made the connection and recorded no origin): then, before this pack runs, it
// stops a running forwarder, gives every file that existed when the connection started reading
// this log its checkpoint (settleConnection), and starts it again, so the forwarder never sends what
// was written before the connection. A connection an older Beacon made whose forwarder still has
// events in its disk buffer keeps its config until they are sent (Draining). The new config is
// validated by Vector exactly as connect validates it before it replaces the old one, and a running
// forwarder is restarted when the config or launchd log paths changed, or always when opts.Restart
// is set. A config Vector rejects is reported as a warning and the running forwarder keeps the old
// one.
//
// On Windows it also registers a missing service again and starts it (unless opts.NoStart): the
// MSI's uninstall step removes the service on every upgrade so vector.exe can be replaced, and keeps
// the rest of the connection for this install to resume. That is the one case it starts a forwarder.
//
// The returned error is reserved for a failure that leaves something to fix by hand (the
// validated config could not be written); every reason to leave a working forwarder alone is a
// Skipped or Warning result.
func ReconcileForwarder(opts ReconcileOptions) (ReconcileResult, error) {
	var result ReconcileResult
	// Not connected comes first, before the service manager is asked anything: most endpoints
	// are local-only and this runs on every install.
	if !Connected(opts.UserMode) {
		result.Skipped = "not connected"
		return result, nil
	}
	manager := opts.Forwarder
	if manager == nil {
		manager = service.ForwarderManager{UserMode: opts.UserMode}
	}
	if !manager.Supported() {
		result.Skipped = manager.UnsupportedReason()
		return result, nil
	}
	installed, unitPath := unitInstalled(manager)
	if !installed && !restoresRegistration(manager) {
		result.Skipped = "forwarder service is not installed"
		if unitPath != "" {
			result.Skipped += " (" + unitPath + ")"
		}
		return result, nil
	}
	result, err := reconcileFiles(opts, manager, !installed)
	if err != nil {
		if result.stopped {
			_ = manager.Load()
		}
		return result, err
	}
	if result.stopped && result.Warning != "" {
		// Stopped to record the connection, then something failed: start it again as it was.
		if err := manager.Load(); err != nil {
			result.Warning += fmt.Sprintf("; the forwarder could not be started again: %v", err)
		}
		return result, nil
	}
	if !installed {
		// The Windows package's uninstall step removed the service so vector.exe could be replaced,
		// and kept everything else; this install puts it back and starts it where it left off. It
		// was running before the upgrade as far as anything here can tell, which is why this is the
		// one case a reconcile starts a forwarder.
		if result.Warning != "" || !result.UnitUpdated {
			return result, nil
		}
		result.Reregistered = true
		if opts.NoStart {
			return result, nil
		}
		if err := manager.Load(); err != nil {
			result.Warning = fmt.Sprintf("forwarder service registered again but it could not be started: %v", err)
			return result, nil
		}
		result.Restarted = true
		return result, nil
	}
	if opts.NoStart {
		return result, nil
	}
	// A warning means something was kept or is missing (the new config was refused, the Vector or
	// the unit is unusable), and a restart could stop a forwarder that is still running fine, so it
	// never restarts. Otherwise a changed config or unit is loaded, and an unchanged one is restarted
	// only when the caller asked.
	changed := result.Updated || result.UnitUpdated
	if result.Warning != "" || (!changed && !opts.Restart && !result.stopped) {
		return result, nil
	}
	// Restart only a forwarder that is running, so reconcile never starts one an operator stopped.
	// Loaded is not enough: on systemd an enabled unit that was stopped still reports Loaded. A
	// forwarder that is not running reads the new config when it is next started. The exception is
	// the supervised user-mode forwarder on Windows, which nothing stops on purpose but disconnect:
	// one that is not running was ended by a sign-out or a crash, and install and repair restart it
	// as they restart the collector beside it.
	if !result.stopped && !manager.Status().Running && !(opts.Restart && startsWhenStopped(manager)) {
		return result, nil
	}
	if err := manager.Load(); err != nil {
		failed := fmt.Sprintf("the forwarder could not be restarted and may be stopped; check `beacon endpoint status`: %v", err)
		if changed {
			failed = fmt.Sprintf("forwarder updated (%s) but it could not be restarted: %v", result.VectorConfig, err)
		}
		if result.Warning != "" {
			failed = result.Warning + "; " + failed
		}
		result.Warning = failed
		return result, nil
	}
	result.Restarted = true
	return result, nil
}

// reconcileFiles is ReconcileForwarder's config and unit half: it brings vector.toml and the
// service unit up to date for an installed forwarder and reports what it did, and never restarts
// anything.
func reconcileFiles(opts ReconcileOptions, manager Forwarder, unitMissing bool) (ReconcileResult, error) {
	var result ReconcileResult
	configPath := VectorConfigPath(opts.UserMode)
	result.VectorConfig = configPath

	enrollment, err := LoadEnrollment(opts.UserMode)
	if err != nil {
		result.Warning = fmt.Sprintf("kept the existing config: %v", err)
		return result, nil
	}
	if !IsSecureURL(enrollment.IngestURL) {
		result.Warning = "kept the existing config: the enrollment record has no usable ingest URL; run `beacon endpoint connect` to repair it"
		return result, nil
	}
	privacyMode, err := managedprivacy.Normalize(enrollment.PrivacyMode)
	if err != nil {
		result.Warning = fmt.Sprintf("kept the existing config: the enrollment record's privacy mode is not valid: %v", err)
		return result, nil
	}
	cfg, cfgErr := endpointconfig.Load(opts.UserMode)
	if cfgErr == nil && cfg.ManagedIngest != nil && cfg.ManagedIngest.PrivacyMode != "" {
		recorded, err := managedprivacy.Normalize(cfg.ManagedIngest.PrivacyMode)
		if err != nil || recorded != privacyMode {
			// Two records that disagree are not ours to settle: the mode decides what leaves the
			// machine, and choosing it is connect's job.
			result.Warning = fmt.Sprintf("kept the existing config: config.json records privacy mode %q but the enrollment records %q; run `beacon endpoint connect --privacy-mode <mode>` to choose one", cfg.ManagedIngest.PrivacyMode, enrollment.PrivacyMode)
			return result, nil
		}
	}
	result.PrivacyMode = privacyMode
	metadataHash, err := asymptoteobserve.NormalizeMetadataHash(enrollment.MetadataHash)
	if err != nil {
		result.Warning = fmt.Sprintf("kept the existing config: the enrollment record's metadata hash mode is not valid: %v", err)
		return result, nil
	}
	if cfgErr == nil && cfg.ManagedIngest != nil && cfg.ManagedIngest.MetadataHash != "" {
		if recorded, err := asymptoteobserve.NormalizeMetadataHash(cfg.ManagedIngest.MetadataHash); err != nil || recorded != metadataHash {
			result.Warning = fmt.Sprintf("kept the existing config: config.json records metadata hash mode %q but the enrollment records %q; run `beacon endpoint connect --metadata-hash <mode>` to choose one", cfg.ManagedIngest.MetadataHash, enrollment.MetadataHash)
			return result, nil
		}
	}
	result.MetadataHash = metadataHash
	logPath := opts.LogPath
	if logPath == "" && cfgErr == nil {
		logPath = cfg.LogPath
	}
	if logPath == "" {
		logPath = endpointconfig.Default(opts.UserMode, "").LogPath
	}

	// Validate with the Vector the service runs. A recorded binary that has gone means the
	// forwarder is already broken, and a different Vector proving the config would prove nothing.
	if enrollment.VectorBin != "" {
		if _, err := os.Stat(enrollment.VectorBin); err != nil {
			result.Warning = fmt.Sprintf("kept the existing config: the forwarder's Vector %s is missing; reinstall Beacon or run `beacon endpoint connect`", enrollment.VectorBin)
			return result, nil
		}
	}
	vector, err := FindVector(enrollment.VectorBin)
	if err != nil {
		result.Warning = fmt.Sprintf("kept the existing config: %v", err)
		return result, nil
	}
	// Checked before the forwarder is stopped or its config rewritten, which WriteUnit would
	// otherwise refuse only afterwards.
	if err := service.CheckSystemProgram(opts.UserMode, vector.Path); err != nil {
		result.Warning = fmt.Sprintf("kept the existing config: %v", err)
		return result, nil
	}
	// The key stays the install's; this gives it the access the runtime log has now (install and
	// repair may have switched the log between shared and restricted), and makes it again only if
	// it is gone, without which the forwarder could not start at all.
	keyFile := ""
	if metadataHashKeyed(privacyMode, metadataHash) {
		keyFile = MetadataHashKeyPath(opts.UserMode)
		if err := EnsureMetadataHashKey(opts.UserMode, logPath); err != nil {
			result.Warning = fmt.Sprintf("kept the existing config: %v", err)
			return result, nil
		}
	}
	dataDir := DataDir(opts.UserMode)
	rendered, err := RenderVectorConfig(RenderOptions{
		LogPath:             logPath,
		IngestURL:           enrollment.IngestURL,
		SecretsFile:         SecretsPath(opts.UserMode),
		DataDir:             dataDir,
		PrivacyMode:         privacyMode,
		MetadataHash:        metadataHash,
		MetadataHashKeyFile: keyFile,
	})
	if err != nil {
		result.Warning = fmt.Sprintf("kept the existing config: %v", err)
		return result, nil
	}
	current, err := os.ReadFile(configPath)
	if err != nil {
		result.Warning = fmt.Sprintf("kept the existing config: %v", err)
		return result, nil
	}
	configCurrent := bytes.Equal(current, []byte(rendered))
	// A missing registration is not current, and asking the SCM about it would only fail.
	unitCurrent := false
	if !unitMissing {
		unitCurrent, err = manager.UnitCurrent(vector.Path, configPath)
		if err != nil {
			result.Warning = fmt.Sprintf("kept the existing config and service unit: could not read the forwarder service unit: %v", err)
			return result, nil
		}
	}
	org, rec, _ := connectionState(dataDir, enrollment)
	if org == "" {
		org = enrollment.OrganizationID
	}
	plan, err := connectionPlan(dataDir, logPath, rec)
	if err != nil {
		result.Warning = fmt.Sprintf("kept the existing config: could not read where the forwarder's connection is: %v", err)
		return result, nil
	}
	if configCurrent && unitCurrent && !plan.Needed() {
		result.Unchanged = true
		// A restart loads this config into the Vector the service runs now, which an upgrade may
		// have replaced, so it must still accept it. If not, the running forwarder is left alone.
		if opts.Restart {
			if err := ValidateVectorConfig(vector.Path, configPath); err != nil {
				result.Warning = fmt.Sprintf("left the forwarder running without a restart because its Vector rejects the current config: %v", err)
			}
		}
		return result, nil
	}
	if unitMissing && configCurrent {
		// Registering the service again starts this config in the Vector the upgrade installed, so
		// that Vector must accept it first, as a restart's must.
		if err := ValidateVectorConfig(vector.Path, configPath); err != nil {
			result.Warning = fmt.Sprintf("did not register the forwarder service again because its Vector rejects the current config; run `beacon endpoint connect`: %v", err)
			return result, nil
		}
	}
	if !configCurrent {
		// Creating a missing data directory loses no existing checkpoints.
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			result.Warning = fmt.Sprintf("kept the existing config: %v", err)
			return result, nil
		}
		if err := preValidateVectorConfig(vector.Path, configPath, []byte(rendered)); err != nil {
			result.Warning = fmt.Sprintf("kept the existing config because Vector rejected the new one: %v", err)
			return result, nil
		}
	}
	// This pack reads a file it has no checkpoint for from its beginning, so before it runs, every
	// file that existed when the connection started reading this log gets its checkpoint, with the
	// forwarder stopped (settleConnection): the files of a log the endpoint was just pointed at, of
	// a connection an older Beacon made, or whose checkpoints were lost.
	//
	// An older forwarder is always stopped first, and only then is its disk queue read: while it
	// runs, events wait there for the next batch as a matter of course. It is first given its batch
	// window to send them (awaitLegacyQueue), because its stop waits for the same timers and a
	// service manager may cut it short. If the stop leaves anything queued (uploads are failing),
	// that forwarder keeps its config and is started again, so it sends the rest; nothing else
	// holds those events.
	if plan.Needed() {
		if (plan.RewritesCheckpoints() || rec == nil) && manager.Status().Running {
			if opts.NoStart {
				result.Warning = "kept the existing config: the forwarder's checkpoints have to be brought in line with the runtime log it reads, which needs the running forwarder stopped; run `beacon endpoint repair` to do it"
				return result, nil
			}
			if rec == nil {
				awaitLegacyQueue(dataDir)
			}
			if err := manager.Unload(); err != nil {
				result.Warning = fmt.Sprintf("kept the existing config: could not stop the forwarder to record where its connection is: %v", err)
				return result, nil
			}
			result.stopped = true
		}
		if rec == nil {
			if err := checkLegacyQueue(dataDir); err != nil {
				return keepDrainingConfig(result, err.Error(), manager, vector.Path, configPath, unitMissing, unitCurrent)
			}
		}
		if err := settleConnection(dataDir, org, rec, plan, time.Now()); err != nil {
			if configCurrent {
				// This config would read the files the checkpoints were to cover from their
				// beginning, so the forwarder is not started on it.
				result.stopped = false
				result.Warning = fmt.Sprintf("left the forwarder stopped: could not record where its connection is in the runtime log, and started without that it would send what was written before the connection; run `beacon endpoint repair`: %v", err)
				return result, nil
			}
			result.Warning = fmt.Sprintf("kept the existing config: could not record where the forwarder's connection is: %v", err)
			return result, nil
		}
		result.ConnectionSettled = true
	}
	if !configCurrent {
		if err := atomicfile.Write(configPath, []byte(rendered), 0o644); err != nil {
			return result, fmt.Errorf("could not write the validated forwarder config %s: %w", configPath, err)
		}
		result.Updated = true
	}
	if !unitCurrent {
		if _, err := manager.WriteUnit(vector.Path, configPath); err != nil {
			result.Warning = fmt.Sprintf("could not update the forwarder service unit: %v", err)
			if result.Updated {
				result.Warning = fmt.Sprintf("config updated (%s) but the forwarder service unit could not be updated: %v", configPath, err)
			}
			return result, nil
		}
		result.UnitUpdated = true
	}
	return result, nil
}

// keepDrainingConfig leaves the config an older Beacon wrote in place while its forwarder sends what
// its disk buffer still holds (why says so), and keeps that forwarder able to run: the unit is
// brought up to date, and a service the Windows upgrade removed is registered again once the
// Vector it now runs accepts the kept config.
func keepDrainingConfig(result ReconcileResult, why string, manager Forwarder, vectorBin, configPath string, unitMissing, unitCurrent bool) (ReconcileResult, error) {
	result.Draining = why
	if unitCurrent {
		return result, nil
	}
	if unitMissing {
		if err := ValidateVectorConfig(vectorBin, configPath); err != nil {
			result.Warning = fmt.Sprintf("did not register the forwarder service again because its Vector rejects the config an earlier version wrote, and that forwarder still has events queued on disk: %v", err)
			return result, nil
		}
	}
	if _, err := manager.WriteUnit(vectorBin, configPath); err != nil {
		result.Warning = fmt.Sprintf("could not update the forwarder service unit: %v", err)
		return result, nil
	}
	result.UnitUpdated = true
	return result, nil
}
