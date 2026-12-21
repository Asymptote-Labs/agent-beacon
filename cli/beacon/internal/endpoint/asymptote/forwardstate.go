package asymptote

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/atomicfile"
	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/vectorcheckpoint"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/managedprivacy"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// What the forwarder has sent, and where a connection starts.
//
// The forwarder keeps no buffer of its own (pack/vector.toml.tmpl): a file source's checkpoint moves
// past a line only once Beacon Cloud has answered 2xx for it, so Vector's checkpoints are what has
// been confirmed sent and the logs hold the rest. No step decides from how event ids are written
// whether something may be sent again: a line before its source's checkpoint is never staged or read
// again, and a line after it is sent, shaped by whatever privacy mode and metadata hash the forwarder
// runs when it reads it. The one resend is Vector's own at-least-once window: a batch Beacon Cloud
// accepted just before Vector was killed, before it wrote the checkpoint, is sent again after the
// restart (under the ids it is written with then). A graceful stop writes the checkpoints first.
//
// The checkpoints leave four moments uncovered, and this file covers them. Each one is the same
// question, where the connection starts in a runtime log file the forwarder has no checkpoint for,
// and connectionPlan answers all of them from the connection's recorded origin
// (vectorcheckpoint.Origin): the log it read when it started and where it started in each file
// that log held then.
//   - A new connection has no checkpoints. Connect records the end of every runtime log file as
//     its origin and its checkpoints before the forwarder first runs (recordConnection), so the
//     forwarder reads every file it has no position for from its beginning: such a file was written
//     after the connection started.
//   - The checkpoints no longer cover the log: the endpoint was pointed at another runtime log, or
//     the checkpoints file was removed or damaged. Before the forwarder runs again, reconcile (or
//     connect) writes, with the forwarder stopped, a checkpoint at the connection's start for each
//     file that existed when it started: the new log's files at their end, because the connection
//     starts there now, and a file the origin lists where the origin says (settleConnection).
//     Files written since are read whole, so nothing from before the connection is sent and
//     nothing after it is lost; lines the destination had confirmed may be sent again.
//   - A connection an older Beacon made kept its checkpoints in Vector's way (a file read from its
//     end when it had none) and no origin. It is recorded the same way, its files at the position
//     its checkpoints give or else their end, where that forwarder started them. Its forwarder
//     queued what it read in a disk buffer, and moved its checkpoints past it, so what that buffer
//     still holds is in nothing else: it is recorded, and the old buffer removed, only once the old
//     forwarder has sent all of it (legacyQueuedEvents). Until then the old config keeps running.
//   - Disconnect deletes the forwarder's state. Before it does, it writes what the checkpoints say to
//     a ledger beside the runtime log (forwardLedgers), kept per organization, so the next connect to
//     the same organization stages exactly what was recorded while connected and never confirmed,
//     plus the session-store history written since, and nothing that was confirmed.

// The forwarder's Vector source ids (pack/vector.toml.tmpl).
const (
	runtimeSourceID   = "beacon_runtime"
	backfillSourceID  = "beacon_backfill"
	inventorySourceID = "beacon_inventory"
)

// connectionFileName, in the forwarder's data directory, records the connection: its organization
// and its origin.
const connectionFileName = "beacon-connection.json"

// legacyBufferDir is where an older forwarder config kept its disk buffers, in the data directory.
const legacyBufferDir = "buffer"

// ForwardLedgerName is the disconnect ledger beside the runtime log: what each organization's last
// connection had confirmed when it ended. The staged lines a connection had not had confirmed are
// kept beside it, one file per organization (forwardLedgerLinesPattern).
const ForwardLedgerName = "cloud-forwarded.json"

const forwardLedgerLinesPattern = "cloud-forwarded-*.jsonl"

// ForwardLedgerPath is the ledger beside the runtime log at logPath.
func ForwardLedgerPath(logPath string) string {
	return filepath.Join(filepath.Dir(logPath), ForwardLedgerName)
}

// forwardLedgerLinesPath is where org's unconfirmed staged lines are kept, named by a digest of the
// organization id so the id never becomes a path.
func forwardLedgerLinesPath(logPath, org string) string {
	sum := sha256.Sum256([]byte(org))
	return filepath.Join(filepath.Dir(logPath), "cloud-forwarded-"+hex.EncodeToString(sum[:8])+".jsonl")
}

// connection is what connectionFileName holds.
type connection struct {
	OrganizationID string                   `json:"organization_id"`
	Origin         *vectorcheckpoint.Origin `json:"origin,omitempty"`
}

// connectionState says whose connection the forwarder's data directory holds, and its record: nil
// for a data directory an older Beacon's forwarder filled, whose organization is the one of the
// enrollment that is still on disk. ok is false when there is none; an empty data directory
// (connect makes one before Vector validates the config) holds none.
func connectionState(dataDir string, enrollment *Enrollment) (org string, rec *connection, ok bool) {
	data, err := os.ReadFile(filepath.Join(dataDir, connectionFileName))
	if err == nil {
		var c connection
		if json.Unmarshal(data, &c) == nil && c.OrganizationID != "" {
			return c.OrganizationID, &c, true
		}
	}
	if entries, err := os.ReadDir(dataDir); err != nil || len(entries) == 0 || enrollment == nil || enrollment.OrganizationID == "" {
		return "", nil, false
	}
	return enrollment.OrganizationID, nil, true
}

// ConnectionRecorded reports whether the connection the forwarder's data directory holds was
// recorded by this Beacon (recordConnection or settleConnection).
func ConnectionRecorded(userMode bool) bool {
	_, rec, _ := connectionState(DataDir(userMode), nil)
	return rec != nil
}

// RecordedOrigin is where the Beacon Cloud connection of the mode started in the runtime log (see
// connection): connected is false when there is no connection, and origin is nil for one whose
// start was never recorded (an older Beacon's, until reconcile records it). An error is a data
// directory this account cannot read, where whether there is a connection is unknown.
func RecordedOrigin(userMode bool) (origin *vectorcheckpoint.Origin, connected bool, err error) {
	dir := DataDir(userMode)
	data, err := os.ReadFile(filepath.Join(dir, connectionFileName))
	if err == nil {
		var c connection
		if json.Unmarshal(data, &c) != nil || c.OrganizationID == "" {
			return nil, true, nil
		}
		return c.Origin, true, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return nil, len(entries) > 0, nil
}

// connectionPlan plans the runtime source of the connection rec records in dataDir (nil: one an
// older Beacon kept) for the runtime log at logPath. A file the origin does not cover starts at its
// end: it existed before the connection started reading this log, or an older forwarder, which
// started every file it had no checkpoint for at its end, is done with it. It is the one answer to
// "what has this connection done with this file", for the forwarder, disconnect's ledger and status.
func connectionPlan(dataDir, logPath string, rec *connection) (vectorcheckpoint.Plan, error) {
	var origin *vectorcheckpoint.Origin
	if rec != nil {
		origin = rec.Origin
	}
	return vectorcheckpoint.LoadPlan(dataDir, runtimeSourceID, logPath, origin, func(f vectorcheckpoint.File) int64 { return f.End })
}

// recordConnection starts a new connection in dataDir: it replaces whatever the directory held with
// the end of each of files, the runtime log files as the caller listed them when it staged what the
// connection sends from before it, as the connection's origin and the runtime source's checkpoints,
// inventory as the inventory source's (nil reads the inventory log from its beginning), and the
// record of the connection. Lines written to those files after the caller listed them belong to the
// connection, so the files are not listed again here. The directory is built beside and renamed
// into place, so a connect that fails part way leaves either the old state or the new one.
func recordConnection(dataDir, orgID, logPath string, files []vectorcheckpoint.File, inventory []vectorcheckpoint.Checkpoint, now time.Time) error {
	staging := dataDir + ".new"
	if err := os.RemoveAll(staging); err != nil {
		return err
	}
	if err := os.MkdirAll(staging, 0o700); err != nil {
		return err
	}
	entries := make([]vectorcheckpoint.Checkpoint, 0, len(files))
	for _, file := range files {
		entries = append(entries, vectorcheckpoint.AtChecksum(file.Checksum, file.End, now))
	}
	if err := vectorcheckpoint.Write(staging, runtimeSourceID, entries); err != nil {
		return err
	}
	plan := vectorcheckpoint.NewPlan(logPath, files, entries, nil, func(f vectorcheckpoint.File) int64 { return f.End })
	if len(inventory) > 0 {
		if err := vectorcheckpoint.Write(staging, inventorySourceID, inventory); err != nil {
			return err
		}
	}
	if err := writeConnection(staging, connection{OrganizationID: orgID, Origin: &plan.Origin}); err != nil {
		return err
	}
	if err := os.RemoveAll(dataDir); err != nil {
		return err
	}
	return os.Rename(staging, dataDir)
}

func writeConnection(dataDir string, c connection) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(dataDir, connectionFileName), data, 0o600)
}

// settleConnection writes plan, made by connectionPlan for the connection rec records (nil: one an
// older Beacon kept, which this records), into dataDir: the checkpoints the forwarder needs before
// it runs and the origin, as they stand once the forwarder has stopped (Plan.Apply). An older
// Beacon's empty disk buffers go with it; the caller has made sure they are empty
// (legacyQueuedEvents). The forwarder must be stopped.
func settleConnection(dataDir, orgID string, rec *connection, plan vectorcheckpoint.Plan, now time.Time) error {
	applied, err := plan.Apply(dataDir, runtimeSourceID, now)
	if err != nil {
		return err
	}
	if rec != nil && !applied.OriginChanged() {
		return nil
	}
	if err := os.RemoveAll(filepath.Join(dataDir, legacyBufferDir)); err != nil {
		return err
	}
	return writeConnection(dataDir, connection{OrganizationID: orgID, Origin: &applied.Origin})
}

// legacyQueuedEvents is how many events the disk buffers an older forwarder config kept in dataDir
// still hold unsent. That forwarder moved its checkpoints past a line once the line was in its
// buffer, so these events are in nothing else. A ledger that cannot be read is an error, never
// taken for empty.
func legacyQueuedEvents(dataDir string) (int64, error) {
	ledgers, err := readLegacyLedgers(dataDir)
	if err != nil {
		return 0, err
	}
	var queued int64
	for _, l := range ledgers {
		if l.next > l.acknowledged+1 {
			queued += int64(l.next - l.acknowledged - 1)
		}
	}
	return queued, nil
}

// legacyLedger is one disk buffer's Vector disk buffer v2 ledger (buffer.db): the id of the next
// record the writer will write and, eight bytes on, the id of the last record the reader had
// acknowledged.
type legacyLedger struct{ next, acknowledged uint64 }

// readLegacyLedgers reads the ledger of every disk buffer an older forwarder config kept in
// dataDir, by path.
func readLegacyLedgers(dataDir string) (map[string]legacyLedger, error) {
	paths, err := filepath.Glob(filepath.Join(dataDir, legacyBufferDir, "v2", "*", "buffer.db"))
	if err != nil {
		return nil, err
	}
	ledgers := make(map[string]legacyLedger, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if len(data) != 24 {
			return nil, fmt.Errorf("%s is not a Vector disk buffer ledger this Beacon can read; remove %s to discard what it holds", path, filepath.Dir(path))
		}
		ledgers[path] = legacyLedger{next: binary.LittleEndian.Uint64(data[0:8]), acknowledged: binary.LittleEndian.Uint64(data[16:24])}
	}
	return ledgers, nil
}

// legacyDrainWait bounds awaitLegacyQueue: longer than the older pack's longest batch timer (60 s,
// its inventory sink's), so working uploads send everything queued within it. A variable so tests
// can shorten it.
var legacyDrainWait = 65 * time.Second

// awaitLegacyQueue waits, while the older forwarder in dataDir runs, until it has sent everything
// its disk buffers held when the wait began, or legacyDrainWait has passed. Its batches go out on
// their timers (10 s runtime, 60 s inventory), and a graceful stop waits for those timers too,
// longer than service managers let a stop take (launchd 20 s, the Windows service 30 s, the
// supervised Windows forwarder 10 s), so a stop alone would often be cut short with the queue
// still full. After this wait the stop has at most what arrived during it left to send. It decides
// nothing: the check after the stop does, and a ledger that cannot be read ends the wait.
func awaitLegacyQueue(dataDir string) {
	start, err := readLegacyLedgers(dataDir)
	if err != nil {
		return
	}
	deadline := time.Now().Add(legacyDrainWait)
	for {
		now, err := readLegacyLedgers(dataDir)
		if err != nil {
			return
		}
		sent := true
		for path, was := range start {
			if l, ok := now[path]; ok && l.acknowledged+1 < was.next {
				sent = false
			}
		}
		if sent || !time.Now().Before(deadline) {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// LegacyForwarderRunning reports whether the endpoint's forwarder still runs the config of an
// earlier Beacon version, which kept a disk buffer: its data directory records no connection and
// holds that buffer. A reconcile switches it over once a stop leaves the buffer empty.
func LegacyForwarderRunning(userMode bool) bool {
	dataDir := DataDir(userMode)
	if _, rec, _ := connectionState(dataDir, nil); rec != nil {
		return false
	}
	_, err := os.Stat(filepath.Join(dataDir, legacyBufferDir))
	return err == nil
}

// LegacyQueuedEvents is legacyQueuedEvents for the endpoint's forwarder: what a forwarder an older
// Beacon set up has in its disk buffer right now. While it runs, events wait there for their batch
// as a matter of course; only what a stop leaves behind keeps it from being switched over. Zero
// when there is none or it cannot be read.
func LegacyQueuedEvents(userMode bool) int64 {
	queued, _ := legacyQueuedEvents(DataDir(userMode))
	return queued
}

// errLegacyQueue is why a connection an older Beacon kept was not switched over to this pack: once
// stopped, its forwarder still had events in its disk buffer, or what the buffer holds cannot be
// read (err).
type errLegacyQueue struct {
	events int64
	err    error
}

func (e errLegacyQueue) Error() string {
	if e.err != nil {
		return "kept the forwarder's previous config: " + e.held()
	}
	return fmt.Sprintf("kept the forwarder's previous config: %s, so it runs that config again to send them; the next `beacon endpoint repair`, upgrade or connect switches it over once a stop leaves nothing queued", e.held())
}

// held says what the older forwarder's disk buffers held once it was stopped.
func (e errLegacyQueue) held() string {
	if e.err != nil {
		return fmt.Sprintf("could not tell whether the forwarder an earlier Beacon version set up still has events queued on disk: %v", e.err)
	}
	return fmt.Sprintf("stopped, the forwarder an earlier Beacon version set up still had %d events queued on disk that it could not send", e.events)
}

// checkLegacyQueue returns errLegacyQueue when the older forwarder's buffers in dataDir hold
// anything, or cannot be read. The forwarder must be stopped: a running one always has events
// waiting for their batch, and a graceful stop sends what it can.
func checkLegacyQueue(dataDir string) error {
	queued, err := legacyQueuedEvents(dataDir)
	if err != nil || queued > 0 {
		return errLegacyQueue{events: queued, err: err}
	}
	return nil
}

// keptConfigFits reports whether the config an older Beacon wrote forwards as a connect with these
// settings would: the same privacy mode, the same metadata hash where it applies, the same runtime
// log and the same ingest URL. Only then may connect leave it running, and record the connection,
// in place of the config it renders.
func keptConfigFits(userMode bool, previous *Enrollment, privacyMode, metadataHash, ingestURL, logPath string) bool {
	oldPrivacy, _ := managedprivacy.Normalize(previous.PrivacyMode)
	oldHash, _ := asymptoteobserve.NormalizeMetadataHash(previous.MetadataHash)
	oldLog := endpointconfig.Default(userMode, "").LogPath
	if cfg, err := endpointconfig.Load(userMode); err == nil && cfg.LogPath != "" {
		oldLog = cfg.LogPath
	}
	return oldPrivacy == privacyMode && (privacyMode != managedprivacy.MetadataOnly || oldHash == metadataHash) &&
		oldLog == logPath && strings.TrimRight(previous.IngestURL, "/") == strings.TrimRight(ingestURL, "/")
}

// refuseReshapingLegacyQueue refuses, before enrollment changes anything, a connect that would
// change how a connection an older Beacon made forwards (privacy mode, metadata hash or runtime log)
// while its forwarder still has events queued on disk: they were written as the old settings say,
// and the old config, the only one that can send them, cannot record the new ones. The queue is
// read only after a graceful stop, which sends what it can, and the forwarder is started again
// either way; a queue that cannot be read refuses too. Connecting with the old settings lets the
// events go first.
func refuseReshapingLegacyQueue(userMode bool, previous *Enrollment, privacyMode, metadataHash, logPath string, manager Forwarder) error {
	if previous == nil {
		return nil
	}
	dataDir := DataDir(userMode)
	if _, rec, ok := connectionState(dataDir, previous); !ok || rec != nil {
		return nil
	}
	if _, err := os.Stat(filepath.Join(dataDir, legacyBufferDir)); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if keptConfigFits(userMode, previous, privacyMode, metadataHash, previous.IngestURL, logPath) {
		return nil
	}
	if manager.Status().Running {
		awaitLegacyQueue(dataDir)
		if err := manager.Unload(); err != nil {
			return fmt.Errorf("could not stop the forwarder to see whether it still has events queued on disk: %w", err)
		}
		defer func() { _ = manager.Load() }()
	}
	queued, err := legacyQueuedEvents(dataDir)
	switch {
	case err != nil:
		return fmt.Errorf("could not tell whether the forwarder an earlier Beacon version set up still has events queued on disk, which this connect would send under other settings: %w; connect with its settings, or remove %s to discard what it holds", err, filepath.Join(dataDir, legacyBufferDir))
	case queued > 0:
		oldPrivacy, _ := managedprivacy.Normalize(previous.PrivacyMode)
		oldHash, _ := asymptoteobserve.NormalizeMetadataHash(previous.MetadataHash)
		return fmt.Errorf("the forwarder an earlier Beacon version set up still has %d events queued on disk that it could not send, written for %s; connect with its settings (privacy mode, metadata hash and log path) first so they are sent, change them once a connect or repair has switched the forwarder over, or remove %s to discard them",
			queued, managedprivacy.LabelWithHash(oldPrivacy, oldHash), filepath.Join(dataDir, legacyBufferDir))
	}
	return nil
}

// unconfirmedBackfill is where in the staged backfill at logPath the lines Beacon Cloud has not
// confirmed start, and how long the file is; offset == size when everything was confirmed or there
// is no staged file.
func unconfirmedBackfill(dataDir, logPath string) (offset, size int64, err error) {
	path := BackfillLogPath(logPath)
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, 0, nil
	}
	if err != nil {
		return 0, 0, err
	}
	id, err := vectorcheckpoint.DevInode(path)
	if err != nil {
		return 0, 0, err
	}
	entries, err := vectorcheckpoint.Read(dataDir, backfillSourceID)
	if err != nil {
		return 0, 0, err
	}
	for _, entry := range entries {
		if fp := entry.Decode(); fp.DevInode != nil && *fp.DevInode == id {
			offset = entry.Position
		}
	}
	return min(offset, info.Size()), info.Size(), nil
}

// forwardLedgers is ForwardLedgerName: each organization's last connection, by organization id.
type forwardLedgers struct {
	Organizations map[string]*forwardLedger `json:"organizations"`
}

// forwardLedger is what one connection had confirmed when it ended.
type forwardLedger struct {
	// Runtime lists every runtime log file there was when the connection ended. Lines before
	// Confirmed were confirmed. Lines from Confirmed to End were recorded while connected and never
	// confirmed, so the next connection stages them. Lines past End, and in a file not listed, were
	// recorded while not connected, so only its session-store history is staged.
	Runtime []ledgerFile `json:"runtime"`
	// Inventory is the inventory source's checkpoints, which the next connection resumes from.
	Inventory []vectorcheckpoint.Checkpoint `json:"inventory,omitempty"`
	// Lines says forwardLedgerLinesPath holds staged lines Beacon Cloud had not confirmed.
	Lines bool `json:"lines,omitempty"`
}

type ledgerFile struct {
	Checksum uint64 `json:"checksum"`
	// Start is where the connection started in the file, so Beacon Cloud has the lines from Start
	// to Confirmed. A ledger an older Beacon wrote has none: which lines before Confirmed were sent
	// is unknown.
	Start     *int64 `json:"start,omitempty"`
	Confirmed int64  `json:"confirmed"`
	End       int64  `json:"end"`
}

func loadForwardLedgers(logPath string) (*forwardLedgers, error) {
	path := ForwardLedgerPath(logPath)
	ledgers := &forwardLedgers{Organizations: map[string]*forwardLedger{}}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ledgers, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, ledgers); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if ledgers.Organizations == nil {
		ledgers.Organizations = map[string]*forwardLedger{}
	}
	return ledgers, nil
}

func (l *forwardLedgers) save(logPath string) error {
	if len(l.Organizations) == 0 {
		return removeIfExists(ForwardLedgerPath(logPath))
	}
	data, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return atomicfile.Write(ForwardLedgerPath(logPath), data, 0o600)
}

// ledgerConnection writes the ledger of the connection the data directory holds, for org, and then
// deletes the connection's state, the staged backfill with it, so nothing ledgers it twice. The
// forwarder must be stopped, so its checkpoints are final. The staged lines Beacon Cloud had not
// confirmed are moved, or copied when part of the file was confirmed, beside the ledger; the runtime
// log is described by positions, never copied.
//
// It can be run again after it stopped anywhere, and ends where one complete run would: the entry
// is saved before the staged lines are moved, and the data directory, which says the connection is
// still to be ledgered, is removed last. A live connection's organization has no entry (startForwarding
// deletes it), so an entry that says it has lines while the staged file is gone is an earlier run of
// this one that moved them.
func ledgerConnection(dataDir, logPath, org string, rec *connection) error {
	plan, err := connectionPlan(dataDir, logPath, rec)
	if err != nil {
		return err
	}
	ledger := &forwardLedger{Runtime: make([]ledgerFile, 0, len(plan.Files))}
	for i, file := range plan.Files {
		// A file the origin does not list was written after the connection started: all of it was
		// the connection's.
		start := min(plan.Origin.Starts[file.Checksum], plan.Positions[i])
		ledger.Runtime = append(ledger.Runtime, ledgerFile{Checksum: file.Checksum, Start: &start, Confirmed: plan.Positions[i], End: file.End})
	}
	if ledger.Inventory, err = vectorcheckpoint.Read(dataDir, inventorySourceID); err != nil {
		return err
	}
	offset, size, err := unconfirmedBackfill(dataDir, logPath)
	if err != nil {
		return err
	}
	ledgers, err := loadForwardLedgers(logPath)
	if err != nil {
		return err
	}
	lines := forwardLedgerLinesPath(logPath, org)
	moved := false
	if earlier := ledgers.Organizations[org]; earlier != nil && earlier.Lines && size == 0 {
		if _, err := os.Stat(BackfillLogPath(logPath)); errors.Is(err, os.ErrNotExist) {
			_, err := os.Stat(lines)
			moved = err == nil
		}
	}
	ledger.Lines = offset < size || moved
	if len(ledger.Runtime) > 0 || ledger.Lines || len(ledger.Inventory) > 0 {
		ledgers.Organizations[org] = ledger
	} else {
		delete(ledgers.Organizations, org)
	}
	if err := ledgers.save(logPath); err != nil {
		return err
	}
	switch {
	case offset < size:
		if err := keepUnconfirmedLines(BackfillLogPath(logPath), offset, lines); err != nil {
			return err
		}
	case !moved:
		if err := os.Remove(lines); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := RemoveBackfill(logPath); err != nil {
		return err
	}
	return os.RemoveAll(dataDir)
}

// keepUnconfirmedLines puts the part of the staged file from offset on at dst: the file itself when
// nothing in it was confirmed, a copy of its tail otherwise.
func keepUnconfirmedLines(staged string, offset int64, dst string) error {
	if offset == 0 {
		return os.Rename(staged, dst)
	}
	src, err := os.Open(staged)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	err = tmp.Chmod(0o600)
	if err == nil {
		_, err = io.Copy(tmp, io.NewSectionReader(src, offset, 1<<62))
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(name, dst)
	}
	if err != nil {
		_ = os.Remove(name)
	}
	return err
}

// RemoveForwardLedger deletes every organization's ledger beside the runtime log at logPath.
func RemoveForwardLedger(logPath string) error {
	if logPath == "" {
		return nil
	}
	paths, _ := filepath.Glob(filepath.Join(filepath.Dir(logPath), forwardLedgerLinesPattern))
	var problems []error
	for _, path := range append(paths, ForwardLedgerPath(logPath)) {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			problems = append(problems, err)
		}
	}
	return errors.Join(problems...)
}

// forwarding is what Connect hands startForwarding.
type forwarding struct {
	userMode bool
	logPath  string
	dataDir  string
	// previous is the enrollment on disk before this connect, nil for none.
	previous *Enrollment
	orgID    string
	// backfill, when set, stages the session-store history the agents wrote before the connection.
	backfill *ConnectBackfill
	manager  Forwarder
	out      io.Writer
	now      time.Time
}

// startForwarding settles where the forwarder starts, before it (re)starts, and stages what has to
// reach Beacon Cloud from before that point. It returns what it staged, nil when it staged nothing.
//
// A connect that goes on with the connection the data directory holds (same organization) changes
// nothing: every source resumes where Beacon Cloud last confirmed, whatever this connect changed
// about how lines are written, and the staged backfill finishes where it was. Only what a
// forwarder of this pack needs before it runs is written, with it stopped (settleConnection): the
// origin of a connection an older Beacon kept, or checkpoints for files the recorded origin covers
// that have none. While the older forwarder of such a connection still has events in its disk
// buffer, it returns errLegacyQueue and changes nothing, and that forwarder keeps its config.
//
// Any other connect starts a new connection at the current end of the runtime log and stages, for an
// organization whose earlier connection left a ledger, what that connection never had confirmed and
// the session-store history written since it ended; for any other organization, the session-store
// history of the backfill window. A connection to another organization that the data directory
// still holds is ledgered first, as a disconnect would, so a later connect back to it loses nothing.
func startForwarding(f forwarding) (*BackfillResult, error) {
	org, rec, exists := connectionState(f.dataDir, f.previous)
	if exists && org == f.orgID {
		if rec == nil {
			// The older forwarder keeps moving lines into its disk buffer while it runs, so the
			// buffer is known to be empty only once it is stopped; it is given its batch window
			// to send what is queued first, which a stop cut short by its service manager may not.
			if f.manager.Status().Running {
				awaitLegacyQueue(f.dataDir)
			}
			if err := stopForwarder(f); err != nil {
				return nil, err
			}
			if err := checkLegacyQueue(f.dataDir); err != nil {
				return nil, err
			}
		}
		plan, err := connectionPlan(f.dataDir, f.logPath, rec)
		if err != nil {
			return nil, fmt.Errorf("could not read where the forwarder's connection is: %w", err)
		}
		if !plan.Needed() {
			return nil, nil
		}
		if rec != nil && plan.RewritesCheckpoints() {
			if err := stopForwarder(f); err != nil {
				return nil, err
			}
		}
		if err := settleConnection(f.dataDir, f.orgID, rec, plan, f.now); err != nil {
			return nil, fmt.Errorf("could not record where the forwarder's connection is: %w", err)
		}
		return nil, nil
	}
	if exists && rec == nil {
		if queued, err := legacyQueuedEvents(f.dataDir); err == nil && queued > 0 {
			fmt.Fprintf(f.out, "%d events the forwarder had queued on disk for the previous organization were not sent: this connect replaced that organization's key.\n", queued)
		}
	}
	if err := stopForwarder(f); err != nil {
		return nil, err
	}
	if exists {
		if err := ledgerConnection(f.dataDir, f.logPath, org, rec); err != nil {
			return nil, fmt.Errorf("could not record what the forwarder sent to the previous organization: %w", err)
		}
	}
	ledgers, err := loadForwardLedgers(f.logPath)
	if err != nil {
		return nil, fmt.Errorf("could not read what an earlier connection forwarded: %w", err)
	}
	ledger := ledgers.Organizations[f.orgID]
	files, err := vectorcheckpoint.RetainedFiles(f.logPath)
	if err != nil {
		return nil, err
	}
	plan := stagePlan{files: files, ledger: ledger}
	if ledger != nil && ledger.Lines {
		plan.ledgerLines = forwardLedgerLinesPath(f.logPath, f.orgID)
	}
	if f.backfill != nil {
		plan.history = &f.backfill.Options
	}
	staged, err := stageConnection(f.logPath, plan)
	if err != nil {
		if ledger != nil {
			// What the earlier connection never had confirmed is in nothing else, so the connect
			// stops here and a retry stages it again.
			return nil, fmt.Errorf("could not stage what an earlier connection never had confirmed: %w", err)
		}
		fmt.Fprintf(f.out, "Session backfill was not staged: %v\n", err)
		staged = nil
	}
	var inventory []vectorcheckpoint.Checkpoint
	if ledger != nil {
		inventory = ledger.Inventory
	}
	if err := recordConnection(f.dataDir, f.orgID, f.logPath, files, inventory, f.now); err != nil {
		return nil, fmt.Errorf("could not record where the forwarder's connection starts: %w", err)
	}
	if ledger != nil {
		delete(ledgers.Organizations, f.orgID)
		err = errors.Join(ledgers.save(f.logPath), removeIfExists(forwardLedgerLinesPath(f.logPath, f.orgID)))
		if err != nil {
			fmt.Fprintf(f.out, "Could not update the forwarding ledger %s: %v\n", ForwardLedgerPath(f.logPath), err)
		}
	}
	return staged, nil
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// stopForwarder stops an installed forwarder so its checkpoints are final and nothing writes them
// while connect does.
func stopForwarder(f forwarding) error {
	if !forwarderInstalled(f.userMode, f.manager) {
		return nil
	}
	if err := f.manager.Unload(); err != nil {
		return fmt.Errorf("could not stop the forwarder to settle where it resumes: %w", err)
	}
	return nil
}

// ledgerDisconnect ledgers the connection the forwarder's data directory holds and deletes its
// state, for disconnect. The forwarder must already be stopped. Without a connection there is
// nothing to write, and the ledgers earlier disconnects wrote stay as they are.
func ledgerDisconnect(userMode bool, logPath string) error {
	if logPath == "" {
		return nil
	}
	enrollment, err := LoadEnrollment(userMode)
	if err != nil && !errors.Is(err, ErrNotEnrolled) {
		return err
	}
	org, rec, ok := connectionState(DataDir(userMode), enrollment)
	if !ok {
		return nil
	}
	return ledgerConnection(DataDir(userMode), logPath, org, rec)
}

// UnsentBytes is how much of what the forwarder of the connection enrollment belongs to reads Beacon
// Cloud has not confirmed: runtime log lines past its checkpoints, the rest of the staged backfill,
// and the inventory log past its checkpoint. Zero when there is no connection, or its state cannot
// be read (a system endpoint's, by anyone but root).
func UnsentBytes(userMode bool, logPath string, enrollment *Enrollment) int64 {
	dataDir := DataDir(userMode)
	_, rec, ok := connectionState(dataDir, enrollment)
	if !ok || logPath == "" {
		return 0
	}
	var total int64
	if plan, err := connectionPlan(dataDir, logPath, rec); err == nil {
		for i, file := range plan.Files {
			total += file.End - plan.Positions[i]
		}
	}
	if offset, size, err := unconfirmedBackfill(dataDir, logPath); err == nil {
		total += size - offset
	}
	if inventory, ok, err := vectorcheckpoint.ReadFile(InventoryLogPath(logPath)); err == nil && ok {
		entries, _ := vectorcheckpoint.Read(dataDir, inventorySourceID)
		total += inventory.End - min(vectorcheckpoint.ByChecksum(entries)[inventory.Checksum], inventory.End)
	}
	return total
}
