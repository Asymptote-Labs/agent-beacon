package asymptote

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/atomicfile"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/vectorcheckpoint"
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
// The checkpoints leave three moments uncovered, and this file covers them:
//   - A new connection has no checkpoints. Connect records where it starts, the end of every runtime
//     log file, as the runtime source's checkpoints before the forwarder first runs
//     (recordConnection), so the forwarder reads every file it has no position for from its
//     beginning: such a file was written after the connection started.
//   - A connection an older Beacon made kept its checkpoints in Vector's way (a file read from its
//     end when it had none). Before this pack first runs on it, connect or reconcile records it
//     (adoptConnection), with the forwarder stopped, so no forwarder of this pack ever starts a file
//     at its end.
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

// connectionFileName, in the forwarder's data directory, records that connect or reconcile recorded
// where this connection starts, and for which organization.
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
	OrganizationID string `json:"organization_id"`
}

// connectionState says whose connection the forwarder's data directory holds: recorded when this
// Beacon recorded where it started, and otherwise, for a data directory an older Beacon's forwarder
// filled, the organization of the enrollment that is still on disk. ok is false when there is none;
// an empty data directory (connect makes one before Vector validates the config) holds none.
func connectionState(dataDir string, enrollment *Enrollment) (org string, recorded, ok bool) {
	data, err := os.ReadFile(filepath.Join(dataDir, connectionFileName))
	if err == nil {
		var c connection
		if json.Unmarshal(data, &c) == nil && c.OrganizationID != "" {
			return c.OrganizationID, true, true
		}
	}
	if entries, err := os.ReadDir(dataDir); err != nil || len(entries) == 0 || enrollment == nil || enrollment.OrganizationID == "" {
		return "", false, false
	}
	return enrollment.OrganizationID, false, true
}

// ConnectionRecorded reports whether the connection the forwarder's data directory holds was
// recorded by this Beacon (recordConnection or adoptConnection).
func ConnectionRecorded(userMode bool) bool {
	_, recorded, _ := connectionState(DataDir(userMode), nil)
	return recorded
}

// runtimePositions is, for each of files, where the lines the runtime source is done with end: its
// checkpoint where it has one. Without one, a recorded connection has not read the file at all (it
// was written since the connection started, and is read from its beginning), and a connection an
// older Beacon kept started it at its end, as the forwarder it ran did with every file it had no
// checkpoint for when it started. adoptConnection writes this rule into the checkpoints, so it is
// the one answer to "what has this connection done with this file".
func runtimePositions(entries []vectorcheckpoint.Checkpoint, files []vectorcheckpoint.File, recorded bool) []int64 {
	positions := vectorcheckpoint.ByChecksum(entries)
	out := make([]int64, len(files))
	for i, file := range files {
		switch position, ok := positions[file.Checksum]; {
		case ok:
			out[i] = min(position, file.End)
		case recorded:
			out[i] = 0
		default:
			out[i] = file.End
		}
	}
	return out
}

// confirmedRuntime is runtimePositions for the connection in dataDir.
func confirmedRuntime(dataDir string, files []vectorcheckpoint.File, recorded bool) ([]int64, error) {
	entries, err := vectorcheckpoint.Read(dataDir, runtimeSourceID)
	if err != nil {
		return nil, err
	}
	return runtimePositions(entries, files, recorded), nil
}

// recordConnection starts a new connection in dataDir: it replaces whatever the directory held with
// the end of every runtime log file as the runtime source's checkpoints, inventory as the inventory
// source's (nil reads the inventory log from its beginning), and the record of the connection. The
// directory is built beside and renamed into place, so a connect that fails part way leaves either
// the old state or the new one.
func recordConnection(dataDir, orgID string, files []vectorcheckpoint.File, inventory []vectorcheckpoint.Checkpoint, now time.Time) error {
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
	if len(inventory) > 0 {
		if err := vectorcheckpoint.Write(staging, inventorySourceID, inventory); err != nil {
			return err
		}
	}
	if err := writeConnection(staging, orgID); err != nil {
		return err
	}
	if err := os.RemoveAll(dataDir); err != nil {
		return err
	}
	return os.Rename(staging, dataDir)
}

func writeConnection(dataDir, orgID string) error {
	data, err := json.Marshal(connection{OrganizationID: orgID})
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(dataDir, connectionFileName), data, 0o600)
}

// adoptConnection records a connection an older Beacon's forwarder kept, so this pack, which reads a
// file without a checkpoint from its beginning, can run on it: every runtime log file without a
// checkpoint gets one where runtimePositions says the old forwarder is with it (its end), and the
// old disk buffers go. The forwarder must be stopped.
func adoptConnection(dataDir, orgID, logPath string, now time.Time) error {
	files, err := vectorcheckpoint.RetainedFiles(logPath)
	if err != nil {
		return err
	}
	if err := vectorcheckpoint.SeedAtEnd(dataDir, runtimeSourceID, files, func(vectorcheckpoint.File) bool { return true }, now); err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(dataDir, legacyBufferDir)); err != nil {
		return err
	}
	return writeConnection(dataDir, orgID)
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
	Checksum  uint64 `json:"checksum"`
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
func ledgerConnection(dataDir, logPath, org string, recorded bool) error {
	files, err := vectorcheckpoint.RetainedFiles(logPath)
	if err != nil {
		return err
	}
	confirmed, err := confirmedRuntime(dataDir, files, recorded)
	if err != nil {
		return err
	}
	ledger := &forwardLedger{Runtime: make([]ledgerFile, 0, len(files))}
	for i, file := range files {
		ledger.Runtime = append(ledger.Runtime, ledgerFile{Checksum: file.Checksum, Confirmed: confirmed[i], End: file.End})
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
// about how lines are written, and the staged backfill finishes where it was. Any other connect
// starts a new connection at the current end of the runtime log and stages, for an organization
// whose earlier connection left a ledger, what that connection never had confirmed and the
// session-store history written since it ended; for any other organization, the session-store
// history of the backfill window. A connection to another organization that the data directory
// still holds is ledgered first, as a disconnect would, so a later connect back to it loses nothing.
func startForwarding(f forwarding) (*BackfillResult, error) {
	org, recorded, exists := connectionState(f.dataDir, f.previous)
	if exists && org == f.orgID {
		if !recorded {
			if err := stopForwarder(f); err != nil {
				return nil, err
			}
			if err := adoptConnection(f.dataDir, f.orgID, f.logPath, f.now); err != nil {
				return nil, fmt.Errorf("could not record where the forwarder's connection started: %w", err)
			}
		}
		return nil, nil
	}
	if err := stopForwarder(f); err != nil {
		return nil, err
	}
	if exists {
		if err := ledgerConnection(f.dataDir, f.logPath, org, recorded); err != nil {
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
	if err := recordConnection(f.dataDir, f.orgID, files, inventory, f.now); err != nil {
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
	org, recorded, ok := connectionState(DataDir(userMode), enrollment)
	if !ok {
		return nil
	}
	return ledgerConnection(DataDir(userMode), logPath, org, recorded)
}

// UnsentBytes is how much of what the forwarder of the connection enrollment belongs to reads Beacon
// Cloud has not confirmed: runtime log lines past its checkpoints, the rest of the staged backfill,
// and the inventory log past its checkpoint. Zero when there is no connection, or its state cannot
// be read (a system endpoint's, by anyone but root).
func UnsentBytes(userMode bool, logPath string, enrollment *Enrollment) int64 {
	dataDir := DataDir(userMode)
	_, recorded, ok := connectionState(dataDir, enrollment)
	if !ok || logPath == "" {
		return 0
	}
	var total int64
	if files, err := vectorcheckpoint.RetainedFiles(logPath); err == nil {
		if confirmed, err := confirmedRuntime(dataDir, files, recorded); err == nil {
			for i, file := range files {
				total += file.End - confirmed[i]
			}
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
