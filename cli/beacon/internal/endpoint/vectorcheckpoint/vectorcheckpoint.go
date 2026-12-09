// Package vectorcheckpoint reads and writes the read positions Vector's file source keeps, and names
// runtime log files the way it does, for the forwarders Beacon runs with Vector (Beacon Cloud and
// Sentinel). With end-to-end acknowledgements those positions are exactly what the destination has
// accepted, so they are the forwarder's record of what it sent.
//
// A position may only be written while the forwarder is stopped: a running Vector writes its own
// over it.
package vectorcheckpoint

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/atomicfile"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
)

// Checkpoint is one entry of the checkpoints.json Vector's file source keeps in
// <data_dir>/<source id>/: the position up to which the file with that fingerprint is done. The
// fingerprint stays raw so a kind this package does not read survives a rewrite.
type Checkpoint struct {
	Fingerprint json.RawMessage `json:"fingerprint"`
	Position    int64           `json:"position"`
	Modified    time.Time       `json:"modified"`
}

type checkpointFile struct {
	Version     string       `json:"version"`
	Checkpoints []Checkpoint `json:"checkpoints"`
}

// Fingerprint is the two fingerprint kinds Beacon's sources use: first_lines_checksum (the runtime
// and inventory logs) and dev_inode (Beacon Cloud's staged backfill).
type Fingerprint struct {
	Checksum *uint64    `json:"first_lines_checksum,omitempty"`
	DevInode *[2]uint64 `json:"dev_inode,omitempty"`
}

// Decode decodes the entry's fingerprint; a kind it does not know decodes empty.
func (c Checkpoint) Decode() Fingerprint {
	var fp Fingerprint
	_ = json.Unmarshal(c.Fingerprint, &fp)
	return fp
}

// AtChecksum is a checkpoint at position for the file whose first-line checksum is sum.
func AtChecksum(sum uint64, position int64, at time.Time) Checkpoint {
	raw, _ := json.Marshal(Fingerprint{Checksum: &sum})
	return Checkpoint{Fingerprint: raw, Position: position, Modified: at.UTC()}
}

// AtDevInode is a checkpoint at position for the file with device and inode numbers id.
func AtDevInode(id [2]uint64, position int64, at time.Time) Checkpoint {
	raw, _ := json.Marshal(Fingerprint{DevInode: &id})
	return Checkpoint{Fingerprint: raw, Position: position, Modified: at.UTC()}
}

// Path is where the source's checkpoints are kept in dataDir.
func Path(dataDir, source string) string {
	return filepath.Join(dataDir, source, "checkpoints.json")
}

// ErrCorrupt reports a checkpoints file that exists but cannot be read as one.
var ErrCorrupt = errors.New("the checkpoints file cannot be read")

// Read reads a source's checkpoints; a source that has none yet has no file. A file that does not
// parse is ErrCorrupt.
func Read(dataDir, source string) ([]Checkpoint, error) {
	data, err := os.ReadFile(Path(dataDir, source))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var file checkpointFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrCorrupt, Path(dataDir, source), err)
	}
	return file.Checkpoints, nil
}

// Write replaces a source's checkpoints, in the format Vector reads.
func Write(dataDir, source string, entries []Checkpoint) error {
	path := Path(dataDir, source)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if entries == nil {
		entries = []Checkpoint{}
	}
	data, err := json.Marshal(checkpointFile{Version: "1", Checkpoints: entries})
	if err != nil {
		return err
	}
	return atomicfile.Write(path, data, 0o600)
}

// ByChecksum maps each checksum-fingerprinted file a source has a checkpoint for to its position.
func ByChecksum(entries []Checkpoint) map[uint64]int64 {
	out := make(map[uint64]int64, len(entries))
	for _, entry := range entries {
		if fp := entry.Decode(); fp.Checksum != nil {
			out[*fp.Checksum] = entry.Position
		}
	}
	return out
}

// Origin is where a forwarder's connection to its destination started in the runtime log: the log
// it was reading then, and for each file of that log that already existed (by Vector's checksum
// fingerprint, which follows a file through rotation and through the copy a log access switch
// makes), the position from which its lines are the connection's to send. A file of that log the
// origin does not list was written after the connection started, and all of it is the
// connection's. Files of any other log are not covered.
type Origin struct {
	LogPath string           `json:"log_path"`
	Starts  map[uint64]int64 `json:"starts"`
}

// Plan is what a file source's checkpoints have to say before a forwarder that reads every file it
// has no checkpoint for from its beginning runs on a runtime log: one rule, written into the
// checkpoints, for what the connection has done with each file.
type Plan struct {
	Files []File
	// Positions is, for each of Files, where the lines the source is done with end: its checkpoint
	// where it has one, and otherwise where the connection starts in the file.
	Positions []int64
	// Origin is the origin to record: the one the plan was made with when it covers the log, or a
	// new one for this log, starting each of its files where Positions does.
	Origin Origin

	entries       []Checkpoint
	seeds         []Checkpoint
	corrupt       bool
	originChanged bool

	logPath string
	origin  *Origin
	before  func(File) int64
}

// LoadPlan plans the source in dataDir for the runtime log at logPath. origin is the recorded one,
// nil for none. A file without a checkpoint starts where origin says when origin covers the log,
// and otherwise where before says: before is where a connection that starts now (or one that a
// forwarder recorded no origin for) is with a file that already exists. A checkpoints file that does
// not parse counts as none, and is replaced.
func LoadPlan(dataDir, source, logPath string, origin *Origin, before func(File) int64) (Plan, error) {
	files, err := RetainedFiles(logPath)
	if err != nil {
		return Plan{}, err
	}
	entries, err := Read(dataDir, source)
	corrupt := errors.Is(err, ErrCorrupt)
	if err != nil && !corrupt {
		return Plan{}, err
	}
	plan := NewPlan(logPath, files, entries, origin, before)
	plan.corrupt = corrupt
	return plan, nil
}

// NewPlan is LoadPlan for files and entries already read.
func NewPlan(logPath string, files []File, entries []Checkpoint, origin *Origin, before func(File) int64) Plan {
	covered := origin != nil && origin.LogPath == logPath
	known := ByChecksum(entries)
	plan := Plan{Files: files, Positions: make([]int64, len(files)), entries: entries, originChanged: !covered, logPath: logPath, origin: origin, before: before}
	for i, file := range files {
		if position, ok := known[file.Checksum]; ok {
			plan.Positions[i] = min(position, file.End)
			continue
		}
		var start int64
		switch {
		case !covered:
			start = min(before(file), file.End)
		default:
			start = min(origin.Starts[file.Checksum], file.End)
		}
		plan.Positions[i] = start
		if start > 0 {
			plan.seeds = append(plan.seeds, AtChecksum(file.Checksum, start, time.Time{}))
		}
	}
	if covered {
		plan.Origin = *origin
	} else {
		plan.Origin = Origin{LogPath: logPath, Starts: make(map[uint64]int64, len(files))}
		for i, file := range files {
			plan.Origin.Starts[file.Checksum] = plan.Positions[i]
		}
	}
	return plan
}

// Needed reports whether the checkpoints or the origin have to change before the forwarder runs:
// a file the connection is not to read from its beginning has no checkpoint, the checkpoints file
// does not parse, or the origin does not cover the log. Steady state needs nothing.
func (p Plan) Needed() bool {
	return len(p.seeds) > 0 || p.corrupt || p.originChanged
}

// OriginChanged reports whether Origin differs from the origin the plan was made with.
func (p Plan) OriginChanged() bool { return p.originChanged }

// RewritesCheckpoints reports whether Apply writes the source's checkpoints, which a running
// Vector would overwrite from memory: only then must the forwarder be stopped. Recording a changed
// origin alone touches no file Vector writes.
func (p Plan) RewritesCheckpoints() bool { return len(p.seeds) > 0 || p.corrupt }

// Apply writes the plan into the source's checkpoints in dataDir: the ones the source has, and one
// at its start for every file that needs one. Vector must not be running: it rewrites its
// checkpoints from memory. A plan made while Vector ran is older than the checkpoints it saves when
// it stops, so Apply plans again from the files and checkpoints as they are now, with the same
// origin and rule, and returns that plan, whose Origin is the one to record: what Vector saved is
// never written over, and only files that still have no checkpoint get one.
func (p Plan) Apply(dataDir, source string, now time.Time) (Plan, error) {
	fresh, err := LoadPlan(dataDir, source, p.logPath, p.origin, p.before)
	if err != nil || !fresh.RewritesCheckpoints() {
		return fresh, err
	}
	entries := slices.Clone(fresh.entries)
	if fresh.corrupt {
		entries = nil
	}
	for _, seed := range fresh.seeds {
		seed.Modified = now.UTC()
		entries = append(entries, seed)
	}
	return fresh, Write(dataDir, source, entries)
}

// crc64ECMA182 is the table of CRC-64/ECMA-182 as Vector computes it: polynomial 0x42F0E1EBA9EA3693,
// not reflected, no initial value or final XOR. hash/crc64 only computes the reflected variant.
var crc64ECMA182 = func() (table [256]uint64) {
	const poly = 0x42F0E1EBA9EA3693
	for i := range table {
		crc := uint64(i) << 56
		for range 8 {
			if crc&(1<<63) != 0 {
				crc = crc<<1 ^ poly
			} else {
				crc <<= 1
			}
		}
		table[i] = crc
	}
	return table
}()

func crc64Checksum(data []byte) uint64 {
	var crc uint64
	for _, b := range data {
		crc = crc64ECMA182[byte(crc>>56)^b] ^ crc<<8
	}
	return crc
}

// File is one runtime log file as Beacon found it.
type File struct {
	Path string
	// Checksum is how Vector's file source names the file (its default first_lines_checksum
	// fingerprint: CRC-64/ECMA-182 of the first line and its newline), which follows the file
	// through rotation and through the copy that switching to restricted log access makes.
	Checksum uint64
	// End is just past its last complete line.
	End int64
	// Index is its place in the rotation: 0 for the live log, n for path.n.
	Index int
}

// RetainedFiles lists the runtime log at logPath and every archive it keeps, oldest first, leaving
// out a file without a complete line, which Vector cannot name or read yet either.
func RetainedFiles(logPath string) ([]File, error) {
	paths := writer.RetainedLogPaths(logPath)
	var files []File
	for i := len(paths) - 1; i >= 0; i-- {
		file, ok, err := ReadFile(paths[i])
		if err != nil {
			return nil, err
		}
		if ok {
			file.Index = i
			files = append(files, file)
		}
	}
	return files, nil
}

// ReadFile names the file at path; ok is false when it is missing or has no complete line.
func ReadFile(path string) (File, bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return File{}, false, nil
	}
	if err != nil {
		return File{}, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return File{}, false, err
	}
	sum, ok, err := firstLineChecksum(f)
	if err != nil || !ok {
		return File{}, false, err
	}
	end, err := lastLineEnd(f, info.Size())
	if err != nil {
		return File{}, false, err
	}
	return File{Path: path, Checksum: sum, End: end}, true, nil
}

// firstLineChecksum is Vector's checksum of f's first line; ok is false while it has none complete.
func firstLineChecksum(f *os.File) (sum uint64, ok bool, err error) {
	first, err := bufio.NewReader(io.NewSectionReader(f, 0, writer.MaxLineBytes)).ReadBytes('\n')
	if errors.Is(err, io.EOF) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return crc64Checksum(first), true, nil
}

// Open opens file where it is now: at the path it was listed under or, after a rotation, at the
// archive of logPath that holds it. Nil when the rotation has removed it.
func Open(logPath string, file File) (*os.File, error) {
	for _, path := range append([]string{file.Path}, writer.RetainedLogPaths(logPath)...) {
		f, err := os.Open(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if sum, ok, err := firstLineChecksum(f); err == nil && ok && sum == file.Checksum {
			return f, nil
		}
		_ = f.Close()
	}
	return nil, nil
}

// lastLineEnd is the offset just past the last newline in the first size bytes of f.
func lastLineEnd(f *os.File, size int64) (int64, error) {
	buf := make([]byte, 64*1024)
	for end := size; end > 0; {
		start := max(end-int64(len(buf)), 0)
		chunk := buf[:end-start]
		if _, err := f.ReadAt(chunk, start); err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		if i := bytes.LastIndexByte(chunk, '\n'); i >= 0 {
			return start + int64(i) + 1, nil
		}
		end = start
	}
	return 0, nil
}
