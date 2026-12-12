package selfhost

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// The ingest contract is the one each device's Vector forwarder already speaks to Beacon Cloud
// (asymptote/pack/vector.toml.tmpl): newline-delimited runtime lines, gzip, a device key as the
// bearer, and a 2xx only once the batch is durably accepted, since the forwarder's checkpoints
// advance on that answer.

const (
	// maxIngestBody bounds one decompressed batch. The forwarder sends at most 5 MB.
	maxIngestBody = 64 << 20
	// maxIngestLine bounds one event.
	maxIngestLine = 8 << 20
)

// runtimeLog is the one runtime log every device's events are appended to, so every reader of a
// local Beacon log (the dashboard, trace search, scan, token usage) reads all machines at once.
// A line is appended exactly as the device sent it.
type runtimeLog struct {
	mu          sync.Mutex
	path        string
	rotateBytes int64
	archives    int
	// seen holds a digest of every event id in the log and its kept archives, one set per file:
	// seen[0] is the live file and seen[i] archive i. A forwarder resends a batch it got no answer
	// for, and a device that connects again resends its backfill. A file's set goes when the file
	// is pruned, so the sets hold only the history the server still keeps.
	seen []map[[12]byte]struct{}
}

func openRuntimeLog(path string, rotateBytes int64, archives int) (*runtimeLog, error) {
	l := &runtimeLog{path: path, rotateBytes: rotateBytes, archives: archives}
	if err := l.prune(); err != nil {
		return nil, err
	}
	for i := 0; i <= archives; i++ {
		set := map[[12]byte]struct{}{}
		if err := indexFile(l.archivePath(i), set); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		l.seen = append(l.seen, set)
	}
	return l, nil
}

// archivePath is the live log for i 0 and archive i otherwise, as the rotation names them.
func (l *runtimeLog) archivePath(i int) string {
	if i == 0 {
		return l.path
	}
	return fmt.Sprintf("%s.%d", l.path, i)
}

// prune deletes the archives past the ones the server keeps. The rotation keeps at least
// asymptoteobserve.DefaultRuntimeLogRotateArchives whatever it is given, for a device's forwarding
// queue; the server forwards nothing, and its readers see only the newest archives
// (writer.LocalViewArchives), so an archive past l.archives would hold history no one can read.
func (l *runtimeLog) prune() error {
	files, err := filepath.Glob(l.path + ".*")
	if err != nil {
		return err
	}
	for _, file := range files {
		n, err := strconv.Atoi(strings.TrimPrefix(file, l.path+"."))
		if err != nil || n <= l.archives {
			continue
		}
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (l *runtimeLog) has(digest [12]byte) bool {
	for _, set := range l.seen {
		if _, ok := set[digest]; ok {
			return true
		}
	}
	return false
}

func indexFile(file string, set map[[12]byte]struct{}) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	reader := bufio.NewReaderSize(f, 1<<20)
	for {
		line, err := reader.ReadBytes('\n')
		if id := eventID(line); id != "" {
			set[idDigest(id)] = struct{}{}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func idDigest(id string) [12]byte {
	sum := sha256.Sum256([]byte(id))
	var out [12]byte
	copy(out[:], sum[:])
	return out
}

type lineHead struct {
	Event struct {
		ID     string `json:"id"`
		Action string `json:"action"`
	} `json:"event"`
	Harness struct {
		Name string `json:"name"`
	} `json:"harness"`
	Session struct {
		ID string `json:"id"`
	} `json:"session"`
	Share struct {
		Visibility string `json:"visibility"`
	} `json:"share"`
}

func eventID(line []byte) string {
	if len(bytes.TrimSpace(line)) == 0 {
		return ""
	}
	var head lineHead
	if json.Unmarshal(line, &head) != nil {
		return ""
	}
	return head.Event.ID
}

type appendResult struct {
	Accepted   int `json:"accepted"`
	Duplicates int `json:"duplicates"`
	Rejected   int `json:"rejected"`
	shares     []lineHead
}

// append writes the lines that are JSON objects and not already in the log, in one write.
func (l *runtimeLog) append(lines [][]byte) (appendResult, error) {
	var result appendResult
	var buf bytes.Buffer
	var fresh [][12]byte
	l.mu.Lock()
	defer l.mu.Unlock()
	inBatch := map[[12]byte]struct{}{}
	for _, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var head lineHead
		if line[0] != '{' || json.Unmarshal(line, &head) != nil {
			result.Rejected++
			continue
		}
		if head.Event.ID != "" {
			digest := idDigest(head.Event.ID)
			if l.has(digest) {
				result.Duplicates++
				continue
			}
			if _, dup := inBatch[digest]; dup {
				result.Duplicates++
				continue
			}
			inBatch[digest] = struct{}{}
			fresh = append(fresh, digest)
		}
		if head.Event.Action == asymptoteobserve.ActionShareRequested {
			result.shares = append(result.shares, head)
		}
		buf.Write(line)
		buf.WriteByte('\n')
		result.Accepted++
	}
	if buf.Len() == 0 {
		return result, nil
	}
	before := fileSize(l.path)
	if err := asymptoteobserve.RotateRuntimeLog(l.path, l.rotateBytes, l.archives, int64(buf.Len())); err != nil {
		return result, err
	}
	// A rotation moved the live file to archive 1 and each archive one along; the digests move
	// with their files, and the archive pushed past the kept ones is deleted with its digests.
	if before > 0 && fileSize(l.path) < before {
		l.seen = append([]map[[12]byte]struct{}{{}}, l.seen...)[:l.archives+1]
		if err := l.prune(); err != nil {
			return result, err
		}
	}
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return result, err
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		f.Close()
		return result, err
	}
	if err := f.Close(); err != nil {
		return result, err
	}
	for _, digest := range fresh {
		l.seen[0][digest] = struct{}{}
	}
	return result, nil
}

func fileSize(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	return info.Size()
}

// deviceAuth resolves the request's device key. 401 is what the CLI's status check reads as a
// revoked key.
func (s *Server) deviceAuth(w http.ResponseWriter, r *http.Request) (Device, bool) {
	device, ok := s.store.deviceForKey(bearer(r), s.now())
	if !ok {
		writeError(w, http.StatusUnauthorized, "the device key is missing or revoked")
		return Device{}, false
	}
	return device, true
}

// readLines reads a newline-delimited body, undoing gzip, within the batch and line bounds.
func readLines(w http.ResponseWriter, r *http.Request) ([][]byte, int, error) {
	var reader io.Reader = http.MaxBytesReader(w, r.Body, maxIngestBody)
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip") {
		zr, err := gzip.NewReader(reader)
		if err != nil {
			return nil, http.StatusBadRequest, errors.New("the body is not gzip")
		}
		defer zr.Close()
		reader = zr
	}
	body, err := io.ReadAll(io.LimitReader(reader, maxIngestBody+1))
	if err != nil {
		return nil, http.StatusBadRequest, errors.New("the body could not be read")
	}
	if len(body) > maxIngestBody {
		return nil, http.StatusRequestEntityTooLarge, errors.New("the batch is too large")
	}
	lines := bytes.Split(body, []byte{'\n'})
	for _, line := range lines {
		if len(line) > maxIngestLine {
			return nil, http.StatusRequestEntityTooLarge, errors.New("an event is too large")
		}
	}
	return lines, 0, nil
}

func (s *Server) handleIngestRuntime(w http.ResponseWriter, r *http.Request) {
	device, ok := s.deviceAuth(w, r)
	if !ok {
		return
	}
	lines, status, err := readLines(w, r)
	if err != nil {
		writeError(w, status, err.Error())
		return
	}
	result, err := s.log.append(lines)
	if err != nil {
		// Not accepted: the forwarder keeps its checkpoint and sends the batch again.
		writeError(w, http.StatusServiceUnavailable, "the server could not store the batch")
		return
	}
	s.store.touchDevice(device.ID, result.Accepted, 0, s.now())
	for _, request := range result.shares {
		s.autoShare(request)
	}
	if result.Accepted > 0 {
		s.findings.invalidate()
	}
	writeJSON(w, http.StatusOK, result)
}

// handleIngestInventory keeps the endpoint inventory each device reports: appended to the
// inventory log beside the runtime log, and the newest heartbeat and snapshot of each device on
// their own. Nothing on the server reads them yet: the dashboard's Agent Inventory scans the
// machine it runs on, so the server does not serve it.
func (s *Server) handleIngestInventory(w http.ResponseWriter, r *http.Request) {
	device, ok := s.deviceAuth(w, r)
	if !ok {
		return
	}
	lines, status, err := readLines(w, r)
	if err != nil {
		writeError(w, status, err.Error())
		return
	}
	var buf bytes.Buffer
	accepted := 0
	latest := map[string][]byte{}
	for _, line := range lines {
		line = bytes.TrimSpace(line)
		var head lineHead
		if len(line) == 0 || line[0] != '{' || json.Unmarshal(line, &head) != nil {
			continue
		}
		buf.Write(line)
		buf.WriteByte('\n')
		accepted++
		if action := head.Event.Action; action == "inventory.heartbeat" || action == "inventory.snapshot" {
			latest[strings.TrimPrefix(action, "inventory.")] = line
		}
	}
	if accepted > 0 {
		s.inventoryMu.Lock()
		path := filepath.Join(filepath.Dir(s.logPath), "inventory_state.jsonl")
		err := asymptoteobserve.RotateRuntimeLog(path, 64<<20, 3, int64(buf.Len()))
		if err == nil {
			var f *os.File
			if f, err = os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
				_, err = f.Write(buf.Bytes())
				if closeErr := f.Close(); err == nil {
					err = closeErr
				}
			}
		}
		for kind, line := range latest {
			if err == nil {
				err = writeFileAtomic(filepath.Join(s.opts.DataDir, "inventory", device.ID+"."+kind+".json"), line)
			}
		}
		s.inventoryMu.Unlock()
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "the server could not store the batch")
			return
		}
	}
	s.store.touchDevice(device.ID, 0, accepted, s.now())
	writeJSON(w, http.StatusOK, map[string]int{"accepted": accepted})
}

// handleIngestBackfill takes the counts a connect reports about the history it staged.
func (s *Server) handleIngestBackfill(w http.ResponseWriter, r *http.Request) {
	device, ok := s.deviceAuth(w, r)
	if !ok {
		return
	}
	var report struct {
		SessionCount int `json:"session_count"`
		EventCount   int `json:"event_count"`
	}
	if !readJSON(w, r, &report) {
		return
	}
	s.store.recordBackfill(device.ID, report.SessionCount, report.EventCount, s.now())
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleIngestHealth is the credential check `beacon endpoint status` makes.
func (s *Server) handleIngestHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	device, ok := s.deviceAuth(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "device_id": device.ID})
}
