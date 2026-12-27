package dshsession

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonl"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/jsonmap"

	"github.com/klauspost/compress/zstd"
)

type Store struct {
	DSHHome     string
	SessionsDir string
}

func DefaultDSHHome() (string, error) {
	if value := strings.TrimSpace(os.Getenv("DSH_HOME")); value != "" {
		return value, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	if strings.TrimSpace(home) == "" {
		return "", errors.New("home directory is empty")
	}
	return filepath.Join(home, ".dsh"), nil
}

func NewStore(dshHome string) (*Store, error) {
	root := strings.TrimSpace(dshHome)
	if root == "" {
		def, err := DefaultDSHHome()
		if err != nil {
			return nil, err
		}
		root = def
	}
	return &Store{DSHHome: root, SessionsDir: filepath.Join(root, "sessions")}, nil
}

func (s *Store) Exists() bool {
	info, err := sessionfs.Stat(s.SessionsDir)
	return err == nil && info.IsDir()
}

func (s *Store) List() ([]SessionRef, error) {
	type candidate struct {
		dir        string
		path       string
		compressed bool
	}
	byDir := map[string]candidate{}
	dirs := 0
	files := 0
	err := sessionfs.WalkDir(s.SessionsDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			dirs++
			if dirs > MaxDirectories {
				return filepath.SkipDir
			}
			return nil
		}
		files++
		if files > MaxFiles {
			return filepath.SkipAll
		}
		compressed, ok := classifySessionFile(d.Name())
		if !ok {
			return nil
		}
		dir := filepath.Dir(path)
		prior, exists := byDir[dir]
		// One directory can hold both spellings; the compressed frame is the one DSH
		// writes, and it wins whichever order the walk visits them in.
		if !exists || compressed || !prior.compressed {
			byDir[dir] = candidate{dir: dir, path: path, compressed: compressed}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read DeepSeek sessions directory: %w", err)
	}
	refs := make([]SessionRef, 0, len(byDir))
	for _, item := range byDir {
		info, err := sessionfs.Stat(item.path)
		if err != nil || info.IsDir() {
			continue
		}
		ref := SessionRef{
			ID:            filepath.Base(item.dir),
			Path:          item.path,
			Dir:           item.dir,
			DSHHome:       s.DSHHome,
			ModTimeUnixMS: info.ModTime().UnixMilli(),
			SizeBytes:     info.Size(),
			Compressed:    item.compressed,
		}
		if meta := s.readMeta(ref); meta != nil {
			ref.Meta = meta
			if strings.TrimSpace(meta.ID) != "" {
				ref.ID = meta.ID
			}
		}
		refs = append(refs, ref)
	}
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].ModTimeUnixMS != refs[j].ModTimeUnixMS {
			return refs[i].ModTimeUnixMS < refs[j].ModTimeUnixMS
		}
		return refs[i].Path < refs[j].Path
	})
	return refs, nil
}

func (s *Store) Read(ref SessionRef) ([]Record, Stats, error) {
	var reader io.Reader
	var stats Stats
	data, err := readSessionBytes(ref)
	if err != nil {
		return nil, stats, err
	}
	if ref.Compressed {
		plain, partial, err := decodeZstdFrames(data)
		if err != nil {
			return nil, stats, err
		}
		stats.PartialFrame = partial
		stats.PartialTail = partial
		reader = bytes.NewReader(plain)
	} else {
		reader = bytes.NewReader(data)
	}
	records, lineStats, err := decodeRecords(reader)
	lineStats.PartialFrame = stats.PartialFrame
	if lineStats.PartialFrame {
		lineStats.PartialTail = true
	}
	return records, lineStats, err
}

func (s *Store) readMeta(ref SessionRef) *SessionMeta {
	records, _, err := s.Read(ref)
	if err != nil {
		return nil
	}
	meta := &SessionMeta{}
	for _, record := range records {
		switch record.Kind {
		case "session":
			meta.ID = jsonmap.FirstText(record.Data, "id", "sessionId", "session_id")
			meta.CWD = jsonmap.FirstText(record.Data, "cwd", "workingDirectory", "working_directory")
			meta.ParentSessionID = jsonmap.FirstText(record.Data, "parentSession", "parent_session", "parentSessionId")
			meta.Origin = jsonmap.FirstText(record.Data, "origin")
		case "session/title":
			meta.Title = jsonmap.FirstText(record.Data, "title")
		case "user/message":
			if meta.FirstPrompt == "" && userMessageFromPerson(record.Data) {
				meta.FirstPrompt = strings.TrimSpace(userMessageText(record.Data))
			}
		case "request/header":
			meta.Model = requestHeaderModel(record.Data)
		}
		if meta.ID != "" && meta.CWD != "" && meta.Title != "" && meta.Model != "" {
			break
		}
	}
	if meta.ID == "" && meta.CWD == "" && meta.ParentSessionID == "" && meta.Origin == "" && meta.Title == "" && meta.FirstPrompt == "" && meta.Model == "" {
		return nil
	}
	return meta
}

// readSessionBytes reads a session file. A plain file is held only up to
// maxDecodedBytes, the same ceiling a compressed session may decode to.
func readSessionBytes(ref SessionRef) ([]byte, error) {
	if ref.Compressed {
		return sessionfs.ReadFile(ref.Path)
	}
	f, err := sessionfs.Open(ref.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	limit := maxDecodedBytes
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if uint64(len(data)) > limit {
		return nil, fmt.Errorf("%w (%d bytes)", errSessionTooLarge, limit)
	}
	return data, nil
}

func decodeRecords(r io.Reader) ([]Record, Stats, error) {
	var records []Record
	read, err := jsonl.Decode(r, MaxLineBytes, false, func(line []byte, n int) error {
		record, err := decodeRecord(line, n)
		if err != nil {
			return err
		}
		records = append(records, *record)
		return nil
	})
	stats := Stats{Lines: read.Lines, Decoded: len(records), Malformed: read.Malformed, PartialTail: read.PartialTail, FirstError: read.FirstError}
	return records, stats, err
}

var zstdMagic = []byte{0x28, 0xb5, 0x2f, 0xfd}

// MaxDecodedBytes caps what one compressed session file may decompress to, across all its frames.
// A zstd frame can expand by orders of magnitude, so without a cap a few kilobytes on disk could
// claim gigabytes of memory; a session past it is refused rather than read in part.
const MaxDecodedBytes = 256 << 20

// maxDecodedBytes is MaxDecodedBytes, a variable only so tests can make it small.
var maxDecodedBytes uint64 = MaxDecodedBytes

// errDecodedTooLarge reports a session file that decompresses past maxDecodedBytes.
var errDecodedTooLarge = errors.New("DeepSeek session decompresses past the size limit")

// errSessionTooLarge reports a plain session file larger than maxDecodedBytes.
// A compressed session is already refused at that decoded size; a plain one is
// the same bytes without the compression, and listing reads every session.
var errSessionTooLarge = errors.New("DeepSeek session exceeds the size limit")

func decodeZstdFrames(data []byte) ([]byte, bool, error) {
	limit := maxDecodedBytes
	// WithDecoderMaxMemory bounds each frame, so a frame stops decoding at the limit instead of
	// after allocating all of its declared or actual size; the running total below bounds the file.
	decoder, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(limit))
	if err != nil {
		return nil, false, err
	}
	defer decoder.Close()
	var out bytes.Buffer
	partial := false
	offset := 0
	for offset < len(data) {
		next := bytes.Index(data[offset:], zstdMagic)
		if next < 0 {
			partial = strings.TrimSpace(string(data[offset:])) != ""
			break
		}
		start := offset + next
		follow := bytes.Index(data[start+len(zstdMagic):], zstdMagic)
		end := len(data)
		if follow >= 0 {
			end = start + len(zstdMagic) + follow
		}
		decoded, err := decoder.DecodeAll(data[start:end], nil)
		if err != nil {
			// Checked before the partial-tail case, so an oversized last frame is refused rather
			// than mistaken for one DSH is still writing.
			if errors.Is(err, zstd.ErrDecoderSizeExceeded) || errors.Is(err, zstd.ErrWindowSizeExceeded) || errors.Is(err, zstd.ErrFrameSizeExceeded) {
				return nil, false, fmt.Errorf("%w (%d bytes)", errDecodedTooLarge, limit)
			}
			if follow < 0 {
				partial = true
				break
			}
			return nil, partial, fmt.Errorf("decode DeepSeek zstd frame: %w", err)
		}
		if uint64(out.Len())+uint64(len(decoded)) > limit {
			return nil, false, fmt.Errorf("%w (%d bytes)", errDecodedTooLarge, limit)
		}
		out.Write(decoded)
		offset = end
	}
	return out.Bytes(), partial, nil
}
