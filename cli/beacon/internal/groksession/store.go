package groksession

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionfs"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const maxLineBytes = 1024*1024 - 1

// maxUpdateLineBytes bounds one updates.jsonl line, far above maxLineBytes: the tool_call_update
// that completes a call carries the call's output several times over -- as text in content and
// rawOutput.output_for_prompt, and in rawOutput.output as an array of byte values, four or so
// characters a byte -- so a command printing a few hundred kilobytes writes a line past a megabyte,
// and dropping it loses the call's result and exit code. At this cap a call's output can run to
// about ten megabytes. A line is held in memory only while it is parsed, and only the fields Beacon
// maps are kept (rawOutput is reduced to its exit code).
const maxUpdateLineBytes = 64*1024*1024 - 1

type Store struct {
	Dir string
}

func DefaultSessionsDir() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return filepath.Join(".", ".grok", "sessions")
	}
	return filepath.Join(home, ".grok", "sessions")
}

func NewStore(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultSessionsDir()
	}
	return &Store{Dir: dir}, nil
}

func (s *Store) Exists() bool {
	info, err := sessionfs.Stat(s.Dir)
	return err == nil && info.IsDir()
}

func (s *Store) List() ([]SessionRef, error) {
	entries, err := sessionfs.ReadDir(s.Dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var refs []SessionRef
	for _, project := range entries {
		if !project.IsDir() {
			continue
		}
		workspace, err := url.PathUnescape(project.Name())
		if err != nil {
			workspace = project.Name()
		}
		projectDir := filepath.Join(s.Dir, project.Name())
		sessions, err := sessionfs.ReadDir(projectDir)
		if err != nil {
			continue
		}
		for _, session := range sessions {
			if !session.IsDir() {
				continue
			}
			sourcePath := filepath.Join(projectDir, session.Name())
			// updates.jsonl is the session's own record of its conversation, so a session that
			// has it is a session whether or not chat_history.jsonl is there beside it.
			updatesPath := filepath.Join(sourcePath, "updates.jsonl")
			if !fileExists(filepath.Join(sourcePath, "summary.json")) || (!fileExists(filepath.Join(sourcePath, "chat_history.jsonl")) && !fileExists(updatesPath)) {
				continue
			}
			ref := SessionRef{ID: session.Name(), Workspace: workspace, SourcePath: sourcePath}
			if info, err := sessionfs.Stat(sourcePath); err == nil {
				ref.ModTimeUnixMS = info.ModTime().UnixMilli()
			}
			// Appending to updates.jsonl changes neither the directory's time nor summary.json, so
			// its own time is what says a streamed reply has grown since the last sweep.
			if info, err := sessionfs.Stat(updatesPath); err == nil && info.ModTime().UnixMilli() > ref.ModTimeUnixMS {
				ref.ModTimeUnixMS = info.ModTime().UnixMilli()
			}
			if summary, err := readJSONFile[Summary](filepath.Join(sourcePath, "summary.json")); err == nil {
				ref.Summary = summary
				if ts := parseMillis(summary.UpdatedAt); ts > ref.ModTimeUnixMS {
					ref.ModTimeUnixMS = ts
				}
				if summary.CurrentModelID == "" && summary.SessionSummary == "" && summary.GeneratedTitle == "" && summary.HeadBranch == "" && summary.SessionKind == "" {
					ref.Summary = nil
				}
			}
			refs = append(refs, ref)
		}
	}
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].ModTimeUnixMS == refs[j].ModTimeUnixMS {
			return refs[i].ID < refs[j].ID
		}
		return refs[i].ModTimeUnixMS < refs[j].ModTimeUnixMS
	})
	return refs, nil
}

func (s *Store) Read(ref SessionRef) (SessionData, Stats, error) {
	data := SessionData{Ref: ref, TerminalLogs: map[string]string{}}
	var stats Stats
	if prompt, err := readJSONFile[PromptContext](filepath.Join(ref.SourcePath, "prompt_context.json")); err == nil {
		data.Prompt = prompt
		if prompt.WorkingDirectory != "" {
			data.Ref.Workspace = prompt.WorkingDirectory
		}
	}
	chat, chatLines, malformed, err := readJSONLines[ChatMessage](filepath.Join(ref.SourcePath, "chat_history.jsonl"), maxLineBytes)
	stats.Malformed = malformed
	if err != nil {
		return data, stats, err
	}
	data.Chat, data.ChatLines = chat, chatLines
	lifecycle, lifecycleLines, malformed, err := readJSONLines[LifecycleEvent](filepath.Join(ref.SourcePath, "events.jsonl"), maxLineBytes)
	stats.Malformed += malformed
	if err != nil {
		return data, stats, err
	}
	data.Lifecycle = lifecycle
	data.LifecycleLines = lifecycleLines
	updates, updatesLines, malformed, err := readJSONLines[Update](filepath.Join(ref.SourcePath, "updates.jsonl"), maxUpdateLineBytes)
	stats.Malformed += malformed
	if err != nil {
		return data, stats, err
	}
	data.Updates, data.UpdatesLines = updates, updatesLines
	if ref.Summary == nil {
		if summary, err := readJSONFile[Summary](filepath.Join(ref.SourcePath, "summary.json")); err == nil {
			data.Ref.Summary = summary
		}
	}
	if err := readTerminalLogs(filepath.Join(ref.SourcePath, "terminal"), data.TerminalLogs); err != nil {
		return data, stats, err
	}
	return data, stats, nil
}

func readJSONFile[T any](path string) (*T, error) {
	data, err := sessionfs.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &out, nil
}

// readJSONLines parses one of a session's JSONL files, returning the records, the number of lines
// it scanned, how many of them did not parse, and whether the file could be read at all.
//
// The line count is reported separately from len(records) and the two are not interchangeable: a
// blank or unparseable line advances the count without producing a record. The collector compares
// the count against its line cursor to notice a file that was rewritten shorter, and using the
// record count there would read a single malformed line as a rewrite.
//
// A file that is simply not there is not an error -- events.jsonl and updates.jsonl are optional,
// and a session without one is an ordinary session, not a broken one. Any other open failure is
// returned, so a sweep that could not read a log says so instead of reporting a successful read of
// nothing: the collector decides what to do with its cursor from the number of lines a file holds,
// and a read failure that looks like an empty file is a read failure that looks like a rewrite.
//
// A line longer than limit bytes is counted as malformed without being held in memory.
func readJSONLines[T any](path string, limit int) ([]T, int, int, error) {
	f, err := sessionfs.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, 0, nil
		}
		return nil, 0, 0, fmt.Errorf("read %s: %w", path, err)
	}
	defer f.Close()
	var out []T
	malformed := 0
	lineNo := 0
	br := bufio.NewReaderSize(f, 64*1024)
	for {
		raw, status, readErr := readLine(br, limit)
		if status == lineEOF {
			break
		}
		if status == lineError {
			return out, lineNo, malformed, fmt.Errorf("read %s: %w", path, readErr)
		}
		// Index is the physical line number rather than the position among the lines that parsed.
		// Grok appends to these files while a session runs, so a sweep can catch a line that is only
		// half written; it is counted as malformed now and parses on the next sweep. Numbering by
		// parse position would renumber every line after it once it parsed, and the collector's
		// cursor -- which is a line number -- would skip or repeat records it had already read.
		lineNo++
		if status == lineOversized {
			malformed++
			continue
		}
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			continue
		}
		var item T
		if err := json.Unmarshal(line, &item); err != nil {
			malformed++
			continue
		}
		switch v := any(&item).(type) {
		case *ChatMessage:
			v.Index = lineNo
		case *LifecycleEvent:
			v.Index = lineNo
		case *Update:
			v.Index = lineNo
		}
		out = append(out, item)
	}
	return out, lineNo, malformed, nil
}

func readTerminalLogs(dir string, logs map[string]string) error {
	entries, err := sessionfs.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".log") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		data, err := sessionfs.ReadFile(path)
		if err != nil {
			continue
		}
		callID := strings.TrimSuffix(entry.Name(), ".log")
		if idx := strings.LastIndex(callID, "-"); idx > len("call-") {
			callID = callID[:idx]
		}
		logs[callID] = string(data)
	}
	return nil
}

func fileExists(path string) bool {
	info, err := sessionfs.Stat(path)
	return err == nil && !info.IsDir()
}

type lineStatus int

const (
	lineOK        lineStatus = iota
	lineOversized            // longer than the limit, consumed and discarded
	lineEOF
	lineError
)

// readLine reads one line from br, as bufio.Scanner did, except that a line longer than limit is
// consumed without being held in memory and reported as oversized, so the lines after it are still
// read. An unterminated last line is returned like any other.
func readLine(br *bufio.Reader, limit int) ([]byte, lineStatus, error) {
	var buf []byte
	oversized := false
	for {
		chunk, err := br.ReadSlice('\n')
		if oversized || len(buf)+len(bytes.TrimSuffix(chunk, []byte("\n"))) > limit {
			oversized, buf = true, nil
		} else {
			buf = append(buf, chunk...)
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if oversized {
				return nil, lineOversized, nil
			}
			if len(buf) > 0 {
				return bytes.TrimSuffix(buf, []byte("\r")), lineOK, nil
			}
			return nil, lineEOF, nil
		case err != nil:
			return nil, lineError, err
		}
		if oversized {
			return nil, lineOversized, nil
		}
		return bytes.TrimSuffix(bytes.TrimSuffix(buf, []byte("\n")), []byte("\r")), lineOK, nil
	}
}
