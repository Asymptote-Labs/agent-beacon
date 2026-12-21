package asymptoteobserve

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/filelock"
)

// RuntimeLogAppendHooks are a writer's own decisions inside the runtime log's lock. Both are
// optional; the endpoint CLI's backfill uses them for its byte budget and retention guard, which
// must be decided under the same lock every other writer takes. Each is given the line as it is
// written, which ScreenEndpointLine may have marked a repeat.
type RuntimeLogAppendHooks struct {
	// BeforeRotate runs after the duplicate check and before rotation. An error refuses the line
	// and is returned as is.
	BeforeRotate func(line []byte) error
	// AfterWrite runs with the open log once the line is written.
	AfterWrite func(f *os.File, line []byte)
}

// AppendRuntimeLogLine appends one finished line (newline included) to the runtime log at path:
// the one append every Beacon writer -- hook adapter, endpoint CLI, collector exporter and ingest
// extension -- shares, so they take the same lock, drop the same duplicates, mark the same repeats
// (ScreenEndpointLine), rotate the same way and settle the same file modes.
//
// The directory is created only where RuntimeLogDirCreatable allows; elsewhere a missing directory
// leaves the open to fail and the caller's fallbacks to handle it. A line that duplicates a recent
// one is dropped without error.
//
// A rotation that cannot happen now is deferred, never fatal, and the line is appended past the
// size limit for a later write to rotate. An unprivileged writer of a system log may not rename or
// delete in its directory: on POSIX it is root-owned 0755, and on Windows its ACL withholds those
// rights on purpose, since they would let a user redirect a SYSTEM write. And on Windows a reader
// holding the log open without delete sharing blocks the rename for everyone until it lets go.
// RotateRuntimeLog moves nothing in either case; returning its error would drop the line.
func AppendRuntimeLogLine(path string, line []byte, rotateBytes int64, rotateArchives int, hooks RuntimeLogAppendHooks) error {
	return AppendRuntimeLogLineContext(nil, path, line, rotateBytes, rotateArchives, hooks)
}

// AppendRuntimeLogLineContext is AppendRuntimeLogLine with a cancellable lock wait when ctx is
// non-nil. If ctx expires or is cancelled while waiting for the log's exclusive lock, it returns an
// error without writing the line rather than stalling indefinitely or pretending delivery succeeded.
func AppendRuntimeLogLineContext(ctx context.Context, path string, line []byte, rotateBytes int64, rotateArchives int, hooks RuntimeLogAppendHooks) error {
	if RuntimeLogDirCreatable(path) {
		_, dirMode, _ := RuntimeLogModes(path)
		if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
			return err
		}
	}
	lockPath := path + ".lock"
	lock, err := OpenRuntimeLogFile(lockPath, path, os.O_CREATE|os.O_RDWR)
	if err != nil {
		return err
	}
	var held *filelock.Lock
	if ctx != nil {
		held, err = filelock.ExclusiveContext(ctx, lock)
	} else {
		held, err = filelock.Exclusive(lock)
	}
	if err != nil {
		_ = lock.Close()
		return fmt.Errorf("acquiring runtime log lock %s: %w", lockPath, err)
	}
	// Unlock before closing: LIFO defer ordering means the close listed first runs last.
	defer lock.Close()
	defer held.Release()
	line, write := ScreenEndpointLine(path, line, EndpointDuplicateWindow)
	if !write {
		return nil
	}
	if hooks.BeforeRotate != nil {
		if err := hooks.BeforeRotate(line); err != nil {
			return err
		}
	}
	_ = RotateRuntimeLog(path, rotateBytes, rotateArchives, int64(len(line)))
	f, err := OpenRuntimeLogFile(path, path, os.O_APPEND|os.O_CREATE|os.O_WRONLY)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(line); err != nil {
		return err
	}
	if hooks.AfterWrite != nil {
		hooks.AfterWrite(f, line)
	}
	return nil
}
