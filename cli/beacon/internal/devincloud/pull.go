package devincloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/objectkey"
)

// Uploader uploads one session's full JSONL snapshot to a destination (GCS).
type Uploader interface {
	Upload(ctx context.Context, objectName string, data []byte) error
}

// PullOptions configures a single pull sweep.
type PullOptions struct {
	Print     bool      // print mapped events as JSON to Out (dry run)
	Out       io.Writer // where --print writes (defaults handled by caller)
	Write     bool      // append new events to the local runtime JSONL
	LogPath   string    // runtime JSONL path (resolved by caller)
	UserMode  bool      // writer user/system mode
	StatePath string    // dedup state file (empty = no persistence)

	Upload       Uploader // optional GCS uploader
	UploadPrefix string   // GCS object prefix (e.g. "agent-traces")

	// ForceRefresh fetches messages for every session regardless of the
	// updated_at/status skip (dedup still prevents duplicate emits). Use it for
	// backfills, or if the API is observed to add messages without bumping
	// updated_at — the incremental signal this connector relies on.
	ForceRefresh bool

	// RotateBytes is the size the runtime log rotates at while the pull writes it; zero is the
	// default (sessionsync.Options.RotateBytes).
	RotateBytes int64
}

// Summary reports what a sweep did.
type Summary struct {
	Sessions        int
	SessionsChanged int
	EventsEmitted   int
	Uploaded        int
	Errors          int
	sessionsync.Retention
}

// PullOnce performs one sweep: list sessions, fetch messages for changed
// sessions, map to Beacon events, emit new ones (print/write), and upload each
// changed session's full snapshot. State makes it idempotent across runs.
//
// It is the sessionsync sweep every session collector runs: the state is saved
// however the sweep ends, since events are appended as each session is
// processed and a later failure must not make the next sweep write them again;
// one bad session does not block the rest of the org; and a sweep that would
// rotate its own output out of the local view of the log stops writing there.
//
// What stops is the local log alone. A pull that uploads goes on through every
// session for its snapshot, which is built from the session itself and never
// from what reached the log, so the local view filling up cannot keep an org's
// sessions out of GCS. The sessions it did not finish writing locally keep
// their cursors, and the next pull writes the rest. The stop is in the returned
// error and the summary (RetentionLimited) either way.
func PullOnce(ctx context.Context, client *Client, opts PullOptions) (sum Summary, err error) {
	sessions, err := client.ListSessions(ctx)
	if err != nil {
		return sum, err
	}
	sink := opts.sink()
	local := &localLog{sink: sink}
	res, err := sessionsync.Sweep[Session, State]{
		State:     stateFile,
		StatePath: opts.StatePath,
		// A pull has no window, so it needs no modification time.
		SweepEmpty: true,
		Label: func(s Session) string {
			return asymptoteobserve.HarnessDisplayName(Provider) + " session " + s.SessionID
		},
		Collect: func(state *State, s Session) (bool, error) {
			ss := state.get(s.SessionID)
			// Skip sessions already finalized, or unchanged since the last sweep.
			// "Unchanged" relies on updated_at as the session's last-modified signal
			// (new messages bump it); --full-resync (ForceRefresh) bypasses both
			// skips when that assumption can't be trusted or for a backfill. A session
			// whose snapshot still needs uploading (e.g. upload was disabled on an
			// earlier run and is now enabled) is never skipped on the upload account.
			if !opts.ForceRefresh {
				uploadSatisfied := opts.Upload == nil || ss.UploadedAt == s.UpdatedAt
				// SyncedAt == updated_at means a prior sweep FULLY processed this
				// exact cursor; a partial failure leaves SyncedAt unadvanced so the
				// session is retried rather than treated as complete.
				fullySynced := ss.SyncedAt == s.UpdatedAt && ss.Status == s.Status
				if (ss.Done || fullySynced) && uploadSatisfied {
					return false, nil
				}
				// Once the local log has stopped, a session is read only for a snapshot
				// it still owes. One whose snapshot is current at this cursor waits for
				// the pull that writes it locally, which uploads it again with whatever
				// changed besides updated_at (its status).
				if local.stopped != nil && uploadSatisfied {
					return false, nil
				}
			}
			// A session that fails keeps its change cursor unadvanced so it is retried
			// next sweep (dedup prevents re-emitting already-written events).
			return true, processSession(ctx, client, s, ss, opts, local, &sum)
		},
		Sink: sink,
	}.Run(sessions)
	sum.Sessions, sum.Errors, sum.Retention = res.Listed, res.Errors, res.Retention
	// A pull without uploads stopped the sweep itself, which put the stop in res and err. One
	// that uploads went on past it, so the stop is reported here.
	if local.stopped != nil && opts.Upload != nil {
		sum.RetentionLimited = sum.RetentionLimited || errors.Is(local.stopped, writer.ErrRetentionWindowFull)
		err = errors.Join(err, local.stopped)
	}
	return sum, err
}

// localLog is the pull's appends to the local runtime log. The first append the
// sink refuses for retention or budget (sessionsync.Stopped) stops them all: every
// later one is refused with the same error, so the log never holds a later
// session's events ahead of an earlier one's it left out, and the next pull writes
// both in order.
type localLog struct {
	sink    sessionsync.Sink
	stopped error
}

func (l *localLog) emit(event schema.Event) error {
	if l.stopped != nil {
		return l.stopped
	}
	err := l.sink.Emit(event)
	if sessionsync.Stopped(err) {
		l.stopped = err
	}
	return err
}

// processSession fetches and emits one session's events. State (UpdatedAt /
// Status / Done) is advanced only on full success, so a partial failure causes
// a retry on the next sweep.
//
// When the local log stops (localLog), a pull without uploads returns the stop,
// which ends the sweep. One with uploads still uploads the session's snapshot
// and returns nil, so the sweep goes on to the next session; the session keeps
// the cursor of what reached the log, and the next pull writes the rest.
func processSession(ctx context.Context, client *Client, s Session, ss *SessionState, opts PullOptions, local *localLog, sum *Summary) error {
	// Mark this session incomplete until the whole sweep succeeds, so any early
	// return below leaves it eligible for retry on the next sweep.
	ss.SyncedAt = 0

	msgs, err := client.SessionMessages(ctx, s.SessionID)
	if err != nil {
		return fmt.Errorf("messages: %w", err)
	}
	sort.SliceStable(msgs, func(i, j int) bool { return msgs[i].CreatedAt < msgs[j].CreatedAt })

	mapped := MapSession(s, msgs)
	sum.SessionsChanged++

	// written says every event the session owes the local log reached it. A stop
	// while uploading clears it and goes on to the upload; any other failure, or a
	// stop with nothing to upload, ends the session here.
	written := true
	stoppedLocally := func(err error) bool {
		if !sessionsync.Stopped(err) || opts.Upload == nil {
			return false
		}
		written = false
		return true
	}
	for _, me := range mapped {
		if ss.Emitted[me.DedupID] {
			continue
		}
		if err := local.emit(me.Event); err != nil {
			if stoppedLocally(err) {
				break
			}
			return err
		}
		ss.Emitted[me.DedupID] = true
		sum.EventsEmitted++
	}

	// session.ended is emitted once per observed terminal episode: only when the
	// session is terminal and we have not already emitted an end since it was
	// last seen active. Observing a non-terminal status resets the flag so a
	// genuine resume-then-end emits a fresh end. This avoids both missing
	// re-ends after a resume and spurious ends on metadata-only updated_at bumps.
	terminal := IsTerminal(s.Status)
	if terminal {
		// The end follows every event before it in the log, so a session whose
		// events did not all reach it writes its end on the pull that writes them.
		if written && !ss.EndedEmitted {
			if err := local.emit(EndedEvent(s)); err == nil {
				ss.EndedEmitted = true
				sum.EventsEmitted++
			} else if !stoppedLocally(err) {
				return err
			}
		}
	} else {
		ss.EndedEmitted = false
	}

	if opts.Upload != nil {
		// The GCS object is the full per-session snapshot, so it always includes
		// the ended event while the session is terminal (idempotent overwrite).
		snapshot := make([]MappedEvent, 0, len(mapped)+1)
		snapshot = append(snapshot, mapped...)
		if terminal {
			snapshot = append(snapshot, MappedEvent{Event: EndedEvent(s)})
		}
		data, err := marshalEvents(snapshot)
		if err != nil {
			return err
		}
		obj := ObjectName(opts.UploadPrefix, Provider, s.UserID, s.SessionID)
		if err := opts.Upload.Upload(ctx, obj, data); err != nil {
			return fmt.Errorf("upload: %w", err)
		}
		ss.UploadedAt = s.UpdatedAt
		sum.Uploaded++
	}
	if !written {
		return nil
	}

	ss.UpdatedAt = s.UpdatedAt
	ss.Status = s.Status
	ss.SyncedAt = s.UpdatedAt // fully processed this cursor
	// A final session (finished/expired) can never resume, so stop polling it.
	// Suspended stays pollable in case it resumes.
	if IsFinal(s.Status) {
		ss.Done = true
	}
	return nil
}

// sink is where the sweep's events go, guarded so it never rotates its own output out of the local
// view of the runtime log.
func (o PullOptions) sink() sessionsync.Sink {
	opts := sessionsync.Options{Print: o.Print, Out: o.Out, Write: o.Write, LogPath: o.LogPath, UserMode: o.UserMode, RotateBytes: o.RotateBytes}
	opts.GuardRetention()
	return opts.Sink()
}

// marshalEvents builds the per-session JSONL snapshot for upload. Events are prepared as the local
// writer prepares its lines -- action named, then redaction, truncation and size controls -- so
// the GCS snapshot never carries more raw content than the local log, and names what it names.
func marshalEvents(mapped []MappedEvent) ([]byte, error) {
	var buf []byte
	for _, me := range mapped {
		event := asymptoteobserve.PrepareEventForWrite(me.Event, asymptoteobserve.DefaultMaxEventBytes, asymptoteobserve.EventSanitizeOptions{RedactSecrets: true})
		data, err := json.Marshal(event)
		if err != nil {
			return nil, err
		}
		buf = append(buf, data...)
		buf = append(buf, '\n')
	}
	return buf, nil
}

// ObjectName builds the GCS object path, matching the layout used by the
// in-sandbox hook providers: {prefix}/provider=.../user_id=.../run_id=.../runtime.jsonl
func ObjectName(prefix, provider, userID, sessionID string) string {
	parts := objectkey.CleanParts(prefix)
	parts = append(parts, "provider="+defaultIfEmpty(objectkey.CleanPart(provider), "unknown"))
	parts = append(parts, "user_id="+defaultIfEmpty(objectkey.CleanPart(userID), "unknown"))
	parts = append(parts, "run_id="+defaultIfEmpty(objectkey.CleanPart(sessionID), "unknown"))
	parts = append(parts, "runtime.jsonl")
	return path.Join(parts...)
}

func defaultIfEmpty(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
