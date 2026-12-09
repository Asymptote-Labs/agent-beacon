package piformat

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionwindow"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

type CollectOptions struct {
	SessionsDir string
	// ArtifactsDir is the root of subagent transcripts; "" is the runtime's default, which is none
	// for a runtime without ArtifactsSubdir.
	ArtifactsDir string
	StatePath    string
	Write        bool
	LogPath      string
	UserMode     bool
	Print        bool
	Out          io.Writer
	// Since, when set, limits the sweep to sessions modified at or after it, newest first. Older
	// sessions are not read and their cursors do not move, so a later sync still collects them.
	// The install-time backfill sets it; an ordinary sync leaves it zero.
	Since time.Time
	// Budget, when set, caps the bytes this sweep may append. The sweep stops at the first event
	// that does not fit and returns writer.ErrBudgetSpent, with cursors past only what was written.
	Budget *writer.Budget
	// RotateBytes is the size the runtime log rotates at while this sweep writes it; zero is
	// writer.DefaultRotateBytes.
	RotateBytes int64

	// guard keeps the sweep from rotating its own output out of the log; CollectOnce sets it.
	guard *writer.RetentionGuard
}

type Summary struct {
	Sessions        int `json:"sessions"`
	SessionsChanged int `json:"sessions_changed"`
	EventsEmitted   int `json:"events_emitted"`
	Errors          int `json:"errors"`
	MalformedLines  int `json:"malformed_lines"`
	sessionsync.Retention
}

// CollectOnce sweeps the runtime's transcripts once, emitting what each has gained since its
// cursor.
func (r Runtime) CollectOnce(opts CollectOptions) (summary Summary, err error) {
	store, err := r.NewStore(opts.SessionsDir, opts.ArtifactsDir)
	if err != nil {
		return summary, err
	}
	all, err := store.List()
	if err != nil {
		return summary, err
	}
	refs := sessionwindow.Recent(all, opts.Since, func(r SessionRef) int64 { return r.ModTimeMS })
	summary.Sessions = len(refs)
	if len(refs) == 0 {
		return summary, nil
	}
	stateFile := r.stateFile()
	state, err := stateFile.Load(opts.StatePath)
	if err != nil {
		return summary, err
	}
	defer func() {
		if saveErr := stateFile.Save(opts.StatePath, state); saveErr != nil && err == nil {
			err = fmt.Errorf("save %s collector state: %w", r.Name, saveErr)
		}
	}()

	var errs []error
	opts.guard = sessionsync.NewRetentionGuard(opts.Print, opts.Write)
	var stopErr error
	// The transcripts a fork's parentSession can name by session id rather than by path.
	paths := map[string]string{}
	for _, ref := range all {
		paths[ref.ID] = ref.Path
	}
	for _, ref := range refs {
		changed, collectErr := r.collectFile(store, ref, state, opts, &summary, paths)
		if sessionsync.Stopped(collectErr) {
			// Not a failed session: this one and the rest are left for a later sync, with cursors
			// that have not moved past anything that was not written.
			if changed {
				summary.SessionsChanged++
			}
			stopErr = collectErr
			errs = append(errs, collectErr)
			break
		}
		if collectErr != nil {
			summary.Errors++
			errs = append(errs, fmt.Errorf("%s session %s: %w", r.Name, ref.Path, collectErr))
			continue
		}
		if changed {
			summary.SessionsChanged++
		}
	}
	if rotatedOut := summary.Finish(opts.sink(), stopErr); rotatedOut != nil {
		errs = append(errs, rotatedOut)
	}
	if len(errs) > 0 {
		return summary, errors.Join(errs...)
	}
	return summary, nil
}

func (r Runtime) collectFile(store *Store, ref SessionRef, state *State, opts CollectOptions, summary *Summary, paths map[string]string) (bool, error) {
	cursor := state.cursor(ref.Path)
	if cursor.LastLine > 0 && cursor.ModTimeMS == ref.ModTimeMS && cursor.SizeBytes == ref.SizeBytes {
		return false, nil
	}
	entries, stats, err := store.Read(ref)
	summary.MalformedLines += stats.Malformed
	if err != nil {
		return false, err
	}
	var copies map[int]string
	if cursor.LastLine == 0 || cursor.LastLine < cursor.CopiedThrough {
		copies = store.copies(ref, entries, paths)
		for line := range copies {
			cursor.CopiedThrough = max(cursor.CopiedThrough, line)
		}
	}
	parent := asymptoteobserve.FirstNonEmpty(stringValue(ref.Header["parentSession"]), cursor.SubagentOf)
	mapped := r.MapSession(ref, entries, MapOptions{
		MinLine:     cursor.LastLine,
		SkipStarted: cursor.Started,
		SubagentOf:  parent,
		Copies:      copies,
	})
	if len(mapped) == 0 {
		advance(cursor, ref, stats.MaxLine, parent)
		return false, nil
	}
	for i, item := range mapped {
		if err := opts.sink().Emit(item.Event); err != nil {
			advancePartial(cursor, mapped, i, parent)
			return true, err
		}
		summary.EventsEmitted++
		if item.Event.Event.Action == "session.started" {
			cursor.Started = true
		}
	}
	advance(cursor, ref, stats.MaxLine, parent)
	return true, nil
}

func advance(cursor *Cursor, ref SessionRef, line int, parent string) {
	if line > cursor.LastLine {
		cursor.LastLine = line
	}
	cursor.ModTimeMS = ref.ModTimeMS
	cursor.SizeBytes = ref.SizeBytes
	cursor.SubagentOf = parent
}

// advancePartial moves the cursor past source lines whose mapped events were all emitted, without
// updating file identity (ModTimeMS, SizeBytes), so the next sweep re-reads the file and retries
// from the failed source line.
func advancePartial(cursor *Cursor, mapped []MappedEvent, failedIdx int, parent string) {
	var lastCompleteLine int
	found := false
	for i := range failedIdx {
		if i+1 < len(mapped) && mapped[i+1].SourceLine != mapped[i].SourceLine {
			lastCompleteLine = mapped[i].SourceLine
			found = true
		}
	}
	if !found {
		return
	}
	if lastCompleteLine > cursor.LastLine {
		cursor.LastLine = lastCompleteLine
	}
	cursor.SubagentOf = parent
}

func (o CollectOptions) sink() sessionsync.Sink {
	return sessionsync.Sink{Print: o.Print, Out: o.Out, Write: o.Write, Log: writer.Options{Path: o.LogPath, UserMode: o.UserMode, RotateSize: o.RotateBytes, Budget: o.Budget, Guard: o.guard}}
}
