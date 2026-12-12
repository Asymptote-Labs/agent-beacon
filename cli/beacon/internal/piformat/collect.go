package piformat

import (
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

type CollectOptions struct {
	sessionsync.Options
	SessionsDir string
	// ArtifactsDir is the root of subagent transcripts; "" is the runtime's default, which is none
	// for a runtime without ArtifactsSubdir.
	ArtifactsDir string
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
	// The transcripts a fork's parentSession can name by session id rather than by path.
	paths := map[string]string{}
	for _, ref := range all {
		paths[ref.ID] = ref.Path
	}
	opts.GuardRetention()
	res, err := sessionsync.Sweep[SessionRef, State]{
		State:     r.CursorFile(),
		StatePath: opts.StatePath,
		Since:     opts.Since,
		Modified:  func(ref SessionRef) int64 { return ref.ModTimeMS },
		Label:     func(ref SessionRef) string { return r.Name + " session " + ref.Path },
		Collect: func(state *State, ref SessionRef) (bool, error) {
			return r.collectFile(store, ref, state, opts, &summary, paths)
		},
		Sink: opts.Sink(),
	}.Run(all)
	summary.Sessions, summary.SessionsChanged, summary.Errors, summary.Retention = res.Listed, res.Changed, res.Errors, res.Retention
	return summary, err
}

func (r Runtime) collectFile(store *Store, ref SessionRef, state *State, opts CollectOptions, summary *Summary, paths map[string]string) (bool, error) {
	if state.Collected(ref) {
		return false, nil
	}
	cursor := sessionsync.Cursor(&state.Files, StateKey(ref.Path))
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
	out := sessionsync.Emit(opts.Sink().Emit, mapped, func(m *MappedEvent) *schema.Event { return &m.Event },
		func(m *MappedEvent) (int, bool) { return m.SourceLine, true })
	summary.EventsEmitted += out.Written
	cursor.Started = cursor.Started || out.Started
	if out.Err != nil {
		advancePartial(cursor, mapped, out.Written, parent)
		return true, out.Err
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

// advancePartial moves the cursor past the source lines whose events were all written, the first
// written of mapped (sessionsync.Through), without updating file identity (ModTimeMS, SizeBytes),
// so the next sweep re-reads the file and retries from the line that failed.
func advancePartial(cursor *Cursor, mapped []MappedEvent, written int, parent string) {
	line, ok := sessionsync.Through(mapped, written, func(m *MappedEvent) (int, bool) { return m.SourceLine, true }, nil)
	if !ok {
		return
	}
	if line > cursor.LastLine {
		cursor.LastLine = line
	}
	cursor.SubagentOf = parent
}
