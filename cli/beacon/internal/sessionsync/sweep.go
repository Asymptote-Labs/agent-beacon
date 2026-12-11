package sessionsync

import (
	"errors"
	"fmt"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionwindow"
)

// Sweep is one pass of a session-store collector over the sessions it listed. Every collector
// shares the same outer loop -- window the listing by Since, load the cursor file, collect each
// session, stop without failing when the budget or the retention guard refuses an append, keep
// going past a session that fails, save the cursors however the pass ends, and report how much of
// what it wrote the log still holds -- so that loop lives here once, and a collector plugs in only
// what is its own: how a session is labelled, when it was modified, and how one is read, mapped
// and its cursor advanced (Collect).
//
// R is the collector's session reference and S its cursor file.
type Sweep[R, S any] struct {
	// State is the collector's cursor file, kept at StatePath. Its Name is also what a failure to
	// save it names.
	State     StateFile[S]
	StatePath string
	// Load, when set, loads the cursor file in place of State.Load(StatePath): for a file seeded
	// from an older one, or one the collector already loaded because its listing depends on it.
	Load func() (*S, error)

	// Since and Modified window the sessions (sessionwindow.Recent): a backfill reads only those
	// modified at or after Since, newest first.
	Since    time.Time
	Modified func(R) int64
	// Label names a session in the error its failure adds, as "Codex session <id>".
	Label func(R) string
	// Failed are failures the listing met without ending it, such as a store root it could not
	// read. Each counts as an error of the sweep, ahead of the sessions' own; nil entries are
	// ignored, so a listing's one error can be passed as is.
	Failed []error
	// SweepEmpty loads, prepares and saves the cursor file even when no session is in the window.
	// Without it an empty window returns at once with Failed, uncounted, and the cursor file is not
	// touched.
	SweepEmpty bool

	// Prepare, when set, runs once the cursor file is loaded and before any session is collected,
	// with the windowed sessions. Its error ends the sweep without saving the cursor file.
	Prepare func(state *S, refs []R) error
	// Prelude, when set, runs before Collect for each session, for what the session owes the log
	// ahead of its store records. A stop ends the sweep as one from Collect does; any other failure
	// counts as an error of the session, labelled Label(ref)+" "+PreludeName, and Collect still
	// runs.
	Prelude     func(ref R) error
	PreludeName string
	// Collect reads one session and emits what it gained since its cursor in state, reporting
	// whether it wrote anything. A Stopped error ends the sweep there; its cursor must not have
	// moved past anything unwritten.
	Collect func(state *S, ref R) (changed bool, err error)
	// Stop, when set, turns the error that stopped the sweep into the one it reports, given the
	// sessions after the one it stopped in. A collector that reports what a stop left pending
	// counts it here.
	Stop func(state *S, rest []R, err error) error
	// Checkpoint, when positive, is how often the cursor file is saved while the sweep runs. A first
	// sync over a long history can take minutes, and a sweep killed before it returns otherwise
	// keeps none of its progress.
	Checkpoint time.Duration

	// Sink is where Collect's events go, guarded for retention (Sink.GuardRetention or
	// NewRetentionGuard), so the sweep can report how much of its output the log still holds.
	Sink Sink
}

// SweepResult is what a Sweep counted. Collectors name these fields their own way in their
// summaries (sessions, traces, trajectories), so each copies them across.
type SweepResult struct {
	// Listed is how many sessions were in the window.
	Listed int
	// Changed is how many sessions wrote at least one event, the one a stop ended inside included.
	Changed int
	// Errors is how many listing failures and sessions failed.
	Errors int
	Retention
}

// Run collects refs, the sessions the collector listed, and returns what it counted with every
// failure joined. A stop is in the error too, though it is not counted as a failure.
func (sw Sweep[R, S]) Run(refs []R) (res SweepResult, err error) {
	refs = sessionwindow.Recent(refs, sw.Since, sw.Modified)
	res.Listed = len(refs)
	if len(refs) == 0 && !sw.SweepEmpty {
		return res, errors.Join(sw.Failed...)
	}
	load := sw.Load
	if load == nil {
		load = func() (*S, error) { return sw.State.Load(sw.StatePath) }
	}
	state, err := load()
	if err != nil {
		return res, err
	}
	if sw.Prepare != nil {
		if err := sw.Prepare(state, refs); err != nil {
			return res, err
		}
	}
	defer func() {
		if saveErr := sw.State.Save(sw.StatePath, state); saveErr != nil && err == nil {
			err = fmt.Errorf("save %s collector state: %w", sw.State.Name, saveErr)
		}
	}()

	var errs []error
	for _, failed := range sw.Failed {
		if failed != nil {
			errs = append(errs, failed)
		}
	}
	res.Errors = len(errs)
	var stopErr error
	saved := time.Now()
sessions:
	for i, ref := range refs {
		if sw.Checkpoint > 0 && time.Since(saved) >= sw.Checkpoint {
			if sw.State.Save(sw.StatePath, state) == nil {
				saved = time.Now()
			}
		}
		if sw.Prelude != nil {
			if preErr := sw.Prelude(ref); Stopped(preErr) {
				stopErr = preErr
				errs = append(errs, sw.stopped(state, refs[i+1:], preErr))
				break sessions
			} else if preErr != nil {
				res.Errors++
				errs = append(errs, fmt.Errorf("%s %s: %w", sw.Label(ref), sw.PreludeName, preErr))
			}
		}
		changed, collectErr := sw.Collect(state, ref)
		switch {
		case Stopped(collectErr):
			// Not a failed session: this one and the rest are left for a later sync, with cursors
			// that have not moved past anything that was not written.
			if changed {
				res.Changed++
			}
			stopErr = collectErr
			errs = append(errs, sw.stopped(state, refs[i+1:], collectErr))
			break sessions
		case collectErr != nil:
			res.Errors++
			errs = append(errs, fmt.Errorf("%s: %w", sw.Label(ref), collectErr))
		case changed:
			res.Changed++
		}
	}
	if rotatedOut := res.Finish(sw.Sink, stopErr); rotatedOut != nil {
		errs = append(errs, rotatedOut)
	}
	return res, errors.Join(errs...)
}

func (sw Sweep[R, S]) stopped(state *S, rest []R, err error) error {
	if sw.Stop == nil {
		return err
	}
	return sw.Stop(state, rest, err)
}
