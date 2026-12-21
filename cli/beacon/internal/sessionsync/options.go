package sessionsync

import (
	"io"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
)

// ForwardedFrom is where in each file of the runtime log every forwarder Beacon runs begins sending
// (forwardorigin.Sent), which a sweep's repeat check reads from (writer.Repeats.Sent). The command
// tree sets it: the forwarders' packages import the collectors, which import this one. Nil reads
// the whole log.
var ForwardedFrom func(logPath string, userMode bool) (from map[string]int64, ok bool)

// Options is what every session-store collector's sweep takes besides where its runtime keeps its
// store. Each collector's CollectOptions embeds it, so the sync commands and the install-time
// backfill build one value the same way for every runtime.
type Options struct {
	// StatePath is the cursor file. Empty keeps no cursors, which is what --print uses: a dry run
	// shows the same events every time.
	StatePath string
	// Write appends mapped events to the runtime log at LogPath; empty is the writer's default for
	// UserMode.
	Write    bool
	LogPath  string
	UserMode bool
	// Print writes each mapped event to Out as JSON instead of appending it.
	Print bool
	Out   io.Writer
	// Since, when set, limits the sweep to sessions modified at or after it, newest first. Older
	// sessions are not read and their cursors do not move, so a later sync still collects them.
	// The install-time backfill sets it; an ordinary sync leaves it zero.
	Since time.Time
	// Budget, when set, caps the bytes this sweep may append. The sweep stops at the first event
	// that does not fit and returns writer.ErrBudgetSpent, with cursors past only what was written.
	Budget *writer.Budget
	// RotateBytes is the size the runtime log rotates at while this sweep writes it; zero is
	// writer.DefaultRotateBytes. The archive count is not configurable: the hooks and the
	// collectors prune archives past the shared count on their next rotation, and readers only look
	// that far, so a sweep that kept more would lose them anyway.
	RotateBytes int64

	// guard keeps the sweep from rotating its own output out of the log, and repeats marks what it
	// writes that another capture path already reported; StartSweep sets both.
	guard   *writer.RetentionGuard
	repeats *writer.Repeats
}

// StartSweep gives the sweep these options run its writer state when it writes without printing:
// one retention guard, so it stops with writer.ErrRetentionWindowFull rather than rotate its own
// output out of the local view of the log, and one repeat check (writer.Repeats), so an event that
// repeats a live path's report of the same prompt or call phase is marked event.repeat however long
// ago that report was written, as long as every forwarder sent that report (ForwardedFrom).
// Every sink built from the options afterwards shares both; a
// collector calls it once at the start of a sweep, since the guard tracks every file the sweep's
// appends landed in and the check every event they wrote.
func (o *Options) StartSweep() {
	o.guard, o.repeats = nil, nil
	if o.Write && !o.Print {
		o.guard = &writer.RetentionGuard{}
		o.repeats = &writer.Repeats{}
		if from := ForwardedFrom; from != nil {
			userMode := o.UserMode
			o.repeats.Sent = func(path string) (map[string]int64, bool) { return from(path, userMode) }
		}
	}
}

// Sink is where the sweep's events go.
func (o Options) Sink() Sink {
	return Sink{Print: o.Print, Out: o.Out, Write: o.Write, Log: writer.Options{
		Path:       o.LogPath,
		UserMode:   o.UserMode,
		RotateSize: o.RotateBytes,
		Budget:     o.Budget,
		Guard:      o.guard,
		Repeats:    o.repeats,
	}}
}
