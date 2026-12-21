package writer

import (
	"io"
	"os"
	"slices"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Repeats marks the events one writer appends that repeat another capture path's report anywhere in
// the local view of the log (LocalViewLogPaths), not only in the tail every append is compared
// with (asymptoteobserve.ScreenEndpointLine). A session sweep shares one across its appends
// (sessionsync.Options.StartSweep): it writes a runtime's store minutes or days after the runtime's
// live paths reported the same prompts and calls, so without it the forwarders, which drop marked
// lines, would send both. Not safe for concurrent use.
//
// A forwarder drops a marked line because it sent the report the line repeats, which holds only for
// a report it read. One that started reading the log partway (Beacon Cloud from its connection,
// the Sentinel forwarder from its install) never sent what came before, so Sent says where each
// forwarder's lines begin, and a report before that is not one a line can repeat. Forwarders Beacon
// does not run (a pack from install-pack, an agent reading the file) record no start, and most read
// from where the log ended when they started, so the check also counts only reports made in the
// last RepeatsWindow: a forwarder started within it is the one that can lose a line, as with the
// tail check every append makes. A sync of older history is written unmarked, and both copies sent.
type Repeats struct {
	// Sent, when set, is where in each file of the log at path (by file path) the lines that every
	// forwarder sends begin; a file it does not list is read whole. ok is false when where some
	// forwarder began is unknown, and then the check reads nothing and marks nothing: the tail check
	// still runs.
	Sent func(path string) (from map[string]int64, ok bool)

	path string
	log  *asymptoteobserve.LogRepeats
}

// RepeatsWindow is how far back a sweep's repeat check counts reports. It is well past the
// scheduled session sync's 15-minute interval, whose reports of live prompts and calls it is for.
const RepeatsWindow = time.Hour

// mark sets event.repeat on event, prepared for writing to the log at path, when it repeats
// another path's report. The local view is read the first time, oldest line first, from where Sent
// says; a file that cannot be read holds no reports, and the tail check still runs.
func (r *Repeats) mark(path string, event *schema.Event) {
	if r.log == nil || r.path != path {
		r.path, r.log = path, asymptoteobserve.NewLogRepeatsSince(time.Now().Add(-RepeatsWindow))
		from, ok := map[string]int64(nil), true
		if r.Sent != nil {
			from, ok = r.Sent(path)
		}
		if ok {
			files := LocalViewLogPaths(path)
			slices.Reverse(files)
			for _, file := range files {
				readLines(file, from[file], r.log.Read)
			}
		}
	}
	if r.log.Repeats(*event) {
		event.Event.Repeat = true
	}
}

// readLines gives fn each line of the file at path from the offset from, which falls on a line
// boundary, that fits a reader, as every reader of the log reads them (EachLine). A missing or
// unreadable file has no lines.
func readLines(path string, from int64, fn func(line []byte)) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	if _, err := f.Seek(from, io.SeekStart); err != nil {
		return
	}
	_, _ = EachLine(f, func(line []byte, _ int64, tooLong bool) bool {
		if !tooLong {
			fn(line)
		}
		return true
	})
}
