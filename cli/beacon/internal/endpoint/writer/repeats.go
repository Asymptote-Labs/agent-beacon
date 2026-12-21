package writer

import (
	"os"
	"slices"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Repeats marks the events one writer appends that repeat another capture path's report anywhere in
// the local view of the log (LocalViewLogPaths), not only in the tail every append is compared
// with (asymptoteobserve.ScreenEndpointLine). A session sweep shares one across its appends
// (sessionsync.Options.StartSweep): it writes a runtime's store minutes or days after the runtime's
// live paths reported the same prompts and calls, so without it the forwarders, which drop marked
// lines, would send both. Not safe for concurrent use.
type Repeats struct {
	path string
	log  *asymptoteobserve.LogRepeats
}

// mark sets event.repeat on event, prepared for writing to the log at path, when it repeats
// another path's report. The local view is read the first time, oldest line first; a file that
// cannot be read holds no reports, and the tail check still runs.
func (r *Repeats) mark(path string, event *schema.Event) {
	if r.log == nil || r.path != path {
		r.path, r.log = path, asymptoteobserve.NewLogRepeats()
		files := LocalViewLogPaths(path)
		slices.Reverse(files)
		for _, file := range files {
			readLines(file, r.log.Read)
		}
	}
	if r.log.Repeats(*event) {
		event.Event.Repeat = true
	}
}

// readLines gives fn each line of the file at path that fits a reader, as every reader of the log
// reads them (EachLine). A missing or unreadable file has no lines.
func readLines(path string, fn func(line []byte)) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = EachLine(f, func(line []byte, _ int64, tooLong bool) bool {
		if !tooLong {
			fn(line)
		}
		return true
	})
}
