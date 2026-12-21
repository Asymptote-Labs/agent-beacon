// Package forwardorigin says which lines of the runtime log every forwarder Beacon runs has sent or
// will send, from where each one recorded that it started reading the log (vectorcheckpoint.Origin):
// Beacon Cloud's from its connection, the Sentinel forwarder's from its install. A session sweep
// marks a line event.repeat only against reports in those lines (writer.Repeats.Sent), since a
// forwarder drops a marked line on the strength of having sent the report it repeats.
package forwardorigin

import (
	"path/filepath"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/asymptote"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/sentinel"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/vectorcheckpoint"
)

// Seams for tests: the forwarders' recorded starts.
var (
	cloudOrigin    = asymptote.RecordedOrigin
	sentinelOrigin = sentinel.RecordedOrigin
)

// Sent is, for each file of the runtime log at logPath (by path), the offset from which every
// forwarder reading that log sends its lines: the latest start any of them recorded for the file. A
// file no forwarder's start covers is sent whole, as is every file when no forwarder reads the log.
// A forwarder that reads another log does not count. ok is false when where some forwarder started
// is unknown: its state cannot be read by this account, or it never recorded a start.
//
// The Sentinel forwarder runs only on a system endpoint, so a user-mode endpoint asks only Beacon
// Cloud.
func Sent(logPath string, userMode bool) (from map[string]int64, ok bool) {
	var origins []*vectorcheckpoint.Origin
	add := func(origin *vectorcheckpoint.Origin, running bool, err error) bool {
		switch {
		case err != nil || running && origin == nil:
			return false
		case running && filepath.Clean(origin.LogPath) == filepath.Clean(logPath):
			origins = append(origins, origin)
		}
		return true
	}
	if !add(cloudOrigin(userMode)) {
		return nil, false
	}
	if !userMode && !add(sentinelOrigin()) {
		return nil, false
	}
	if len(origins) == 0 {
		return nil, true
	}
	files, err := vectorcheckpoint.RetainedFiles(logPath)
	if err != nil {
		return nil, false
	}
	from = map[string]int64{}
	for _, file := range files {
		for _, origin := range origins {
			if start, listed := origin.Starts[file.Checksum]; listed && start > from[file.Path] {
				from[file.Path] = start
			}
		}
	}
	return from, true
}
