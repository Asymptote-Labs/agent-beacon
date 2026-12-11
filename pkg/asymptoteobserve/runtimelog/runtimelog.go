// Package runtimelog appends lines to the endpoint runtime log for writers that run as their own
// process outside the CLI: the collector's beaconjson exporter and beacon_ingest extension, and
// beacon-netd.
package runtimelog

import (
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// DefaultRotateArchives is how many archives a log keeps when the caller passes none.
const DefaultRotateArchives = asymptoteobserve.DefaultRuntimeLogRotateArchives

// Append writes one line to the runtime log at path through asymptoteobserve.AppendRuntimeLogLine,
// the append every Beacon writer shares; the collector has no decisions of its own to add.
func Append(path string, line []byte, rotateBytes int64, rotateArchives int) error {
	return asymptoteobserve.AppendRuntimeLogLine(path, line, rotateBytes, rotateArchives, asymptoteobserve.RuntimeLogAppendHooks{})
}
