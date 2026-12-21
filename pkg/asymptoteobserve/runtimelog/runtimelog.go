// Package runtimelog appends lines to the endpoint runtime log for writers that run as their own
// process outside the CLI: the collector's beaconjson exporter and beacon_ingest extension, and
// beacon-netd.
package runtimelog

import (
	"context"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// DefaultRotateBytes and DefaultRotateArchives are the rotation every writer of the runtime log
// shares, for a caller whose config names none.
const (
	DefaultRotateBytes    = asymptoteobserve.DefaultRuntimeLogRotateBytes
	DefaultRotateArchives = asymptoteobserve.DefaultRuntimeLogRotateArchives
)

// Append writes one line to the runtime log at path through asymptoteobserve.AppendRuntimeLogLine,
// the append every Beacon writer shares; the collector has no decisions of its own to add.
func Append(path string, line []byte, rotateBytes int64, rotateArchives int) error {
	return asymptoteobserve.AppendRuntimeLogLine(path, line, rotateBytes, rotateArchives, asymptoteobserve.RuntimeLogAppendHooks{})
}

// AppendContext writes one line to the runtime log at path with a cancellable lock wait.
func AppendContext(ctx context.Context, path string, line []byte, rotateBytes int64, rotateArchives int) error {
	return asymptoteobserve.AppendRuntimeLogLineContext(ctx, path, line, rotateBytes, rotateArchives, asymptoteobserve.RuntimeLogAppendHooks{})
}
