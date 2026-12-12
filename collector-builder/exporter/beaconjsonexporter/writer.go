package beaconjsonexporter

import (
	"github.com/asymptote-labs/agent-beacon/collector-builder/exporter/beaconjsonexporter/internal/beaconevent"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/runtimelog"
)

type jsonlWriter struct {
	path           string
	rotateBytes    int64
	rotateArchives int
	lines          beaconevent.LineWriter
}

func (w jsonlWriter) append(event beaconEvent) error {
	data, err := w.lines.Line(event)
	if err != nil {
		return err
	}
	return runtimelog.Append(w.path, append(data, '\n'), w.rotateBytes, w.rotateArchives)
}

// In system mode the collector runs as root, while agent hooks append to the
// same runtime log as the console user, so the shared runtime files must stay
// writable by both regardless of which process creates them first. A user-mode
// collector writes a log inside its user's home, which is private (0600 in a
// 0700 directory): asymptoteobserve.RuntimeLogModes decides from the path,
// identically in all three writers.
const runtimeFileMode = asymptoteobserve.SharedRuntimeLogFileMode
