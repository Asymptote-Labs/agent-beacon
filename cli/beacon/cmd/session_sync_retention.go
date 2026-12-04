package cmd

import (
	"fmt"
	"io"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
	"github.com/spf13/pflag"
)

// The --rotate-bytes flag and the retention report every `beacon endpoint <runtime> sync` shares.
// Claude Code and Devin CLI report pending sessions as well and keep their own report.

func addSyncRotateBytesFlag(f *pflag.FlagSet, p *int64) {
	f.Int64Var(p, "rotate-bytes", 0,
		"Rotate the runtime log at this many bytes while this sync writes it (default 10485760, the size every Beacon writer uses; must not be smaller)")
}

// checkSyncRotateBytes refuses a size smaller than the shared one, which would only make this sync
// rotate more often than every other writer, shrinking what the log keeps for everyone.
func checkSyncRotateBytes(n int64) error {
	if n != 0 && n < writer.DefaultRotateBytes {
		return fmt.Errorf("--rotate-bytes must be at least %d, the size every Beacon writer rotates the runtime log at", writer.DefaultRotateBytes)
	}
	return nil
}

// syncRetentionAdvice follows the line saying a sweep stopped at the local view.
const syncRetentionAdvice = "  The next sweep's events will push these out of the local view (the runtime log's newest ~60 MiB); its older archives\n" +
	"  still hold them for forwarding and the local history. To keep every event in view, sync in one sweep with a larger --rotate-bytes.\n"

// syncRotatedOutReport counts the events another writer's rotations moved out of the local view
// during a sweep.
const syncRotatedOutReport = "  %d event(s) this sweep wrote were rotated out of the local view (the runtime log's newest ~60 MiB) by another writer before it finished; its older archives still hold them\n"

func reportSyncRetention(out io.Writer, r sessionsync.Retention) {
	if r.RetentionLimited {
		fmt.Fprint(out, "  stopped before log rotation would move this sweep's own events out of the local view; the rest is left for the next sweep.\n"+
			syncRetentionAdvice)
	}
	if r.EventsRotatedOut > 0 {
		fmt.Fprintf(out, syncRotatedOutReport, r.EventsRotatedOut)
	}
}
