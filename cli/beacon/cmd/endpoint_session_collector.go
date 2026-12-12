package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/sessionsync"
)

// Every session-store collector has a `beacon endpoint <runtime> sync` and a `status` command.
// What they share -- the flags, how the flags become a sweep's options, the --watch loop under the
// sweep lock, and the --print and --json handling of a sweep's report -- lives here once; each
// runtime's file keeps its own flags, its report and its status.

// sessionSyncFlags are the flags every session sync and status command shares. Each runtime's
// options embed them, so a runtime's file and its tests reach them as its own.
type sessionSyncFlags struct {
	statePath   string
	logPath     string
	print       bool
	watch       bool
	interval    time.Duration
	rotateBytes int64
}

// register adds --state, --json, --user and --system to sync and status, and the sync-only flags
// to sync. state names the default cursor file in --state's help.
func (f *sessionSyncFlags) register(sync, status *cobra.Command, state sessionsync.StateLocation) {
	f.registerState(sync, status, "Collector cursor file (default ~/.beacon/endpoint/state/"+state.File+")")
}

// registerState is register with --state's help written out, for a collector whose cursor file is
// named some other way.
func (f *sessionSyncFlags) registerState(sync, status *cobra.Command, stateHelp string) {
	for _, c := range []*cobra.Command{sync, status} {
		flags := c.Flags()
		flags.StringVar(&f.statePath, "state", "", stateHelp)
		flags.BoolVar(&endpointOpts.jsonOutput, "json", false, "Print the result as JSON")
		flags.BoolVar(&endpointOpts.userMode, "user", true, "Use per-user endpoint paths")
		flags.BoolVar(&endpointOpts.systemMode, "system", false, "Use system endpoint paths")
	}
	flags := sync.Flags()
	flags.StringVar(&f.logPath, "log-path", "", "Runtime JSONL log path (default resolved endpoint log)")
	flags.BoolVar(&f.print, "print", false, "Print mapped events as JSON without writing them or advancing the cursor (dry run)")
	flags.BoolVar(&f.watch, "watch", false, "Sweep continuously on --interval (default: one sweep then exit)")
	flags.DurationVar(&f.interval, "interval", time.Minute, "Sweep interval for --watch")
	addSyncRotateBytesFlag(flags, &f.rotateBytes)
}

// runtimeLog is the runtime log a sweep in the mode writes to, and reads live hook coverage from,
// a --print dry run included.
func (f *sessionSyncFlags) runtimeLog(userMode bool) string {
	return lifecycle.ResolveRuntimeLog(userMode, f.logPath).EffectiveLogPath
}

// options is the sweep options the flags give for the endpoint's mode, with the cursor file
// statePath resolves for the mode unless --state names one. A --print dry run writes nothing and
// keeps no cursors, so it shows the same events every time.
func (f *sessionSyncFlags) options(cmd *cobra.Command, statePath func(override string, userMode bool) string) (sessionsync.Options, error) {
	if err := checkSyncRotateBytes(f.rotateBytes); err != nil {
		return sessionsync.Options{}, err
	}
	userMode := endpointUserMode()
	opts := sessionsync.Options{
		Print:       f.print,
		Out:         cmd.OutOrStdout(),
		Write:       !f.print,
		UserMode:    userMode,
		RotateBytes: f.rotateBytes,
	}
	if !f.print {
		opts.StatePath = statePath(f.statePath, userMode)
		opts.LogPath = f.runtimeLog(userMode)
	}
	return opts, nil
}

// sessionSync is one sync command's run: the collector's options, how they are refreshed before
// each --watch tick (nil when nothing is), the sweep, and its report.
type sessionSync[O, S any] struct {
	flags   *sessionSyncFlags
	options O
	tick    func(*O)
	collect func(O) (S, error)
	report  func(*cobra.Command, S)
}

// run sweeps once, or with --watch every --interval (at least five seconds) until the command's
// context ends. Every sweep that writes holds the sweep lock (collectUnderSweepLock): a one-shot
// sync waits for it and reports nothing when it never ran, and a watch tick that finds it busy
// reports that as its error and leaves the work to the next tick.
func (s sessionSync[O, S]) run(cmd *cobra.Command) error {
	write, userMode := !s.flags.print, endpointUserMode()
	if !s.flags.watch || s.flags.print {
		summary, err := collectUnderSweepLock(write, userMode, endpointSweepLockWait, s.collect, s.options)
		if sweepDidNotRun(err) {
			return err
		}
		s.report(cmd, summary)
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	interval := max(s.flags.interval, 5*time.Second)
	name := strings.TrimPrefix(cmd.Parent().CommandPath(), "beacon endpoint ")
	for {
		if s.tick != nil {
			s.tick(&s.options)
		}
		summary, err := collectUnderSweepLock(write, userMode, 0, s.collect, s.options)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "%s sync error: %v\n", name, err)
		}
		s.report(cmd, summary)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
	}
}

// sweepReported handles what every sync's report shares: a --print dry run reports nothing, its
// output being the events themselves, and --json prints the summary as it is. It reports whether
// that was the whole report.
func sweepReported(cmd *cobra.Command, f *sessionSyncFlags, summary any) bool {
	if f.print {
		return true
	}
	if endpointOpts.jsonOutput {
		_ = json.NewEncoder(cmd.OutOrStdout()).Encode(summary)
		return true
	}
	return false
}
