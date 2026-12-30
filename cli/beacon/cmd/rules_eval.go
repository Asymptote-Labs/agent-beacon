package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/writer"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policyexpr"
)

var rulesEvalCmd = &cobra.Command{
	Use:   "eval --json --events FILE.jsonl [--rules DIR] [--live-visible]",
	Short: "Evaluate CEL policy expressions over a file of Beacon events",
	Long: `Reads {"expressions":[{"id":"r1","expr":"...","event_kind":"tool_call"}]} on stdin,
evaluates each expression on every event of the JSONL file --events, one Beacon event per
line as the runtime log holds them, and prints for each expression in order:

  [{"id":"r1","evaluated":120,"matched":["<event id>"],"errors":[{"event_id","message"}],
    "error_count":0}]

An event is named by its event.id, or line:<n> (1-based) when it has none. "event_kind"
(prompt, tool_call, network or session) keeps the events a policy rule of that kind applies
to (network is one connection, a network.connection event; a session rule looks at the whole
session, every event of it); leave it out to evaluate every event. A prompt or tool call that
names no model is evaluated with its session's model, as an enforcement request names it: the
model its session started with, or the one its last prompt named (Claude Code names the model
only when a session starts). Events are read in file order.
--live-visible evaluates what a live policy decides on: each prompt, tool call
and session start today's enforcement hooks act on, once however many records of it the
file holds, as the decision saw it before the call ran (no result, output or exit code). A
session rule is checked after the fact and no hook acts on a connection, so under
--live-visible rules of these kinds are evaluated on no event.
Evaluated counts the events an expression applied to: each of them
matched, failed with an error, or did not match. An error is never a match; errors lists
the first 100 and error_count counts them all. An expression that does not compile, or has
an unknown event_kind, is evaluated on no event and has one error with an empty event_id.
Lines that are blank or not an event are skipped and counted on stderr.

Expressions may call the predicates built in with the baseline; --rules DIR uses the
definitions of the pack under DIR instead. Exits non-zero only when the input or the
events file cannot be read.`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runRulesEval(cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr())
	},
}

func runRulesEval(in io.Reader, out, errOut io.Writer) error {
	if err := requireJSON(); err != nil {
		return err
	}
	if rulesExprOpts.events == "" {
		return errors.New("--events FILE.jsonl is required")
	}
	var req struct {
		Expressions []policyexpr.EvalExpr `json:"expressions"`
	}
	if err := decodeRequest(in, &req, func() bool { return req.Expressions != nil }); err != nil {
		return err
	}
	lib, err := exprLibrary(errOut)
	if err != nil {
		return err
	}
	f, err := os.Open(rulesExprOpts.events)
	if err != nil {
		return fmt.Errorf("read events: %w", err)
	}
	defer f.Close()
	events := &eventLines{r: f}
	results := policyexpr.Eval(lib, req.Expressions, events.all(), policyexpr.EvalOptions{LiveVisible: rulesExprOpts.liveVisible})
	if events.err != nil {
		return fmt.Errorf("read events %s: %w", rulesExprOpts.events, events.err)
	}
	if events.skipped > 0 {
		fmt.Fprintf(errOut, "warning: %s: %d line(s) skipped: not a Beacon event, or longer than %d bytes\n", rulesExprOpts.events, events.skipped, writer.MaxReadLineBytes)
	}
	return writeJSON(out, results)
}

// eventLines reads a JSONL file of Beacon events, one at a time, as a scan of the runtime log
// reads its lines: a blank line is passed over, and a line that is too long or does not decode
// as an event is skipped and counted.
type eventLines struct {
	r       io.Reader
	skipped int
	err     error
}

func (l *eventLines) all() iter.Seq[policyexpr.Event] {
	return func(yield func(policyexpr.Event) bool) {
		lineNo := 0
		_, l.err = writer.EachLine(l.r, func(line []byte, _ int64, tooLong bool) bool {
			lineNo++
			if tooLong {
				l.skipped++
				return true
			}
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) == 0 {
				return true
			}
			var event asymptoteobserve.Event
			if err := json.Unmarshal(trimmed, &event); err != nil {
				l.skipped++
				return true
			}
			asymptoteobserve.NormalizeTraceEvent(&event)
			id := event.Event.ID
			if id == "" {
				id = "line:" + strconv.Itoa(lineNo)
			}
			return yield(policyexpr.Event{ID: id, Event: event})
		})
	}
}

func init() {
	rulesEvalCmd.Flags().StringVar(&rulesExprOpts.events, "events", "", "JSONL file of Beacon events, one per line")
	rulesEvalCmd.Flags().BoolVar(&rulesExprOpts.liveVisible, "live-visible", false, "Evaluate each prompt and tool call a live policy decides on, once, as the decision saw it")
}
