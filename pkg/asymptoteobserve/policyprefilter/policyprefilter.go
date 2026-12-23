// Package policyprefilter decides, on the device, whether a tool call is worth asking the policy
// server about. The server sends a list of CEL expressions, its prefilters: one for each rule
// that could act on a tool call. A call that none of them holds for cannot break any rule, so the
// hook lets it run without a round trip; a call one of them holds for is sent, and the server
// decides it. Nothing here allows, asks or blocks: the answer is only "ask" or "no need to".
//
// The list is evaluated to fail towards asking. A prefilter that does not compile, a call that
// cannot be made into an event, an evaluation that fails or runs past its cost limit: each
// counts as a match. The device may ask more often than it needed to, never less.
//
// Expressions bind the event as e, as a threat rule's match does, and are evaluated by the same
// engine (threatrules) against the event the server builds for the same call
// (policyevent.FromEnforceRequest), so one expression means the same thing in both places.
package policyprefilter

import (
	"time"

	"github.com/google/cel-go/cel"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policyevent"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

// Reason says why Set.Ask answered as it did.
type Reason string

const (
	// NoMatch: every prefilter was evaluated on the call and none held. The only reason not to ask.
	NoMatch Reason = "no_match"
	// Matched: a prefilter holds for the call.
	Matched Reason = "matched"
	// NotCompiled: the list has a prefilter this engine cannot compile, so what it would have
	// said of the call is unknown.
	NotCompiled Reason = "not_compiled"
	// NoEvent: the call could not be made into an event to evaluate.
	NoEvent Reason = "no_event"
	// EvalError: a prefilter failed on the call, or ran past the engine's cost limit.
	EvalError Reason = "eval_error"
	// OutOfTime: the list was not finished within the budget.
	OutOfTime Reason = "out_of_time"
)

// Set is a compiled prefilter list. It is safe to use from several goroutines.
type Set struct {
	version     string
	programs    []cel.Program
	notCompiled int
}

// Compile compiles a prefilter list as the server sent it, with the version it sent. lib holds
// the predicates an expression may call (policyexpr.Library); nil is none.
//
// It never fails: an expression that does not compile is counted (NotCompiled), and the set
// then asks about every call, since that expression might have held for it.
func Compile(lib *threatrules.Library, version string, expressions []string) *Set {
	s := &Set{version: version}
	for _, expression := range expressions {
		program, err := lib.CompileMatch(expression)
		if err != nil {
			s.notCompiled++
			continue
		}
		s.programs = append(s.programs, program)
	}
	return s
}

// Version is the version the list was compiled from.
func (s *Set) Version() string { return s.version }

// NotCompiled is how many of the list's expressions did not compile.
func (s *Set) NotCompiled() int { return s.notCompiled }

// Len is how many expressions the list holds.
func (s *Set) Len() int { return len(s.programs) + s.notCompiled }

// now is the clock Ask reads. A test steps it, since a real clock may not tick within the
// time a short list takes to run.
var now = time.Now

// Ask reports whether to ask the server about a tool call, and why. request is the call as the
// hook would send it. budget, when positive, is how long evaluating may take: past it the
// answer is to ask (OutOfTime), so a slow list costs a round trip and never holds the agent up
// for long.
//
// Only a tool call has prefilters. A prompt is always sent, so for any other phase the answer
// is to ask.
func (s *Set) Ask(request policyevent.EnforceRequest, budget time.Duration) (bool, Reason) {
	if request.Phase != policyevent.PhaseTool {
		return true, Matched
	}
	if s.notCompiled > 0 {
		return true, NotCompiled
	}
	if len(s.programs) == 0 {
		return false, NoMatch
	}
	started := now()
	event, err := policyevent.FromEnforceRequest(request)
	if err != nil {
		return true, NoEvent
	}
	for _, program := range s.programs {
		if budget > 0 && now().Sub(started) > budget {
			return true, OutOfTime
		}
		matched, err := threatrules.EvalMatch(program, event)
		if err != nil {
			return true, EvalError
		}
		if matched {
			return true, Matched
		}
	}
	return false, NoMatch
}
