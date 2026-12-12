package gatewaytest

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/events"
	"github.com/asymptote-labs/agent-beacon/gateway/pipeline"
	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Unrecorded is a pipeline with the events analyzer whose gateway.call_unrecorded events are kept
// for the test, which reads them once it is done (Users). An adapter run against it reports its
// calls unrecorded as a deployed one does, held to the pipeline's limits on writing them. The
// limits' clock is stopped, so nothing refills while the test runs: what the test sends is
// written up to the limits and counted past them, exactly, however slowly it sends.
type Unrecorded struct {
	*pipeline.Pipeline
	t    testing.TB
	sink *unrecordedSink
}

// NewUnrecorded is an Unrecorded pipeline, closed when the test ends.
func NewUnrecorded(t testing.TB) *Unrecorded {
	t.Helper()
	ev, err := events.New(events.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sink := &unrecordedSink{users: map[string]int{}}
	p := pipeline.New(pipeline.Config{Analyzers: []pipeline.Analyzer{ev}, Routes: []pipeline.Route{{Name: "test", Sink: sink}}, Clock: stopped})
	t.Cleanup(p.Close)
	return &Unrecorded{Pipeline: p, t: t, sink: sink}
}

// stopped is a clock that does not move.
func stopped() time.Duration { return 0 }

// UnnamedAllowance is how many calls naming no caller a pipeline new to them writes records for
// before it counts the rest, and CallerAllowance how many of one named caller's: each is measured
// on a pipeline of its own, so neither spends what the test's pipeline allows.
func (u *Unrecorded) UnnamedAllowance() int { return u.allowance(gateway.Client{}) }

// CallerAllowance is how many calls of one named caller a pipeline new to it writes records for;
// see UnnamedAllowance.
func (u *Unrecorded) CallerAllowance() int {
	return u.allowance(gateway.Client{Identity: gateway.Identity{User: "gatewaytest"}})
}

// allowanceBound fails a measurement that finds no limit, rather than run on.
const allowanceBound = 1 << 20

func (u *Unrecorded) allowance(c gateway.Client) int {
	u.t.Helper()
	p := pipeline.New(pipeline.Config{Clock: stopped})
	defer p.Close()
	for n := range allowanceBound {
		p.Unrecorded(&gateway.Call{Gateway: "gatewaytest", Client: c}, gateway.Overloaded, "")
		if p.Stats().UnrecordedUnwritten != 0 {
			return n
		}
	}
	u.t.Fatalf("%d unrecorded calls of %+v all written: the pipeline does not limit them", allowanceBound, c)
	return 0
}

// Refusing is the pipeline as a handler that refuses every body for want of budget, as a
// saturated one does: an adapter reports each call unrecorded before reading its payload.
func (u *Unrecorded) Refusing() gateway.Handler { return refusing{u.Pipeline} }

// Users closes the pipeline and counts the gateway.call_unrecorded events written, by the user
// each names: "" for the calls naming none.
func (u *Unrecorded) Users() map[string]int {
	u.Close()
	u.sink.mu.Lock()
	defer u.sink.mu.Unlock()
	return u.sink.users
}

type refusing struct{ *pipeline.Pipeline }

func (refusing) Admit(context.Context, int64, int64) (func(), gateway.Verdict, bool) {
	return nil, gateway.Verdict{Action: gateway.Allow}, false
}

type unrecordedSink struct {
	mu    sync.Mutex
	users map[string]int
}

func (s *unrecordedSink) Write(_ context.Context, batch []pipeline.Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range batch {
		if e, ok := r.Value.(*pipeline.Event); ok && e.Beacon.Event.Action == obs.ActionGatewayCallUnrecorded {
			s.users[e.Beacon.User.UID]++
		}
	}
	return nil
}

func (*unrecordedSink) Close() error { return nil }
