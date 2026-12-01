package gatewaytest

import (
	"context"
	"sync"
	"testing"

	"github.com/asymptote-labs/agent-beacon/gateway"
	"github.com/asymptote-labs/agent-beacon/gateway/events"
	"github.com/asymptote-labs/agent-beacon/gateway/pipeline"
	obs "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Unrecorded is a pipeline with the events analyzer whose gateway.call_unrecorded events are kept
// for the test, which reads them once it is done (Users). An adapter run against it reports its
// calls unrecorded as a deployed one does, held to the pipeline's limits on writing them.
type Unrecorded struct {
	*pipeline.Pipeline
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
	p := pipeline.New(pipeline.Config{Analyzers: []pipeline.Analyzer{ev}, Routes: []pipeline.Route{{Name: "test", Sink: sink}}})
	t.Cleanup(p.Close)
	return &Unrecorded{Pipeline: p, sink: sink}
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
