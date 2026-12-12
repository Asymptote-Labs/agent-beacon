package handoff

import "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"

// sessionStore is the part of a runtime's session store handoff reads: whether it is on this
// machine, and the sessions it holds. Every Source over a collector's store lists and reads back
// its sessions the same way, through listStore and storedEvents, and keeps only what is its own:
// how a stored session becomes a Session and which mapper reads it back.
type sessionStore[R any] interface {
	Exists() bool
	List() ([]R, error)
}

// listStore lists the sessions in the store open returns, none when the store is not on this
// machine. A store that reads more than one place returns what it could read alongside the error,
// and so does listStore.
func listStore[R any, S sessionStore[R]](open func() (S, error)) ([]R, error) {
	store, err := open()
	if err != nil {
		return nil, err
	}
	if !store.Exists() {
		return nil, nil
	}
	return store.List()
}

// storedEvents reads session back from the store open returns: the stored session it was listed
// from (match) is read and mapped by events. A session no longer in the store is ErrNotFound; a
// listing that failed before finding it returns its error.
func storedEvents[R any, S sessionStore[R]](open func() (S, error), session Session, match func(R) bool, events func(S, R) ([]schema.Event, error)) ([]schema.Event, error) {
	store, err := open()
	if err != nil {
		return nil, err
	}
	refs, listErr := store.List()
	for _, ref := range refs {
		if match(ref) {
			return events(store, ref)
		}
	}
	if listErr != nil {
		return nil, listErr
	}
	return nil, errSessionGone(session)
}

// mappedEvents is a mapper's events without what the collector keeps beside each.
func mappedEvents[M any](mapped []M, event func(*M) schema.Event) []schema.Event {
	events := make([]schema.Event, 0, len(mapped))
	for i := range mapped {
		events = append(events, event(&mapped[i]))
	}
	return events
}
