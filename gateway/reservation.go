package gateway

import (
	"context"
	"errors"
)

// ErrRefused is the error a body read returns when the pipeline's body budget refused it more
// room; the Reservation's Refused is the verdict to answer with.
var ErrRefused = errors.New("body budget refused")

// ErrTooLarge is the error a body read returns for a body over its limit.
var ErrTooLarge = errors.New("body exceeds limit")

// Reservation is what an adapter holds of the pipeline's body budget for one body. It is taken as
// the body arrives, a buffer's growth at a time, never for what the body only declares: reserving
// a declared length up front let a client that declared large bodies and sent nothing hold the
// whole budget, so that every other call was refused and went through unrecorded. A body now
// holds what it has sent, and at most a buffer's next growth beyond it.
//
// The zero value is ready to use. Release gives everything back; an adapter defers it.
type Reservation struct {
	// first is the first reservation's release, and more any later ones': most bodies are
	// reserved once, and a slice for one would be an allocation on every call.
	first   func()
	more    []func()
	held    int64
	refused Verdict
}

// Reserve takes n more bytes of h's body budget, waiting as Admit waits. It reports false when
// refused, with Refused set to the verdict to answer with; what was reserved before stays held
// until Release.
func (r *Reservation) Reserve(ctx context.Context, h Handler, n int64) bool {
	if n <= 0 {
		return true
	}
	release, refused, ok := h.Admit(ctx, n)
	if !ok {
		r.refused = refused
		return false
	}
	if r.first == nil {
		r.first = release
	} else {
		r.more = append(r.more, release)
	}
	r.held += n
	return true
}

// Held is the bytes reserved and not yet released.
func (r *Reservation) Held() int64 { return r.held }

// Refused is the verdict of the refusal that ended the reservation's growth.
func (r *Reservation) Refused() Verdict { return r.refused }

// Release gives back everything reserved. Calls after the first do nothing.
func (r *Reservation) Release() {
	if r.first != nil {
		r.first()
	}
	for _, release := range r.more {
		release()
	}
	r.first, r.more, r.held = nil, nil, 0
}
