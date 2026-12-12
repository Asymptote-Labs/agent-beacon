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
// A body's reservations are one reservation that grows (Grow), never one per buffer: each growth
// takes only what it adds to what the body already holds, and the pipeline counts a call for at
// most its whole budget in all (Handler.Admit). Reserving each buffer in full while the last one's
// reservation stayed held made a body hold the sum of its buffers, and a body near its limit
// could need more than the whole budget: it was never admitted, even alone, and every call queued
// behind it waited out the queue before it was refused. A call that holds one body while it reads
// another (Envoy keeps a request for its reply) counts them as one reservation too (After).
//
// The zero value is ready to use. Release gives everything back; an adapter defers it.
type Reservation struct {
	// first is the first growth's release, and more any later ones': most bodies are reserved
	// once, and a slice for one would be an allocation on every call.
	first   func()
	more    []func()
	size    int64
	refused Verdict
	// after is the call's reservation this one grows on top of (After).
	after *Reservation
}

// After makes r grow on top of prev, the reservation of a body of the same call that is held at
// least as long as r is: the budget counts the two as one call, for at most its whole size in all,
// so a call whose request holds the whole budget can still read its reply alone. Without it the
// reply waited for the request's release, which comes only after the reply, and was refused.
func (r *Reservation) After(prev *Reservation) { r.after = prev }

// Grow grows the body's reservation to size bytes in all, and does nothing when it already holds
// that much. Only a reservation that holds nothing, its own or its call's (After), waits for room,
// as Admit waits; a growth of one that holds some is granted at once if the bytes are free, ahead
// of calls queued for their first reservation, or refused, as a body that waited to grow kept what
// it held from the calls queued ahead of it, which could be waiting for exactly that. Grow reports
// false when refused, with Refused set to the verdict to answer with, and the body's reservation
// released: a refused body reads no further, and what it held goes to the calls waiting for it.
func (r *Reservation) Grow(ctx context.Context, h Handler, size int64) bool {
	if size <= r.size {
		return true
	}
	var base int64
	if r.after != nil {
		base = r.after.size
	}
	release, refused, ok := h.Admit(ctx, base+r.size, base+size)
	if !ok {
		r.Release()
		r.refused = refused
		return false
	}
	if r.first == nil {
		r.first = release
	} else {
		r.more = append(r.more, release)
	}
	r.size = size
	return true
}

// Held is the size the body's reservation has grown to and not yet released. The budget counts
// at most the whole of itself for it.
func (r *Reservation) Held() int64 { return r.size }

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
	r.first, r.more, r.size = nil, nil, 0
}
