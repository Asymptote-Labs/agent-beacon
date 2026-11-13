package gateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// budgetHandler accounts for what ReadBody reserves, and refuses past max (when set).
type budgetHandler struct {
	reserved, max int64
}

func (b *budgetHandler) Admit(_ context.Context, n int64) (func(), Verdict, bool) {
	if b.max > 0 && b.reserved+n > b.max {
		return nil, Verdict{Action: Allow, Reason: "overloaded"}, false
	}
	b.reserved += n
	return func() { b.reserved -= n }, Verdict{}, true
}
func (b *budgetHandler) Handle(context.Context, *Call) Verdict { return Verdict{} }
func (b *budgetHandler) Unrecorded(*Call, Unrecorded, string)  {}

// A body is read whole, into a buffer whose capacity is what is held: one buffer when it is no
// larger than firstRead, and a few growing ones past it, never more than growthFactor times what
// the body sent.
func TestReadBodyReservesWhatItReads(t *testing.T) {
	const limit = 64 << 20
	for _, n := range []int{0, 1, 4096, 4097, 300_000, firstRead, firstRead + 1, 3 << 20, 17 << 20} {
		h := &budgetHandler{}
		var res Reservation
		body, free, err := ReadBody(httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(make([]byte, n))), limit, h, &res)
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		if len(body) != n || res.Held() != h.reserved || res.Held() < int64(cap(body)) || res.Held() > growthFactor*int64(max(n, firstRead)) {
			t.Errorf("%d bytes: read %d into a buffer of %d, holding %d", n, len(body), cap(body), res.Held())
		}
		if n <= firstRead && res.Held() != int64(cap(body)) {
			t.Errorf("%d bytes: holding %d for one buffer of %d", n, res.Held(), cap(body))
		}
		free()
		res.Release()
		if h.reserved != 0 {
			t.Errorf("%d bytes: %d still reserved after Release", n, h.reserved)
		}
	}
}

// A body that declares a large length and sends little holds firstRead, not what it declared.
func TestReadBodyHoldsWhatArrives(t *testing.T) {
	h := &budgetHandler{}
	var res Reservation
	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(make([]byte, 10)))
	r.ContentLength = 60 << 20
	_, _, err := ReadBody(r, 64<<20, h, &res)
	if !errors.Is(err, io.ErrUnexpectedEOF) || res.Held() != firstRead {
		t.Errorf("declared 60 MiB, sent 10 bytes: err %v, held %d; want an unexpected EOF holding %d", err, res.Held(), firstRead)
	}
	res.Release()
}

// A body over the limit is refused before anything is reserved when it says so, and once it passes
// the limit when it does not.
func TestReadBodyTooLarge(t *testing.T) {
	const limit = 1 << 20
	declared := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(make([]byte, limit+1)))
	h := &budgetHandler{}
	var res Reservation
	if _, _, err := ReadBody(declared, limit, h, &res); !errors.Is(err, ErrTooLarge) || h.reserved != 0 {
		t.Errorf("declared over the limit: err %v, reserved %d; want ErrTooLarge and nothing reserved", err, h.reserved)
	}
	for _, n := range []int{limit, limit + 1} {
		chunked := httptest.NewRequest(http.MethodPost, "/", io.MultiReader(bytes.NewReader(make([]byte, n))))
		chunked.ContentLength = -1
		var res Reservation
		body, free, err := ReadBody(chunked, limit, &budgetHandler{}, &res)
		switch {
		case n <= limit && (err != nil || len(body) != n):
			t.Errorf("chunked %d bytes: err %v, read %d", n, err, len(body))
		case n > limit && !errors.Is(err, ErrTooLarge):
			t.Errorf("chunked %d bytes over a %d limit: err %v, want ErrTooLarge", n, limit, err)
		}
		if free != nil {
			free()
		}
		res.Release()
	}
}

// A refusal part-way through stops the read with ErrRefused and the refusal's verdict, keeping what
// was reserved until Release.
func TestReadBodyRefused(t *testing.T) {
	h := &budgetHandler{max: 2 << 20}
	var res Reservation
	_, _, err := ReadBody(httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(make([]byte, 8<<20))), 64<<20, h, &res)
	if !errors.Is(err, ErrRefused) || res.Refused().Reason != "overloaded" || res.Held() != firstRead {
		t.Errorf("err %v, refused %+v, held %d; want ErrRefused with its verdict, holding %d", err, res.Refused(), res.Held(), firstRead)
	}
	res.Release()
	if h.reserved != 0 {
		t.Errorf("%d still reserved after Release", h.reserved)
	}
}
