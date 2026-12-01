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

func (b *budgetHandler) Admit(_ context.Context, held, size int64) (func(), Verdict, bool) {
	n := size - held
	if b.max > 0 && b.reserved+n > b.max {
		return nil, Verdict{Action: Allow, Reason: "overloaded"}, false
	}
	b.reserved += n
	return func() { b.reserved -= n }, Verdict{}, true
}
func (b *budgetHandler) Handle(context.Context, *Call) Verdict { return Verdict{} }
func (b *budgetHandler) Unrecorded(*Call, Unrecorded, string)  {}

// A body is read whole, into one buffer whose capacity is what is held: the buffers it outgrew on
// the way are given back, and none of them is held beside it.
func TestReadBodyReservesWhatItReads(t *testing.T) {
	const limit = 64 << 20
	for _, n := range []int{0, 1, 4096, 4097, 300_000, firstRead, firstRead + 1, 3 << 20, 17 << 20} {
		for _, chunked := range []bool{false, true} {
			h := &budgetHandler{}
			var res Reservation
			r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(make([]byte, n)))
			if chunked {
				r.ContentLength = -1
			}
			body, free, err := ReadBody(r, limit, h, &res)
			if err != nil {
				t.Fatalf("%d bytes (chunked %t): %v", n, chunked, err)
			}
			if len(body) != n || res.Held() != h.reserved || res.Held() != int64(cap(body)) {
				t.Errorf("%d bytes (chunked %t): read %d into a buffer of %d, holding %d", n, chunked, len(body), cap(body), res.Held())
			}
			free()
			res.Release()
			if h.reserved != 0 {
				t.Errorf("%d bytes (chunked %t): %d still reserved after Release", n, chunked, h.reserved)
			}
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

// A refusal part-way through stops the read with ErrRefused and the refusal's verdict, and gives
// back what the body held at once, for the calls waiting for it.
func TestReadBodyRefused(t *testing.T) {
	h := &budgetHandler{max: 2 << 20}
	var res Reservation
	_, _, err := ReadBody(httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(make([]byte, 8<<20))), 64<<20, h, &res)
	if !errors.Is(err, ErrRefused) || res.Refused().Reason != "overloaded" {
		t.Errorf("err %v, refused %+v; want ErrRefused with its verdict", err, res.Refused())
	}
	if res.Held() != 0 || h.reserved != 0 {
		t.Errorf("refused body holding %d, %d reserved; want all released", res.Held(), h.reserved)
	}
}
