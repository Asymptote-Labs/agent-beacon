package gateway

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math/bits"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// ServeHTTP serves h on addr until ctx is cancelled, then shuts down gracefully, returning nil.
// It is the Serve loop of every HTTP callout adapter.
//
// It speaks HTTP/1.1 and unencrypted HTTP/2 (h2c with prior knowledge) on the same port, so a
// gateway that multiplexes callouts over a few connections can. A callout body arrives over a
// fast local link, so a client that takes longer than ReadTimeout to send one is cut off rather
// than allowed to hold a connection open.
func ServeHTTP(ctx context.Context, addr string, h http.Handler, log *slog.Logger) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{
		Handler:   h,
		Protocols: protocols,
		// Go's defaults leave a connection 1 MiB of window, so a gateway multiplexing hundreds of
		// large callout bodies over one connection trickles them in: raise both to the maximum.
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams:          1000,
			MaxReceiveBufferPerConnection: 4<<20 - 1,
			MaxReceiveBufferPerStream:     4<<20 - 1,
			MaxReadFrameSize:              1 << 20,
		},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	log.Info("listening", "addr", ln.Addr().String())
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		return nil
	}
}

// Loopback reports whether a listen address ("host:port") is reachable only from this host: a
// loopback IP or "localhost" (asymptoteobserve.IsLoopbackHost). An empty host and the unspecified
// addresses (0.0.0.0, ::) listen on every interface, and any other name is taken to be reachable.
func Loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	return err == nil && asymptoteobserve.IsLoopbackHost(host)
}

// DiscardBody reads and drops what is left of a request body (up to limit bytes), for a handler
// that answers without reading it, such as a call refused at admission. On HTTP/1.1, Go's server
// closes a connection whose handler left more than 256 KiB unread, and callout bodies are usually
// larger: refusing calls under load would tear down keep-alive connections as fast as it refused,
// and the reconnect churn exhausts ephemeral ports and socket buffers. On HTTP/2 the unread stream
// is reset without touching the connection, which is cheaper than reading it, so nothing is done.
func DiscardBody(r *http.Request, limit int64) {
	if r.ProtoMajor != 1 {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, limit))
}

// firstRead is the most a body reserves and allocates before it has sent that much: a body that
// declares 64 MiB and sends nothing holds 1 MiB, not 64. Most callout bodies are smaller, and are
// read into one buffer of their declared length as before.
const firstRead = 1 << 20

// growthFactor is how much larger each buffer is than the last once a body has filled its first:
// a body that shows it is coming gets room for four times what it sent, so a large one is copied
// in a few steps (at most a third of its size in all) and never holds more than four times what
// it has sent.
const growthFactor = 4

// RefuseUnread answers a callout whose body ReadBody failed to read with err, and reports the call
// to h as unrecorded. Who made the call is in the body, so the call names only the gateway (name),
// and the pipeline holds it to what calls naming no caller share. A refused reservation discards
// the rest of the body and answers with refused, the adapter's protocol's form of res.Refused(); a
// body over limit gets 413, and any other failure 400.
func RefuseUnread(w http.ResponseWriter, r *http.Request, h Handler, name string, limit int64, err error, refused func()) {
	unread := &Call{Gateway: name}
	switch {
	case errors.Is(err, ErrRefused):
		h.Unrecorded(unread, Overloaded, "body budget")
		DiscardBody(r, limit)
		refused()
	case errors.Is(err, ErrTooLarge):
		h.Unrecorded(unread, TooLarge, err.Error())
		http.Error(w, "read body: "+err.Error(), http.StatusRequestEntityTooLarge)
	default:
		h.Unrecorded(unread, Unreadable, "read body: "+err.Error())
		http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
	}
}

// ReadBody reads a request body of up to limit bytes, reserving the memory it reads into from h's
// body budget as the body arrives (Reservation). A body of declared length is read into a buffer
// of that length once it has sent firstRead bytes, or at once when it is smaller: io.ReadAll grows
// by doubling, which copied a body of a megabyte several times over. The reservation grows with
// the buffer to its capacity, the one buffer the body keeps; the buffer it outgrew is returned to
// its pool as the body moves on. A body longer than declared is an error; one over limit, or
// declaring more, is ErrTooLarge; a refused reservation is ErrRefused, with res.Refused the
// verdict to answer with.
//
// Buffers are pooled: allocating one per call was most of what a callout adapter allocated, and
// the collections it cost. free returns the buffer to the pool once nothing reads the body or
// anything sliced from it; an adapter that hands the body to Handle passes free on as
// Call.Release, and otherwise calls it itself. Calls after the first do nothing. On error the
// buffer is already returned and free is nil; the reservation is the caller's to release.
func ReadBody(r *http.Request, limit int64, h Handler, res *Reservation) (body []byte, free func(), err error) {
	declared := r.ContentLength
	if declared > limit {
		return nil, nil, ErrTooLarge
	}
	// A body of unknown length is read to one byte past the limit, to tell it is too long.
	want := limit + 1
	if declared >= 0 {
		want = declared
	}
	var (
		buf []byte
		put = func() {}
		n   int64
	)
	for n < want {
		if n == int64(len(buf)) {
			size := min(want, max(firstRead, growthFactor*int64(len(buf))))
			next, nextPut := bodyBuffer(size)
			next = next[:cap(next)]
			if !res.Grow(r.Context(), h, int64(cap(next))) {
				nextPut()
				put()
				return nil, nil, ErrRefused
			}
			copy(next, buf[:n])
			put()
			buf, put = next, nextPut
		}
		m, err := r.Body.Read(buf[n:min(int64(len(buf)), want)])
		n += int64(m)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			put()
			return nil, nil, err
		}
	}
	switch {
	case declared >= 0 && n != declared:
		put()
		return nil, nil, io.ErrUnexpectedEOF
	case n > limit:
		put()
		return nil, nil, ErrTooLarge
	}
	// The body keeps its buffer's capacity: an adapter counts it as what the call holds
	// (Call.BodyBytes), and may build the call over the buffer.
	return buf[:n], put, nil
}

// Body buffers are pooled in power-of-two size classes from 4 KiB to 16 MiB; a larger body is
// allocated for its call alone, as few are that large and holding them would hold the memory.
const (
	minBodyClass = 12
	maxBodyClass = 24
)

var bodyPools [maxBodyClass - minBodyClass + 1]sync.Pool

// bodyClass is the size class of a pooled buffer for n bytes, and false when such a buffer is not
// pooled.
func bodyClass(n int64) (int, bool) {
	class := max(bits.Len64(uint64(n-1)), minBodyClass)
	return class, n > 0 && class <= maxBodyClass
}

// bodyBuffer returns a buffer of length n and the func that returns it to its pool, at most once
// however often it is called: a buffer pooled twice would be handed to two calls at once.
func bodyBuffer(n int64) ([]byte, func()) {
	class, pooled := bodyClass(n)
	if !pooled {
		return make([]byte, n), func() {}
	}
	pool := &bodyPools[class-minBodyClass]
	buf, _ := pool.Get().(*[]byte)
	if buf == nil {
		b := make([]byte, 1<<class)
		buf = &b
	}
	var freed atomic.Bool
	return (*buf)[:n], func() {
		if !freed.Swap(true) {
			pool.Put(buf)
		}
	}
}
