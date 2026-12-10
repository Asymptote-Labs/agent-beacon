// Package stream reads response bodies as they stream through an adapter's flow: it undoes their
// Content-Encoding and splits server-sent events, without ever blocking the proxy's relay.
package stream

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

const (
	// MaxQueued bounds the compressed bytes waiting to be decoded. A decoder that falls this far
	// behind stops, rather than holding up the relay or growing without bound.
	MaxQueued = 8 << 20
	// MaxDecoded bounds what one body may decode to, so a small compressed body cannot expand
	// without limit.
	MaxDecoded = 64 << 20
	// maxZstdWindow bounds the memory a zstd body may ask the decoder for. Browsers accept windows
	// up to 8 MB for HTTP, as RFC 9659 asks; a body that needs more is a DecodeError.
	maxZstdWindow = 8 << 20
)

var (
	// ErrUnsupported is returned by NewDecoder for a Content-Encoding it does not decode.
	ErrUnsupported = errors.New("stream: unsupported content encoding")
	// ErrOverflow ends a body whose decoding fell more than MaxQueued behind, or that decoded past
	// MaxDecoded.
	ErrOverflow = errors.New("stream: body decoded too slowly or expanded too far")
)

// DecodeError is the end of a body that does not decode as its Content-Encoding says: the reading
// stopped because of the body, not its connection.
type DecodeError struct{ Err error }

func (e *DecodeError) Error() string { return "stream: decoding: " + e.Err.Error() }
func (e *DecodeError) Unwrap() error { return e.Err }

// Decoder undoes a body's Content-Encoding as the pieces of the body arrive. A body without one is
// passed on as it comes, on the caller's goroutine. A compressed body is copied to a queue and
// decoded on a goroutine of its own, so Write never waits for the decoding.
type Decoder struct {
	out func([]byte)
	end func(error)

	// Set for a compressed body.
	mu       sync.Mutex
	queue    [][]byte
	queued   int
	closed   bool
	closeErr error
	wake     chan struct{}
	stopped  bool // the decoding ended early; later pieces are dropped
	ended    bool // end was called (identity bodies only)
}

// NewDecoder returns a Decoder for a body with the given Content-Encoding. It calls out with each
// decoded piece and end once when the body is over: with nil when it was read to its end, the
// error that stopped the decoding, or the error Close was given. Both are called from one goroutine
// at a time, and out never after end. out must not keep the slice it is given.
func NewDecoder(encoding string, out func([]byte), end func(error)) (*Decoder, error) {
	d := &Decoder{out: out, end: end}
	var open func(io.Reader) (io.Reader, error)
	switch enc := strings.ToLower(strings.TrimSpace(encoding)); enc {
	case "", "identity":
		return d, nil
	case "gzip", "x-gzip":
		open = func(r io.Reader) (io.Reader, error) { return gzip.NewReader(r) }
	case "deflate":
		open = func(r io.Reader) (io.Reader, error) { return flate.NewReader(r), nil }
	case "br":
		open = func(r io.Reader) (io.Reader, error) { return brotli.NewReader(r), nil }
	case "zstd":
		open = func(r io.Reader) (io.Reader, error) {
			// One goroutine, the decoder's: zstd decodes synchronously at a concurrency of one.
			d, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true),
				zstd.WithDecoderMaxWindow(maxZstdWindow), zstd.WithDecoderMaxMemory(MaxDecoded))
			if err != nil {
				return nil, err
			}
			return d.IOReadCloser(), nil
		}
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupported, enc)
	}
	d.wake = make(chan struct{}, 1)
	go d.decode(open)
	return d, nil
}

// Write hands the decoder the next piece of the body. It copies p and never blocks.
func (d *Decoder) Write(p []byte) {
	if len(p) == 0 {
		return
	}
	if d.wake == nil {
		if !d.ended {
			d.out(p)
		}
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.stopped {
		return
	}
	if d.queued+len(p) > MaxQueued {
		d.stopped = true
		d.closeErr = ErrOverflow
		d.signal()
		return
	}
	d.queue = append(d.queue, append([]byte(nil), p...))
	d.queued += len(p)
	d.signal()
}

// Close says the body is over: err is nil when it was read to its end.
func (d *Decoder) Close(err error) {
	if d.wake == nil {
		if !d.ended {
			d.ended = true
			d.end(err)
		}
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	d.closed = true
	if d.closeErr == nil {
		d.closeErr = err
	}
	d.signal()
}

func (d *Decoder) signal() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// Read gives the decompressor the queued pieces, waiting for more until the body is closed. It is
// called only from the decoding goroutine.
func (d *Decoder) Read(p []byte) (int, error) {
	for {
		d.mu.Lock()
		if d.stopped {
			d.mu.Unlock()
			return 0, ErrOverflow
		}
		if len(d.queue) > 0 {
			n := copy(p, d.queue[0])
			if n == len(d.queue[0]) {
				d.queue = d.queue[1:]
			} else {
				d.queue[0] = d.queue[0][n:]
			}
			d.queued -= n
			d.mu.Unlock()
			return n, nil
		}
		if d.closed {
			d.mu.Unlock()
			return 0, io.EOF
		}
		d.mu.Unlock()
		<-d.wake
	}
}

// decode runs the decompressor over the queue until the body ends. A panic ends the body's
// observation, never the daemon.
func (d *Decoder) decode(open func(io.Reader) (io.Reader, error)) {
	var err error
	defer func() {
		if r := recover(); r != nil {
			err = &DecodeError{Err: fmt.Errorf("panicked: %v", r)}
		}
		d.mu.Lock()
		closeErr := d.closeErr
		d.stopped = true
		d.queue, d.queued = nil, 0
		d.mu.Unlock()
		d.end(endError(err, closeErr))
	}()
	r, oerr := open(d)
	if oerr != nil {
		// A body that ends before its header is complete is not a stream that stopped early.
		err = oerr
		if !errors.Is(oerr, ErrOverflow) {
			err = &DecodeError{Err: oerr}
		}
		return
	}
	if c, ok := r.(io.Closer); ok {
		defer c.Close() // a zstd decoder holds buffers until it is closed
	}
	buf := make([]byte, 32<<10)
	total := 0
	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			if total += n; total > MaxDecoded {
				err = ErrOverflow
				return
			}
			d.out(buf[:n])
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				err = decodeError(rerr)
			}
			return
		}
	}
}

// decodeError marks an error of the decompressor as the body's, except the queue's own overflow and
// a stream that simply stops.
func decodeError(err error) error {
	if errors.Is(err, ErrOverflow) || errors.Is(err, io.ErrUnexpectedEOF) {
		return err
	}
	return &DecodeError{Err: err}
}

// endError is what end is told: the error Close was given takes precedence, since a body cut off
// early is that whatever the decompressor made of it; then a decoding error, except a compressed
// stream that simply stops, which a server that flushes as it streams may send without a trailer.
func endError(decodeErr, closeErr error) error {
	var de *DecodeError
	switch {
	case closeErr != nil:
		return closeErr
	case errors.As(decodeErr, &de):
		return decodeErr
	case decodeErr == nil, errors.Is(decodeErr, io.ErrUnexpectedEOF):
		return nil
	}
	return decodeErr
}

// MaxEventLine bounds one line of a server-sent event stream.
const MaxEventLine = 8 << 20

// Event is one server-sent event.
type Event struct {
	// Name is the event's "event:" field, or empty.
	Name string
	// Data is its "data:" lines joined with newlines.
	Data []byte
}

// SSE splits a server-sent event stream into events as its pieces arrive.
type SSE struct {
	line []byte
	name string
	data []byte
	has  bool
	err  error
}

// Feed reads p and calls fn with each complete event. It returns the first error met, and every
// later call returns it without reading.
func (s *SSE) Feed(p []byte, fn func(Event)) error {
	if s.err != nil {
		return s.err
	}
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			if len(s.line)+len(p) > MaxEventLine {
				s.err = fmt.Errorf("stream: event line over %d bytes", MaxEventLine)
				return s.err
			}
			s.line = append(s.line, p...)
			return nil
		}
		line := p[:i]
		if len(s.line) > 0 {
			line = append(s.line, line...)
			s.line = s.line[:0]
		}
		p = p[i+1:]
		s.field(bytes.TrimSuffix(line, []byte{'\r'}), fn)
	}
	return nil
}

// Flush delivers an event the stream ended without the blank line that closes it.
func (s *SSE) Flush(fn func(Event)) {
	if s.err != nil {
		return
	}
	if len(s.line) > 0 {
		s.field(bytes.TrimSuffix(s.line, []byte{'\r'}), fn)
		s.line = s.line[:0]
	}
	s.field(nil, fn)
}

func (s *SSE) field(line []byte, fn func(Event)) {
	if len(line) == 0 {
		if s.has {
			fn(Event{Name: s.name, Data: s.data})
		}
		s.name, s.data, s.has = "", nil, false
		return
	}
	if line[0] == ':' {
		return // a comment
	}
	name, value, _ := bytes.Cut(line, []byte{':'})
	value = bytes.TrimPrefix(value, []byte{' '})
	switch string(name) {
	case "event":
		s.name = string(value)
	case "data":
		if s.has {
			s.data = append(s.data, '\n')
		}
		s.data = append(s.data, value...)
		s.has = true
	}
}
