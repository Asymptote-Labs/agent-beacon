package wire

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// MaxMessage bounds one message of a Connect stream, compressed or not. A larger one stops the
// reading rather than growing a buffer the size of whatever the stream claims.
const MaxMessage = 4 << 20

// MaxStream is the default cumulative decoded-message byte limit for one Connect stream.
const MaxStream = 64 << 20

// Connect envelope flags (connectrpc.com protocol, "Streaming").
const (
	flagCompressed = 0x01
	flagEndStream  = 0x02
)

// StreamReader reassembles the messages of a Connect streaming body from the pieces it is fed.
//
// A Connect stream is a run of envelopes: one flags byte, a 4-byte big-endian length, then the
// message, gzip-compressed when the flags say so. Servers send them as raw bytes, or, to a client
// that accepts "text/event-stream;frames=base64", one envelope base64-encoded in each server-sent
// event's data. The framing is told apart from the first byte: an envelope starts with a small
// flags byte, an event stream with text.
type StreamReader struct {
	// Gzip says messages flagged compressed are gzip (Connect-Content-Encoding: gzip). Without
	// it a compressed message is an error.
	Gzip bool
	// MaxBytes optionally bounds cumulative decoded message bytes read from this stream when > 0.
	// Zero imposes no cumulative limit (each individual message is still bounded by MaxMessage),
	// which is appropriate for long-lived streams whose adapter bounds retained state directly.
	MaxBytes int

	framing int // 0 until the first byte, then binaryFraming or sseFraming
	decoded int
	env     []byte
	line    []byte
	err     error
}

const (
	binaryFraming = 1
	sseFraming    = 2
)

var (
	// ErrUnsupported is returned for a stream that uses something this reader cannot decode, such as
	// a compression other than gzip.
	ErrUnsupported = errors.New("wire: unsupported Connect stream")
	// ErrOverflow is returned when a stream's cumulative decoded bytes exceed its limit.
	ErrOverflow = errors.New("wire: Connect stream exceeds size limit")
)

// Feed reads p and calls fn with each complete message: the message, decompressed, and whether it
// is the end-of-stream message (JSON metadata and any error). It returns the first error met, and
// once it has, every later call returns it without reading.
func (r *StreamReader) Feed(p []byte, fn func(msg []byte, end bool)) error {
	if r.err != nil {
		return r.err
	}
	if r.framing == 0 && len(p) > 0 {
		if p[0] <= flagCompressed|flagEndStream {
			r.framing = binaryFraming
		} else {
			r.framing = sseFraming
		}
	}
	switch r.framing {
	case binaryFraming:
		r.env = append(r.env, p...)
		r.err = r.envelopes(fn)
	case sseFraming:
		r.err = r.events(p, fn)
	}
	if r.err != nil {
		r.env = nil
		r.line = nil
	}
	return r.err
}

func (r *StreamReader) limit() int {
	return r.MaxBytes
}

// events splits server-sent event lines and decodes each data line's envelope.
func (r *StreamReader) events(p []byte, fn func([]byte, bool)) error {
	maxLine := base64.StdEncoding.EncodedLen(MaxMessage+5) + 16
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			if len(r.line)+len(p) > maxLine {
				return fmt.Errorf("wire: event line over %d bytes", MaxMessage)
			}
			r.line = append(r.line, p...)
			return nil
		}
		if len(r.line)+i > maxLine {
			return fmt.Errorf("wire: event line over %d bytes", MaxMessage)
		}
		line := p[:i]
		if len(r.line) > 0 {
			line = append(r.line, line...)
			r.line = r.line[:0]
		}
		p = p[i+1:]
		line = bytes.TrimSuffix(line, []byte{'\r'})
		data, ok := bytes.CutPrefix(line, []byte("data:"))
		if !ok {
			continue // a blank line ends an event; "event:", "id:" and comments carry nothing here
		}
		data = bytes.TrimPrefix(data, []byte{' '})
		dec := make([]byte, base64.StdEncoding.DecodedLen(len(data)))
		n, err := base64.StdEncoding.Decode(dec, data)
		if err != nil {
			return fmt.Errorf("wire: event data is not base64: %w", err)
		}
		r.env = append(r.env, dec[:n]...)
		if err := r.envelopes(fn); err != nil {
			return err
		}
	}
	return nil
}

// envelopes passes on every complete envelope buffered and keeps the rest.
func (r *StreamReader) envelopes(fn func([]byte, bool)) error {
	b := r.env
	for len(b) >= 5 {
		flags := b[0]
		n := binary.BigEndian.Uint32(b[1:5])
		if flags&^(flagCompressed|flagEndStream) != 0 {
			return fmt.Errorf("wire: unknown Connect envelope flags %#x", flags)
		}
		if n > MaxMessage {
			return fmt.Errorf("wire: Connect message of %d bytes is over %d", n, MaxMessage)
		}
		if uint32(len(b)-5) < n {
			break
		}
		msg := b[5 : 5+n]
		b = b[5+n:]
		if flags&flagCompressed != 0 {
			if !r.Gzip {
				return fmt.Errorf("%w: compressed message without a known encoding", ErrUnsupported)
			}
			var err error
			if msg, err = Gunzip(msg); err != nil {
				return err
			}
		}
		if limit := r.limit(); limit > 0 {
			if len(msg) > limit-r.decoded {
				return fmt.Errorf("%w (%d bytes)", ErrOverflow, limit)
			}
			r.decoded += len(msg)
		}
		fn(msg, flags&flagEndStream != 0)
	}
	// Keep what is left at the front of the buffer, so it does not grow with the stream.
	r.env = append(r.env[:0], b...)
	return nil
}

// Gunzip decompresses a gzip member, refusing output over MaxMessage.
func Gunzip(b []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("wire: gzip: %w", err)
	}
	out, err := io.ReadAll(io.LimitReader(zr, MaxMessage+1))
	if err != nil {
		return nil, fmt.Errorf("wire: gzip: %w", err)
	}
	if len(out) > MaxMessage {
		return nil, fmt.Errorf("wire: gzip message expands past %d bytes", MaxMessage)
	}
	return out, nil
}
