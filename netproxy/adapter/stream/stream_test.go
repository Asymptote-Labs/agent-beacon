package stream

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// collect runs a body through a Decoder and returns what it decoded and how it ended.
type collect struct {
	mu   sync.Mutex
	out  bytes.Buffer
	err  error
	done chan struct{}
	ends int
}

func newCollect() *collect { return &collect{done: make(chan struct{})} }

func (c *collect) decoder(t *testing.T, enc string) *Decoder {
	t.Helper()
	d, err := NewDecoder(enc, func(p []byte) {
		c.mu.Lock()
		c.out.Write(p)
		c.mu.Unlock()
	}, func(err error) {
		c.mu.Lock()
		c.err = err
		c.ends++
		c.mu.Unlock()
		close(c.done)
	})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func (c *collect) wait(t *testing.T) (string, error) {
	t.Helper()
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the body never ended")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.out.String(), c.err
}

// pieces splits b into small pieces, as the relay hands them over.
func pieces(b []byte, n int) [][]byte {
	var out [][]byte
	for len(b) > n {
		out = append(out, b[:n])
		b = b[n:]
	}
	return append(out, b)
}

func gzipped(t *testing.T, s string, flushEach bool, trailer bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	for _, part := range strings.SplitAfter(s, "\n") {
		zw.Write([]byte(part))
		if flushEach {
			zw.Flush()
		}
	}
	if trailer {
		zw.Close()
	} else {
		zw.Flush()
	}
	return buf.Bytes()
}

// A gzip body is decoded in order however it is cut up, with or without the trailer that a server
// flushing as it streams may never send.
func TestAGzipBodyDecodesAsItStreams(t *testing.T) {
	body := strings.Repeat("event: delta\ndata: {\"v\":\"tok\"}\n\n", 200)
	for name, trailer := range map[string]bool{"with trailer": true, "flushed, no trailer": false} {
		t.Run(name, func(t *testing.T) {
			c := newCollect()
			d := c.decoder(t, "gzip")
			for _, p := range pieces(gzipped(t, body, true, trailer), 7) {
				d.Write(p)
			}
			d.Close(nil)
			got, err := c.wait(t)
			if err != nil || got != body {
				t.Fatalf("decoded %d bytes, err %v; want %d bytes, nil", len(got), err, len(body))
			}
		})
	}
}

func TestADeflateAndAnIdentityBody(t *testing.T) {
	body := "data: hello\n\n"
	var buf bytes.Buffer
	fw, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	fw.Write([]byte(body))
	fw.Close()
	c := newCollect()
	d := c.decoder(t, "deflate")
	d.Write(buf.Bytes())
	d.Close(nil)
	if got, err := c.wait(t); got != body || err != nil {
		t.Fatalf("deflate: %q, %v", got, err)
	}

	c = newCollect()
	d = c.decoder(t, "")
	d.Write([]byte(body))
	d.Close(nil)
	d.Close(errors.New("again")) // ends once
	if got, err := c.wait(t); got != body || err != nil || c.ends != 1 {
		t.Fatalf("identity: %q, %v, %d ends", got, err, c.ends)
	}
}

func TestAnEncodingItCannotDecodeIsRefused(t *testing.T) {
	for _, enc := range []string{"compress", "dcb", "br, gzip"} {
		if _, err := NewDecoder(enc, func([]byte) {}, func(error) {}); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: %v", enc, err)
		}
	}
}

func brotlied(s string, flushEach, close bool) []byte {
	var buf bytes.Buffer
	bw := brotli.NewWriter(&buf)
	for _, part := range strings.SplitAfter(s, "\n") {
		bw.Write([]byte(part))
		if flushEach {
			bw.Flush()
		}
	}
	if close {
		bw.Close()
	} else {
		bw.Flush()
	}
	return buf.Bytes()
}

func zstded(t *testing.T, s string, flushEach, close bool, opts ...zstd.EOption) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf, opts...)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range strings.SplitAfter(s, "\n") {
		zw.Write([]byte(part))
		if flushEach {
			zw.Flush()
		}
	}
	if close {
		zw.Close()
	} else {
		zw.Flush()
	}
	return buf.Bytes()
}

// Brotli and zstd bodies, which Chromium asks for and Google's and other sites send, decode as they
// stream, whole or flushed without their end, however they are cut up.
func TestBrotliAndZstdBodiesDecodeAsTheyStream(t *testing.T) {
	body := strings.Repeat("event: message\ndata: {\"v\":\"tok\"}\n\n", 300)
	cases := map[string]func(close bool) []byte{
		"br":   func(close bool) []byte { return brotlied(body, true, close) },
		"zstd": func(close bool) []byte { return zstded(t, body, true, close) },
	}
	for enc, encode := range cases {
		for name, close := range map[string]bool{"ended": true, "flushed, not ended": false} {
			t.Run(enc+" "+name, func(t *testing.T) {
				c := newCollect()
				d := c.decoder(t, strings.ToUpper(enc))
				for _, p := range pieces(encode(close), 5) {
					d.Write(p)
				}
				d.Close(nil)
				got, err := c.wait(t)
				if err != nil || got != body {
					t.Fatalf("decoded %d bytes, err %v; want %d bytes, nil", len(got), err, len(body))
				}
			})
		}
	}
}

// Garbage in a brotli or zstd body is a DecodeError, so an adapter reports it unreadable.
func TestGarbageBrotliAndZstdAreDecodeErrors(t *testing.T) {
	for _, enc := range []string{"br", "zstd"} {
		c := newCollect()
		d := c.decoder(t, enc)
		d.Write(bytes.Repeat([]byte("this is not compressed at all "), 20))
		d.Close(nil)
		var de *DecodeError
		if _, err := c.wait(t); !errors.As(err, &de) {
			t.Errorf("%s: garbage ended with %v, want a DecodeError", enc, err)
		}
	}
}

// A zstd body whose window needs more memory than a browser would give it is refused, not decoded.
func TestAZstdBodyWithAnOversizedWindowIsRefused(t *testing.T) {
	body := strings.Repeat("abcdefgh", 4<<20/8)
	enc := zstded(t, body, false, true, zstd.WithWindowSize(64<<20), zstd.WithSingleSegment(false))
	c := newCollect()
	d := c.decoder(t, "zstd")
	for _, p := range pieces(enc, 32<<10) {
		d.Write(p)
	}
	d.Close(nil)
	var de *DecodeError
	if _, err := c.wait(t); !errors.As(err, &de) {
		t.Fatalf("ended with %v, want a DecodeError", err)
	}
}

// Brotli and zstd bodies that expand past MaxDecoded are stopped, as gzip ones are.
func TestBrotliAndZstdBodiesThatExpandTooFarAreStopped(t *testing.T) {
	zeros := strings.Repeat("\x00", MaxDecoded+1<<20)
	for enc, body := range map[string][]byte{"br": brotlied(zeros, false, true), "zstd": zstded(t, zeros, false, true)} {
		ended := make(chan error, 1)
		d, _ := NewDecoder(enc, func([]byte) {}, func(err error) { ended <- err })
		for _, p := range pieces(body, 32<<10) {
			d.Write(p)
		}
		d.Close(nil)
		select {
		case err := <-ended:
			var de *DecodeError
			if !errors.Is(err, ErrOverflow) && !errors.As(err, &de) {
				t.Fatalf("%s ended with %v", enc, err)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%s never ended", enc)
		}
	}
}

// A body cut off early ends with the reason it was cut off, after what arrived is decoded.
func TestABodyCutOffEndsWithItsReason(t *testing.T) {
	cut := errors.New("the app stopped reading")
	c := newCollect()
	d := c.decoder(t, "gzip")
	d.Write(gzipped(t, "data: first\n\n", true, false))
	d.Close(cut)
	got, err := c.wait(t)
	if got != "data: first\n\n" || !errors.Is(err, cut) {
		t.Fatalf("%q, %v", got, err)
	}
}

func TestGarbageEndsTheBodyWithAnError(t *testing.T) {
	c := newCollect()
	d := c.decoder(t, "gzip")
	d.Write([]byte("this is not gzip at all"))
	d.Close(nil)
	var de *DecodeError
	if _, err := c.wait(t); !errors.As(err, &de) {
		t.Fatalf("garbage ended with %v, want a DecodeError", err)
	}
}

// A decoder that falls too far behind stops instead of holding up the relay or growing.
func TestTooMuchQueuedStopsTheDecoder(t *testing.T) {
	block := make(chan struct{})
	ended := make(chan error, 1)
	d, err := NewDecoder("gzip", func([]byte) { <-block }, func(err error) { ended <- err })
	if err != nil {
		t.Fatal(err)
	}
	d.Write(gzipped(t, strings.Repeat("x", 64<<10)+"\n", true, false)) // the decoder blocks in out
	chunk := make([]byte, 1<<20)
	start := time.Now()
	for i := 0; i < MaxQueued/len(chunk)+2; i++ {
		d.Write(chunk)
	}
	if time.Since(start) > time.Second {
		t.Fatal("Write waited for the decoder")
	}
	close(block)
	d.Close(nil)
	select {
	case err := <-ended:
		if !errors.Is(err, ErrOverflow) {
			t.Fatalf("ended with %v, want ErrOverflow", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("never ended")
	}
}

// A small body that expands past MaxDecoded is stopped.
func TestABodyThatExpandsTooFarIsStopped(t *testing.T) {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	zeros := make([]byte, 1<<20)
	for i := 0; i < MaxDecoded/len(zeros)+1; i++ {
		zw.Write(zeros)
	}
	zw.Close()
	ended := make(chan error, 1)
	d, _ := NewDecoder("gzip", func([]byte) {}, func(err error) { ended <- err })
	for _, p := range pieces(buf.Bytes(), 32<<10) {
		d.Write(p)
	}
	d.Close(nil)
	select {
	case err := <-ended:
		if !errors.Is(err, ErrOverflow) {
			t.Fatalf("ended with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("never ended")
	}
}

// A panic while decoding ends the body, not the process.
func TestAPanicEndsTheBody(t *testing.T) {
	ended := make(chan error, 1)
	d, _ := NewDecoder("gzip", func([]byte) { panic("adapter bug") }, func(err error) { ended <- err })
	d.Write(gzipped(t, "data: x\n\n", true, true))
	d.Close(nil)
	select {
	case err := <-ended:
		var de *DecodeError
		if !errors.As(err, &de) || !strings.Contains(err.Error(), "panicked") {
			t.Fatalf("ended with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("never ended")
	}
}

func TestSSESplitsEventsAcrossPieces(t *testing.T) {
	stream := ": comment\nevent: delta_encoding\ndata: \"v1\"\n\nevent: delta\r\ndata: {\"a\":1,\r\ndata: \"b\":2}\r\n\r\ndata: [DONE]\n\ndata: tail"
	var got []Event
	var s SSE
	for _, p := range pieces([]byte(stream), 3) {
		if err := s.Feed(p, func(e Event) { got = append(got, Event{e.Name, append([]byte(nil), e.Data...)}) }); err != nil {
			t.Fatal(err)
		}
	}
	s.Flush(func(e Event) { got = append(got, Event{e.Name, append([]byte(nil), e.Data...)}) })
	want := []Event{{"delta_encoding", []byte(`"v1"`)}, {"delta", []byte("{\"a\":1,\n\"b\":2}")}, {"", []byte("[DONE]")}, {"", []byte("tail")}}
	if len(got) != len(want) {
		t.Fatalf("got %d events: %q", len(got), got)
	}
	for i := range want {
		if got[i].Name != want[i].Name || !bytes.Equal(got[i].Data, want[i].Data) {
			t.Errorf("event %d: %q %q, want %q %q", i, got[i].Name, got[i].Data, want[i].Name, want[i].Data)
		}
	}
}

func TestAnOverlongEventLineStopsTheStream(t *testing.T) {
	var s SSE
	big := bytes.Repeat([]byte("x"), MaxEventLine/4)
	var err error
	for i := 0; i < 5 && err == nil; i++ {
		err = s.Feed(big, func(Event) {})
	}
	if err == nil {
		t.Fatal("an endless line was buffered")
	}
}
