package wire

import (
	"bytes"
	"errors"
	"reflect"
	"testing"

	"github.com/asymptote-labs/agent-beacon/netproxy/internal/wiretest"
)

func TestMessageReadsFieldsByNumber(t *testing.T) {
	inner := wiretest.Msg{}.Text(2, "conv-1").Varint(3, 7)
	m := Message(wiretest.Msg{}.
		Msg(1, inner).
		Text(4, "first").
		Text(4, "second").
		Varint(5, 300).
		Msg(6, wiretest.Msg{}.Text(1, "a")).
		Msg(6, wiretest.Msg{}.Text(1, "b")).
		Bytes(7, []byte{0xff, 0xfe}))

	if got := m.Path(1).Text(2); got != "conv-1" {
		t.Errorf("Path(1).Text(2) = %q", got)
	}
	if got := m.Path(1).Uint(3); got != 7 {
		t.Errorf("Path(1).Uint(3) = %d", got)
	}
	if got := m.Text(4); got != "second" {
		t.Errorf("Text(4) = %q, want the last occurrence", got)
	}
	if got := m.Texts(4); !reflect.DeepEqual(got, []string{"first", "second"}) {
		t.Errorf("Texts(4) = %q", got)
	}
	if got := m.Uint(5); got != 300 {
		t.Errorf("Uint(5) = %d", got)
	}
	var names []string
	for _, e := range m.All(6) {
		names = append(names, e.Text(1))
	}
	if !reflect.DeepEqual(names, []string{"a", "b"}) {
		t.Errorf("All(6) = %q", names)
	}
	if got := m.Get(6).Text(1); got != "b" {
		t.Errorf("Get(6) merges occurrences, last scalar wins; got %q", got)
	}
	if got := m.Text(7); got != "" {
		t.Errorf("Text of non-UTF-8 bytes = %q, want empty", got)
	}
	if m.Get(9) != nil || m.Path(1, 9, 2) != nil || m.Has(9) || !m.Has(5) {
		t.Error("absent fields must read as absent")
	}
	if m.Get(4) != nil && m.Get(4).Text(1) != "" {
		t.Error("a string field read as a message must not produce fields")
	}
}

func TestMessageRefusesMalformedInput(t *testing.T) {
	for name, b := range map[string][]byte{
		"cut varint":       {0x08, 0x80},
		"length past end":  {0x0a, 0x05, 'a'},
		"field zero":       {0x00, 0x01},
		"group":            {0x0b},
		"cut fixed64":      {0x09, 1, 2, 3},
		"overlong varint":  {0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f},
		"varint overflows": {0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02},
	} {
		if Message(b).Valid() {
			t.Errorf("%s: %x parsed as a message", name, b)
		}
	}
	if !Message(nil).Valid() {
		t.Error("an empty message is valid")
	}
}

// collect feeds the stream in pieces of size n and returns the messages.
func collect(t *testing.T, r *StreamReader, stream []byte, n int) ([]string, []bool) {
	t.Helper()
	var msgs []string
	var ends []bool
	for len(stream) > 0 {
		k := min(n, len(stream))
		if err := r.Feed(stream[:k], func(m []byte, end bool) {
			msgs = append(msgs, string(m))
			ends = append(ends, end)
		}); err != nil {
			t.Fatalf("Feed: %v", err)
		}
		stream = stream[k:]
	}
	return msgs, ends
}

func TestStreamReaderReadsBothFramingsInAnyPieces(t *testing.T) {
	envs := [][]byte{
		wiretest.Envelope([]byte("one"), true, false),
		wiretest.Envelope([]byte("two"), false, false),
		wiretest.Envelope(bytes.Repeat([]byte("3"), 70_000), true, false),
		wiretest.Envelope([]byte(`{"metadata":{}}`), false, true),
	}
	binaryStream := bytes.Join(envs, nil)
	var sse []byte
	for i, e := range envs {
		if i == 1 {
			sse = append(sse, ": keep-alive\r\n\r\n"...)
		}
		sse = append(sse, wiretest.Event(e)...)
	}
	want := []string{"one", "two", string(bytes.Repeat([]byte("3"), 70_000)), `{"metadata":{}}`}
	for name, stream := range map[string][]byte{"binary": binaryStream, "events": sse} {
		for _, n := range []int{1, 3, 7, 4096, len(stream)} {
			msgs, ends := collect(t, &StreamReader{Gzip: true}, stream, n)
			if !reflect.DeepEqual(msgs, want) {
				t.Fatalf("%s in pieces of %d: got %d messages", name, n, len(msgs))
			}
			if !reflect.DeepEqual(ends, []bool{false, false, false, true}) {
				t.Fatalf("%s in pieces of %d: end flags %v", name, n, ends)
			}
		}
	}
}

func TestStreamReaderStopsOnWhatItCannotRead(t *testing.T) {
	big := []byte{0, 0x7f, 0xff, 0xff, 0xff}
	for name, tc := range map[string]struct {
		r      StreamReader
		stream []byte
	}{
		"compressed without gzip": {StreamReader{}, wiretest.Envelope([]byte("x"), true, false)},
		"oversized message":       {StreamReader{Gzip: true}, big},
		"unknown flags":           {StreamReader{}, append(wiretest.Envelope(nil, false, false), 0x40, 0, 0, 0, 0)},
		"bad gzip":                {StreamReader{Gzip: true}, []byte{0x01, 0, 0, 0, 2, 'h', 'i'}},
		"bad base64":              {StreamReader{}, []byte("data: !!!!\n\n")},
	} {
		r := tc.r
		err := r.Feed(tc.stream, func(m []byte, _ bool) {
			if len(m) > 0 {
				t.Errorf("%s: produced a message", name)
			}
		})
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if err2 := r.Feed(wiretest.Envelope([]byte("later"), false, false), func([]byte, bool) {
			t.Errorf("%s: read on after an error", name)
		}); !errors.Is(err2, err) && err2.Error() != err.Error() {
			t.Errorf("%s: later Feed returned %v, want the first error", name, err2)
		}
	}
}

func TestGunzipRefusesABomb(t *testing.T) {
	env := wiretest.Envelope(make([]byte, MaxMessage+1), true, false)
	if _, err := Gunzip(env[5:]); err == nil {
		t.Fatal("a message that expands past MaxMessage was accepted")
	}
}

// Regression test for NP-02: cumulative decoded bytes across individually bounded Connect envelopes
// are capped in both binary and SSE framings, and buffered state is cleared on overflow.
func TestStreamReaderEnforcesCumulativeByteLimit(t *testing.T) {
	const limit = 16 << 10
	chunk := bytes.Repeat([]byte("a"), 4<<10)
	env := wiretest.Envelope(chunk, true, false)
	var binaryStream, sseStream []byte
	for range 6 { // 24 KiB > 16 KiB limit
		binaryStream = append(binaryStream, env...)
		sseStream = append(sseStream, wiretest.Event(env)...)
	}
	for name, stream := range map[string][]byte{"binary": binaryStream, "sse": sseStream} {
		r := &StreamReader{Gzip: true, MaxBytes: limit}
		seen := 0
		err := r.Feed(stream, func(msg []byte, _ bool) { seen += len(msg) })
		if !errors.Is(err, ErrOverflow) {
			t.Fatalf("%s: Feed err = %v, want ErrOverflow", name, err)
		}
		if seen > limit {
			t.Fatalf("%s: delivered %d bytes past limit %d", name, seen, limit)
		}
		if len(r.env) != 0 || len(r.line) != 0 {
			t.Fatalf("%s: retained buffered bytes after overflow (env=%d line=%d)", name, len(r.env), len(r.line))
		}
	}
}

func TestStreamReaderRejectsOversizedSingleChunkSSELine(t *testing.T) {
	r := &StreamReader{}
	huge := append(bytes.Repeat([]byte("A"), 8<<20), '\n')
	if err := r.Feed(huge, func([]byte, bool) { t.Fatal("should not emit message") }); err == nil {
		t.Fatal("oversized SSE line in a single chunk was accepted")
	}
}

func FuzzMessage(f *testing.F) {
	f.Add([]byte(wiretest.Msg{}.Msg(1, wiretest.Msg{}.Text(2, "x").Varint(3, 1))))
	f.Add([]byte{0x0a, 0x05, 'a'})
	f.Fuzz(func(t *testing.T, b []byte) {
		m := Message(b)
		_ = m.Valid()
		_ = m.Path(1, 1, 5)
		_ = m.All(1)
		_ = m.Texts(2)
		_ = m.Uint(3)
	})
}

func FuzzStreamReader(f *testing.F) {
	f.Add(wiretest.Envelope([]byte("one"), true, false), uint8(3))
	f.Add(wiretest.Event(wiretest.Envelope([]byte("two"), false, true)), uint8(5))
	f.Fuzz(func(t *testing.T, stream []byte, piece uint8) {
		n := int(piece)%64 + 1
		r := &StreamReader{Gzip: true}
		for len(stream) > 0 {
			k := min(n, len(stream))
			if r.Feed(stream[:k], func([]byte, bool) {}) != nil {
				return
			}
			stream = stream[k:]
		}
	})
}
