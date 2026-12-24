package proxy

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"io"
	"log/slog"
	"net/http"
	"testing"
)

func wsFrame(fin, rsv1 bool, opcode byte, payload []byte, mask bool) []byte {
	var b bytes.Buffer
	b0 := opcode
	if fin {
		b0 |= 0x80
	}
	if rsv1 {
		b0 |= 0x40
	}
	b.WriteByte(b0)
	var m byte
	if mask {
		m = 0x80
	}
	switch n := len(payload); {
	case n <= 125:
		b.WriteByte(m | byte(n))
	case n <= 0xffff:
		b.WriteByte(m | 126)
		_ = binary.Write(&b, binary.BigEndian, uint16(n))
	default:
		b.WriteByte(m | 127)
		_ = binary.Write(&b, binary.BigEndian, uint64(n))
	}
	if !mask {
		b.Write(payload)
		return b.Bytes()
	}
	key := [4]byte{1, 2, 3, 4}
	b.Write(key[:])
	for i, c := range payload {
		b.WriteByte(c ^ key[i%4])
	}
	return b.Bytes()
}

func deflateMessages(takeover bool, msgs ...[]byte) [][]byte {
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.BestCompression)
	var out [][]byte
	for _, m := range msgs {
		if !takeover {
			buf.Reset()
			w.Reset(&buf)
		}
		buf.Reset()
		_, _ = w.Write(m)
		_ = w.Flush()
		out = append(out, bytes.Clone(bytes.TrimSuffix(buf.Bytes(), deflateTail)))
	}
	return out
}

type collected struct {
	msgs   []WSMessage
	broken error
}

func read(stream []byte, chunk int, fromClient, deflate, takeover bool) collected {
	var c collected
	r := newFrameReader(fromClient, deflate, takeover,
		func(m WSMessage) { c.msgs = append(c.msgs, m) },
		func(err error) { c.broken = err })
	for len(stream) > 0 {
		n := min(chunk, len(stream))
		r.feed(stream[:n])
		stream = stream[n:]
	}
	return c
}

// A stream gives the same messages whatever pieces it arrives in.
func TestFrameReaderIsIndependentOfChunking(t *testing.T) {
	big := bytes.Repeat([]byte("0123456789"), 7000)
	comp := deflateMessages(true, []byte("hello hello hello"), []byte("hello hello hello"))
	var s []byte
	s = append(s, wsFrame(true, false, 0x1, []byte("short"), true)...)
	s = append(s, wsFrame(false, false, 0x2, big[:300], true)...)
	s = append(s, wsFrame(true, false, 0x9, []byte("ping"), true)...)
	s = append(s, wsFrame(true, false, 0x0, big[300:], true)...)
	s = append(s, wsFrame(true, true, 0x1, comp[0], true)...)
	s = append(s, wsFrame(true, true, 0x1, comp[1], true)...)
	s = append(s, wsFrame(true, false, 0x1, nil, true)...)
	want := []string{"short", string(big), "hello hello hello", "hello hello hello", ""}
	for _, chunk := range []int{1, 2, 3, 7, 125, 4096, len(s)} {
		c := read(s, chunk, true, true, true)
		if c.broken != nil {
			t.Fatalf("chunk %d: broke: %v", chunk, c.broken)
		}
		if len(c.msgs) != len(want) {
			t.Fatalf("chunk %d: %d messages, want %d", chunk, len(c.msgs), len(want))
		}
		for i, w := range want {
			if string(c.msgs[i].Data) != w || !c.msgs[i].FromClient {
				t.Errorf("chunk %d message %d: %.30q", chunk, i, c.msgs[i].Data)
			}
		}
		if !c.msgs[0].Text || c.msgs[1].Text {
			t.Errorf("chunk %d: text/binary not kept", chunk)
		}
	}
}

func TestFrameReaderWithoutContextTakeover(t *testing.T) {
	comp := deflateMessages(false, []byte("abcabcabc"), []byte("abcabcabc"))
	s := append(wsFrame(true, true, 0x1, comp[0], false), wsFrame(true, true, 0x1, comp[1], false)...)
	c := read(s, 5, false, true, false)
	if c.broken != nil || len(c.msgs) != 2 || string(c.msgs[1].Data) != "abcabcabc" || c.msgs[1].FromClient {
		t.Fatalf("%+v", c)
	}
}

func TestFrameReaderStopsOnMalformedStreams(t *testing.T) {
	for name, s := range map[string][]byte{
		"unknown opcode":           wsFrame(true, false, 0x3, nil, false),
		"fragmented control frame": wsFrame(false, false, 0x9, nil, false),
		"continuation first":       wsFrame(true, false, 0x0, []byte("x"), false),
		"message inside message":   append(wsFrame(false, false, 0x1, []byte("a"), false), wsFrame(true, false, 0x1, []byte("b"), false)...),
		"compressed, not agreed":   wsFrame(true, true, 0x1, []byte("x"), false),
		"oversized frame":          {0x82, 127, 0, 0, 0, 0, 1, 0, 0, 0},
	} {
		c := read(s, 3, false, name != "compressed, not agreed", true)
		if c.broken == nil {
			t.Errorf("%s: not detected", name)
		}
	}
}

func TestNegotiatedDeflate(t *testing.T) {
	for v, want := range map[string][3]bool{
		"":                   {false, false, false},
		"permessage-deflate": {true, true, true},
		"x-webkit, permessage-deflate; client_no_context_takeover":                  {true, false, true},
		"PerMessage-Deflate; server_no_context_takeover; client_max_window_bits=10": {true, true, false},
	} {
		h := http.Header{}
		if v != "" {
			h.Set("Sec-WebSocket-Extensions", v)
		}
		d, c, s := negotiatedDeflate(h)
		if [3]bool{d, c, s} != want {
			t.Errorf("%q: %v %v %v, want %v", v, d, c, s, want)
		}
	}
}

// Arbitrary bytes in arbitrary pieces never panic the reader, and the pieces never change what it
// delivers.
func FuzzFrameReader(f *testing.F) {
	comp := deflateMessages(true, []byte("seed seed seed"))
	f.Add(wsFrame(true, true, 0x1, comp[0], true), uint8(3))
	f.Add(append(wsFrame(false, false, 0x1, []byte("ab"), false), wsFrame(true, false, 0x0, []byte("cd"), false)...), uint8(1))
	f.Add([]byte{0x81, 0xfe, 0x00}, uint8(2))
	f.Fuzz(func(t *testing.T, stream []byte, chunk uint8) {
		whole := read(stream, len(stream)+1, true, true, true)
		pieces := read(stream, int(chunk)+1, true, true, true)
		if (whole.broken == nil) != (pieces.broken == nil) || len(whole.msgs) != len(pieces.msgs) {
			t.Fatalf("whole: %d messages, broken %v; in pieces of %d: %d messages, broken %v",
				len(whole.msgs), whole.broken, int(chunk)+1, len(pieces.msgs), pieces.broken)
		}
		for i := range whole.msgs {
			if !bytes.Equal(whole.msgs[i].Data, pieces.msgs[i].Data) {
				t.Fatalf("message %d differs", i)
			}
		}
	})
}

// echoConn is a backend that answers a client frame the moment its Write receives it, as a fast
// server does: the answer is readable before Write returns.
type echoConn struct {
	onWrite func()
	reply   bytes.Buffer
}

func (c *echoConn) Read(p []byte) (int, error)  { return c.reply.Read(p) }
func (c *echoConn) Write(p []byte) (int, error) { c.onWrite(); return len(p), nil }
func (c *echoConn) Close() error                { return nil }

type orderFlow struct{ got []WSMessage }

func (f *orderFlow) RequestBody([]byte)      {}
func (f *orderFlow) Response(*http.Response) {}
func (f *orderFlow) ResponseBody([]byte)     {}
func (f *orderFlow) Message(m WSMessage)     { f.got = append(f.got, m) }
func (f *orderFlow) Close(error)             {}

// A message the client sent is delivered to the Flow before the backend has it, so no answer to it
// can be delivered first.
func TestWSTapDeliversTheClientMessageBeforeForwardingIt(t *testing.T) {
	flow := &orderFlow{}
	g := &guardedFlow{f: flow, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	var atForward int
	c := &echoConn{}
	c.onWrite = func() { atForward = len(flow.got) }
	tap := newWSTap(c, http.Header{}, g)
	if _, err := tap.Write(wsFrame(true, false, 0x1, []byte("ask"), true)); err != nil {
		t.Fatal(err)
	}
	if atForward != 1 {
		t.Fatalf("%d messages were delivered when the backend got the client's frame, want 1", atForward)
	}
	c.reply.Write(wsFrame(true, false, 0x1, []byte("answer"), false))
	if _, err := tap.Read(make([]byte, 64)); err != nil {
		t.Fatal(err)
	}
	if len(flow.got) != 2 || !flow.got[0].FromClient || flow.got[1].FromClient {
		t.Fatalf("messages %+v, want the client's and then the server's", flow.got)
	}
}
