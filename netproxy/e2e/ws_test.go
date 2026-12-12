package e2e

import (
	"bufio"
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"testing"
)

// The proxy relays a WebSocket connection byte for byte and hands the tap each message,
// reassembled and decompressed: compressed with context carried across messages, fragmented
// with a ping in between, and a large uncompressed binary message.
func TestWebSocketIsRelayedAndItsMessagesTapped(t *testing.T) {
	e := newEnv(t, "chat.test")

	big := make([]byte, 70000)
	rand.Read(big)
	serverSent := make(chan []byte, 1)
	e.upstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" {
			http.Error(w, "not a websocket request", http.StatusBadRequest)
			return
		}
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
			"Sec-WebSocket-Accept: %s\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n", acceptKey(r.Header.Get("Sec-WebSocket-Key")))
		for range 2 {
			if err := skipFrame(brw.Reader); err != nil {
				t.Errorf("reading the app's frame: %v", err)
				return
			}
		}
		d := newDeflater()
		reply := []byte("the answer is forty-two, the answer is forty-two")
		first, second := d.compress(reply), d.compress(reply)
		var out bytes.Buffer
		out.Write(frame(true, true, 0x1, first, false))
		out.Write(frame(false, true, 0x1, second[:len(second)/2], false))
		out.Write(frame(true, false, 0x9, []byte("ping"), false))
		out.Write(frame(true, false, 0x0, second[len(second)/2:], false))
		out.Write(frame(true, false, 0x2, big, false))
		out.Write(frame(true, false, 0x8, []byte{0x03, 0xe8}, false))
		conn.Write(out.Bytes())
		serverSent <- out.Bytes()
	}), "chat.test")

	c, status := e.connect("chat.test:443")
	if status != http.StatusOK {
		t.Fatalf("CONNECT answered %d", status)
	}
	tc := tls.Client(c, &tls.Config{ServerName: "chat.test", RootCAs: pool(e.proxyCA), NextProtos: []string{"http/1.1"}})
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	fmt.Fprintf(tc, "GET /ws HTTP/1.1\r\nHost: chat.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n", key)
	br := bufio.NewReader(tc)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Sec-WebSocket-Accept") != acceptKey(key) {
		t.Fatalf("upgrade answered %d, accept %q", resp.StatusCode, resp.Header.Get("Sec-WebSocket-Accept"))
	}

	d := newDeflater()
	prompt := []byte("what is the answer? what is the answer?")
	p1, p2 := d.compress(prompt), d.compress(prompt)
	if len(p2) >= len(p1) {
		t.Fatalf("second message (%d bytes) does not refer back to the first (%d bytes); the test would not exercise context takeover", len(p2), len(p1))
	}
	tc.Write(append(frame(true, true, 0x1, p1, true), frame(true, true, 0x1, p2, true)...))

	got, err := io.ReadAll(br)
	if err != nil {
		t.Fatal(err)
	}
	// The server's end reached the app as a half-close; the app ends its own side, as a
	// WebSocket client does after the close frame, which ends the relay.
	tc.Close()
	if want := <-serverSent; !bytes.Equal(got, want) {
		t.Fatalf("app received %d bytes, server sent %d; the relay changed them", len(got), len(want))
	}

	f := e.tap.closedFlows(t, 1)[0]
	if f.status != http.StatusSwitchingProtocols || f.err != nil {
		t.Fatalf("tap saw status %d, err %v", f.status, f.err)
	}
	want := []struct {
		fromClient, text bool
		data             string
	}{
		{true, true, string(prompt)},
		{true, true, string(prompt)},
		{false, true, "the answer is forty-two, the answer is forty-two"},
		{false, true, "the answer is forty-two, the answer is forty-two"},
		{false, false, string(big)},
	}
	if len(f.messages) != len(want) {
		t.Fatalf("tap saw %d messages, want %d", len(f.messages), len(want))
	}
	for i, w := range want {
		m := f.messages[i]
		if m.FromClient != w.fromClient || m.Text != w.text || string(m.Data) != w.data {
			t.Errorf("message %d: from client %v, text %v, %d bytes %.40q", i, m.FromClient, m.Text, len(m.Data), m.Data)
		}
	}
}

func acceptKey(key string) string {
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

// frame encodes one WebSocket frame, masked as a client sends it when mask is set.
func frame(fin, rsv1 bool, opcode byte, payload []byte, mask bool) []byte {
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
		binary.Write(&b, binary.BigEndian, uint16(n))
	default:
		b.WriteByte(m | 127)
		binary.Write(&b, binary.BigEndian, uint64(n))
	}
	if !mask {
		b.Write(payload)
		return b.Bytes()
	}
	key := [4]byte{0x37, 0xfa, 0x21, 0x3d}
	b.Write(key[:])
	for i, c := range payload {
		b.WriteByte(c ^ key[i%4])
	}
	return b.Bytes()
}

func skipFrame(r *bufio.Reader) error {
	h := make([]byte, 2)
	if _, err := io.ReadFull(r, h); err != nil {
		return err
	}
	n := uint64(h[1] & 0x7f)
	switch n {
	case 126:
		var l uint16
		if err := binary.Read(r, binary.BigEndian, &l); err != nil {
			return err
		}
		n = uint64(l)
	case 127:
		if err := binary.Read(r, binary.BigEndian, &n); err != nil {
			return err
		}
	}
	if h[1]&0x80 != 0 {
		n += 4
	}
	_, err := io.CopyN(io.Discard, r, int64(n))
	return err
}

// deflater compresses messages as a permessage-deflate sender that keeps its context does.
type deflater struct {
	buf bytes.Buffer
	w   *flate.Writer
}

func newDeflater() *deflater {
	d := &deflater{}
	d.w, _ = flate.NewWriter(&d.buf, flate.BestCompression)
	return d
}

func (d *deflater) compress(p []byte) []byte {
	d.buf.Reset()
	d.w.Write(p)
	d.w.Flush()
	return bytes.Clone(bytes.TrimSuffix(d.buf.Bytes(), []byte{0x00, 0x00, 0xff, 0xff}))
}
