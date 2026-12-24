package proxy

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
)

// WSMessage is one complete WebSocket data message, reassembled from its frames and, when the
// connection negotiated permessage-deflate, decompressed.
type WSMessage struct {
	FromClient bool
	Text       bool
	Data       []byte
}

// maxWSMessage bounds a message the tap reassembles, compressed or not. A larger message stops
// the observation of that direction; the relay carries on.
const maxWSMessage = 4 << 20

// deflateWindow is the most history a permessage-deflate sender can refer back to.
const deflateWindow = 32 << 10

// wsTap relays an upgraded connection untouched and reads a copy of each direction's frames.
type wsTap struct {
	io.ReadWriteCloser
	fromServer, fromClient *frameReader
	g                      *guardedFlow
	once                   sync.Once
}

func newWSTap(rwc io.ReadWriteCloser, h http.Header, g *guardedFlow) *wsTap {
	deflate, clientTakeover, serverTakeover := negotiatedDeflate(h)
	deliver := func(m WSMessage) { g.call(func(f Flow) { f.Message(m) }) }
	broken := func(fromClient bool) func(error) {
		return func(err error) {
			g.log.Warn("websocket tap stopped for one direction", "exchange", g.id, "from_client", fromClient, "err", err)
		}
	}
	return &wsTap{
		ReadWriteCloser: rwc,
		fromServer:      newFrameReader(false, deflate, serverTakeover, deliver, broken(false)),
		fromClient:      newFrameReader(true, deflate, clientTakeover, deliver, broken(true)),
		g:               g,
	}
}

func (w *wsTap) Read(p []byte) (int, error) {
	n, err := w.ReadWriteCloser.Read(p)
	if n > 0 {
		w.fromServer.feed(p[:n])
	}
	return n, err
}

// Write reads the client's bytes before it forwards them, as Read reads the server's before the
// client sees them. The server can answer the instant it has the bytes, and that answer is read on
// the other direction's goroutine: were the request read after the forward, the answer could be
// delivered to the Flow first, ahead of the request it answers.
func (w *wsTap) Write(p []byte) (int, error) {
	w.fromClient.feed(p)
	return w.ReadWriteCloser.Write(p)
}

func (w *wsTap) Close() error {
	w.once.Do(func() { w.g.close(nil) })
	return w.ReadWriteCloser.Close()
}

// negotiatedDeflate reads the server's Sec-WebSocket-Extensions answer.
func negotiatedDeflate(h http.Header) (deflate, clientTakeover, serverTakeover bool) {
	for _, v := range h.Values("Sec-WebSocket-Extensions") {
		for _, ext := range strings.Split(v, ",") {
			params := strings.Split(ext, ";")
			if !strings.EqualFold(strings.TrimSpace(params[0]), "permessage-deflate") {
				continue
			}
			deflate, clientTakeover, serverTakeover = true, true, true
			for _, p := range params[1:] {
				switch strings.ToLower(strings.TrimSpace(p)) {
				case "client_no_context_takeover":
					clientTakeover = false
				case "server_no_context_takeover":
					serverTakeover = false
				}
			}
			return
		}
	}
	return false, false, false
}

// frameReader reassembles the messages of one direction of a WebSocket connection from the bytes
// as they arrive, in pieces of any size (RFC 6455 section 5, RFC 7692).
type frameReader struct {
	fromClient bool
	deflate    bool
	takeover   bool
	deliver    func(WSMessage)
	onBroken   func(error)
	broken     bool

	hdr  []byte // the header of the frame being read, until it is complete
	inFr bool   // reading a frame's payload

	// the frame being read
	opcode    byte
	fin       bool
	masked    bool
	mask      [4]byte
	maskPos   int
	remaining uint64

	// the message being reassembled
	inMsg      bool
	text       bool
	compressed bool
	msg        []byte

	dict []byte // decompressed history, when the sender keeps its compression context
}

func newFrameReader(fromClient, deflate, takeover bool, deliver func(WSMessage), onBroken func(error)) *frameReader {
	return &frameReader{fromClient: fromClient, deflate: deflate, takeover: takeover, deliver: deliver, onBroken: onBroken}
}

func (r *frameReader) fail(err error) {
	r.broken = true
	r.msg, r.dict, r.hdr = nil, nil, nil
	if r.onBroken != nil {
		r.onBroken(err)
	}
}

func (r *frameReader) feed(p []byte) {
	for len(p) > 0 && !r.broken {
		if !r.inFr {
			p = r.readHeader(p)
			continue
		}
		n := uint64(len(p))
		if n > r.remaining {
			n = r.remaining
		}
		chunk := p[:n]
		p = p[n:]
		r.remaining -= n
		if r.opcode < 8 {
			if len(r.msg)+len(chunk) > maxWSMessage {
				r.fail(fmt.Errorf("message larger than %d bytes", maxWSMessage))
				return
			}
			start := len(r.msg)
			r.msg = append(r.msg, chunk...)
			if r.masked {
				for i := start; i < len(r.msg); i++ {
					r.msg[i] ^= r.mask[r.maskPos&3]
					r.maskPos++
				}
			}
		}
		if r.remaining == 0 {
			r.endFrame()
		}
	}
}

// readHeader consumes header bytes from p and returns the rest. Once the header is complete it
// starts the frame.
func (r *frameReader) readHeader(p []byte) []byte {
	need := 2
	if len(r.hdr) >= 2 {
		need = headerLen(r.hdr[0:2])
	}
	for len(r.hdr) < need && len(p) > 0 {
		r.hdr = append(r.hdr, p[0])
		p = p[1:]
		if len(r.hdr) == 2 {
			need = headerLen(r.hdr)
		}
	}
	if len(r.hdr) < need {
		return p
	}
	r.startFrame()
	return p
}

func headerLen(b []byte) int {
	n := 2
	switch b[1] & 0x7f {
	case 126:
		n += 2
	case 127:
		n += 8
	}
	if b[1]&0x80 != 0 {
		n += 4
	}
	return n
}

func (r *frameReader) startFrame() {
	h := r.hdr
	r.hdr = r.hdr[:0]
	r.fin = h[0]&0x80 != 0
	rsv1 := h[0]&0x40 != 0
	r.opcode = h[0] & 0x0f
	r.masked = h[1]&0x80 != 0
	length := uint64(h[1] & 0x7f)
	i := 2
	switch length {
	case 126:
		length = uint64(binary.BigEndian.Uint16(h[2:4]))
		i = 4
	case 127:
		length = binary.BigEndian.Uint64(h[2:10])
		i = 10
	}
	if r.masked {
		copy(r.mask[:], h[i:i+4])
	}
	r.maskPos = 0
	r.remaining = length

	switch r.opcode {
	case 0x8, 0x9, 0xA: // close, ping, pong
		if !r.fin || length > 125 {
			r.fail(errors.New("malformed control frame"))
			return
		}
	case 0x1, 0x2: // text, binary: the first frame of a message
		if r.inMsg {
			r.fail(errors.New("new message before the last one ended"))
			return
		}
		if rsv1 && !r.deflate {
			r.fail(errors.New("compressed frame without permessage-deflate"))
			return
		}
		r.inMsg, r.text, r.compressed, r.msg = true, r.opcode == 0x1, rsv1, r.msg[:0]
	case 0x0: // continuation
		if !r.inMsg {
			r.fail(errors.New("continuation outside a message"))
			return
		}
	default:
		r.fail(fmt.Errorf("unknown opcode %#x", r.opcode))
		return
	}
	if r.opcode < 8 && length > maxWSMessage {
		r.fail(fmt.Errorf("frame larger than %d bytes", maxWSMessage))
		return
	}
	r.inFr = true
	if length == 0 {
		r.endFrame()
	}
}

func (r *frameReader) endFrame() {
	r.inFr = false
	if r.opcode >= 8 || !r.fin {
		return
	}
	data := r.msg
	if r.compressed {
		var err error
		if data, err = r.inflate(data); err != nil {
			r.fail(err)
			return
		}
	} else {
		data = bytes.Clone(data)
	}
	r.inMsg, r.msg = false, r.msg[:0]
	if cap(r.msg) > 64<<10 {
		r.msg = nil // do not hold a large buffer for the life of the connection
	}
	r.deliver(WSMessage{FromClient: r.fromClient, Text: r.text, Data: data})
}

// deflateTail is the end of the sync flush a permessage-deflate sender removes from each message.
var deflateTail = []byte{0x00, 0x00, 0xff, 0xff}

// inflate decompresses one message. A sender that keeps its compression context can refer back
// to earlier messages, so their output is kept as the dictionary for the next one.
func (r *frameReader) inflate(data []byte) ([]byte, error) {
	src := io.MultiReader(bytes.NewReader(data), bytes.NewReader(deflateTail))
	fr := flate.NewReaderDict(src, r.dict)
	out, err := io.ReadAll(io.LimitReader(fr, maxWSMessage+1))
	// The message ends with a sync flush, not a final block, so the reader reports an
	// unexpected end once the input is used up.
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("inflate: %w", err)
	}
	if len(out) > maxWSMessage {
		return nil, fmt.Errorf("message larger than %d bytes once decompressed", maxWSMessage)
	}
	if r.takeover {
		r.dict = append(r.dict, out...)
		if len(r.dict) > deflateWindow {
			r.dict = append([]byte(nil), r.dict[len(r.dict)-deflateWindow:]...)
		}
	}
	return out, nil
}
