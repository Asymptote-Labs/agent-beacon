// Package wiretest writes protobuf messages and Connect envelopes, for tests and the fake servers
// that stand in for vendors in them.
package wiretest

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
)

// Msg is a protobuf message under construction. Each method returns the message with one field
// appended.
type Msg []byte

// Varint appends varint field num.
func (m Msg) Varint(num int, v uint64) Msg {
	m = binary.AppendUvarint(m, uint64(num)<<3)
	return binary.AppendUvarint(m, v)
}

// Bytes appends length-delimited field num.
func (m Msg) Bytes(num int, b []byte) Msg {
	m = binary.AppendUvarint(m, uint64(num)<<3|2)
	m = binary.AppendUvarint(m, uint64(len(b)))
	return append(m, b...)
}

// Text appends string field num.
func (m Msg) Text(num int, s string) Msg { return m.Bytes(num, []byte(s)) }

// Msg appends nested message field num.
func (m Msg) Msg(num int, sub Msg) Msg { return m.Bytes(num, sub) }

// Envelope frames msg as one Connect envelope, gzip-compressed when compress is set, and flagged
// as the end-of-stream message when end is set.
func Envelope(msg []byte, compress, end bool) []byte {
	var flags byte
	if compress {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write(msg)
		_ = zw.Close()
		msg = buf.Bytes()
		flags |= 0x01
	}
	if end {
		flags |= 0x02
	}
	out := []byte{flags, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(out[1:], uint32(len(msg)))
	return append(out, msg...)
}

// Event wraps one envelope as a server-sent event with base64 data, the framing servers use for
// "text/event-stream;frames=base64".
func Event(envelope []byte) []byte {
	return []byte("data: " + base64.StdEncoding.EncodeToString(envelope) + "\n\n")
}
