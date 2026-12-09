// Package wire reads, without a schema, the encodings the adapters meet on the wire: protobuf
// messages field by field, and the Connect protocol's enveloped streams.
//
// Vendors' private APIs publish no schema, so an adapter names fields by number, as found in
// recordings. Nothing here trusts the input: malformed bytes are an error, never a panic, and
// nothing allocates more than the input it was given.
package wire

import (
	"errors"
	"unicode/utf8"
)

// Protobuf wire types.
const (
	Varint  = 0
	Fixed64 = 1
	Bytes   = 2
	Fixed32 = 5
)

// ErrMalformed is returned for bytes that are not a well-formed protobuf message.
var ErrMalformed = errors.New("wire: malformed protobuf message")

// Field is one field of a protobuf message as encoded.
type Field struct {
	Num  int
	Type int
	// Value is a varint field's value, or the bits of a fixed32 or fixed64 field.
	Value uint64
	// Data is a length-delimited field's bytes: a string, bytes, or a nested message. It points
	// into the message it was read from.
	Data []byte
}

// Message is an encoded protobuf message. Its accessors read it field by field each time; an
// adapter reads a handful of fields from each message, so nothing is decoded ahead.
type Message []byte

// Each calls fn with each field in order until fn returns false. It returns ErrMalformed if the
// message does not parse to its end; fields before the fault have been passed to fn.
func (m Message) Each(fn func(Field) bool) error {
	b := []byte(m)
	for len(b) > 0 {
		key, n := uvarint(b)
		if n <= 0 {
			return ErrMalformed
		}
		b = b[n:]
		f := Field{Num: int(key >> 3), Type: int(key & 7)}
		if key>>3 == 0 || key>>3 > 1<<29-1 {
			return ErrMalformed
		}
		switch f.Type {
		case Varint:
			v, n := uvarint(b)
			if n <= 0 {
				return ErrMalformed
			}
			f.Value, b = v, b[n:]
		case Fixed64:
			if len(b) < 8 {
				return ErrMalformed
			}
			f.Value, b = le64(b), b[8:]
		case Fixed32:
			if len(b) < 4 {
				return ErrMalformed
			}
			f.Value, b = uint64(le32(b)), b[4:]
		case Bytes:
			l, n := uvarint(b)
			if n <= 0 || l > uint64(len(b)-n) {
				return ErrMalformed
			}
			f.Data, b = b[n:n+int(l)], b[n+int(l):]
		default:
			return ErrMalformed // groups are long deprecated; nothing here uses them
		}
		if !fn(f) {
			return nil
		}
	}
	return nil
}

// Valid reports whether m parses as a protobuf message to its end.
func (m Message) Valid() bool {
	return m.Each(func(Field) bool { return true }) == nil
}

// last returns the last occurrence of field num, which is the one protobuf keeps for a field
// that is not repeated.
func (m Message) last(num, typ int) (Field, bool) {
	var out Field
	found := false
	_ = m.Each(func(f Field) bool {
		if f.Num == num && f.Type == typ {
			out, found = f, true
		}
		return true
	})
	return out, found
}

// Has reports whether field num is present.
func (m Message) Has(num int) bool {
	found := false
	_ = m.Each(func(f Field) bool {
		found = f.Num == num
		return !found
	})
	return found
}

// Uint returns varint field num, or 0.
func (m Message) Uint(num int) uint64 {
	f, _ := m.last(num, Varint)
	return f.Value
}

// Text returns field num as text, or "" when it is absent or not UTF-8.
func (m Message) Text(num int) string {
	f, ok := m.last(num, Bytes)
	if !ok || !utf8.Valid(f.Data) {
		return ""
	}
	return string(f.Data)
}

// Get returns field num as a nested message, or nil when it is absent or does not parse. Several
// occurrences are merged, as protobuf merges a message field that is not repeated.
func (m Message) Get(num int) Message {
	var parts []Message
	_ = m.Each(func(f Field) bool {
		if f.Num == num && f.Type == Bytes {
			parts = append(parts, Message(f.Data))
		}
		return true
	})
	var out Message
	switch len(parts) {
	case 0:
		return nil
	case 1:
		out = parts[0]
	default:
		for _, p := range parts {
			out = append(out, p...)
		}
	}
	if !out.Valid() {
		return nil
	}
	if out == nil {
		out = Message{} // present but empty
	}
	return out
}

// Path follows nested messages: Path(1, 4) is field 4 of field 1.
func (m Message) Path(nums ...int) Message {
	for _, n := range nums {
		if m = m.Get(n); m == nil {
			return nil
		}
	}
	return m
}

// All returns every occurrence of field num that parses as a message: the elements of a repeated
// message field. Occurrences that do not parse are left out.
func (m Message) All(num int) []Message {
	var out []Message
	_ = m.Each(func(f Field) bool {
		if f.Num == num && f.Type == Bytes && Message(f.Data).Valid() {
			out = append(out, Message(f.Data))
		}
		return true
	})
	return out
}

// Texts returns every occurrence of field num that is UTF-8 text: the elements of a repeated
// string field.
func (m Message) Texts(num int) []string {
	var out []string
	_ = m.Each(func(f Field) bool {
		if f.Num == num && f.Type == Bytes && utf8.Valid(f.Data) {
			out = append(out, string(f.Data))
		}
		return true
	})
	return out
}

// uvarint decodes a varint of at most ten bytes. n is 0 for input cut short and -1 for a varint
// that overflows 64 bits.
func uvarint(b []byte) (v uint64, n int) {
	var s uint
	for i, c := range b {
		if i == 10 {
			return 0, -1
		}
		if c < 0x80 {
			if i == 9 && c > 1 {
				return 0, -1
			}
			return v | uint64(c)<<s, i + 1
		}
		v |= uint64(c&0x7f) << s
		s += 7
	}
	return 0, 0
}

func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func le64(b []byte) uint64 {
	return uint64(le32(b)) | uint64(le32(b[4:]))<<32
}
