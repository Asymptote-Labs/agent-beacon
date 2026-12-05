package asymptoteobserve

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"strings"
	"unicode/utf8"
)

// Media is an image or document the model was given as encoded bytes: an image attached to a
// prompt, or a PNG or PDF a read tool returned. Beacon keeps its type, size and digest, which
// identify it, and the text it carries (MediaText), which is where an instruction hidden in it is,
// never the bytes themselves.
type Media struct {
	// MediaType is the type the runtime declared, such as image/png or application/pdf.
	MediaType string
	// Bytes is the decoded size and SHA256 the hex digest of the decoded bytes.
	Bytes  int
	SHA256 string
	// Text is MediaText of the bytes.
	Text string
}

// Summary is the media's type, size and digest as event fields: media_type, bytes and sha256.
// The text is left out; each caller puts it in the field rules read.
func (m Media) Summary() map[string]interface{} {
	summary := map[string]interface{}{"bytes": m.Bytes, "sha256": m.SHA256}
	if m.MediaType != "" {
		summary["media_type"] = m.MediaType
	}
	return summary
}

// DecodeMedia describes data, which the runtime declared as mediaType.
func DecodeMedia(data []byte, mediaType string) Media {
	sum := sha256.Sum256(data)
	return Media{MediaType: strings.TrimSpace(mediaType), Bytes: len(data), SHA256: hex.EncodeToString(sum[:]), Text: MediaText(data)}
}

// DecodeBase64Media describes standard base64 bytes, and reports false when encoded is empty or
// not base64.
func DecodeBase64Media(encoded, mediaType string) (Media, bool) {
	if encoded == "" {
		return Media{}, false
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return Media{}, false
	}
	return DecodeMedia(data, mediaType), true
}

// DecodeDataURLMedia describes the bytes of a base64 data URL ("data:image/png;base64,..."), the
// way OpenAI's Responses API carries an image, and reports false for any other URL.
func DecodeDataURLMedia(url string) (Media, bool) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(url), "data:")
	meta, encoded, cut := strings.Cut(rest, ",")
	if !ok || !cut {
		return Media{}, false
	}
	mediaType, ok := strings.CutSuffix(meta, ";base64")
	if !ok {
		return Media{}, false
	}
	return DecodeBase64Media(encoded, mediaType)
}

// Bounds on what MediaText reads and returns. The bytes come from a file or a prompt the agent was
// handed, so none of it is trusted: every bound holds whatever the bytes say about themselves.
const (
	// MaxMediaScanBytes is the largest input MediaText reads. A larger file is still described by
	// its size and digest.
	MaxMediaScanBytes = 32 << 20
	// MaxMediaTextBytes bounds the text MediaText returns.
	MaxMediaTextBytes = 64 << 10
	// maxMediaInflateBytes bounds the bytes inflated from all of one input's compressed text
	// chunks or streams together, so a small zlib bomb cannot balloon.
	maxMediaInflateBytes = 1 << 20
)

var (
	pngSignature = []byte("\x89PNG\r\n\x1a\n")
	pdfSignature = []byte("%PDF-")
)

// MediaText returns the text an image or document carries, one piece per line, or "" when it
// carries none Beacon reads. The format is read from the bytes' own signature, never from a
// declared type, since a runtime may label bytes loosely:
//
//   - a PNG's text chunks (tEXt, zTXt and iTXt), the metadata image tools and generators write
//     captions, comments and prompts into. Pixels are not read.
//   - a PDF's text layer: the literal strings its content streams show, read from uncompressed
//     streams and from streams compressed with FlateDecode alone. Strings the same TJ array shows
//     are joined without a break, as a renderer would place them.
//
// The work is one pass over the bytes, and bounded: inputs over MaxMediaScanBytes are not read, at
// most maxMediaInflateBytes are inflated in all, and the text stops at MaxMediaTextBytes. Malformed
// bytes end the read with the text found so far. The text is valid UTF-8.
func MediaText(data []byte) string {
	if len(data) > MaxMediaScanBytes {
		return ""
	}
	t := &mediaTextReader{inflateBudget: maxMediaInflateBytes}
	switch {
	case bytes.HasPrefix(data, pngSignature):
		t.png(data[len(pngSignature):])
	case bytes.HasPrefix(data, pdfSignature):
		t.pdf(data)
	}
	return t.String()
}

type mediaTextReader struct {
	out           strings.Builder
	inflateBudget int
}

// add appends one piece of text, as one line, until MaxMediaTextBytes.
func (t *mediaTextReader) add(text string) {
	text = strings.TrimSpace(text)
	if text == "" || t.full() {
		return
	}
	if t.out.Len() > 0 {
		t.out.WriteByte('\n')
	}
	if room := MaxMediaTextBytes - t.out.Len(); len(text) > room {
		text = strings.ToValidUTF8(text[:room], "")
	}
	t.out.WriteString(text)
}

func (t *mediaTextReader) full() bool { return t.out.Len() >= MaxMediaTextBytes }

func (t *mediaTextReader) String() string { return t.out.String() }

// inflate decompresses zlib data from the shared budget.
func (t *mediaTextReader) inflate(data []byte) ([]byte, bool) {
	if t.inflateBudget <= 0 {
		return nil, false
	}
	r, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, false
	}
	defer func() { _ = r.Close() }()
	out, err := io.ReadAll(io.LimitReader(r, int64(t.inflateBudget)))
	t.inflateBudget -= len(out)
	// A stream cut by the budget is still read as far as it came.
	return out, err == nil || len(out) > 0
}

// png reads the text chunks of a PNG after its signature. Each chunk is a 4-byte length, a 4-byte
// type, the data and a 4-byte CRC; a length past the end of the bytes ends the read.
func (t *mediaTextReader) png(rest []byte) {
	for len(rest) >= 12 && !t.full() {
		n := binary.BigEndian.Uint32(rest)
		if uint64(n) > uint64(len(rest)-12) {
			return
		}
		kind, data := string(rest[4:8]), rest[8:8+n]
		rest = rest[12+n:]
		if kind == "IEND" {
			return
		}
		keyword, body, ok := bytes.Cut(data, []byte{0})
		if !ok || len(keyword) == 0 {
			continue
		}
		switch kind {
		case "tEXt": // Latin-1 text
			t.add(latin1(body))
		case "zTXt": // a compression method byte, then zlib data of Latin-1 text
			if len(body) > 1 && body[0] == 0 {
				if text, ok := t.inflate(body[1:]); ok {
					t.add(latin1(text))
				}
			}
		case "iTXt": // compression flag and method, language tag, translated keyword, UTF-8 text
			if len(body) < 2 {
				continue
			}
			compressed := body[0] == 1
			_, after, ok := bytes.Cut(body[2:], []byte{0})
			if !ok {
				continue
			}
			_, text, ok := bytes.Cut(after, []byte{0})
			if !ok {
				continue
			}
			if compressed {
				if text, ok = t.inflate(text); !ok {
					continue
				}
			}
			t.add(strings.ToValidUTF8(string(text), ""))
		}
	}
}

var (
	pdfStream    = []byte("stream")
	pdfEndStream = []byte("endstream")
	pdfObj       = []byte("obj")
)

// pdf reads the literal strings of each content stream. A stream's dictionary is what its object
// holds before the stream keyword; a stream with a filter other than FlateDecode alone (an image's
// DCTDecode, a filter chain) is not text Beacon can read and is skipped.
func (t *mediaTextReader) pdf(rest []byte) {
	for !t.full() {
		before, after, ok := bytes.Cut(rest, pdfStream)
		if !ok {
			return
		}
		stream, next, closed := bytes.Cut(after, pdfEndStream)
		if !closed {
			next = nil
		}
		rest = next
		dict := before
		if i := bytes.LastIndex(before, pdfObj); i >= 0 {
			dict = before[i:]
		}
		if bytes.Contains(dict, []byte("/Filter")) {
			if !pdfFlateOnly(dict) {
				continue
			}
			inflated, ok := t.inflate(bytes.TrimLeft(stream, "\r\n"))
			if !ok {
				continue
			}
			stream = inflated
		}
		t.pdfStrings(stream)
	}
}

// pdfFlateOnly reports whether a stream dictionary names FlateDecode as its one filter, written
// either as a name or as a one-element array.
func pdfFlateOnly(dict []byte) bool {
	_, filter, _ := bytes.Cut(dict, []byte("/Filter"))
	filter = bytes.TrimLeft(filter, " \t\r\n[")
	name, ok := bytes.CutPrefix(filter, []byte("/FlateDecode"))
	if !ok {
		return false
	}
	name = bytes.TrimLeft(name, " \t\r\n")
	return !bytes.HasPrefix(name, []byte("/"))
}

// pdfStrings reads the literal strings ("(...)", with their escapes) of one content stream. The
// strings of one TJ array ("[(Hel) -20 (lo)] TJ") make one piece of text; every other string is a
// piece of its own.
func (t *mediaTextReader) pdfStrings(stream []byte) {
	var piece, str []byte
	inArray := false
	for i := 0; i < len(stream) && !t.full(); i++ {
		switch c := stream[i]; c {
		case '%': // a comment, to the end of the line
			for i < len(stream) && stream[i] != '\n' && stream[i] != '\r' {
				i++
			}
		case '[':
			inArray = true
		case ']':
			inArray = false
			t.add(latin1(piece))
			piece = piece[:0]
		case '(':
			str, i = pdfLiteral(stream, i+1, str[:0])
			piece = append(piece, str...)
			if !inArray {
				t.add(latin1(piece))
				piece = piece[:0]
			}
		}
	}
	t.add(latin1(piece))
}

// pdfLiteral reads a literal string whose opening parenthesis is just before start, appending its
// bytes to dst, and returns them with the index of its closing parenthesis (or the end).
// Balanced parentheses inside it are part of it; escapes are decoded as PDF 1.7 §7.3.4.2 defines.
func pdfLiteral(stream []byte, start int, dst []byte) ([]byte, int) {
	depth := 1
	i := start
	for ; i < len(stream); i++ {
		c := stream[i]
		switch {
		case c == '\\' && i+1 < len(stream):
			i++
			switch e := stream[i]; e {
			case 'n':
				dst = append(dst, '\n')
			case 'r':
				dst = append(dst, '\r')
			case 't':
				dst = append(dst, '\t')
			case 'b':
				dst = append(dst, '\b')
			case 'f':
				dst = append(dst, '\f')
			case '\r': // a line continuation
				if i+1 < len(stream) && stream[i+1] == '\n' {
					i++
				}
			case '\n':
			default:
				if e < '0' || e > '7' {
					dst = append(dst, e)
					continue
				}
				value := int(e - '0')
				for n := 1; n < 3 && i+1 < len(stream) && stream[i+1] >= '0' && stream[i+1] <= '7'; n++ {
					i++
					value = value*8 + int(stream[i]-'0')
				}
				dst = append(dst, byte(value))
			}
		case c == '(':
			depth++
			dst = append(dst, c)
		case c == ')':
			depth--
			if depth == 0 {
				return dst, i
			}
			dst = append(dst, c)
		default:
			dst = append(dst, c)
		}
	}
	return dst, i
}

// latin1 decodes ISO 8859-1 bytes, the encoding of PNG tEXt and zTXt text and the bytes of a PDF
// string in a simple font, as UTF-8. Control characters other than white space are dropped.
func latin1(b []byte) string {
	var s strings.Builder
	s.Grow(len(b))
	for _, c := range b {
		switch {
		case c == '\n' || c == '\t':
			s.WriteByte(c)
		case c == '\r':
			s.WriteByte('\n')
		case c < 0x20 || c == 0x7f:
		case c < utf8.RuneSelf:
			s.WriteByte(c)
		default:
			s.WriteRune(rune(c))
		}
	}
	return s.String()
}
