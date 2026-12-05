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
//   - a PDF's text layer: the strings its content streams show, literal ("(...)") and hex ("<...>"),
//     read from uncompressed streams and from streams compressed with FlateDecode alone. Strings
//     the same TJ array shows are joined without a break, as a renderer would place them. String
//     bytes are read as a simple font's single-byte codes; text a composite (Identity-H) font
//     draws as glyph IDs needs the font's ToUnicode map, which is not read. Streams the dictionary
//     marks as something other than page content (an image, a font file, a color profile,
//     metadata, an object or cross-reference stream) are skipped unread.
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

// pdf reads the strings of each content stream. A stream's dictionary is what its object holds
// before the stream keyword. A stream it marks as something other than page content
// (pdfNotContent) is skipped before it is inflated, so it spends none of the inflate budget, and so
// is a stream with a filter other than FlateDecode alone (an image's DCTDecode, a filter chain),
// which is not text Beacon can read.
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
		if pdfNotContent(dict) {
			continue
		}
		if pdfHasKey(dict, "/Filter") {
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
// either as a name or as a one-element array. Only another name inside the array is a second
// filter; a name after a bare /FlateDecode is the dictionary's next key.
func pdfFlateOnly(dict []byte) bool {
	filter, _ := pdfKey(dict, "/Filter")
	if array, ok := bytes.CutPrefix(filter, []byte("[")); ok {
		end := bytes.IndexByte(array, ']')
		return end >= 0 && string(bytes.Trim(array[:end], pdfWhitespace)) == "/FlateDecode"
	}
	name, _ := pdfName(filter)
	return name == "/FlateDecode"
}

const pdfWhitespace = " \t\r\n\f\x00"

// pdfName reads the name at the start of b ("/Name"), and returns it with the bytes after it, or ""
// when b does not start with a name.
func pdfName(b []byte) (string, []byte) {
	if len(b) == 0 || b[0] != '/' {
		return "", b
	}
	end := 1
	for end < len(b) && !pdfDelimiter(b[end]) {
		end++
	}
	return string(b[:end]), b[end:]
}

// pdfDelimiter reports whether c ends a name: white space or a PDF delimiter character.
func pdfDelimiter(c byte) bool {
	return strings.IndexByte(pdfWhitespace+"()<>[]{}/%", c) >= 0
}

// pdfKey returns what follows key in dict, where key is a whole name (so /N is not the start of
// /Name), with the white space after it trimmed, and reports whether dict has the key.
func pdfKey(dict []byte, key string) ([]byte, bool) {
	for rest := dict; ; {
		i := bytes.Index(rest, []byte(key))
		if i < 0 {
			return nil, false
		}
		rest = rest[i+len(key):]
		if len(rest) == 0 || pdfDelimiter(rest[0]) {
			return bytes.TrimLeft(rest, pdfWhitespace), true
		}
	}
}

func pdfHasKey(dict []byte, key string) bool {
	_, ok := pdfKey(dict, key)
	return ok
}

// pdfNotContent reports whether a stream dictionary marks its stream as something other than text
// a page draws: any /Subtype but a form XObject's (an image, a Type1C or OpenType font file, XML
// metadata), the /Length1, /Length2 or /Length3 of an embedded font file, the /N of an ICC color
// profile, or a /Type of metadata, an embedded file, an object stream or a cross-reference stream.
// Page content streams carry none of these; a form XObject's stream draws text as a page does.
func pdfNotContent(dict []byte) bool {
	if value, ok := pdfKey(dict, "/Subtype"); ok {
		if name, _ := pdfName(value); name != "/Form" {
			return true
		}
	}
	for _, key := range []string{"/Length1", "/Length2", "/Length3", "/N"} {
		if pdfHasKey(dict, key) {
			return true
		}
	}
	if value, ok := pdfKey(dict, "/Type"); ok {
		switch name, _ := pdfName(value); name {
		case "/Metadata", "/EmbeddedFile", "/ObjStm", "/XRef":
			return true
		}
	}
	return false
}

// pdfStrings reads the strings of one content stream: literal ("(...)", with their escapes) and
// hex ("<4869>"). The strings of one TJ array ("[(Hel) -20 <6C6F>] TJ") make one piece of text;
// every other string is a piece of its own.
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
		case '(', '<':
			if c == '<' {
				if i+1 < len(stream) && stream[i+1] == '<' { // a dictionary, not a string
					i++
					continue
				}
				str, i = pdfHex(stream, i+1, str[:0])
			} else {
				str, i = pdfLiteral(stream, i+1, str[:0])
			}
			piece = append(piece, str...)
			if !inArray {
				t.add(latin1(piece))
				piece = piece[:0]
			}
		}
	}
	t.add(latin1(piece))
}

// pdfHex reads a hex string whose opening angle bracket is just before start, appending its bytes
// to dst, and returns them with the index of its closing bracket (or the end). White space is
// ignored, and an odd last digit is read as followed by 0, as PDF 1.7 §7.3.4.3 defines.
func pdfHex(stream []byte, start int, dst []byte) ([]byte, int) {
	var b byte
	half := false
	i := start
	for ; i < len(stream) && stream[i] != '>'; i++ {
		var v byte
		switch c := stream[i]; {
		case c >= '0' && c <= '9':
			v = c - '0'
		case c >= 'a' && c <= 'f':
			v = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			v = c - 'A' + 10
		default:
			continue
		}
		if half {
			dst = append(dst, b|v)
		} else {
			b = v << 4
		}
		half = !half
	}
	if half {
		dst = append(dst, b)
	}
	return dst, i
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
