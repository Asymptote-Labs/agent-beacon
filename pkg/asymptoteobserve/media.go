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
	// maxPDFStructureInflateBytes bounds, apart, the bytes inflated from a PDF's object streams,
	// which hold the structure that says which streams are content, so neither spends the other's.
	maxPDFStructureInflateBytes = 1 << 20
	// maxPDFRefs bounds the objects a PDF's structure names that are remembered.
	maxPDFRefs = 1 << 16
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
//     draws as glyph IDs needs the font's ToUnicode map, which is not read. Which streams are
//     content is read from the document's structure first: the streams a page's /Contents, an
//     annotation's appearance (/AP) or a form XObject names are read whatever their own
//     dictionaries say, and an image XObject is not read. A stream the structure does not name
//     is read after them, unless its dictionary marks it as something other than page content
//     (an image, a font file, a color profile, metadata, an object or cross-reference stream);
//     when the structure cannot be read whole, those are read too, after everything else.
//
// The work is a few passes over the bytes, and bounded: inputs over MaxMediaScanBytes are not
// read, at most maxMediaInflateBytes of text and maxPDFStructureInflateBytes of a PDF's object
// streams are inflated in all, and the text stops at MaxMediaTextBytes. Malformed bytes end the
// read with the text found so far. The text is valid UTF-8.
func MediaText(data []byte) string {
	if len(data) > MaxMediaScanBytes {
		return ""
	}
	t := newMediaTextReader()
	switch {
	case bytes.HasPrefix(data, pngSignature):
		t.png(data[len(pngSignature):])
	case bytes.HasPrefix(data, pdfSignature):
		t.pdf(data)
	}
	return t.String()
}

type mediaTextReader struct {
	out             strings.Builder
	inflateBudget   int
	structureBudget int
}

func newMediaTextReader() *mediaTextReader {
	return &mediaTextReader{inflateBudget: maxMediaInflateBytes, structureBudget: maxPDFStructureInflateBytes}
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

// inflate decompresses zlib data, spending budget.
func inflate(data []byte, budget *int) ([]byte, bool) {
	if *budget <= 0 {
		return nil, false
	}
	r, err := zlib.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, false
	}
	defer func() { _ = r.Close() }()
	out, err := io.ReadAll(io.LimitReader(r, int64(*budget)))
	*budget -= len(out)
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
				if text, ok := inflate(body[1:], &t.inflateBudget); ok {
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
				if text, ok = inflate(text, &t.inflateBudget); !ok {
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

// pdf reads the strings of each content stream: first the streams the document's structure says
// are drawn (pdfStructure), whatever their dictionaries say, since a renderer checks none of
// their keys but a form XObject's /Subtype; then the streams it does not name that their
// dictionaries do not mark as something other than content (pdfNotContent); and, only when the
// structure could not be read whole, the rest. So a stream a page draws is never skipped for a key
// its dictionary carries, and no image, font or other stream the structure does not draw is
// inflated before one it does.
func (t *mediaTextReader) pdf(data []byte) {
	s := t.pdfStructure(data)
	t.pdfStreams(data, func(num int, dict []byte) bool {
		switch s.refs[num] {
		case pdfDrawn:
			return true
		case pdfXObject:
			subtype, _ := pdfKey(dict, "/Subtype")
			return pdfValueIs(subtype, "/Form")
		}
		return false
	})
	t.pdfStreams(data, func(num int, dict []byte) bool { return s.refs[num] == 0 && !pdfNotContent(dict) })
	if s.incomplete {
		t.pdfStreams(data, func(num int, dict []byte) bool { return s.refs[num] == 0 && pdfNotContent(dict) })
	}
}

// pdfStreams reads the strings of each stream read chooses, by its object number and dictionary.
// A stream with a filter other than FlateDecode alone (an image's DCTDecode, a filter chain) is
// not text Beacon can read, and is skipped before it is inflated.
func (t *mediaTextReader) pdfStreams(data []byte, read func(num int, dict []byte) bool) {
	pdfSections(data, func(s pdfSection) bool {
		if !s.stream || !read(s.num, s.dict) {
			return true
		}
		stream := s.data
		if pdfHasKey(s.dict, "/Filter") {
			if !pdfFlateOnly(s.dict) {
				return true
			}
			inflated, ok := inflate(bytes.TrimLeft(stream, "\r\n"), &t.inflateBudget)
			if !ok {
				return true
			}
			stream = inflated
		}
		t.pdfStrings(stream)
		return !t.full()
	})
}

// pdfSection is the object syntax of a PDF up to one stream, and the stream.
type pdfSection struct {
	// syntax is the object syntax since the previous stream: whole objects, then the stream's
	// header and dictionary. objects is the whole objects alone.
	syntax, objects []byte
	// num is the stream's object number, or -1 when its header is not found. dict is what its
	// object holds before the stream keyword, and data the stream's bytes.
	num        int
	dict, data []byte
	// stream is false for the syntax after the last stream.
	stream bool
}

// pdfSections calls fn with each stream of data in order, and last with the syntax after the last
// stream, until fn returns false.
func pdfSections(data []byte, fn func(pdfSection) bool) {
	for rest := data; ; {
		before, after, ok := bytes.Cut(rest, pdfStream)
		if !ok {
			fn(pdfSection{syntax: rest, objects: rest, num: -1})
			return
		}
		stream, next, closed := bytes.Cut(after, pdfEndStream)
		if !closed {
			next = nil
		}
		rest = next
		s := pdfSection{syntax: before, objects: before, num: -1, dict: before, data: stream, stream: true}
		if num, at, ok := pdfLastHeader(before); ok {
			s.num, s.dict, s.objects = num, before[at+len(pdfObj):], before[:at]
		} else if i := bytes.LastIndex(before, pdfObj); i >= 0 {
			s.dict = before[i:]
		}
		if !fn(s) {
			return
		}
	}
}

// pdfUse is what the structure of a PDF says an object is.
type pdfUse uint8

const (
	// pdfXObject is an object a resource dictionary names as an XObject: a form, which is drawn,
	// or an image, which is not, as the stream's /Subtype says.
	pdfXObject pdfUse = 1 + iota
	// pdfDrawn is an object a page's /Contents or an annotation's appearance (/AP) names.
	pdfDrawn
)

// pdfStructure is what the object syntax of a PDF, and of the object streams that compress it,
// says its objects are.
type pdfStructure struct {
	refs map[int]pdfUse
	// objectStreams are the object streams read, each as its dictionary and its objects.
	objectStreams [][2][]byte
	// incomplete is set when some of the structure is not read: an object stream that cannot be
	// inflated whole, or more than maxPDFRefs objects named.
	incomplete bool
}

// pdfStructure reads the objects a PDF names as /Contents, /AP and /XObject entries, and then, one
// level down, the objects named by an object of theirs that is not a stream: an array of content
// streams (/Contents 7 0 R), an XObject resource dictionary or an appearance's states.
func (t *mediaTextReader) pdfStructure(data []byte) *pdfStructure {
	s := &pdfStructure{refs: map[int]pdfUse{}}
	pdfSections(data, func(sec pdfSection) bool {
		s.collect(sec.syntax)
		// An object stream is known by the /First a reader needs to read it, not by its /Type.
		if sec.stream && pdfHasKey(sec.dict, "/First") {
			if objects, ok := t.pdfObjectStream(sec.dict, sec.data); ok {
				s.collect(objects)
				s.objectStreams = append(s.objectStreams, [2][]byte{sec.dict, objects})
			} else {
				s.incomplete = true
			}
		}
		return true
	})
	pdfSections(data, func(sec pdfSection) bool {
		for rest := sec.objects; ; {
			at := bytes.Index(rest, pdfObj)
			if at < 0 {
				return true
			}
			if num, ok := pdfHeaderAt(rest, at); ok {
				s.resolve(num, rest[at+len(pdfObj):])
			}
			rest = rest[at+len(pdfObj):]
		}
	})
	for _, objectStream := range s.objectStreams {
		pdfCompressedObjects(objectStream[0], objectStream[1], s.resolve)
	}
	return s
}

// pdfObjectStream returns the objects an object stream holds: its bytes as they are, or inflated
// from the structure budget when FlateDecode alone compresses them. ok is false when they cannot
// be read whole.
func (t *mediaTextReader) pdfObjectStream(dict, data []byte) ([]byte, bool) {
	if !pdfHasKey(dict, "/Filter") {
		// The stream's bytes start after the end of line that follows the stream keyword.
		if bytes.HasPrefix(data, []byte("\r\n")) {
			return data[2:], true
		}
		if len(data) > 0 && (data[0] == '\n' || data[0] == '\r') {
			return data[1:], true
		}
		return data, true
	}
	if !pdfFlateOnly(dict) {
		return nil, false
	}
	objects, ok := inflate(bytes.TrimLeft(data, "\r\n"), &t.structureBudget)
	return objects, ok && t.structureBudget > 0
}

// pdfCompressedObjects calls fn with the number and value of each object an object stream holds:
// its /N pairs of an object number and the offset of its value from /First.
func pdfCompressedObjects(dict, objects []byte, fn func(num int, value []byte)) {
	n, _ := pdfKey(dict, "/N")
	count, ok := pdfUintValue(n)
	if !ok {
		return
	}
	first, _ := pdfKey(dict, "/First")
	start, ok := pdfUintValue(first)
	if !ok || start > len(objects) {
		return
	}
	header, values := objects[:start], objects[start:]
	for i := 0; count > 0; count-- {
		num, end, ok := pdfUintToken(header, i)
		if !ok {
			return
		}
		offset, end, ok := pdfUintToken(header, end)
		if !ok {
			return
		}
		i = end
		if offset < len(values) {
			fn(num, values[offset:])
		}
	}
}

// collect adds the objects that syntax's /Contents, /AP and /XObject entries name. Names are
// found wherever they are, so a string that only looks like one (/Title (/Contents 4 0 R)) names
// a stream too many, never one too few.
func (s *pdfStructure) collect(syntax []byte) {
	for i := 0; ; {
		j := bytes.IndexByte(syntax[i:], '/')
		if j < 0 {
			return
		}
		start := i + j
		i = start + 1
		for i < len(syntax) && !pdfDelimiter(syntax[i]) {
			i++
		}
		switch name := syntax[start:i]; {
		case pdfNameIs(name, "/Contents"), pdfNameIs(name, "/AP"):
			i = s.addValue(syntax, i, pdfDrawn)
		case pdfNameIs(name, "/XObject"):
			i = s.addValue(syntax, i, pdfXObject)
		}
	}
}

// resolve adds, for an object the structure names that is not a stream, the objects its array or
// dictionary names, as the same use.
func (s *pdfStructure) resolve(num int, value []byte) {
	use := s.refs[num]
	if use == 0 {
		return
	}
	start, end := pdfToken(value, 0)
	if token := string(value[start:end]); token == "[" || token == "<<" {
		s.addContainer(value, end, use)
	}
}

// addValue adds the objects the value at i names, a reference ("4 0 R") or an array or dictionary
// holding references, and returns the index after it; for any other value, i.
func (s *pdfStructure) addValue(b []byte, i int, use pdfUse) int {
	start, end := pdfToken(b, i)
	if token := string(b[start:end]); token == "[" || token == "<<" {
		return s.addContainer(b, end, use)
	}
	if num, end, ok := pdfRefAt(b, start); ok {
		s.add(num, use)
		return end
	}
	return i
}

// addContainer adds every reference in the array or dictionary whose opening bracket is just
// before i, nested ones included, and returns the index after its closing bracket.
func (s *pdfStructure) addContainer(b []byte, i int, use pdfUse) int {
	for depth := 1; ; {
		start, end := pdfToken(b, i)
		if start == len(b) {
			return start
		}
		switch string(b[start:end]) {
		case "[", "<<":
			depth++
		case "]", ">>":
			if depth--; depth == 0 {
				return end
			}
		default:
			if num, refEnd, ok := pdfRefAt(b, start); ok {
				s.add(num, use)
				end = refEnd
			}
		}
		i = end
	}
}

// add records that object num has use; drawn wins over XObject.
func (s *pdfStructure) add(num int, use pdfUse) {
	old, ok := s.refs[num]
	if !ok && len(s.refs) >= maxPDFRefs {
		s.incomplete = true
		return
	}
	s.refs[num] = max(old, use)
}

// pdfRefAt reads the indirect reference ("4 0 R") at i, and returns its object number and the
// index after it.
func pdfRefAt(b []byte, i int) (num, end int, ok bool) {
	num, end, ok = pdfUintToken(b, i)
	if !ok {
		return 0, 0, false
	}
	if _, end, ok = pdfUintToken(b, end); !ok {
		return 0, 0, false
	}
	start, end := pdfToken(b, end)
	return num, end, string(b[start:end]) == "R"
}

// pdfUintToken reads the token at or after i as a non-negative integer, and returns it with the
// index after it.
func pdfUintToken(b []byte, i int) (int, int, bool) {
	start, end := pdfToken(b, i)
	n, ok := pdfUint(b[start:end])
	return n, end, ok
}

// pdfUintValue reads the value at the start of b as a non-negative integer.
func pdfUintValue(b []byte) (int, bool) {
	n, _, ok := pdfUintToken(b, 0)
	return n, ok
}

// pdfUint reads digits as a non-negative integer of at most ten digits.
func pdfUint(digits []byte) (int, bool) {
	if len(digits) == 0 || len(digits) > 10 {
		return 0, false
	}
	n := 0
	for _, c := range digits {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// pdfLastHeader finds the last object header ("12 0 obj") in b, and returns the object's number
// and the index of its obj keyword.
func pdfLastHeader(b []byte) (num, at int, ok bool) {
	for end := len(b); ; {
		at = bytes.LastIndex(b[:end], pdfObj)
		if at < 0 {
			return 0, 0, false
		}
		if num, ok = pdfHeaderAt(b, at); ok {
			return num, at, true
		}
		end = at
	}
}

// pdfHeaderAt reports whether the obj keyword at b[at:] ends an object header: an object number
// and a generation number, each after white space or a delimiter, and returns the object number.
// The keyword that ends an object (endobj) is not one.
func pdfHeaderAt(b []byte, at int) (int, bool) {
	if end := at + len(pdfObj); end < len(b) && !pdfDelimiter(b[end]) {
		return 0, false
	}
	genEnd := pdfSpaceBefore(b, at)
	genStart := pdfDigitsBefore(b, genEnd)
	numEnd := pdfSpaceBefore(b, genStart)
	numStart := pdfDigitsBefore(b, numEnd)
	if genEnd == at || genStart == genEnd || numEnd == genStart || numStart == numEnd ||
		numStart > 0 && !pdfDelimiter(b[numStart-1]) {
		return 0, false
	}
	return pdfUint(b[numStart:numEnd])
}

// pdfSpaceBefore returns the start of the white space that ends at i.
func pdfSpaceBefore(b []byte, i int) int {
	for i > 0 && strings.IndexByte(pdfWhitespace, b[i-1]) >= 0 {
		i--
	}
	return i
}

// pdfDigitsBefore returns the start of the digits that end at i.
func pdfDigitsBefore(b []byte, i int) int {
	for i > 0 && b[i-1] >= '0' && b[i-1] <= '9' {
		i--
	}
	return i
}

// pdfFlateOnly reports whether a stream dictionary names FlateDecode as its one filter, written
// either as a name or as a one-element array. Only another name inside the array is a second
// filter; a name after a bare /FlateDecode is the dictionary's next key.
func pdfFlateOnly(dict []byte) bool {
	filter, _ := pdfKey(dict, "/Filter")
	start, end := pdfToken(filter, 0)
	if string(filter[start:end]) != "[" {
		return pdfNameIs(filter[start:end], "/FlateDecode")
	}
	start, end = pdfToken(filter, end)
	if !pdfNameIs(filter[start:end], "/FlateDecode") {
		return false
	}
	start, end = pdfToken(filter, end)
	return string(filter[start:end]) == "]"
}

const pdfWhitespace = " \t\r\n\f\x00"

// pdfDelimiter reports whether c ends a name: white space or a PDF delimiter character.
func pdfDelimiter(c byte) bool {
	return strings.IndexByte(pdfWhitespace+"()<>[]{}/%", c) >= 0
}

// pdfToken returns the bounds of the first token of b at or after i, past white space and
// comments: a name, a literal or hex string, "<<", ">>", "[", "]", or a run of regular characters
// (a number, or a keyword such as R or obj). At the end of b, start is len(b).
func pdfToken(b []byte, i int) (start, end int) {
	for i < len(b) {
		if b[i] == '%' {
			for i < len(b) && b[i] != '\n' && b[i] != '\r' {
				i++
			}
		} else if strings.IndexByte(pdfWhitespace, b[i]) >= 0 {
			i++
		} else {
			break
		}
	}
	if i == len(b) {
		return i, i
	}
	switch c := b[i]; c {
	case '(':
		return i, min(pdfLiteralEnd(b, i+1)+1, len(b))
	case '<', '>':
		if i+1 < len(b) && b[i+1] == c {
			return i, i + 2
		}
		if c == '<' {
			if j := bytes.IndexByte(b[i+1:], '>'); j >= 0 {
				return i, i + j + 2
			}
			return i, len(b)
		}
		return i, i + 1
	case '[', ']', '{', '}', ')':
		return i, i + 1
	}
	end = i + 1
	for end < len(b) && !pdfDelimiter(b[end]) {
		end++
	}
	return i, end
}

// pdfNameIs reports whether token is the name want ("/Type"), with #xx escapes decoded as a reader
// decodes them (PDF 1.7 §7.3.5), so /Fl#61teDecode is /FlateDecode.
func pdfNameIs(token []byte, want string) bool {
	if len(token) == 0 || token[0] != '/' {
		return false
	}
	j := 1
	for i := 1; i < len(token); i, j = i+1, j+1 {
		c := token[i]
		if c == '#' && i+2 < len(token) {
			hi, ok1 := pdfHexDigit(token[i+1])
			lo, ok2 := pdfHexDigit(token[i+2])
			if ok1 && ok2 {
				c = hi<<4 | lo
				i += 2
			}
		}
		if j >= len(want) || want[j] != c {
			return false
		}
	}
	return j == len(want)
}

// pdfValueIs reports whether value starts with the name want.
func pdfValueIs(value []byte, want string) bool {
	start, end := pdfToken(value, 0)
	return pdfNameIs(value[start:end], want)
}

// pdfKey returns what follows the name key in dict, read token by token so a string's bytes are
// never a key, and reports whether dict has it.
func pdfKey(dict []byte, key string) ([]byte, bool) {
	for i := 0; ; {
		start, end := pdfToken(dict, i)
		if start == len(dict) {
			return nil, false
		}
		if pdfNameIs(dict[start:end], key) {
			return dict[end:], true
		}
		i = end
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
// It decides only for a stream the structure does not name: a renderer checks none of these keys
// on a stream a page draws, so on one they hide nothing.
func pdfNotContent(dict []byte) bool {
	if value, ok := pdfKey(dict, "/Subtype"); ok && !pdfValueIs(value, "/Form") {
		return true
	}
	for _, key := range []string{"/Length1", "/Length2", "/Length3", "/N"} {
		if pdfHasKey(dict, key) {
			return true
		}
	}
	if value, ok := pdfKey(dict, "/Type"); ok {
		for _, name := range []string{"/Metadata", "/EmbeddedFile", "/ObjStm", "/XRef"} {
			if pdfValueIs(value, name) {
				return true
			}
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
		v, ok := pdfHexDigit(stream[i])
		if !ok {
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

func pdfHexDigit(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// pdfLiteralEnd returns the index of the closing parenthesis of a literal string whose opening one
// is just before start, or len(b).
func pdfLiteralEnd(b []byte, start int) int {
	depth := 1
	for i := start; i < len(b); i++ {
		switch b[i] {
		case '\\':
			i++
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return len(b)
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
