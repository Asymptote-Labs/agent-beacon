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
// structure could not be read whole, the rest (pdfRest). So a stream a page draws is never skipped
// for a key its dictionary carries, and no image, font or other stream the structure does not
// draw is inflated before one it does.
//
// Every pass reads each byte a bounded number of times, whatever the bytes claim: tokens are read
// forward, never rescanned from an earlier point.
func (t *mediaTextReader) pdf(data []byte) {
	s := t.pdfStructure(data)
	t.pdfStreams(data, func(o pdfObject) bool {
		switch s.refs[o.num] {
		case pdfDrawn:
			return true
		case pdfXObject:
			// A repeated /Subtype is a form when any copy says so: readers differ on which copy wins.
			return pdfAnyKey(o.value, "/Subtype", func(v []byte) bool { return pdfValueIs(v, "/Form") })
		}
		return false
	})
	t.pdfStreams(data, func(o pdfObject) bool { return s.refs[o.num] == 0 && !pdfNotContent(o.value) })
	if s.incomplete {
		t.pdfRest(data, s)
	}
}

// pdfStreams reads the strings of each stream object read chooses.
func (t *mediaTextReader) pdfStreams(data []byte, read func(pdfObject) bool) {
	pdfObjects(data, func(o pdfObject) bool {
		if o.stream && read(o) {
			t.pdfStreamText(o.value, o.data)
		}
		return !t.full()
	})
}

// pdfRest reads, when the structure is not known whole, the streams the passes before left: the
// stream objects the structure does not name that their dictionaries mark as something other
// than content, and the bytes between any other stream and endstream keywords that no stream
// object holds, such as a stream after a malformed object. Each is read once, in the order of the
// bytes.
func (t *mediaTextReader) pdfRest(data []byte, s *pdfStructure) {
	raw := pdfRawStreams{rest: data}
	dict, stream, ok := raw.next()
	// readRaw passes the raw streams that start before offset, reading those that end by end.
	readRaw := func(offset, end int) {
		for ok && pdfOffset(data, stream) < offset {
			if pdfOffset(data, stream)+len(stream) <= end {
				t.pdfStreamText(dict, stream)
			}
			dict, stream, ok = raw.next()
		}
	}
	pdfObjects(data, func(o pdfObject) bool {
		if !o.stream {
			return true
		}
		start := pdfOffset(data, o.data)
		readRaw(start, start)
		// A raw stream that starts within this one is this one, or a keyword in its bytes.
		readRaw(start+len(o.data)+1, -1)
		if s.refs[o.num] == 0 && pdfNotContent(o.value) {
			t.pdfStreamText(o.value, o.data)
		}
		return !t.full()
	})
	readRaw(len(data)+1, len(data))
}

// pdfOffset returns the offset in data of sub, a slice of it.
func pdfOffset(data, sub []byte) int { return cap(data) - cap(sub) }

// pdfRawStreams finds streams by their keywords alone, as the bytes between "stream" and
// "endstream", for a PDF whose objects cannot all be read.
type pdfRawStreams struct{ rest []byte }

func (r *pdfRawStreams) next() (dict, stream []byte, ok bool) {
	before, after, found := bytes.Cut(r.rest, pdfStream)
	if !found {
		return nil, nil, false
	}
	stream, next, closed := bytes.Cut(after, pdfEndStream)
	if !closed {
		next = after[len(after):]
	}
	r.rest = next
	dict = before
	if i := bytes.LastIndex(before, pdfObj); i >= 0 {
		dict = before[i:]
	}
	return dict, stream, true
}

// pdfStreamText reads the strings of one stream. A stream with a filter other than FlateDecode
// alone (an image's DCTDecode, a filter chain) is not text Beacon can read, and is skipped before
// it is inflated.
func (t *mediaTextReader) pdfStreamText(dict, stream []byte) {
	if t.full() {
		return
	}
	if pdfHasKey(dict, "/Filter") {
		if !pdfFlateOnly(dict) {
			return
		}
		inflated, ok := inflate(bytes.TrimLeft(stream, "\r\n"), &t.inflateBudget)
		if !ok {
			return
		}
		stream = inflated
	}
	t.pdfStrings(stream)
}

// pdfObject is one indirect object of a PDF.
type pdfObject struct {
	num int
	// value is the object's value; for a stream, its dictionary.
	value []byte
	// data is a stream's bytes, from its stream keyword to endstream.
	data   []byte
	stream bool
}

// pdfObjects reads the indirect objects of data in order, token by token, calling fn with each
// until fn returns false. An object starts at an "N G obj" header outside any string, comment,
// dictionary or stream; a stream is the stream keyword right after the object's dictionary, and
// runs to the next endstream. It reports whether every object read whole: false when a string,
// array or dictionary is not closed, or holds a keyword only object syntax has (obj, endobj,
// stream, endstream), since what follows is then not read as a renderer reads it.
func pdfObjects(data []byte, fn func(pdfObject) bool) (whole bool) {
	whole = true
	var before1, before2 []byte // the two tokens before this one
	for i := 0; ; {
		start, end := pdfToken(data, i)
		if start == len(data) {
			return whole
		}
		token := data[start:end]
		i = end
		if string(token) != "obj" {
			if !pdfTokenClosed(token) {
				whole = false
			}
			before2, before1 = before1, token
			continue
		}
		num, isNum := pdfUint(before2)
		_, isGen := pdfUint(before1)
		before2, before1 = nil, nil
		if !isNum || !isGen {
			continue
		}
		o, next, ok := pdfReadObject(data, end, num)
		whole = whole && ok
		i = next
		if !fn(o) {
			return whole
		}
	}
}

// pdfReadObject reads the value of object num, which starts at i, and its stream when it has one,
// and returns them with the index after them, and whether they read whole.
func pdfReadObject(data []byte, i, num int) (pdfObject, int, bool) {
	start, end := pdfToken(data, i)
	token := data[start:end]
	if string(token) != "<<" && string(token) != "[" {
		return pdfObject{num: num, value: token}, end, pdfTokenClosed(token)
	}
	end, ok := pdfContainerEnd(data, end)
	o := pdfObject{num: num, value: data[start:end]}
	if !ok || string(token) != "<<" {
		return o, end, ok
	}
	keyword, after := pdfToken(data, end)
	if string(data[keyword:after]) != "stream" {
		return o, end, true
	}
	o.data, o.stream = data[after:], true
	if n := bytes.Index(o.data, pdfEndStream); n >= 0 {
		o.data = o.data[:n]
		return o, after + n + len(pdfEndStream), true
	}
	return o, len(data), false
}

// pdfContainerEnd returns the index after the close of the array or dictionary whose opening is
// just before i, and true; or, when it is not closed before a keyword only object syntax has or
// the end of data, the index of that keyword (or the end) and false.
func pdfContainerEnd(data []byte, i int) (int, bool) {
	for depth := 1; ; {
		start, end := pdfToken(data, i)
		if start == len(data) {
			return start, false
		}
		switch string(data[start:end]) {
		case "<<", "[":
			depth++
		case ">>", "]":
			if depth--; depth == 0 {
				return end, true
			}
		case "obj", "endobj", "stream", "endstream":
			return start, false
		}
		i = end
	}
}

// pdfTokenClosed reports whether a token pdfToken read is whole: a string closed before the end of
// the bytes, or any other token.
func pdfTokenClosed(token []byte) bool {
	switch {
	case len(token) == 0:
		return true
	case token[0] == '(':
		return pdfLiteralEnd(token, 1) < len(token)
	case token[0] == '<' && string(token) != "<<":
		return token[len(token)-1] == '>'
	}
	return true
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
	// incomplete is set when some of the structure is not read: an object that does not read
	// whole, an object stream that cannot be inflated whole or whose offsets do not increase, or
	// more than maxPDFRefs objects named.
	incomplete bool
}

// pdfStructure reads the objects a PDF names as /Contents, /AP and /XObject entries, and then, one
// level down, the objects named by an object of theirs that is not a stream: an array of content
// streams (/Contents 7 0 R), an XObject resource dictionary or an appearance's states.
func (t *mediaTextReader) pdfStructure(data []byte) *pdfStructure {
	s := &pdfStructure{refs: map[int]pdfUse{}}
	whole := pdfObjects(data, func(o pdfObject) bool {
		s.collect(o.value)
		// An object stream is known by the /First a reader needs to read it, not by its /Type.
		if o.stream && pdfHasKey(o.value, "/First") {
			if objects, ok := t.pdfObjectStream(o.value, o.data); ok {
				s.collect(objects)
				s.objectStreams = append(s.objectStreams, [2][]byte{o.value, objects})
			} else {
				s.incomplete = true
			}
		}
		return true
	})
	s.incomplete = s.incomplete || !whole
	pdfObjects(data, func(o pdfObject) bool {
		if !o.stream {
			s.resolve(o.num, o.value)
		}
		return true
	})
	for _, objectStream := range s.objectStreams {
		if !pdfCompressedObjects(objectStream[0], objectStream[1], s.resolve) {
			s.incomplete = true
		}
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
// its /N pairs of an object number and the offset of its value from /First, each value running to
// the next one's offset. It reports false when the objects cannot all be told apart: the offsets
// do not increase, as PDF 1.7 §7.5.7 requires, /First lies past the stream's bytes, or copies of a
// repeated /N or /First disagree (readers differ on which copy wins).
func pdfCompressedObjects(dict, objects []byte, fn func(num int, value []byte)) bool {
	count, found, agree := pdfUintKey(dict, "/N")
	if !agree {
		return false
	}
	if !found {
		return true
	}
	start, foundFirst, agreeFirst := pdfUintKey(dict, "/First")
	if !agree || !foundFirst || !agreeFirst || start > len(objects) {
		return false
	}
	header, values := objects[:start], objects[start:]
	num, offset, i, ok := pdfObjectPair(header, 0)
	for ; ok && count > 0 && offset <= len(values); count-- {
		nextNum, nextOffset, next, more := pdfObjectPair(header, i)
		end := len(values)
		if more && count > 1 {
			if nextOffset < offset {
				return false
			}
			end = min(nextOffset, end)
		}
		fn(num, values[offset:end])
		num, offset, i, ok = nextNum, nextOffset, next, more
	}
	return true
}

// pdfUintKey reads a key whose value is a non-negative integer. agree is false when a copy of a
// repeated key is not such an integer or names a different one than another copy.
func pdfUintKey(dict []byte, key string) (value int, found, agree bool) {
	agree = true
	pdfAnyKey(dict, key, func(v []byte) bool {
		n, ok := pdfUintValue(v)
		if !ok || (found && n != value) {
			agree = false
			return true
		}
		value, found = n, true
		return false
	})
	return value, found, agree
}

// pdfObjectPair reads an object stream's pair of object number and offset at i.
func pdfObjectPair(header []byte, i int) (num, offset, end int, ok bool) {
	if num, end, ok = pdfUintToken(header, i); !ok {
		return 0, 0, 0, false
	}
	offset, end, ok = pdfUintToken(header, end)
	return num, offset, end, ok
}

// collect adds the objects that the /Contents, /AP and /XObject entries in syntax name: a
// reference, or every reference in the array or dictionary that follows the name. It reads each
// token once.
func (s *pdfStructure) collect(syntax []byte) {
	var before1, before2 []byte // the two tokens before this one
	// pending is the use of the name just read, while what follows may still be its value, and
	// pendingTokens counts the tokens read since; active is the use of the array or dictionary
	// being read, opened at activeDepth.
	var pending, active pdfUse
	pendingTokens, depth, activeDepth := 0, 0, 0
	for i := 0; ; {
		start, end := pdfToken(syntax, i)
		if start == len(syntax) {
			return
		}
		token := syntax[start:end]
		i = end
		switch string(token) {
		case "<<", "[":
			depth++
			if pending != 0 && pendingTokens == 0 {
				active, activeDepth = pending, depth
			}
			pending = 0
		case ">>", "]":
			if active != 0 && depth == activeDepth {
				active = 0
			}
			depth = max(depth-1, 0)
			pending = 0
		case "R":
			if num, ok := pdfRef(before2, before1); ok {
				if pending != 0 && pendingTokens == 2 {
					s.add(num, pending)
				} else if active != 0 {
					s.add(num, active)
				}
			}
			pending = 0
		default:
			if _, ok := pdfUint(token); ok && pending != 0 && pendingTokens < 2 {
				pendingTokens++
			} else {
				pending = 0
			}
			if pending == 0 && active == 0 {
				switch {
				case pdfNameIs(token, "/Contents"), pdfNameIs(token, "/AP"):
					pending, pendingTokens = pdfDrawn, 0
				case pdfNameIs(token, "/XObject"):
					pending, pendingTokens = pdfXObject, 0
				}
			}
		}
		before2, before1 = before1, token
	}
}

// resolve adds, for an object the structure names that is not a stream, every object its array or
// dictionary names, as the same use.
func (s *pdfStructure) resolve(num int, value []byte) {
	use := s.refs[num]
	if use == 0 {
		return
	}
	start, end := pdfToken(value, 0)
	if string(value[start:end]) != "[" && string(value[start:end]) != "<<" {
		return
	}
	var before1, before2 []byte
	for i := end; ; {
		start, end := pdfToken(value, i)
		if start == len(value) {
			return
		}
		token := value[start:end]
		i = end
		if string(token) == "R" {
			if ref, ok := pdfRef(before2, before1); ok {
				s.add(ref, use)
			}
		}
		before2, before1 = before1, token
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

// pdfRef reads the two tokens before an R keyword as an indirect reference ("4 0 R"), and returns
// its object number.
func pdfRef(num, gen []byte) (int, bool) {
	if _, ok := pdfUint(gen); !ok {
		return 0, false
	}
	return pdfUint(num)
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

// pdfFlateOnly reports whether a stream dictionary names FlateDecode as its one filter, written
// either as a name or as a one-element array. Only another name inside the array is a second
// filter; a name after a bare /FlateDecode is the dictionary's next key. A /Filter written twice
// counts when either copy does: pdf.js and PDFium keep the last copy, pypdf the first.
func pdfFlateOnly(dict []byte) bool {
	return pdfAnyKey(dict, "/Filter", func(filter []byte) bool {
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
	})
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

// pdfAnyKey calls fn with what follows each top-level copy of the name key in dict, in order, and
// reports whether fn returned true for one (it stops there). dict is read token by token, once, so
// neither a string's bytes nor a key of a dictionary nested in it is a key, and neither is a name
// that is a value (/Type /N). Every copy of a repeated key is offered because PDF readers disagree
// on which one counts (pdf.js and PDFium keep the last, pypdf the first): a stream is read when any
// copy makes it readable.
func pdfAnyKey(dict []byte, key string, fn func(value []byte) bool) bool {
	depth, isKey := 0, false
	for i := 0; ; {
		start, end := pdfToken(dict, i)
		if start == len(dict) {
			return false
		}
		token := dict[start:end]
		i = end
		switch string(token) {
		case "<<", "[":
			if depth++; depth == 1 {
				isKey = string(token) == "<<"
			}
			continue
		case ">>", "]":
			if depth = max(depth-1, 0); depth == 1 {
				isKey = true
			}
			continue
		}
		if depth != 1 {
			continue
		}
		if token[0] == '/' && isKey {
			if pdfNameIs(token, key) && fn(dict[end:]) {
				return true
			}
			isKey = false
			continue
		}
		// Any other token at the top level is a value, or the rest of a reference ("4 0 R").
		isKey = true
	}
}

func pdfHasKey(dict []byte, key string) bool {
	return pdfAnyKey(dict, key, func([]byte) bool { return true })
}

// pdfNotContent reports whether a stream dictionary marks its stream as something other than text
// a page draws: any /Subtype but a form XObject's (an image, a Type1C or OpenType font file, XML
// metadata), the /Length1, /Length2 or /Length3 of an embedded font file, the /N of an ICC color
// profile, or a /Type of metadata, an embedded file, an object stream or a cross-reference stream.
// A repeated /Subtype or /Type marks it only when no copy leaves it content, as pdfAnyKey explains.
// It decides only for a stream the structure does not name: a renderer checks none of these keys
// on a stream a page draws, so on one they hide nothing.
func pdfNotContent(dict []byte) bool {
	if pdfHasKey(dict, "/Subtype") && !pdfAnyKey(dict, "/Subtype", func(v []byte) bool { return pdfValueIs(v, "/Form") }) {
		return true
	}
	for _, key := range []string{"/Length1", "/Length2", "/Length3", "/N"} {
		if pdfHasKey(dict, key) {
			return true
		}
	}
	notContentType := func(v []byte) bool {
		for _, name := range []string{"/Metadata", "/EmbeddedFile", "/ObjStm", "/XRef"} {
			if pdfValueIs(v, name) {
				return true
			}
		}
		return false
	}
	return pdfHasKey(dict, "/Type") && !pdfAnyKey(dict, "/Type", func(v []byte) bool { return !notContentType(v) })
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
