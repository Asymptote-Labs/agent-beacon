package asymptoteobserve

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"math/bits"
	"strings"
	"sync"
)

// Metadata hash modes: what Metadata-only output does with the digests and sizes it keeps.
//
// A Metadata-only event keeps no text, but it keeps a SHA-256 of each text (content.hash,
// file.diff_hash), the text's exact size (content.bytes, file.diff_bytes) and an event.id that,
// for a content event, is derived from the whole line, text included. Beside the command line or
// the file path the event also keeps, each of those confirms a guessed text: a command's output, a
// short prompt, the version of a file read, a small diff. Plain keeps them as written, which is
// what every Metadata-only output did before the modes existed. Keyed replaces each digest with an
// HMAC under a key that never leaves its machine (or gateway deployment), so values still compare
// equal to one another and nobody without the key can test a guess against them, and rounds each
// size up to a power of two. Omit drops the digests and sizes, and still keys event.id, since
// every consumer deduplicates by it, and the inventory's snapshot digests (DigestID), which say
// whether anything changed. A value derived from a digest is never written plain where the digest
// is not.
const (
	MetadataHashPlain = "plain"
	MetadataHashKeyed = "keyed"
	MetadataHashOmit  = "omit"
)

// MetadataHashModes lists the modes in the order help text names them.
var MetadataHashModes = []string{MetadataHashPlain, MetadataHashKeyed, MetadataHashOmit}

// NormalizeMetadataHash reads a metadata hash mode. Empty is plain.
func NormalizeMetadataHash(value string) (string, error) {
	switch mode := strings.ToLower(strings.TrimSpace(value)); mode {
	case "", MetadataHashPlain:
		return MetadataHashPlain, nil
	case MetadataHashKeyed, MetadataHashOmit:
		return mode, nil
	default:
		return "", fmt.Errorf("metadata hash mode must be %s, %s or %s, not %q", MetadataHashPlain, MetadataHashKeyed, MetadataHashOmit, value)
	}
}

// MetadataHashPrefix starts every keyed value, so a reader can tell a keyed value from a SHA-256
// one without being told the mode.
const MetadataHashPrefix = "hmac:"

// metadataHashKeyHexLen is the length of a metadata hash key: 32 random bytes as hex.
const metadataHashKeyHexLen = 64

// NewMetadataHashKey returns a new metadata hash key: 32 bytes from crypto/rand as lowercase hex.
func NewMetadataHashKey() (string, error) {
	var key [metadataHashKeyHexLen / 2]byte
	if _, err := rand.Read(key[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(key[:]), nil
}

// ErrMetadataHashKey is returned for a key file that does not hold a key.
var ErrMetadataHashKey = errors.New("a metadata hash key is 64 hexadecimal digits on a line of its own")

// ParseMetadataHashKey reads a key file's content: 64 hexadecimal digits, optionally followed by
// whitespace, the format Vector's directory secret backend reads with remove_trailing_whitespace.
// The key is the digits as written, not the bytes they encode: Vector puts the file's text into the
// transform's source as a string literal, and the line holding it must be a literal alone (no
// decoding call that could fail there), because Vector prints the source line of a failed
// expression, which on that line would be the key. The error never quotes the content.
func ParseMetadataHashKey(data []byte) ([]byte, error) {
	key := strings.TrimRight(string(data), " \t\r\n")
	if len(key) != metadataHashKeyHexLen {
		return nil, ErrMetadataHashKey
	}
	for i := range len(key) {
		if !isHexDigit(key[i]) {
			return nil, ErrMetadataHashKey
		}
	}
	return []byte(key), nil
}

func isHexDigit(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// MetadataDigest is how a Metadata-only output writes digests, sizes and event ids: a mode and,
// for keyed and omit, the key. A nil or zero *MetadataDigest is plain. It is the one Go definition
// of the keyed values; the forwarding pack's Vector transform computes the same ones, and a test
// holds the two to each other. Safe for concurrent use.
type MetadataDigest struct {
	mode string
	key  []byte
	macs sync.Pool // *metadataMAC
}

// metadataMAC is one HMAC under a digest's key with the scratch space to run it without allocating.
type metadataMAC struct {
	h   hash.Hash
	in  []byte
	sum [sha256.Size]byte
}

// NewMetadataDigest returns the digest for mode. Keyed and omit need key (ParseMetadataHashKey);
// plain takes none.
func NewMetadataDigest(mode string, key []byte) (*MetadataDigest, error) {
	mode, err := NormalizeMetadataHash(mode)
	if err != nil {
		return nil, err
	}
	if mode == MetadataHashPlain {
		return &MetadataDigest{mode: mode}, nil
	}
	if _, err := ParseMetadataHashKey(key); err != nil {
		return nil, fmt.Errorf("metadata hash mode %s: %w", mode, err)
	}
	d := &MetadataDigest{mode: mode, key: append([]byte(nil), key...)}
	d.macs.New = func() any { return &metadataMAC{h: hmac.New(sha256.New, d.key)} }
	return d, nil
}

// Mode is the digest's mode; plain for a nil or zero digest.
func (d *MetadataDigest) Mode() string {
	if d == nil || d.mode == "" {
		return MetadataHashPlain
	}
	return d.mode
}

// keyed reports whether d has a key, which keyed and omit both use for event ids.
func (d *MetadataDigest) keyed() bool { return d.Mode() != MetadataHashPlain }

// mac writes the hex HMAC-SHA-256 of prefix and value under d's key into out.
func (d *MetadataDigest) mac(out *[sha256.Size * 2]byte, prefix, value string) {
	m := d.macs.Get().(*metadataMAC)
	m.h.Reset()
	m.in = append(append(m.in[:0], prefix...), value...)
	m.h.Write(m.in)
	hex.Encode(out[:], m.h.Sum(m.sum[:0]))
	d.macs.Put(m)
}

// EventID is the event.id an output writes for an event whose id is id: id itself in plain mode,
// and otherwise a UUID-shaped (RFC 9562 version 8) HMAC of it, so equal ids stay equal, deduplication
// by id keeps working, and nobody without the key can rebuild an id from a guessed event. An empty
// id stays empty.
func (d *MetadataDigest) EventID(id string) string {
	if !d.keyed() || id == "" {
		return id
	}
	var h [sha256.Size * 2]byte
	d.mac(&h, "event.id:", id)
	var out [36]byte
	copy(out[0:8], h[0:8])
	out[8] = '-'
	copy(out[9:13], h[8:12])
	out[13] = '-'
	out[14] = '8' // version 8
	copy(out[15:18], h[13:16])
	out[18] = '-'
	out[19] = 'a' // RFC 9562 variant
	copy(out[20:23], h[17:20])
	out[23] = '-'
	copy(out[24:36], h[20:32])
	return string(out[:])
}

// Hash is the value an output writes for a digest field (content.hash, file.diff_hash, an inventory
// file_sha256 or definition_hash): the value in plain mode, MetadataHashPrefix and the hex
// HMAC-SHA-256 of the value in keyed mode, and "" (the field left out) in omit mode. The HMAC is of
// the digest as written, not of the text, which a forwarder never has whole once it was truncated;
// an HMAC of a SHA-256 is as good a keyed function of the text. Equal digests stay equal, so a diff
// whose diff_hash equals its content.hash still does. An empty value stays empty.
func (d *MetadataDigest) Hash(value string) string {
	if d.Mode() == MetadataHashOmit {
		return ""
	}
	return d.DigestID(value)
}

// DigestID is the value an output writes for a digest that is how a reader tells one thing from
// another rather than a fingerprint of one text: an inventory's snapshot_digest, a SHA-256 over
// every entry the scan found, file hashes included, by which a reader tells whether anything
// changed. It is the value in plain mode and, in keyed and omit modes alike, MetadataHashPrefix and
// the hex HMAC-SHA-256 of the value, as Hash writes it in keyed mode: equal digests stay equal, so
// it still tells changed from unchanged, and nobody without the key can test a guessed inventory
// against it. An empty value stays empty.
func (d *MetadataDigest) DigestID(value string) string {
	if !d.keyed() || value == "" {
		return value
	}
	var h [sha256.Size * 2]byte
	d.mac(&h, "", value)
	return MetadataHashPrefix + string(h[:])
}

// metadataSizeFloor is the smallest size keyed mode writes: every short text is the same size.
const metadataSizeFloor = 64

// Size is the value an output writes for an exact size (content.bytes, file.diff_bytes): n in
// plain mode, 0 (the field left out) in omit mode, and in keyed mode n rounded up to a power of two
// and at least 64, so a size still orders texts roughly but no longer tells a 7-byte answer from a
// 15-byte one or names a file's version by its length. Sizes past 2^62 stay at 2^62, where the
// transform's integers end. Zero and below stay as they are.
func (d *MetadataDigest) Size(n int) int {
	switch mode := d.Mode(); {
	case mode == MetadataHashPlain || n <= 0:
		return n
	case mode == MetadataHashOmit:
		return 0
	case n <= metadataSizeFloor:
		return metadataSizeFloor
	}
	shift := bits.Len(uint(n - 1))
	if shift > bits.UintSize-2 {
		shift = bits.UintSize - 2
	}
	return 1 << shift
}
