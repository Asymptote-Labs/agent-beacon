package asymptoteobserve

import (
	"crypto/sha1"
	"encoding/hex"
	"io"
)

// NamespacedUUID renders name under namespace as an RFC 4122 version 5 UUID, in the lowercase
// 8-4-4-4-12 form. It is the one builder every deterministic Beacon id goes through: the event ids
// the collectors derive from a session coordinate, each under its own namespace, and the event and
// call identities the package derives itself.
//
// SHA-1 is what version 5 specifies. It is used as a namespaced identifier function over data
// Beacon wrote, never as a security boundary.
//
// An id built from more than one part must keep the bytes it has always hashed, separators
// included: the socket's scoped ids hash the account, a 0 byte and the sender's id, so they are
// NamespacedUUID(scopedIDNamespace, uid+"\x00"+sentID).
func NamespacedUUID(namespace [16]byte, name string) string {
	return namespacedUUID(namespace, name)
}

// namespacedUUID is NamespacedUUID over the concatenation of parts, streamed into the hash rather
// than joined first, for a caller whose name is a whole serialized event and has no reason to hold
// a second copy of it.
func namespacedUUID(namespace [16]byte, parts ...string) string {
	digest := sha1.New()
	// hash.Hash.Write is documented never to return an error.
	digest.Write(namespace[:])
	for _, part := range parts {
		io.WriteString(digest, part)
	}
	var sum [sha1.Size]byte
	id := digest.Sum(sum[:0])[:16]
	id[6] = (id[6] & 0x0f) | 0x50 // version 5
	id[8] = (id[8] & 0x3f) | 0x80 // RFC 4122 variant
	var out [36]byte
	hex.Encode(out[0:8], id[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], id[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], id[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], id[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], id[10:16])
	return string(out[:])
}
