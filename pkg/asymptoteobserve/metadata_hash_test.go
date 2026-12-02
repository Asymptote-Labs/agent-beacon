package asymptoteobserve

import (
	"encoding/json"
	"strings"
	"testing"
)

// testMetadataHashKey is a fixed key for known-answer tests, not a credential.
const testMetadataHashKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

const testContentHash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

func testMetadataDigest(t *testing.T, mode string) *MetadataDigest {
	t.Helper()
	d, err := NewMetadataDigest(mode, []byte(testMetadataHashKey))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// The keyed values are fixed by the definition the forwarding pack's Vector transform shares: these
// were computed with Python's hmac module, independently of this package.
func TestMetadataDigestKnownAnswers(t *testing.T) {
	d := testMetadataDigest(t, MetadataHashKeyed)
	if got, want := d.EventID("0b6f5f9e-1c2d-5e3f-8a4b-5c6d7e8f9a0b"), "b50e61c4-3bc5-86bb-a3f6-48e05e8a3c6b"; got != want {
		t.Errorf("EventID = %s, want %s", got, want)
	}
	if got, want := d.Hash(testContentHash), "hmac:74d6353bc446c7d59f41d60f9d2086e9f6f2eb2a6f6eb8858430760ac898ce61"; got != want {
		t.Errorf("Hash(content) = %s, want %s", got, want)
	}
	if got, want := d.Hash("sha256:"+testContentHash), "hmac:ca3dbbc7a80ec6ff68310498673a7d391cac2ea7f785a4390c80457d21bf6ae4"; got != want {
		t.Errorf("Hash(inventory) = %s, want %s", got, want)
	}
	for n, want := range map[int]int{-3: -3, 0: 0, 1: 64, 5: 64, 64: 64, 65: 128, 128: 128, 1174: 2048, 4096: 4096, 4097: 8192, 1<<62 + 1: 1 << 62} {
		if got := d.Size(n); got != want {
			t.Errorf("Size(%d) = %d, want %d", n, got, want)
		}
	}
	if d.EventID("") != "" || d.Hash("") != "" {
		t.Error("an empty id or hash was given a value")
	}
}

func TestMetadataDigestModes(t *testing.T) {
	omit := testMetadataDigest(t, MetadataHashOmit)
	keyed := testMetadataDigest(t, MetadataHashKeyed)
	if omit.Hash(testContentHash) != "" || omit.Size(5000) != 0 {
		t.Errorf("omit kept a digest or size: %q %d", omit.Hash(testContentHash), omit.Size(5000))
	}
	// Omit still keys ids, the same way keyed does, so switching between them keeps every id.
	if id := omit.EventID("e1"); id != keyed.EventID("e1") || id == "e1" {
		t.Errorf("omit EventID = %s, keyed %s", id, keyed.EventID("e1"))
	}
	for _, plain := range []*MetadataDigest{nil, {}, testMetadataDigest(t, MetadataHashPlain)} {
		if plain.EventID("e1") != "e1" || plain.Hash(testContentHash) != testContentHash || plain.Size(1174) != 1174 || plain.Mode() != MetadataHashPlain {
			t.Errorf("plain digest %+v changed a value", plain)
		}
	}
	other, err := NewMetadataDigest(MetadataHashKeyed, []byte(strings.Repeat("ab", 32)))
	if err != nil {
		t.Fatal(err)
	}
	if other.EventID("e1") == keyed.EventID("e1") || other.Hash(testContentHash) == keyed.Hash(testContentHash) {
		t.Error("two keys gave the same values")
	}
	if _, err := NewMetadataDigest(MetadataHashKeyed, nil); err == nil {
		t.Error("keyed mode accepted no key")
	}
	if _, err := NewMetadataDigest("hashed", nil); err == nil {
		t.Error("an unknown mode was accepted")
	}
}

func TestParseMetadataHashKey(t *testing.T) {
	for _, ok := range []string{testMetadataHashKey, testMetadataHashKey + "\n", testMetadataHashKey + "\r\n", strings.ToUpper(testMetadataHashKey)} {
		key, err := ParseMetadataHashKey([]byte(ok))
		if err != nil || string(key) != strings.TrimSpace(ok) {
			t.Errorf("ParseMetadataHashKey(%q) = %q, %v", ok, key, err)
		}
	}
	for _, bad := range []string{"", testMetadataHashKey[:63], testMetadataHashKey + "0", " " + testMetadataHashKey, testMetadataHashKey[:62] + "zz", testMetadataHashKey[:32] + "\n" + testMetadataHashKey[32:], `"` + testMetadataHashKey[:62] + `"`} {
		_, err := ParseMetadataHashKey([]byte(bad))
		if err == nil {
			t.Errorf("ParseMetadataHashKey(%q) accepted it", bad)
			continue
		}
		// The key never reaches an error message, and so never a log.
		if strings.Contains(err.Error(), testMetadataHashKey[:16]) {
			t.Errorf("the error quotes the key file: %v", err)
		}
	}
	key, err := NewMetadataHashKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseMetadataHashKey([]byte(key + "\n")); err != nil || key == testMetadataHashKey {
		t.Errorf("a new key %q does not parse: %v", key, err)
	}
}

func TestStripToMetadataKeysDigestsSizesAndID(t *testing.T) {
	event := metadataOnlyFixture()
	event.Event.ID = "e1"
	event.Content.Hash, event.Content.Bytes = testContentHash, 13
	event.File.DiffHash, event.File.DiffBytes = testContentHash, 70

	keyed := testMetadataDigest(t, MetadataHashKeyed)
	stripped := event
	StripToMetadata(&stripped, keyed)
	if stripped.Event.ID != keyed.EventID("e1") || !strings.HasPrefix(stripped.Content.Hash, MetadataHashPrefix) {
		t.Fatalf("id %s, content.hash %s", stripped.Event.ID, stripped.Content.Hash)
	}
	// A diff's hash equals its content's hash, keyed or not.
	if stripped.File.DiffHash != stripped.Content.Hash || stripped.Content.Bytes != 64 || stripped.File.DiffBytes != 128 {
		t.Errorf("file %+v content %+v", stripped.File, stripped.Content)
	}

	omitted := event
	StripToMetadata(&omitted, testMetadataDigest(t, MetadataHashOmit))
	data, err := json.Marshal(omitted)
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{`"hash"`, `"bytes"`, `"diff_hash"`, `"diff_bytes"`} {
		if strings.Contains(string(data), gone) {
			t.Errorf("omit kept %s: %s", gone, data)
		}
	}
	if omitted.Event.ID != keyed.EventID("e1") || omitted.File.Path != "main.go" {
		t.Errorf("omit: id %s, file %+v", omitted.Event.ID, omitted.File)
	}
	if event.Event.ID != "e1" || event.Content.Hash != testContentHash || event.File.DiffBytes != 70 {
		t.Fatal("StripToMetadata changed the caller's event")
	}
}

// A keyed share names each event under its key (the full share's id, keyed), as the endpoint's
// keyed forwarding names it under the same key, the same way on every re-share, and carries keyed
// digests and bucketed sizes.
func TestShareBundleKeyedIsStableAndMatchesForwarding(t *testing.T) {
	events := shareFieldEvents()
	events[0].Content = &ContentInfo{Retention: ContentRetentionFull, Included: true, Hash: testContentHash, Bytes: 29}
	events[2].File.DiffHash, events[2].File.DiffBytes = testContentHash, 70
	full := BuildShareBundle(events, shareTestOpts)
	opts := shareTestOpts
	opts.Metadata = testMetadataDigest(t, MetadataHashKeyed)
	opts.EventIDs = opts.Metadata
	first := BuildShareBundle(events, opts)
	again := BuildShareBundle(events, opts)
	if len(first.Events) != len(full.Events) || len(first.Events) == 0 {
		t.Fatalf("events: keyed %d, full %d", len(first.Events), len(full.Events))
	}
	for i := range first.Events {
		if want := opts.Metadata.EventID(full.Events[i].ID); first.Events[i].ID != want || again.Events[i].ID != want {
			t.Errorf("event %d: keyed %s, again %s, want %s", i, first.Events[i].ID, again.Events[i].ID, want)
		}
	}
	data, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), testContentHash) || strings.Contains(string(data), `"bytes":29`) || strings.Contains(string(data), `"diff_bytes":70`) {
		t.Errorf("a plain digest or exact size reached the keyed bundle:\n%s", data)
	}
	keyedHash := opts.Metadata.Hash(testContentHash)
	if !strings.Contains(string(data), `"hash":"`+keyedHash+`"`) || !strings.Contains(string(data), `"diff_hash":"`+keyedHash+`"`) {
		t.Errorf("the keyed digests are missing:\n%s", data)
	}
	// Nothing in the trace (spans, parents, messages) names an event by its unkeyed id.
	for _, event := range full.Events {
		if strings.Contains(string(data), `"`+event.ID+`"`) {
			t.Errorf("the keyed bundle names an event by its unkeyed id %s", event.ID)
		}
	}
}

// What keying costs one event of a Metadata-only output: its id, content hash and size.
func BenchmarkStripToMetadata(b *testing.B) {
	event := metadataOnlyFixture()
	event.Event.ID = "0b6f5f9e-1c2d-5e3f-8a4b-5c6d7e8f9a0b"
	event.Content.Hash = testContentHash
	keyed, err := NewMetadataDigest(MetadataHashKeyed, []byte(testMetadataHashKey))
	if err != nil {
		b.Fatal(err)
	}
	for _, bc := range []struct {
		name   string
		digest *MetadataDigest
	}{{"plain", nil}, {"keyed", keyed}} {
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				stripped := event
				StripToMetadata(&stripped, bc.digest)
			}
		})
	}
}
