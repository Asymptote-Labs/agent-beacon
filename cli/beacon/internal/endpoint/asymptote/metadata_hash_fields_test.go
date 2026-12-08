package asymptote

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	endpointinventory "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/inventory"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// hashTreatment is what keyed and omit write for a forwarded field that carries a digest of
// content, a size of content, or a value derived from either. Plain writes each as it is.
type hashTreatment int

const (
	// hashDigest is a digest of one text: keyed writes MetadataDigest.Hash, omit leaves it out.
	hashDigest hashTreatment = iota
	// hashSize is a text's exact size: keyed writes MetadataDigest.Size, omit leaves it out.
	hashSize
	// hashEventID is event.id: keyed and omit both write MetadataDigest.EventID.
	hashEventID
	// hashDigestID is a digest a reader compares to tell one thing from another: keyed and omit
	// both write MetadataDigest.DigestID.
	hashDigestID
)

// written is what an output in digest's mode writes for a field whose plain value is value (a
// string, or a number as JSON decodes one), and whether it writes the field at all.
func (h hashTreatment) written(digest *asymptoteobserve.MetadataDigest, value any) (any, bool) {
	if h == hashSize {
		n, _ := value.(float64)
		size := digest.Size(int(n))
		return float64(size), size != 0
	}
	s, _ := value.(string)
	switch h {
	case hashDigest:
		s = digest.Hash(s)
	case hashEventID:
		s = digest.EventID(s)
	case hashDigestID:
		s = digest.DigestID(s)
	}
	return s, s != ""
}

// metadataHashed is every runtime event field Metadata-only forwarding keeps that carries a digest
// of content, a size of content, or a value derived from either, with what keyed and omit write
// for it. metadataOnlyKept lists the fields written as they are in every mode; each kept field is
// in exactly one of the two.
var metadataHashed = map[string]hashTreatment{
	// Derived from the whole line, text included (asymptoteobserve.EventIDForLine).
	"event.id":        hashEventID,
	"content.hash":    hashDigest,
	"content.bytes":   hashSize,
	"file.diff_hash":  hashDigest,
	"file.diff_bytes": hashSize,
}

// inventoryMetadataRemoved is every field of an inventory event's raw.inventory that Metadata-only
// forwarding removes: captured file contents and MCP server definitions. A path removes everything
// under it.
var inventoryMetadataRemoved = []string{
	"raw.inventory.configs.content",
	"raw.inventory.skills.content",
	"raw.inventory.mcp_servers.definition",
}

// inventoryMetadataHashed is every field an inventory event forwards Metadata-only that carries a
// digest of content or a value derived from one, with what keyed and omit write for it.
var inventoryMetadataHashed = map[string]hashTreatment{
	"event.id": hashEventID,
	// A SHA-256 over every entry the scan found, file_sha256 and definition_hash included
	// (inventory.SnapshotDigest).
	"raw.inventory.snapshot_digest":             hashDigestID,
	"raw.inventory.previous_snapshot_digest":    hashDigestID,
	"raw.inventory.configs.file_sha256":         hashDigest,
	"raw.inventory.skills.file_sha256":          hashDigest,
	"raw.inventory.mcp_servers.definition_hash": hashDigest,
}

// inventoryMetadataKept is every field of raw.inventory, of any type, written as it is in every
// mode. A new field fails the classification until it is added here, to inventoryMetadataRemoved
// or to inventoryMetadataHashed.
var inventoryMetadataKept = []string{
	"raw.inventory.generated_at", "raw.inventory.runtimes", "raw.inventory.trigger",
	"raw.inventory.change_reason", "raw.inventory.edition",
	"raw.inventory.user_scope.mode", "raw.inventory.user_scope.home_path", "raw.inventory.user_scope.home_hash",
	"raw.inventory.user_scope.working_dir", "raw.inventory.user_scope.working_dir_hash",
	"raw.inventory.configs.runtime", "raw.inventory.configs.path", "raw.inventory.configs.path_hash",
	"raw.inventory.configs.scope", "raw.inventory.configs.config_kind", "raw.inventory.configs.parser_mode",
	"raw.inventory.configs.reason", "raw.inventory.configs.parser_status", "raw.inventory.configs.modified_at",
	"raw.inventory.configs.redaction",
	"raw.inventory.mcp_servers.runtime", "raw.inventory.mcp_servers.server_name", "raw.inventory.mcp_servers.server_name_hash",
	"raw.inventory.mcp_servers.source_path", "raw.inventory.mcp_servers.source_path_hash", "raw.inventory.mcp_servers.source_scope",
	"raw.inventory.mcp_servers.transport", "raw.inventory.mcp_servers.command_name", "raw.inventory.mcp_servers.command_name_hash",
	"raw.inventory.mcp_servers.env_keys", "raw.inventory.mcp_servers.parser_status", "raw.inventory.mcp_servers.redaction",
	"raw.inventory.mcp_servers.package", "raw.inventory.mcp_servers.package_registry",
	"raw.inventory.skills.runtime", "raw.inventory.skills.skill_name", "raw.inventory.skills.skill_name_hash",
	"raw.inventory.skills.root_path", "raw.inventory.skills.root_path_hash", "raw.inventory.skills.source_scope",
	"raw.inventory.skills.manifest_path", "raw.inventory.skills.manifest_path_hash", "raw.inventory.skills.reason",
	"raw.inventory.skills.parser_status", "raw.inventory.skills.modified_at", "raw.inventory.skills.redaction",
	"raw.inventory.skills.intel_key",
	// Counts of entries, arguments and variable names, and yes/no flags: none measures a text.
	"raw.inventory.counts.configs", "raw.inventory.counts.mcp_servers", "raw.inventory.counts.skills",
	"raw.inventory.configs.exists", "raw.inventory.configs.readable", "raw.inventory.configs.volatile",
	"raw.inventory.configs.mcp_server_count", "raw.inventory.configs.beacon_managed",
	"raw.inventory.mcp_servers.command_present", "raw.inventory.mcp_servers.args_count",
	"raw.inventory.mcp_servers.url_present", "raw.inventory.mcp_servers.env_key_count",
	"raw.inventory.skills.exists", "raw.inventory.skills.readable",
}

// metadataHashBeside is every kept field named for a digest that every mode writes as it is,
// because it is the digest of a cleartext forwarded beside it, which it says nothing beyond: each
// maps to that cleartext's field.
var metadataHashBeside = map[string]string{
	"system_context.skills.skill_name_hash":       "system_context.skills.skill_name",
	"raw.inventory.user_scope.home_hash":          "raw.inventory.user_scope.home_path",
	"raw.inventory.user_scope.working_dir_hash":   "raw.inventory.user_scope.working_dir",
	"raw.inventory.configs.path_hash":             "raw.inventory.configs.path",
	"raw.inventory.mcp_servers.server_name_hash":  "raw.inventory.mcp_servers.server_name",
	"raw.inventory.mcp_servers.source_path_hash":  "raw.inventory.mcp_servers.source_path",
	"raw.inventory.mcp_servers.command_name_hash": "raw.inventory.mcp_servers.command_name",
	"raw.inventory.skills.skill_name_hash":        "raw.inventory.skills.skill_name",
	"raw.inventory.skills.root_path_hash":         "raw.inventory.skills.root_path",
	"raw.inventory.skills.manifest_path_hash":     "raw.inventory.skills.manifest_path",
}

// digestName matches a field named for a digest: hash, digest, sha256, checksum, fingerprint.
var digestName = regexp.MustCompile(`(^|_)(hash|digest|sha\d*|checksum|fingerprint|hmac)(_|$)`)

// checkDigestNamedFieldsHashed fails for a kept field named for a digest that is neither hashed
// nor the digest of a kept cleartext beside it: a digest written plain beside nothing confirms a
// guessed text, which is what keyed and omit exist to stop.
func checkDigestNamedFieldsHashed(t *testing.T, kept []string, hashed map[string]hashTreatment) {
	t.Helper()
	for _, path := range kept {
		if !digestName.MatchString(path[strings.LastIndex(path, ".")+1:]) {
			continue
		}
		cleartext, beside := metadataHashBeside[path]
		switch {
		case !beside:
			t.Errorf("%s is named for a digest but written as it is in every metadata hash mode: add it to the hashed fields with what keyed and omit write for it, or, if it is the digest of a cleartext forwarded beside it, to metadataHashBeside", path)
		case !contains(kept, cleartext):
			t.Errorf("%s is written as it is because %s is forwarded beside it, but %s is not a field written as it is", path, cleartext, cleartext)
		}
	}
	for path := range hashed {
		if _, beside := metadataHashBeside[path]; beside {
			t.Errorf("%s is both hashed and kept beside its cleartext", path)
		}
	}
}

// jsonLeaves flattens decoded JSON into its leaves by path. The items of a list are under the
// list's own path: every list a sentinel builds holds one item.
func jsonLeaves(v any, path string, out map[string]any) map[string]any {
	switch typed := v.(type) {
	case map[string]any:
		for key, item := range typed {
			next := key
			if path != "" {
				next = path + "." + key
			}
			jsonLeaves(item, next, out)
		}
	case []any:
		for _, item := range typed {
			jsonLeaves(item, path, out)
		}
	default:
		out[path] = typed
	}
	return out
}

func decodedLeaves(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var decoded any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("%v: %s", err, data)
	}
	return jsonLeaves(decoded, "", map[string]any{})
}

// checkHashedOutput checks that out, an output in digest's mode of the event whose leaves are in,
// writes each leaf as its classification says: a removed one not at all, a hashed one as its
// treatment writes it, and every other one as it is. skip names leaves the output rewrites for
// reasons of its own.
func checkHashedOutput(t *testing.T, digest *asymptoteobserve.MetadataDigest, in, out map[string]any, hashed map[string]hashTreatment, removed, skip func(string) bool) {
	t.Helper()
	paths := make([]string, 0, len(in))
	for path := range in {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		if skip(path) {
			continue
		}
		value := in[path]
		got, ok := out[path]
		treatment, isHashed := hashed[path]
		switch {
		case removed(path):
			if ok {
				t.Errorf("%s: removed field %s written as %v", digest.Mode(), path, got)
			}
		case isHashed:
			want, written := treatment.written(digest, value)
			if ok != written || (ok && got != want) {
				t.Errorf("%s: %s written %v (%v) from %v, want %v (%v)", digest.Mode(), path, got, ok, value, want, written)
			}
		default:
			if !ok || got != value {
				t.Errorf("%s: %s written %v (%v), want it as it is: %v", digest.Mode(), path, got, ok, value)
			}
		}
	}
}

func metadataDigests(t *testing.T) []*asymptoteobserve.MetadataDigest {
	t.Helper()
	var digests []*asymptoteobserve.MetadataDigest
	for _, mode := range asymptoteobserve.MetadataHashModes {
		digest, err := asymptoteobserve.NewMetadataDigest(mode, []byte(testHashKey))
		if err != nil {
			t.Fatal(err)
		}
		digests = append(digests, digest)
	}
	return digests
}

// contentMarker is the content fields Metadata-only rewrites to say what it kept.
func contentMarker(path string) bool {
	return path == "content.retention" || path == "content.included" || path == "content.redacted"
}

// Every runtime field named for a digest is hashed or is the digest of a cleartext beside it, and
// every hashed field is one the event schema has and Metadata-only keeps.
func TestMetadataHashCoversEveryDigestNamedRuntimeField(t *testing.T) {
	checkDigestNamedFieldsHashed(t, metadataOnlyKept, metadataHashed)
	leaves := map[string]bool{}
	for _, leaf := range eventLeaves(reflect.TypeOf(schema.Event{}), "") {
		leaves[leaf.Path] = true
	}
	for path := range metadataHashed {
		if !leaves[path] || removedByMetadataOnly(path) {
			t.Errorf("%s is hashed but is not a field Metadata-only keeps", path)
		}
	}
}

// StripToMetadata, the Go twin of the runtime transform (which TestMetadataHashTransformsMatchGoWithVector
// holds equal to it), writes each hashed field of an event with every field set as its treatment
// says in each mode, and every other kept field as it is.
func TestStripToMetadataWritesEveryHashedFieldByItsTreatment(t *testing.T) {
	sentinel, err := json.Marshal(sentinelEvent(reflect.TypeOf(schema.Event{}), ""))
	if err != nil {
		t.Fatal(err)
	}
	in := decodedLeaves(t, sentinel)
	for _, digest := range metadataDigests(t) {
		var event schema.Event
		if err := json.Unmarshal(sentinel, &event); err != nil {
			t.Fatal(err)
		}
		asymptoteobserve.StripToMetadata(&event, digest)
		out, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		checkHashedOutput(t, digest, in, decodedLeaves(t, out), metadataHashed, removedByMetadataOnly, contentMarker)
	}
}

// inventorySentinelEvents are an inventory.heartbeat and an inventory.snapshot as the endpoint
// writes them (inventory.HeartbeatRaw, inventory.SnapshotRaw), from a scan with every field of
// every entry set, each text value naming its own path, and a run whose values do the same.
func inventorySentinelEvents(t *testing.T) [][]byte {
	t.Helper()
	scan, err := json.Marshal(sentinelEvent(reflect.TypeOf(endpointinventory.Result{}), "raw.inventory"))
	if err != nil {
		t.Fatal(err)
	}
	var result endpointinventory.Result
	if err := json.Unmarshal(scan, &result); err != nil {
		t.Fatal(err)
	}
	run := endpointinventory.Run{
		Runtimes:       []string{metadataSentinel("raw.inventory.runtimes")},
		Trigger:        metadataSentinel("raw.inventory.trigger"),
		Digest:         metadataSentinel("raw.inventory.snapshot_digest"),
		PreviousDigest: metadataSentinel("raw.inventory.previous_snapshot_digest"),
		Edition:        metadataSentinel("raw.inventory.edition"),
	}
	var events [][]byte
	for _, raw := range []map[string]any{endpointinventory.HeartbeatRaw(result, run), endpointinventory.SnapshotRaw(result, run, 0)} {
		event, err := json.Marshal(map[string]any{"event": map[string]any{"id": metadataSentinel("event.id")}, "raw": map[string]any{"inventory": raw}})
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
	}
	return events
}

func removedFromInventory(path string) bool {
	for _, removed := range inventoryMetadataRemoved {
		if path == removed || strings.HasPrefix(path, removed+".") {
			return true
		}
	}
	return false
}

// Every field an inventory event writes in raw.inventory, whatever its type, is classified as
// removed, hashed or kept as it is, and every classified field is one an inventory event writes. A
// new field fails here until someone decides which it is: a number can be an exact size, and a
// value derived from a digest need not be named for one.
func TestInventoryMetadataClassifiesEveryField(t *testing.T) {
	written := map[string]bool{}
	for _, event := range inventorySentinelEvents(t) {
		for path := range decodedLeaves(t, event) {
			written[path] = true
			_, hashed := inventoryMetadataHashed[path]
			classes := 0
			for _, in := range []bool{removedFromInventory(path), hashed, contains(inventoryMetadataKept, path)} {
				if in {
					classes++
				}
			}
			switch {
			case classes == 0:
				t.Errorf("inventory field %s is not classified: add it to inventoryMetadataRemoved if it can carry content, to inventoryMetadataHashed if it carries a digest of content or a value derived from one, or to inventoryMetadataKept if it is metadata", path)
			case classes > 1:
				t.Errorf("inventory field %s is classified more than once", path)
			}
		}
	}
	exists := func(path string) bool {
		for p := range written {
			if p == path || strings.HasPrefix(p, path+".") {
				return true
			}
		}
		return false
	}
	classified := append(append([]string{}, inventoryMetadataRemoved...), inventoryMetadataKept...)
	for path := range inventoryMetadataHashed {
		classified = append(classified, path)
	}
	for _, path := range classified {
		if !exists(path) {
			t.Errorf("%s is classified but no inventory event writes it", path)
		}
	}
	checkDigestNamedFieldsHashed(t, inventoryMetadataKept, inventoryMetadataHashed)
}

// The inventory transform, run by Vector in each mode over a heartbeat and a snapshot with every
// field set, removes what Metadata-only removes, writes each hashed field as its treatment says and
// every other field as it is.
func TestInventoryMetadataTransformWritesEveryFieldByItsClassWithVector(t *testing.T) {
	vector := os.Getenv("BEACON_TEST_VECTOR_BIN")
	if vector == "" {
		t.Skip("set BEACON_TEST_VECTOR_BIN to run the inventory transform with Vector")
	}
	keyFile := writeTestHashKey(t)
	events := inventorySentinelEvents(t)
	for _, digest := range metadataDigests(t) {
		got := runVRL(t, vector, hashTransformSource(t, digest.Mode(), keyFile, "beacon_inventory_metadata"), events)
		for i, event := range events {
			t.Run(fmt.Sprintf("%s/%d", digest.Mode(), i), func(t *testing.T) {
				checkHashedOutput(t, digest, decodedLeaves(t, event), decodedLeaves(t, []byte(got[i])), inventoryMetadataHashed, removedFromInventory, func(string) bool { return false })
			})
		}
	}
}
