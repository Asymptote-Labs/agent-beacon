package asymptote

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/schema"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// testHashKey is a fixed metadata hash key for tests, not a credential.
const testHashKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

func writeTestHashKey(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), MetadataHashKeyFileName)
	if err := os.WriteFile(path, []byte(testHashKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func renderHashMode(privacy, mode, keyFile string) (string, error) {
	return RenderVectorConfig(RenderOptions{
		LogPath: "/tmp/runtime.jsonl", IngestURL: "https://ingest.example.test", SecretsFile: "/tmp/s.json", DataDir: "/tmp/d",
		PrivacyMode: privacy, MetadataHash: mode, MetadataHashKeyFile: keyFile,
	})
}

// Keyed and omit read the key through a secret backend, on a line holding nothing else, and never
// put the key itself in vector.toml; a missing or malformed key refuses the render without quoting
// it. Plain and Standard need no key.
func TestRenderMetadataHashModes(t *testing.T) {
	keyFile := writeTestHashKey(t)
	for _, mode := range []string{asymptoteobserve.MetadataHashKeyed, asymptoteobserve.MetadataHashOmit} {
		got, err := renderHashMode("metadata-only", mode, keyFile)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(got, testHashKey) || !strings.Contains(got, "[secret.beacon_metadata]\ntype = \"directory\"\npath = "+tomlString(filepath.Dir(keyFile))) {
			t.Fatalf("%s: key or backend wrong:\n%s", mode, got)
		}
		if strings.Count(got, "\nkey = \"SECRET[beacon_metadata."+MetadataHashKeyFileName+"]\"\n") != 2 {
			t.Fatalf("%s: the key is not alone on its line in both transforms:\n%s", mode, got)
		}
		if mode == asymptoteobserve.MetadataHashOmit && !strings.Contains(got, "del(event.content.hash)") {
			t.Fatalf("omit does not drop content.hash:\n%s", got)
		}
	}
	for _, tc := range []struct{ privacy, mode string }{{"metadata-only", ""}, {"standard", asymptoteobserve.MetadataHashKeyed}} {
		got, err := renderHashMode(tc.privacy, tc.mode, "")
		if err != nil || strings.Contains(got, "beacon_metadata") || strings.Contains(got, "BEACON_METADATA_HASH") {
			t.Fatalf("%+v: %v\n%s", tc, err, got)
		}
	}
	bad := filepath.Join(t.TempDir(), MetadataHashKeyFileName)
	if err := os.WriteFile(bad, []byte("secret-not-hex\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, keyFile := range []string{"", bad, filepath.Join(t.TempDir(), MetadataHashKeyFileName)} {
		_, err := renderHashMode("metadata-only", asymptoteobserve.MetadataHashKeyed, keyFile)
		if err == nil || strings.Contains(err.Error(), "secret-not-hex") {
			t.Errorf("render with key file %q: %v", keyFile, err)
		}
	}
}

// The key is made by the first keyed connect, private to the account in user mode, kept by a
// re-connect (event ids stay stable) and removed by disconnect with the install id it belongs to.
// Turning keying on for a connected endpoint stages no backfill, which would arrive again under new
// ids.
func TestConnectKeyedMakesKeepsAndRemovesTheKey(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	isolateVectorDiscovery(t)
	fd := newFakeDashboard(t)
	fwd := &fakeForwarder{supported: true}
	opts := connectOptions(t, fd, fwd, fakeVector(t, "0.56.0", 0))
	opts.PrivacyMode = "metadata-only"
	writeLines(t, opts.LogPath, backfillTestLine(time.Now().UTC().Format(time.RFC3339), "poll", "fresh"))
	opts.Backfill = &ConnectBackfill{}
	if _, err := Connect(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(MetadataHashKeyPath(true)); !os.IsNotExist(err) {
		t.Fatal("a plain connect made a key")
	}

	opts.MetadataHash = "keyed"
	var out strings.Builder
	opts.Out = &out
	result, err := Connect(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if result.Backfill != nil || !strings.Contains(out.String(), "Session backfill was not staged") {
		t.Fatalf("switching to keyed staged a backfill: %+v\n%s", result.Backfill, out.String())
	}
	key, err := os.ReadFile(MetadataHashKeyPath(true))
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(MetadataHashKeyPath(true)); testenv.HasPOSIXFileModes() && info.Mode().Perm() != 0o600 {
		t.Fatalf("user key mode %o", info.Mode().Perm())
	}
	config, _ := os.ReadFile(VectorConfigPath(true))
	if strings.Contains(string(config), strings.TrimSpace(string(key))) || !strings.Contains(string(config), "SECRET[beacon_metadata.") {
		t.Fatalf("vector.toml:\n%s", config)
	}
	enrollment, _ := LoadEnrollment(true)
	if enrollment.MetadataHash != "keyed" {
		t.Fatalf("enrollment %+v", enrollment)
	}

	// A re-connect in the same mode keeps the key and stages the backfill as usual.
	again, err := Connect(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	kept, _ := os.ReadFile(MetadataHashKeyPath(true))
	if string(kept) != string(key) || again.Backfill == nil || again.Backfill.Events != 1 {
		t.Fatalf("re-connect: key kept %t, backfill %+v", string(kept) == string(key), again.Backfill)
	}

	if err := Disconnect(DisconnectOptions{UserMode: true, LogPath: opts.LogPath, Forwarder: fwd, KeepCredentials: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(MetadataHashKeyPath(true)); err != nil {
		t.Fatal("disconnect --keep-credentials removed the key")
	}
	if err := Disconnect(DisconnectOptions{UserMode: true, LogPath: opts.LogPath, Forwarder: fwd}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(MetadataHashKeyPath(true)); !os.IsNotExist(err) {
		t.Fatal("disconnect left the key behind")
	}
}

// A key file that holds no key is never replaced: the key names every event already forwarded.
func TestEnsureMetadataHashKeyRefusesAFileThatIsNotAKey(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	path := MetadataHashKeyPath(true)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("not-a-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureMetadataHashKey(true, ""); err == nil || strings.Contains(err.Error(), "not-a-key") {
		t.Fatalf("EnsureMetadataHashKey = %v", err)
	}
	if data, _ := os.ReadFile(path); string(data) != "not-a-key\n" {
		t.Fatal("the file was replaced")
	}
}

// hashTransformSource is a Metadata-only transform's source in mode, with the key in place of its
// secret reference, as Vector interpolates it (`vector vrl` reads no secrets).
func hashTransformSource(t *testing.T, mode, keyFile, name string) string {
	t.Helper()
	rendered, err := metadataTransforms(mode, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Transforms map[string]struct {
			Source string `toml:"source"`
		} `toml:"transforms"`
	}
	if err := toml.Unmarshal([]byte(rendered), &parsed); err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(parsed.Transforms[name].Source, "SECRET[beacon_metadata."+MetadataHashKeyFileName+"]", testHashKey)
}

// runVRL runs program over events with `vector vrl` and returns each event it wrote.
func runVRL(t *testing.T, vector, program string, events [][]byte) []string {
	t.Helper()
	dir := t.TempDir()
	var input []byte
	for _, event := range events {
		wrapped, _ := json.Marshal(map[string]string{"message": string(event)})
		input = append(append(input, wrapped...), '\n')
	}
	if err := os.WriteFile(filepath.Join(dir, "in.jsonl"), input, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "p.vrl"), []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(vector, "vrl", "--input", filepath.Join(dir, "in.jsonl"), "--program", filepath.Join(dir, "p.vrl"), "--print-object").CombinedOutput()
	if err != nil {
		t.Fatalf("vector vrl: %v\n%s", err, out)
	}
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		var result struct {
			Message string `json:"message"`
		}
		if json.Unmarshal([]byte(line), &result) == nil && result.Message != "" {
			got = append(got, result.Message)
		}
	}
	if len(got) != len(events) {
		t.Fatalf("vector vrl wrote %d events for %d:\n%s", len(got), len(events), out)
	}
	return got
}

// The Vector transform and its Go twin (StripToMetadata, which `beacon share` uses) write the same
// event in every mode, keyed digests, bucketed sizes and keyed ids included; the inventory
// transform keys or drops file_sha256 and definition_hash and keys event.id the same way.
func TestMetadataHashTransformsMatchGoWithVector(t *testing.T) {
	vector := os.Getenv("BEACON_TEST_VECTOR_BIN")
	if vector == "" {
		t.Skip("set BEACON_TEST_VECTOR_BIN to run the metadata hash transforms with Vector")
	}
	keyFile := writeTestHashKey(t)
	sentinel, err := json.Marshal(sentinelEvent(reflect.TypeOf(schema.Event{}), ""))
	if err != nil {
		t.Fatal(err)
	}
	const sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	events := [][]byte{sentinel}
	for _, size := range []int{1, 64, 65, 1174, 4097, 5000000000000000000} {
		events = append(events, []byte(`{"timestamp":"2026-11-30T10:00:00Z","event":{"id":"0b6f5f9e-1c2d-5e3f-8a4b-5c6d7e8f9a0b","action":"file.modified"},`+
			`"content":{"retention":"full","included":true,"hash":"`+sha+`","bytes":`+jsonInt(size)+`},"file":{"path":"main.go","diff":"x","diff_hash":"`+sha+`","diff_bytes":`+jsonInt(size)+`}}`))
	}
	for _, mode := range asymptoteobserve.MetadataHashModes {
		t.Run(mode, func(t *testing.T) {
			digest, err := asymptoteobserve.NewMetadataDigest(mode, []byte(testHashKey))
			if err != nil {
				t.Fatal(err)
			}
			got := runVRL(t, vector, hashTransformSource(t, mode, keyFile, "beacon_runtime_metadata"), events)
			for i, line := range events {
				var want, vrl schema.Event
				if err := json.Unmarshal(line, &want); err != nil {
					t.Fatal(err)
				}
				asymptoteobserve.StripToMetadata(&want, digest)
				if err := json.Unmarshal([]byte(got[i]), &vrl); err != nil {
					t.Fatal(err)
				}
				wantJSON, _ := json.Marshal(want)
				vrlJSON, _ := json.Marshal(vrl)
				if string(wantJSON) != string(vrlJSON) {
					t.Errorf("event %d:\nVector %s\nGo     %s", i, vrlJSON, wantJSON)
				}
			}

			inventory := []byte(`{"event":{"id":"inv-1"},"raw":{"inventory":{` +
				`"configs":[{"path":"a.json","path_hash":"sha256:p","file_sha256":"sha256:` + sha + `","content":{"text":"x"}}],` +
				`"skills":[{"skill_name":"s","skill_name_hash":"sha256:s","file_sha256":"sha256:` + sha + `"}],` +
				`"mcp_servers":[{"server_name":"m","definition_hash":"sha256:` + sha + `","definition":{"url":"x"}}]}}}`)
			out := runVRL(t, vector, hashTransformSource(t, mode, keyFile, "beacon_inventory_metadata"), [][]byte{inventory})[0]
			var parsed struct {
				Event struct {
					ID string `json:"id"`
				} `json:"event"`
				Raw struct {
					Inventory struct {
						Configs    []map[string]any `json:"configs"`
						Skills     []map[string]any `json:"skills"`
						MCPServers []map[string]any `json:"mcp_servers"`
					} `json:"inventory"`
				} `json:"raw"`
			}
			if err := json.Unmarshal([]byte(out), &parsed); err != nil {
				t.Fatal(err)
			}
			inv := parsed.Raw.Inventory
			want := digest.Hash("sha256:" + sha)
			for name, got := range map[string]any{"config": inv.Configs[0]["file_sha256"], "skill": inv.Skills[0]["file_sha256"], "mcp": inv.MCPServers[0]["definition_hash"]} {
				if (want == "" && got != nil) || (want != "" && got != want) {
					t.Errorf("inventory %s digest %v, want %q", name, got, want)
				}
			}
			if parsed.Event.ID != digest.EventID("inv-1") || inv.Skills[0]["skill_name_hash"] != "sha256:s" || inv.Configs[0]["path_hash"] != "sha256:p" {
				t.Errorf("inventory id or exempt hashes changed: %s", out)
			}
		})
	}
}

func jsonInt(n int) string {
	data, _ := json.Marshal(n)
	return string(data)
}

// End to end through Vector's own secret backend: the key file reaches the transform as written,
// and the forwarded id equals the Go twin's.
func TestMetadataHashKeyReachesVectorThroughItsSecretBackend(t *testing.T) {
	vector := os.Getenv("BEACON_TEST_VECTOR_BIN")
	if vector == "" {
		t.Skip("set BEACON_TEST_VECTOR_BIN to run Vector with the metadata hash key")
	}
	keyFile := writeTestHashKey(t)
	transforms, err := metadataTransforms(asymptoteobserve.MetadataHashKeyed, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	transforms = strings.Replace(transforms, `inputs = ["beacon_runtime", "beacon_backfill"]`, `inputs = ["in"]`, 1)
	transforms = strings.Replace(transforms, `inputs = ["beacon_inventory"]`, `inputs = ["in"]`, 1)
	config := "data_dir = " + tomlString(t.TempDir()) + "\n" + transforms +
		"\n\n[sources.in]\ntype = \"stdin\"\n\n[sinks.out]\ntype = \"console\"\ninputs = [\"beacon_runtime_metadata\", \"beacon_inventory_metadata\"]\nencoding.codec = \"text\"\n"
	path := filepath.Join(t.TempDir(), "vector.toml")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(vector, "--quiet", "--config", path)
	cmd.Stdin = strings.NewReader(`{"event":{"id":"e1","action":"prompt.submitted"},"content":{"retention":"full","included":true,"hash":"abc","bytes":5}}` + "\n")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("vector: %v\n%s", err, out)
	}
	digest, _ := asymptoteobserve.NewMetadataDigest(asymptoteobserve.MetadataHashKeyed, []byte(testHashKey))
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 2 {
		t.Fatalf("vector wrote %q", out)
	}
	for _, line := range lines {
		var event schema.Event
		if err := json.Unmarshal([]byte(line), &event); err != nil || event.Event.ID != digest.EventID("e1") {
			t.Errorf("forwarded %s (%v), want id %s", line, err, digest.EventID("e1"))
		}
	}
}
