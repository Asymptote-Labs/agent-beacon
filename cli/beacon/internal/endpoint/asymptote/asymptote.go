// Package asymptote is the content pack for forwarding Beacon endpoint JSONL to
// Asymptote's managed ingest service.
//
// It is the one destination that sends telemetry to an Asymptote-run endpoint,
// so it is deliberately shaped like every other Vector pack: Beacon stays the
// local JSONL producer, Vector does the network, and the device key lives in a
// separate 0600 secrets file read through Vector's secret backend. The rendered
// files are valid for running Vector by hand; `beacon endpoint connect` fills
// the same template in for the managed forwarder service.
package asymptote

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/siempack"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/managedprivacy"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

//go:embed pack/*
var packFS embed.FS

const (
	// DefaultOutputDir is where install-pack writes when --output is omitted.
	DefaultOutputDir = "beacon-asymptote-pack"

	// EnvIngestURL, EnvSecretsFile and EnvDataDir are the environment variables the
	// rendered vector.toml reads. connect writes them into the forwarder unit; a
	// hand-run Vector exports them.
	EnvIngestURL   = "BEACON_ASYMPTOTE_INGEST_URL"
	EnvSecretsFile = "BEACON_ASYMPTOTE_SECRETS_FILE"
	EnvDataDir     = "BEACON_ASYMPTOTE_DATA_DIR"

	// SecretsKey is the JSON key inside the secrets file; the template references it
	// as SECRET[beacon.device_key].
	SecretsKey = "device_key"

	// RuntimeIngestPath and InventoryIngestPath are appended to the ingest URL.
	RuntimeIngestPath   = "/v1/ingest/runtime"
	InventoryIngestPath = "/v1/ingest/inventory"
	// BackfillReportPath is where a connect reports how much session history it staged.
	BackfillReportPath = "/v1/ingest/backfill"
	// CredentialCheckPath answers 200 or 401 for a bearer device key. Vector's
	// sink healthcheck sends its auth header, so pointing it here makes a revoked
	// key visible at startup. HealthPath is the unauthenticated liveness probe.
	CredentialCheckPath = "/v1/ingest/health"
	HealthPath          = "/health"
)

// DefaultLogPath is resolved per platform like the other packs.
var DefaultLogPath = endpointconfig.SystemLogPath()

const (
	vectorAsset            = "pack/vector.toml.tmpl"
	smokeTestAsset         = "pack/asymptote-ingest-smoke-test.sh.tmpl"
	privacyTransformAsset  = "pack/metadata-transforms.toml"
	privacyTransformMarker = "# BEACON_PRIVACY_TRANSFORMS"
	metadataHashKeyAsset   = "pack/metadata-hash-key.vrl"
	// metadataHashMarker, then RUNTIME or INVENTORY, is where each Metadata-only transform takes
	// its metadata hash mode's code.
	metadataHashMarker = "# BEACON_METADATA_HASH_"
)

// File is the installable pack-file type, shared with siempack.
type File = siempack.File

var pack = siempack.Pack{
	Label:            "asymptote",
	FS:               packFS,
	DefaultLogPath:   DefaultLogPath,
	DefaultOutputDir: DefaultOutputDir,
	Assets: []siempack.Asset{
		{Source: "pack/README.md", Name: "README.md"},
		{Source: smokeTestAsset, Name: "asymptote-ingest-smoke-test.sh", TemplateLogPath: true},
		{Source: "pack/sample-event.jsonl", Name: "sample-event.jsonl"},
		{Source: vectorAsset, Name: "vector.toml", TemplateLogPath: true},
	},
}

// mustRead returns the embedded asset at path or panics. Retained for test use.
func mustRead(path string) string { return pack.MustRead(path) }

// Files returns all pack files, propagating any embedded asset read error.
func Files() ([]File, error) { return pack.Files() }

// VectorConfig returns the Vector forwarder config with logPath substituted. The
// ingest URL, secrets file and data directory stay as environment references.
func VectorConfig(logPath string) (string, error) { return pack.Render(vectorAsset, logPath) }

// IngestSmokeTest returns the one-shot credential and upload check script with
// logPath substituted.
func IngestSmokeTest(logPath string) (string, error) { return pack.Render(smokeTestAsset, logPath) }

// InstallPack writes the pack files to outputDir with logPath substituted.
func InstallPack(outputDir, logPath string) error { return pack.Install(outputDir, logPath) }

// RenderOptions are the concrete values a managed forwarder needs in place of the
// template's environment references.
type RenderOptions struct {
	LogPath     string
	IngestURL   string
	SecretsFile string
	DataDir     string
	PrivacyMode string
	// MetadataHash is what Metadata-only forwarding writes for digests, sizes and event ids
	// (asymptoteobserve.MetadataHashPlain, Keyed or Omit); empty is plain. Standard mode forwards
	// the text itself and ignores it.
	MetadataHash string
	// MetadataHashKeyFile is the key keyed and omit read through Vector's secret backend
	// (MetadataHashKeyPath). It must already hold a key: Vector reads it only when it starts, and
	// `vector validate` never does, so nothing else would notice a missing one before the
	// forwarder fails to start.
	MetadataHashKeyFile string
}

// RenderVectorConfig returns vector.toml with every environment reference replaced
// by a literal value, for a forwarder unit that must not depend on its
// environment. It applies IsSecureURL, so a downgraded endpoint can never receive
// a device key while a loopback development server still works.
//
// The managed forwarder reads a runtime log file it has no checkpoint for from its beginning: it
// only ever runs on a connection whose start is recorded in its checkpoints (recordConnection,
// adoptConnection), so such a file was written after that. Connect and reconcile record it, with
// the forwarder stopped, before this config first runs.
func RenderVectorConfig(opts RenderOptions) (string, error) {
	if !IsSecureURL(opts.IngestURL) {
		return "", ErrInsecureIngestURL
	}
	if opts.SecretsFile == "" || opts.DataDir == "" {
		return "", ErrIncompleteRender
	}
	privacyMode, err := managedprivacy.Normalize(opts.PrivacyMode)
	if err != nil {
		return "", err
	}
	content, err := VectorConfig(opts.LogPath)
	if err != nil {
		return "", err
	}
	ingest := strings.TrimRight(opts.IngestURL, "/")
	replacements := []struct{ from, to string }{
		{`"${` + EnvDataDir + `:-/var/lib/vector/beacon-asymptote}"`, tomlString(opts.DataDir)},
		{`"${` + EnvSecretsFile + `}"`, tomlString(opts.SecretsFile)},
		{`"${` + EnvIngestURL + `}` + RuntimeIngestPath + `"`, tomlString(ingest + RuntimeIngestPath)},
		{`"${` + EnvIngestURL + `}` + InventoryIngestPath + `"`, tomlString(ingest + InventoryIngestPath)},
		{`"${` + EnvIngestURL + `}` + CredentialCheckPath + `"`, tomlString(ingest + CredentialCheckPath)},
	}
	for _, r := range replacements {
		content = strings.ReplaceAll(content, r.from, r.to)
	}
	if privacyMode == managedprivacy.MetadataOnly {
		transforms, err := metadataTransforms(opts.MetadataHash, opts.MetadataHashKeyFile)
		if err != nil {
			return "", err
		}
		content = strings.Replace(content, privacyTransformMarker, transforms, 1)
		content = strings.Replace(content,
			"[sinks.asymptote_runtime]\ntype = \"http\"\ninputs = [\"beacon_report_once\", \"beacon_report_compared._unmatched\"]",
			"[sinks.asymptote_runtime]\ntype = \"http\"\ninputs = [\"beacon_runtime_metadata\"]", 1)
		content = strings.Replace(content,
			"[sinks.asymptote_inventory]\ntype = \"http\"\ninputs = [\"beacon_inventory\"]",
			"[sinks.asymptote_inventory]\ntype = \"http\"\ninputs = [\"beacon_inventory_metadata\"]", 1)
		if !strings.Contains(content, `inputs = ["beacon_runtime_metadata"]`) ||
			!strings.Contains(content, `inputs = ["beacon_inventory_metadata"]`) {
			return "", ErrIncompleteRender
		}
	} else {
		content = strings.Replace(content, privacyTransformMarker, "# Privacy mode: standard (byte-for-byte forwarding)", 1)
	}
	const fromEnd = "\nread_from = \"end\"\n"
	if strings.Count(content, fromEnd) != 1 {
		return "", ErrIncompleteRender
	}
	content = strings.Replace(content, fromEnd, "\nread_from = \"beginning\"\n", 1)
	if strings.Contains(content, privacyTransformMarker) || strings.Contains(content, metadataHashMarker) ||
		strings.Contains(content, "${"+EnvIngestURL) || strings.Contains(content, "${"+EnvSecretsFile) || strings.Contains(content, "${"+EnvDataDir) {
		return "", ErrIncompleteRender
	}
	return content, nil
}

// metadataTransforms is the Metadata-only transforms with the metadata hash mode's code in place
// (metadata-hash-*.vrl), and, for keyed and omit, the secret backend that reads the key, after
// checking that keyFile holds one.
//
// The key reaches VRL as a string literal on a line of its own, interpolated by Vector from the
// file. Vector prints the source line of an expression that fails, so that line holds nothing
// else, and the key is checked to be hex, which a string literal never needs to escape: a key
// that broke the literal would turn into a compile error printing the line it is on.
func metadataTransforms(metadataHash, keyFile string) (string, error) {
	mode, err := asymptoteobserve.NormalizeMetadataHash(metadataHash)
	if err != nil {
		return "", err
	}
	transforms, err := fs.ReadFile(packFS, privacyTransformAsset)
	if err != nil {
		return "", err
	}
	content := strings.TrimSpace(string(transforms))
	if mode == asymptoteobserve.MetadataHashPlain {
		for _, stream := range []string{"runtime", "inventory"} {
			content = strings.Replace(content, metadataHashMarker+strings.ToUpper(stream), "# Metadata hash plain: digests, sizes and ids as written.", 1)
		}
		return content, nil
	}
	secret := filepath.Base(keyFile)
	if keyFile == "" || !secretName.MatchString(secret) {
		return "", fmt.Errorf("metadata hash %s needs a key file whose name Vector can read as a secret, not %q", mode, keyFile)
	}
	if _, err := ReadMetadataHashKey(keyFile); err != nil {
		return "", fmt.Errorf("metadata hash %s needs its key: %w", mode, err)
	}
	key, err := fs.ReadFile(packFS, metadataHashKeyAsset)
	if err != nil {
		return "", err
	}
	keyed := strings.NewReplacer(
		"{{METADATA_HASH}}", mode,
		"{{METADATA_HASH_SECRET}}", "SECRET["+metadataHashSecretBackend+"."+secret+"]",
	).Replace(string(key))
	for _, stream := range []string{"runtime", "inventory"} {
		code, err := fs.ReadFile(packFS, "pack/metadata-hash-"+stream+"-"+mode+".vrl")
		if err != nil {
			return "", err
		}
		content = strings.Replace(content, metadataHashMarker+strings.ToUpper(stream), keyed+strings.TrimSpace(string(code)), 1)
	}
	backend := "# The metadata hash key: 64 hex digits on a line of its own, read by name from its directory.\n" +
		"[secret." + metadataHashSecretBackend + "]\n" +
		"type = \"directory\"\n" +
		"path = " + tomlString(filepath.Dir(keyFile)) + "\n" +
		"remove_trailing_whitespace = true\n\n"
	return backend + content, nil
}

// RuntimeMetadataTransformName is the component RuntimeMetadataTransform defines.
const RuntimeMetadataTransformName = "beacon_runtime_metadata"

// RuntimeMetadataTransform is the Metadata-only transform of runtime lines alone, with plain
// metadata hashes, for another pack that forwards the runtime log (the Sentinel forwarder). It is
// the same text Beacon Cloud runs, so metadata_fields_test.go classifies what both remove. Its
// inputs are the report-once fragment's (siempack's {{REPORT_ONCE:...}}), which the other pack
// must use too, and it leaves each kept line's JSON in .message.
func RuntimeMetadataTransform() (string, error) {
	transforms, err := metadataTransforms(asymptoteobserve.MetadataHashPlain, "")
	if err != nil {
		return "", err
	}
	runtime, _, found := strings.Cut(transforms, "[transforms.beacon_inventory_metadata]")
	if !found || !strings.HasPrefix(runtime, "[transforms."+RuntimeMetadataTransformName+"]") {
		return "", ErrIncompleteRender
	}
	return strings.TrimSpace(runtime) + "\n", nil
}

// secretName is what Vector reads as the key in SECRET[backend.key].
var secretName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// tomlString quotes s as a TOML basic string.
func tomlString(s string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\t", `\t`)
	return `"` + replacer.Replace(s) + `"`
}

// SecretsFileContent returns the JSON document the secrets file must hold for the
// template's SECRET[beacon.device_key] reference.
func SecretsFileContent(deviceKey string) string {
	// json.Marshal on a map cannot fail for string values.
	encoded, _ := json.Marshal(map[string]string{SecretsKey: deviceKey})
	return string(encoded) + "\n"
}

// Sentinel errors returned by RenderVectorConfig.
type renderError string

func (e renderError) Error() string { return string(e) }

const (
	ErrInsecureIngestURL renderError = "asymptote ingest URL must use https:// (plain http is allowed only for a loopback development server)"
	ErrIncompleteRender  renderError = "asymptote forwarder render needs ingest URL, secrets file and data dir"
)
