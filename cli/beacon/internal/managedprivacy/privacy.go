package managedprivacy

import (
	"fmt"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const (
	Standard     = "standard"
	MetadataOnly = "metadata_only"
)

var Modes = []string{Standard, MetadataOnly}

func Normalize(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", Standard:
		return Standard, nil
	case MetadataOnly, "metadata-only", "metadata":
		return MetadataOnly, nil
	default:
		return "", fmt.Errorf("privacy mode must be %q or %q", Standard, MetadataOnly)
	}
}

func Label(value string) string {
	if value == MetadataOnly {
		return "Metadata only"
	}
	return "Standard"
}

// LabelWithHash is Label, with the metadata hash mode where it changes what Metadata-only forwarding
// sends: "Metadata only (keyed hashes)", "Metadata only (no hashes)".
func LabelWithHash(privacyMode, metadataHash string) string {
	if privacyMode != MetadataOnly {
		return Label(privacyMode)
	}
	switch metadataHash {
	case asymptoteobserve.MetadataHashKeyed:
		return Label(privacyMode) + " (keyed hashes)"
	case asymptoteobserve.MetadataHashOmit:
		return Label(privacyMode) + " (no hashes)"
	}
	return Label(privacyMode)
}
