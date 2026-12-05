package feedback

import (
	"sort"
	"strings"
	"unicode"
)

// Environment is what the CLI adds to every report from its own state: never typed by the agent,
// and never a path, hostname, user name, repository or other value that could identify a machine or
// a person. Every field is optional; an empty one is left out.
type Environment struct {
	BeaconVersion string
	// Edition is set only when it is not community.
	Edition string
	OS      string
	Arch    string
	// InstallMode is user or system; InstallMethod how the binary was installed (homebrew,
	// package, ...).
	InstallMode   string
	InstallMethod string
	// InvokingAgent is the coding agent whose shell ran the command, by telemetry's names.
	InvokingAgent string
	// Endpoint is whether endpoint capture is installed: installed or not_installed.
	Endpoint string
	// Destination is where the endpoint's telemetry goes: local or cloud.
	Destination string
	// LogAccess is shared or restricted, for a system endpoint.
	LogAccess string
	// Harnesses lists the runtimes the endpoint is configured for, by canonical name.
	Harnesses []string
	// SignedIn says whether the report is sent with a Beacon sign-in: yes or no.
	SignedIn string
}

// EnvironmentEntry is one environment value as sent.
type EnvironmentEntry struct {
	Key   string
	Value string
}

// maxEnvironmentValue matches beacon-cloud's limit on an environment value.
const maxEnvironmentValue = 200

// Entries lists the environment's values in key order, each one line of at most 200 bytes.
func (e Environment) Entries() []EnvironmentEntry {
	values := map[string]string{
		"beacon_version": e.BeaconVersion,
		"edition":        e.Edition,
		"os":             e.OS,
		"arch":           e.Arch,
		"install_mode":   e.InstallMode,
		"install_method": e.InstallMethod,
		"invoking_agent": e.InvokingAgent,
		"endpoint":       e.Endpoint,
		"destination":    e.Destination,
		"log_access":     e.LogAccess,
		"harnesses":      strings.Join(sortedCopy(e.Harnesses), ","),
		"signed_in":      e.SignedIn,
	}
	var entries []EnvironmentEntry
	for _, key := range sortedKeys(values) {
		if value := environmentValue(values[key]); value != "" {
			entries = append(entries, EnvironmentEntry{Key: key, Value: value})
		}
	}
	return entries
}

// environmentValue returns value when it is a plain token (ASCII letters, digits and ._-+,:) of
// at most 200 bytes, and "" otherwise. A value is never filtered down to its letters: a path
// stripped of its separators still spells out the user and directory names, so anything that is
// not already a token is left out whole.
func environmentValue(value string) string {
	if len(value) > maxEnvironmentValue {
		return ""
	}
	for _, r := range value {
		if !(r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r)) || strings.ContainsRune("._-+,:", r)) {
			return ""
		}
	}
	return value
}

func sortedCopy(values []string) []string {
	out := append([]string(nil), values...)
	sort.Strings(out)
	return out
}
