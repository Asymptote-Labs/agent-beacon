// Package detect wires the open threat-rules engine to the local Beacon endpoint: it
// resolves the runtime rules store (~/.beacon/endpoint/rules) from endpoint config and
// loads the active rule set for `beacon scan`.
//
// The shared store mechanics (embedded baseline, load/install/remove) live in
// pkg/asymptoteobserve/rulestore so they can be reused across modules. This package is a
// thin cli/beacon adapter that resolves the store directory from endpoint config and
// delegates, preserving its existing (userMode bool) API for the CLI, scan, and dashboard.
package detect

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"

	endpointconfig "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/config"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/rulestore"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

// Source identifies where an active rule came from.
type Source = rulestore.Source

const (
	SourceBaseline = rulestore.SourceBaseline
	SourceStore    = rulestore.SourceStore
)

// LoadedRule is a validated rule paired with its origin.
type LoadedRule = rulestore.LoadedRule

// Installed reports a file written into the store: a rule, or one of a pack's definitions.
type Installed = rulestore.Installed

// StoreDir returns the local rules store directory for the given mode.
func StoreDir(userMode bool) string {
	return filepath.Join(endpointconfig.BaseDir(userMode), "rules")
}

// EnsureStore creates the rules store directory if needed and returns its path.
func EnsureStore(userMode bool) (string, error) {
	return rulestore.EnsureStore(StoreDir(userMode))
}

// Baseline returns the embedded frozen baseline rules, validated.
func Baseline() ([]*threatrules.Rule, error) {
	return rulestore.Baseline()
}

// IsBaselineID reports whether id names a rule in the embedded baseline.
func IsBaselineID(id string) bool {
	return rulestore.IsBaselineID(id)
}

// LoadActive resolves the active rule set for the given mode. See rulestore.LoadActive.
func LoadActive(userMode bool, rulesDir string) ([]LoadedRule, error) {
	return rulestore.LoadActive(StoreDir(userMode), rulesDir)
}

// LoadActiveSkipping is LoadActive, setting aside rules that need a newer spec than this
// binary supports (skipped) and store rules that do not load (invalid). See
// rulestore.LoadActiveSkipping.
func LoadActiveSkipping(userMode bool, rulesDir string) ([]LoadedRule, []threatrules.SkippedRule, []threatrules.InvalidRule, error) {
	return rulestore.LoadActiveSkipping(StoreDir(userMode), rulesDir)
}

// LoadActiveSet loads the active pack for the given mode once, giving both its rules and its
// frameworks. See rulestore.LoadActiveSet.
func LoadActiveSet(userMode bool, rulesDir string) (rulestore.ActiveSet, error) {
	return rulestore.LoadActiveSet(StoreDir(userMode), rulesDir)
}

// LoadActiveFrameworks resolves the active framework mapping files for the given mode.
// See rulestore.LoadActiveFrameworks.
func LoadActiveFrameworks(userMode bool, rulesDir string) ([]*threatrules.Framework, error) {
	return rulestore.LoadActiveFrameworks(StoreDir(userMode), rulesDir)
}

// InstallFiles validates and installs the pack at src (its rules and definitions) into the
// store.
func InstallFiles(userMode bool, src string, force bool) ([]Installed, error) {
	return rulestore.InstallFiles(StoreDir(userMode), src, force)
}

// InstallFilesSkipping is InstallFiles, leaving out rules that need a newer spec than
// this binary supports. See rulestore.InstallFilesSkipping.
func InstallFilesSkipping(userMode bool, src string, force bool) ([]Installed, []threatrules.SkippedRule, error) {
	return rulestore.InstallFilesSkipping(StoreDir(userMode), src, force)
}

// NoRulesError reports that no rules are left to run. Skipped holds the rules and definitions set
// aside for needing a newer spec, with the rules that call them, and Invalid the store rules set
// aside because they do not load; when both are empty, the store is empty and the baseline is
// missing.
type NoRulesError struct {
	Skipped []threatrules.SkippedRule
	Invalid []threatrules.InvalidRule
}

func (e *NoRulesError) Error() string {
	var why []string
	if len(e.Skipped) > 0 {
		why = append(why, fmt.Sprintf("needs a newer Beacon (this one supports up to %s): %s",
			threatrules.SupportedSpec, strings.Join(SkippedStrings(e.Skipped), "; ")))
	}
	if len(e.Invalid) > 0 {
		why = append(why, "does not load: "+strings.Join(InvalidStrings(e.Invalid), "; "))
	}
	if len(why) == 0 {
		return "no rules to run (store is empty and baseline missing)"
	}
	return "no rules to run: every rule was set aside: " + strings.Join(why, "; ")
}

// SkippedStrings renders rules set aside for needing a newer Beacon as one line each, for JSON
// payloads.
func SkippedStrings(skipped []threatrules.SkippedRule) []string {
	if len(skipped) == 0 {
		return nil
	}
	out := make([]string, len(skipped))
	for i, s := range skipped {
		out[i] = s.String()
	}
	return out
}

// InvalidStrings renders store rules that do not load as one line each, for JSON payloads.
func InvalidStrings(invalid []threatrules.InvalidRule) []string {
	if len(invalid) == 0 {
		return nil
	}
	out := make([]string, len(invalid))
	for i, r := range invalid {
		out[i] = r.String()
	}
	return out
}

// WarnSkipped writes one warning line per rule set aside, saying for each why: it needs a newer
// Beacon, or it does not load. Commands send it to stderr so JSON on stdout stays parseable.
func WarnSkipped(w io.Writer, skipped []threatrules.SkippedRule, invalid []threatrules.InvalidRule) {
	for _, s := range skipped {
		fmt.Fprintf(w, "warning: skipped %s\n", s)
	}
	for _, r := range invalid {
		fmt.Fprintf(w, "warning: left out a rule that does not load: %s\n", r)
	}
}

// InvalidRulesError is the error a command that ran the store's rules returns, after doing its
// work with the rest, when some of them do not load: what it did is incomplete, and a script must
// see it. Nil when every store rule loaded.
func InvalidRulesError(invalid []threatrules.InvalidRule) error {
	if len(invalid) == 0 {
		return nil
	}
	return fmt.Errorf("%d rule file(s) in the store do not load and were left out (fix or remove them with `beacon rules add --force` or `beacon rules remove`)", len(invalid))
}

// Remove deletes a rule, by id, or a definitions file, by the name the store keeps it under,
// from the store and returns the removed path. See rulestore.Remove.
func Remove(userMode bool, id string) (string, error) {
	return rulestore.Remove(StoreDir(userMode), id)
}

// Definitions describes a definitions file the store holds.
type Definitions = rulestore.Definitions

// ListDefinitions returns the definitions files the store holds. See rulestore.ListDefinitions.
func ListDefinitions(userMode bool) ([]Definitions, error) {
	return rulestore.ListDefinitions(StoreDir(userMode))
}
