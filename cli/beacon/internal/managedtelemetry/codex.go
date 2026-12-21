package managedtelemetry

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/systemfile"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/tomledit"
)

// codexMarker is the comment line inside the [otel] table Beacon wrote. An [otel] table without it
// is an administrator's and is never changed.
const codexMarker = "# Written by Beacon: Codex sends its telemetry to this machine's Beacon collector. Beacon replaces this table on every install and removes it on uninstall."

// codexOTEL is the [otel] table Beacon writes, as Codex decodes it: the same environment, prompt
// logging and exporters as each person's own block (harness.ConfigureCodex). The exporters are
// inline tables, the form Codex's requirements reference documents; one table is the whole of what
// Beacon owns.
func codexOTEL(s Settings) map[string]any {
	exporter := func() map[string]any {
		return map[string]any{"otlp-grpc": map[string]any{"endpoint": s.Endpoint}}
	}
	return map[string]any{
		"environment":     "dev",
		"log_user_prompt": !s.OmitContent,
		"exporter":        exporter(),
		"trace_exporter":  exporter(),
	}
}

func codexBlock(s Settings, eol string) string {
	endpoint := strconv.Quote(s.Endpoint) // a loopback URL: a TOML basic string as written
	return strings.Join([]string{
		"[otel]",
		codexMarker,
		`environment = "dev"`,
		"log_user_prompt = " + strconv.FormatBool(!s.OmitContent),
		"exporter = { otlp-grpc = { endpoint = " + endpoint + " } }",
		"trace_exporter = { otlp-grpc = { endpoint = " + endpoint + " } }",
	}, eol) + eol
}

func parseTOML(text string) (map[string]any, error) {
	parsed := map[string]any{}
	if strings.TrimSpace(text) == "" {
		return parsed, nil
	}
	if err := toml.Unmarshal([]byte(text), &parsed); err != nil {
		return nil, err
	}
	return parsed, nil
}

// sameValue compares two decodings by their JSON form, which is key-sorted and gives go-toml's
// integer and date types one spelling.
func sameValue(a, b any) bool {
	left, errLeft := json.Marshal(a)
	right, errRight := json.Marshal(b)
	return errLeft == nil && errRight == nil && bytes.Equal(left, right)
}

func withoutOTEL(doc map[string]any) map[string]any {
	rest := make(map[string]any, len(doc))
	for key, value := range doc {
		if key != "otel" {
			rest[key] = value
		}
	}
	return rest
}

// codexDocument is what a requirements.toml holds of otel settings.
type codexDocument struct {
	doc map[string]any
	// ours is whether the document holds Beacon's [otel] table: the [otel] header with Beacon's
	// marker in its block.
	ours bool
	// rest is the text without Beacon's table (the text itself when it has none), and restDoc rest
	// decoded. An administrator's [otel.*] subtables and otel keys stay in rest.
	rest    string
	restDoc map[string]any
	// others is whether rest still sets otel requirements: an administrator's, which decide.
	others bool
}

// withoutBeaconTable returns text without the lines of Beacon's marked [otel] table, its header to
// the next header, and the keys that table set. Subtables ([otel.exporter...]) are separate blocks
// and stay: an administrator may have added them. TOML allows one [otel] header, so there is at
// most one such block.
func withoutBeaconTable(text string) (rest string, keys map[string]any, ours bool, err error) {
	lines := strings.SplitAfter(text, "\n")
	start, end := -1, len(lines)
	for i, line := range lines {
		key, array, ok := tomledit.Header(line)
		if !ok {
			continue
		}
		if start >= 0 {
			end = i
			break
		}
		if !array && len(key) == 1 && key[0] == "otel" {
			start = i
		}
	}
	if start < 0 {
		return text, nil, false, nil
	}
	block := strings.Join(lines[start:end], "")
	marked := false
	for _, line := range lines[start+1 : end] {
		if strings.TrimSpace(line) == codexMarker {
			marked = true
		}
	}
	if !marked {
		return text, nil, false, nil
	}
	parsed, err := parseTOML(block)
	if err != nil {
		return "", nil, false, err
	}
	keys, _ = parsed["otel"].(map[string]any)
	rest = strings.Join(lines[:start], "") + strings.Join(lines[end:], "")
	if end == len(lines) {
		// The block ran to the end, as Append left it: take the blank lines Append put above it too.
		rest = tomledit.EndWithNewline(rest, tomledit.LineEnding(text, "\n"))
	}
	return rest, keys, true, nil
}

func inspectCodex(text string) (codexDocument, error) {
	doc, err := parseTOML(text)
	if err != nil {
		return codexDocument{}, fmt.Errorf("not valid TOML: %w", err)
	}
	d := codexDocument{doc: doc, rest: text, restDoc: doc}
	rest, keys, ours, err := withoutBeaconTable(text)
	if err != nil {
		return codexDocument{}, err
	}
	if ours {
		restDoc, err := parseTOML(rest)
		if err != nil {
			return codexDocument{}, err
		}
		// Taking the table out must change exactly the keys it set, nothing else in the document.
		expected := withoutOTEL(doc)
		if otel, _ := doc["otel"].(map[string]any); otel != nil {
			left := map[string]any{}
			for key, value := range otel {
				if _, beacons := keys[key]; !beacons {
					left[key] = value
				}
			}
			if len(left) > 0 {
				expected["otel"] = left
			}
		}
		if !sameValue(expected, restDoc) {
			return codexDocument{}, fmt.Errorf("Beacon's [otel] table cannot be told apart from the rest of the file")
		}
		d.ours, d.rest, d.restDoc = true, rest, restDoc
	}
	_, d.others = d.restDoc["otel"]
	return d, nil
}

// codexMDMHasOTEL reports whether the requirements a macOS MDM profile delivers set otel. They rank
// above requirements.toml, so their exporter replaces Beacon's whole.
func codexMDMHasOTEL(p Paths) (bool, error) {
	if p.CodexManagedPrefs == "" {
		return false, nil
	}
	if _, err := os.Stat(p.CodexManagedPrefs); err != nil {
		return false, nil
	}
	out, ok, err := plutilExtract(p.CodexManagedPrefs, "requirements_toml_base64", "raw")
	if err != nil || !ok {
		return false, err
	}
	text, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
	if err != nil {
		return false, fmt.Errorf("decode requirements_toml_base64 in %s: %w", p.CodexManagedPrefs, err)
	}
	doc, err := parseTOML(string(text))
	if err != nil {
		return false, fmt.Errorf("parse the requirements in %s: %w", p.CodexManagedPrefs, err)
	}
	_, has := doc["otel"]
	return has, nil
}

// codexConflicts names the administrator otel requirements that stand in Beacon's way, and on
// Windows a policy that has Codex read its requirements from another file, which then decides them.
func codexConflicts(p Paths, d codexDocument) ([]string, error) {
	var conflicts []string
	if p.CodexPolicyKey != "" {
		moved, ok, err := readPolicyValue(p.CodexPolicyKey, "RequirementsPath")
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", policySource(p.CodexPolicyKey, "RequirementsPath"), err)
		}
		if ok && strings.TrimSpace(moved) != "" && !samePath(moved, p.CodexRequirements) {
			conflicts = append(conflicts, policySource(p.CodexPolicyKey, "RequirementsPath")+": Codex reads its requirements from "+strings.TrimSpace(moved))
		}
	}
	if d.others {
		conflicts = append(conflicts, p.CodexRequirements+": otel requirements Beacon did not write")
	}
	mdm, err := codexMDMHasOTEL(p)
	if err != nil {
		return nil, err
	}
	if mdm {
		conflicts = append(conflicts, p.CodexManagedPrefs+": requirements_toml_base64 [otel]")
	}
	return conflicts, nil
}

// codexUnreadable is the error for a requirements.toml Beacon cannot read safely, which it leaves
// alone rather than guess at.
func codexUnreadable(path string, err error) error {
	return fmt.Errorf("Beacon leaves %s alone: %v", path, err)
}

func applyCodex(p Paths, s Settings) Result {
	path := p.CodexRequirements
	if err := s.prepare(RuntimeCodex, filepath.Dir(path)); err != nil {
		return failed(RuntimeCodex, path, err)
	}
	text, _, err := systemfile.Read(path)
	if err != nil {
		return failed(RuntimeCodex, path, err)
	}
	d, err := inspectCodex(text)
	if err != nil {
		return failed(RuntimeCodex, path, codexUnreadable(path, err))
	}
	conflicts, err := codexConflicts(p, d)
	if err != nil {
		return failed(RuntimeCodex, path, err)
	}
	if len(conflicts) > 0 {
		res := Result{Runtime: RuntimeCodex, Path: path, State: StateConflict, Conflicts: conflicts}
		// Beacon's table, written before the administrator's otel requirements, goes and theirs
		// stay: the administrator's settings decide.
		if d.ours {
			if removed := removeCodexTable(path, d); removed.State == StateFailed {
				return removed
			}
			res.Detail = "removed Beacon's earlier [otel] table"
		}
		return res
	}
	want := codexOTEL(s)
	if d.ours && sameValue(d.doc["otel"], want) {
		return Result{Runtime: RuntimeCodex, Path: path, State: StateUnchanged}
	}
	eol := tomledit.LineEnding(text, "\n")
	updated := tomledit.Append(d.rest, codexBlock(s, eol), eol)
	after, err := parseTOML(updated)
	if err != nil {
		return failed(RuntimeCodex, path, fmt.Errorf("the edited %s would not parse: %w", path, err))
	}
	if !sameValue(withoutOTEL(d.doc), withoutOTEL(after)) || !sameValue(after["otel"], want) {
		return failed(RuntimeCodex, path, fmt.Errorf("editing %s would change more than Beacon's [otel] table; it is left as it is", path))
	}
	if err := systemfile.Write(path, updated); err != nil {
		return failed(RuntimeCodex, path, err)
	}
	return Result{Runtime: RuntimeCodex, Path: path, State: StateWritten}
}

// removeCodexTable writes path, whose document is d, without Beacon's [otel] table (inspectCodex
// proved that changes exactly that table's keys), and removes the file when nothing is left in it.
func removeCodexTable(path string, d codexDocument) Result {
	if strings.TrimSpace(d.rest) == "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return failed(RuntimeCodex, path, err)
		}
		return Result{Runtime: RuntimeCodex, Path: path, State: StateRemoved}
	}
	if err := systemfile.Write(path, d.rest); err != nil {
		return failed(RuntimeCodex, path, err)
	}
	return Result{Runtime: RuntimeCodex, Path: path, State: StateRemoved}
}

// removeCodex takes Beacon's table out of requirements.toml. It runs on every system install that
// does not pin Codex, so a file Beacon cannot have written is left unread and reported absent: a
// link (Beacon never writes through one) and a file without Beacon's marker, however it is written.
// Only a marked file Beacon cannot take its table out of safely is a failure.
func removeCodex(p Paths) Result {
	path := p.CodexRequirements
	if isSymlink(path) {
		return Result{Runtime: RuntimeCodex, Path: path, State: StateAbsent}
	}
	text, exists, err := systemfile.Read(path)
	if err != nil {
		return failed(RuntimeCodex, path, err)
	}
	if !exists || !strings.Contains(text, codexMarker) {
		return Result{Runtime: RuntimeCodex, Path: path, State: StateAbsent}
	}
	d, err := inspectCodex(text)
	if err != nil {
		return failed(RuntimeCodex, path, codexUnreadable(path, err))
	}
	if !d.ours {
		return Result{Runtime: RuntimeCodex, Path: path, State: StateAbsent}
	}
	return removeCodexTable(path, d)
}

func codexStatus(p Paths, s Settings) Result {
	path := p.CodexRequirements
	text, _, err := systemfile.Read(path)
	if err != nil {
		return failed(RuntimeCodex, path, err)
	}
	d, err := inspectCodex(text)
	if err != nil {
		return failed(RuntimeCodex, path, codexUnreadable(path, err))
	}
	conflicts, err := codexConflicts(p, d)
	switch {
	case err != nil:
		return failed(RuntimeCodex, path, err)
	case len(conflicts) > 0:
		return Result{Runtime: RuntimeCodex, Path: path, State: StateConflict, Conflicts: conflicts}
	case !d.ours:
		return Result{Runtime: RuntimeCodex, Path: path, State: StateAbsent}
	case sameValue(d.doc["otel"], codexOTEL(s)):
		return Result{Runtime: RuntimeCodex, Path: path, State: StateCurrent}
	}
	return Result{Runtime: RuntimeCodex, Path: path, State: StateStale}
}
