package managedtelemetry

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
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
		"log_user_prompt": true,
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
		"log_user_prompt = true",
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
	// present is whether the document sets any otel requirement.
	present bool
	// ours is whether those are exactly one [otel] table carrying Beacon's marker, with no other
	// otel table or key anywhere in the document.
	ours bool
}

func inspectCodex(text string) (codexDocument, error) {
	doc, err := parseTOML(text)
	if err != nil {
		return codexDocument{}, err
	}
	d := codexDocument{doc: doc}
	_, d.present = doc["otel"]
	if !d.present {
		return d, nil
	}
	headers, marked, inOTEL := 0, false, false
	for _, line := range strings.Split(text, "\n") {
		if key, array, ok := tomledit.Header(line); ok {
			inOTEL = !array && len(key) == 1 && key[0] == "otel"
			if len(key) > 0 && key[0] == "otel" {
				headers++
			}
			continue
		}
		if inOTEL && strings.TrimSpace(line) == codexMarker {
			marked = true
		}
	}
	if marked && headers == 1 {
		stripped, _ := tomledit.RemoveTable(text, "otel")
		if rest, err := parseTOML(stripped); err == nil {
			_, elsewhere := rest["otel"]
			d.ours = !elsewhere
		}
	}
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

// codexConflicts names the administrator otel requirements that stand in Beacon's way.
func codexConflicts(p Paths, d codexDocument) ([]string, error) {
	var conflicts []string
	if d.present && !d.ours {
		conflicts = append(conflicts, p.CodexRequirements+": [otel]")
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

// codexUnreadable is the error for a requirements.toml that does not parse, which Beacon leaves
// alone rather than guess at.
func codexUnreadable(path string, err error) error {
	return fmt.Errorf("%s is not valid TOML, so Beacon leaves it alone (%v)", path, err)
}

func applyCodex(p Paths, s Settings) Result {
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
	if err != nil {
		return failed(RuntimeCodex, path, err)
	}
	if len(conflicts) > 0 {
		res := Result{Runtime: RuntimeCodex, Path: path, State: StateConflict, Conflicts: conflicts}
		// Beacon's table, written before an MDM profile delivered otel requirements, goes: the
		// administrator's settings decide.
		if d.ours {
			if removed := removeCodexTable(path, text, d); removed.State == StateFailed {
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
	stripped := text
	if d.ours {
		stripped, _ = tomledit.RemoveTable(text, "otel")
	}
	updated := tomledit.Append(stripped, codexBlock(s, eol), eol)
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

// removeCodexTable takes Beacon's [otel] table out of text, the contents of path, and removes the
// file when nothing else is left in it.
func removeCodexTable(path, text string, d codexDocument) Result {
	eol := tomledit.LineEnding(text, "\n")
	stripped, _ := tomledit.RemoveTable(text, "otel")
	stripped = tomledit.EndWithNewline(stripped, eol)
	if strings.TrimSpace(stripped) == "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return failed(RuntimeCodex, path, err)
		}
		return Result{Runtime: RuntimeCodex, Path: path, State: StateRemoved}
	}
	after, err := parseTOML(stripped)
	if err != nil || !sameValue(withoutOTEL(d.doc), after) {
		return failed(RuntimeCodex, path, fmt.Errorf("removing Beacon's [otel] table from %s would change more than that table; it is left as it is", path))
	}
	if err := systemfile.Write(path, stripped); err != nil {
		return failed(RuntimeCodex, path, err)
	}
	return Result{Runtime: RuntimeCodex, Path: path, State: StateRemoved}
}

func removeCodex(p Paths) Result {
	path := p.CodexRequirements
	text, exists, err := systemfile.Read(path)
	if err != nil {
		return failed(RuntimeCodex, path, err)
	}
	if !exists {
		return Result{Runtime: RuntimeCodex, Path: path, State: StateAbsent}
	}
	d, err := inspectCodex(text)
	if err != nil {
		return failed(RuntimeCodex, path, codexUnreadable(path, err))
	}
	if !d.ours {
		return Result{Runtime: RuntimeCodex, Path: path, State: StateAbsent}
	}
	return removeCodexTable(path, text, d)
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
