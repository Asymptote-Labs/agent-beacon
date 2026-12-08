package cmd

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

var (
	backtickBeaconCmdRe = regexp.MustCompile("`(beacon [^`\\r\\n]+)`")
	quotedBeaconCmdRe   = regexp.MustCompile(`'(beacon [^'\r\n]+)'`)
	delimitedBeaconRe   = regexp.MustCompile(`[:;,][ \t]+(beacon[ \t]+[a-z][a-z0-9-]*(?:[ \t]+[a-z][a-z0-9-]*)*)`)
)

// validateBeaconCommandRef checks that a `beacon ...` command string resolves to a real command
// (including hidden commands and aliases) in rootCmd's Cobra tree.
func validateBeaconCommandRef(command string) error {
	trimmed := strings.TrimSpace(command)
	if !strings.HasPrefix(trimmed, "beacon ") {
		return nil
	}
	if i := strings.IndexAny(trimmed, "|;&<>"); i >= 0 {
		trimmed = strings.TrimSpace(trimmed[:i])
	}
	tokens := shellFields(trimmed)
	if len(tokens) < 2 {
		return nil
	}
	var words []string
	for _, tok := range tokens[1:] {
		tok = strings.TrimRight(tok, ".,:;!?)\"'")
		if tok == "" || strings.HasPrefix(tok, "-") || isCommandPlaceholder(tok) {
			break
		}
		words = append(words, tok)
	}
	if len(words) == 0 {
		return nil
	}
	cmd, rest, err := rootCmd.Find(words)
	if err != nil || cmd == rootCmd {
		return fmt.Errorf("%q does not resolve to a beacon command", command)
	}
	if cmd.HasSubCommands() && len(rest) > 0 && !isCommandPlaceholder(rest[0]) {
		// Group commands (non-runnable) cannot take arbitrary positional arguments; any unmatched
		// word after them is a misspelled or stale subcommand.
		if !cmd.Runnable() {
			return fmt.Errorf("%q: %q is not a subcommand of %q", command, rest[0], cmd.CommandPath())
		}
	}
	return nil
}

func isCommandPlaceholder(tok string) bool {
	return strings.HasPrefix(tok, "<") ||
		strings.HasPrefix(tok, "[") ||
		strings.HasPrefix(tok, "{") ||
		strings.HasPrefix(tok, "$") ||
		strings.HasPrefix(tok, "%") ||
		strings.HasPrefix(tok, `"`) ||
		strings.HasPrefix(tok, `'`) ||
		strings.Contains(tok, "/") ||
		strings.Contains(tok, "=")
}

func topLevelCommandNames(root *cobra.Command) map[string]bool {
	names := make(map[string]bool)
	for _, c := range root.Commands() {
		names[c.Name()] = true
		for _, alias := range c.Aliases {
			names[alias] = true
		}
	}
	return names
}

func extractBeaconCommandsFromLiteral(s string, topLevel map[string]bool) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(cmd string) {
		cmd = strings.TrimSpace(cmd)
		if cmd != "" && !seen[cmd] {
			seen[cmd] = true
			out = append(out, cmd)
		}
	}
	for _, m := range backtickBeaconCmdRe.FindAllStringSubmatch(s, -1) {
		add(m[1])
	}
	for _, m := range quotedBeaconCmdRe.FindAllStringSubmatch(s, -1) {
		add(m[1])
	}
	for _, line := range strings.Split(s, "\n") {
		trimmed := strings.TrimSpace(line)
		for _, m := range delimitedBeaconRe.FindAllStringSubmatch(trimmed, -1) {
			fields := strings.Fields(m[1])
			if len(fields) >= 2 && topLevel[fields[1]] {
				add(m[1])
			}
		}
	}
	return out
}

func TestValidateBeaconCommandRefRejectsMadeUpCommands(t *testing.T) {
	for _, valid := range []string{
		"beacon endpoint doctor",
		"beacon endpoint status",
		"beacon endpoint integrations openclaw sessions sync --openclaw-dir /tmp",
		"beacon endpoint install --user",
	} {
		if err := validateBeaconCommandRef(valid); err != nil {
			t.Errorf("validateBeaconCommandRef(%q) unexpected error: %v", valid, err)
		}
	}
	for _, invalid := range []string{
		"beacon endpoint diagnostics",
		"beacon endpoint openclaw sessions sync",
		"beacon definitely-not-a-command",
	} {
		if err := validateBeaconCommandRef(invalid); err == nil {
			t.Errorf("validateBeaconCommandRef(%q) = nil, want error", invalid)
		}
	}
	extracted := extractBeaconCommandsFromLiteral(
		"are still configured: beacon endpoint status, beacon endpoint diagnostics.",
		topLevelCommandNames(rootCmd),
	)
	foundStale := false
	for _, ref := range extracted {
		if ref == "beacon endpoint diagnostics" {
			foundStale = true
		}
	}
	if !foundStale {
		t.Errorf("extractBeaconCommandsFromLiteral missed stale command in %v", extracted)
	}
}

func TestGoSourceBeaconCommandReferencesResolve(t *testing.T) {
	topLevel := topLevelCommandNames(rootCmd)
	fset := token.NewFileSet()
	checked := 0

	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "testdata" || d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", path, parseErr)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			val, unquoteErr := strconv.Unquote(lit.Value)
			if unquoteErr != nil || !strings.Contains(val, "beacon ") {
				return true
			}
			for _, cmdRef := range extractBeaconCommandsFromLiteral(val, topLevel) {
				checked++
				if err := validateBeaconCommandRef(cmdRef); err != nil {
					pos := fset.Position(lit.Pos())
					t.Errorf("%s:%d: %v", path, pos.Line, err)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 10 {
		t.Fatalf("only %d beacon command references checked; extractor may be broken", checked)
	}
}
