package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/detect"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policyexpr"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

// rulesExprOpts are the flags of the commands that check and evaluate policy expressions.
var rulesExprOpts struct {
	json        bool
	rulesDir    string
	events      string
	liveVisible bool
}

var rulesCheckCmd = &cobra.Command{
	Use:   "check --json [--rules DIR]",
	Short: "Check CEL policy expressions against the event schema",
	Long: `Reads {"expressions":[{"id":"r1","expr":"..."}]} on stdin and prints, for each
expression in order, whether it compiles to a bool against the event schema (bound as e),
the event fields it reads, the event actions it is limited to and the policy event kinds
(prompt, tool_call, network, session) of those actions, whether it reads an engine-derived field,
and the engine's static estimate of its cost on a typical event:

  [{"id":"r1","ok":true,"error":null,"fields":["e.file.path"],"actions":["file.read"],
    "event_kinds":["tool_call"],"derived":false,"cost":{"min":2,"max":40}}]

An expression that does not compile has "ok":false and an error with its message and,
when known, its 1-based line and column.

Expressions may call the predicates of the definitions built in with the baseline
(credential_file_read(e), ...); --rules DIR uses the definitions of the pack under DIR
instead: every *.catalog.yaml and *.predicates.yaml file under it, such as an extracted
threat-rules.tar.gz release asset (its rules are not loaded). 'beacon rules reference
--json' lists the fields and predicates.

Exits non-zero only when the input or the pack's definitions cannot be read.`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runRulesCheck(cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr())
	},
}

func runRulesCheck(in io.Reader, out, errOut io.Writer) error {
	if err := requireJSON(); err != nil {
		return err
	}
	var req struct {
		Expressions []policyexpr.Expr `json:"expressions"`
	}
	if err := decodeRequest(in, &req, func() bool { return req.Expressions != nil }); err != nil {
		return err
	}
	lib, err := exprLibrary(errOut)
	if err != nil {
		return err
	}
	return writeJSON(out, policyexpr.Check(lib, req.Expressions))
}

var rulesReferenceCmd = &cobra.Command{
	Use:   "reference --json [--rules DIR]",
	Short: "List the event fields and predicates policy expressions can use",
	Long: `Prints the event fields an expression can read and the predicates it can call:

  {"fields":[{"path":"e.file.path","type":"string"},
             {"path":"e.command.parsed_commands[].name","type":"string"}, ...],
   "predicates":[{"name":"credential_file_read","signature":"credential_file_read(e)",
                  "description":"...","catalog":""}, ...]}

A field inside the entries of a list is listed as <list>[].<field>. The predicates are
those built in with the baseline, or with --rules DIR those of the pack under DIR.`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runRulesReference(cmd.OutOrStdout(), cmd.ErrOrStderr())
	},
}

type referenceField struct {
	Path string `json:"path"`
	Type string `json:"type"`
}

type referencePredicate struct {
	Name        string `json:"name"`
	Signature   string `json:"signature"`
	Description string `json:"description"`
	Catalog     string `json:"catalog"`
}

func runRulesReference(out, errOut io.Writer) error {
	if err := requireJSON(); err != nil {
		return err
	}
	lib, err := exprLibrary(errOut)
	if err != nil {
		return err
	}
	var ref struct {
		Fields     []referenceField     `json:"fields"`
		Predicates []referencePredicate `json:"predicates"`
	}
	ref.Fields, ref.Predicates = []referenceField{}, []referencePredicate{}
	for _, f := range threatrules.EventFieldsWithElements() {
		ref.Fields = append(ref.Fields, referenceField{Path: "e." + f.Path, Type: f.Type})
	}
	for _, p := range lib.Predicates() {
		ref.Predicates = append(ref.Predicates, referencePredicate{Name: p.Name, Signature: p.Signature, Description: p.Description, Catalog: p.Catalog})
	}
	return writeJSON(out, ref)
}

// exprLibrary is the definitions of --rules, or the baseline's, warning on errOut of each
// definitions file set aside for a newer spec, as a scan of the pack does.
func exprLibrary(errOut io.Writer) (*threatrules.Library, error) {
	lib, skipped, err := policyexpr.Library(rulesExprOpts.rulesDir)
	if err != nil {
		return nil, err
	}
	detect.WarnSkipped(errOut, skipped, nil)
	return lib, nil
}

// requireJSON refuses to run without --json, the only output these commands have.
func requireJSON() error {
	if !rulesExprOpts.json {
		return errors.New("only JSON output is supported: pass --json")
	}
	return nil
}

// decodeRequest decodes the one JSON object in, which complete reports has what the command
// needs.
func decodeRequest(in io.Reader, req any, complete func() bool) error {
	dec := json.NewDecoder(in)
	if err := dec.Decode(req); err != nil {
		return fmt.Errorf("read request from stdin: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("read request from stdin: want one JSON object, found more after it")
	}
	if !complete() {
		return errors.New(`read request from stdin: want {"expressions":[...]}`)
	}
	return nil
}

func writeJSON(out io.Writer, v any) error {
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func init() {
	for _, c := range []*cobra.Command{rulesCheckCmd, rulesEvalCmd, rulesReferenceCmd} {
		c.Flags().BoolVar(&rulesExprOpts.json, "json", false, "Print JSON (required)")
		c.Flags().StringVar(&rulesExprOpts.rulesDir, "rules", "", "Use the definitions of the pack under this directory instead of the built-in ones")
	}
}
