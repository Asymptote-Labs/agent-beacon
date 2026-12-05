package telemetry

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"testing"
)

// TestTraceHarnessesCoverEveryCanonicalName: every canonical name NormalizeHarnessName returns is
// one cli_trace_recorded may send. A runtime added there but not to traceHarnesses would be counted
// as "other".
func TestTraceHarnessesCoverEveryCanonicalName(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "../../../../pkg/asymptoteobserve/harness.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "NormalizeHarnessName" {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			ret, ok := n.(*ast.ReturnStmt)
			if !ok || len(ret.Results) != 1 {
				return true
			}
			if lit, ok := ret.Results[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				if s, err := strconv.Unquote(lit.Value); err == nil && s != "" {
					names = append(names, s)
				}
			}
			return true
		})
	}
	if len(names) < 20 {
		t.Fatalf("found only %d canonical names in NormalizeHarnessName; has it moved?", len(names))
	}
	for _, n := range names {
		if traceHarness(n) != n {
			t.Errorf("NormalizeHarnessName returns %q, which traceHarnesses (events.go) does not list", n)
		}
	}
}
