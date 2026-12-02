package textscan_test

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/textscan"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/threatrules"
)

// corpusFinder is the finder of the open corpus's plan.
func corpusFinder(b *testing.B) *textscan.Finder {
	b.Helper()
	pack, err := threatrules.LoadPackDir(filepath.Join("..", "..", "..", "rules"))
	if err != nil {
		b.Fatal(err)
	}
	plan, _, err := threatrules.ExcerptPlan(pack.Rules)
	if err != nil {
		b.Fatal(err)
	}
	f, err := textscan.NewFinder(plan)
	if err != nil {
		b.Fatal(err)
	}
	return f
}

// ordinaryText is the repository's docs and this module's Go source, repeated to n bytes: a
// pessimistic ordinary text, since the docs discuss prompt injection.
func ordinaryText(b *testing.B, n int) string {
	b.Helper()
	var src strings.Builder
	for _, root := range []string{filepath.Join("..", "..", "..", "docs"), ".."} {
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || src.Len() > 4<<20 {
				return nil
			}
			if strings.HasSuffix(path, ".mdx") || strings.HasSuffix(path, ".go") && filepath.Dir(path) == ".." {
				data, _ := os.ReadFile(path)
				src.Write(data)
			}
			return nil
		})
	}
	if src.Len() == 0 {
		b.Skip("no docs to read")
	}
	text := strings.Repeat(src.String(), n/src.Len()+1)
	return text[:n]
}

// BenchmarkFind is the finder over the whole of an ordinary text, with no budget, for each field.
func BenchmarkFind(b *testing.B) {
	f := corpusFinder(b)
	for _, size := range []int{64 << 10, 1 << 20, 8 << 20} {
		full := ordinaryText(b, size)
		head := full[:4096]
		for _, field := range []string{textscan.FieldPromptText, textscan.FieldToolResultText} {
			b.Run(fmt.Sprintf("%s/%dKiB", field, size>>10), func(b *testing.B) {
				b.SetBytes(int64(size))
				var res textscan.Result
				for b.Loop() {
					res, _ = f.Find(field, head, full, 0, textscan.MaxExcerptBytes)
				}
				b.ReportMetric(float64(res.Candidates), "candidates")
			})
		}
	}
}
