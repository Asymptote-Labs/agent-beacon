package diff

import (
	"reflect"
	"testing"
)

const docsPatch = "*** Begin Patch\n" +
	"*** Update File: docs/format.md\n" +
	"@@\n" +
	" *** Update File: example.go\n" +
	"-old\n" +
	"+new\n" +
	"*** Update File: a.go\n" +
	"*** Move to: b.go\n" +
	"@@\n" +
	"-x\n" +
	"+y\n" +
	"*** Add File: new.md\n" +
	"+hello\n" +
	"*** Delete File: stale.txt\n" +
	"*** End Patch"

// A context line of a file that documents the format is that file's text, not a header: it
// neither names a file the patch never touched nor cuts the real section short.
func TestParsePatchKeepsAHeaderShapedContextLineInItsSection(t *testing.T) {
	sections := ParsePatch(docsPatch)
	if len(sections) != 4 {
		t.Fatalf("sections = %+v, want four", sections)
	}
	if got := sections[0]; got.Path != "docs/format.md" || got.Operation != PatchModify || len(got.Body) != 4 {
		t.Fatalf("first section = %+v, want docs/format.md with its four body lines", got)
	}
	if got := sections[1]; got.Path != "a.go" || got.MoveTo != "b.go" {
		t.Fatalf("moved section = %+v", got)
	}
	if sections[2].Operation != PatchCreate || sections[3].Operation != PatchDelete {
		t.Fatalf("operations = %s, %s", sections[2].Operation, sections[3].Operation)
	}
	want := []string{"docs/format.md", "a.go", "b.go", "new.md", "stale.txt"}
	if got := PatchPaths(docsPatch); !reflect.DeepEqual(got, want) {
		t.Fatalf("PatchPaths = %v, want %v", got, want)
	}
	if PatchPaths("*** Update File: x.go") != nil {
		t.Fatal("text without an envelope touches no file")
	}
}
