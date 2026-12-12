package diff

import (
	"slices"
	"strings"
)

// Patch file operations, the file.operation vocabulary a section of an apply_patch envelope maps to.
const (
	PatchCreate = "create"
	PatchModify = "modify"
	PatchDelete = "delete"
)

// PatchSection is one file of an apply_patch envelope (`*** Begin Patch` ... `*** End Patch`, the
// format Codex, Copilot, Amp and Junie edit files with): what is done to the file, its path, where a
// move takes it, and the lines of its body as written.
type PatchSection struct {
	// Operation is PatchCreate (`*** Add File:`), PatchModify (`*** Update File:`) or PatchDelete
	// (`*** Delete File:`).
	Operation string
	Path      string
	// MoveTo is the destination of an update that moves the file (`*** Move to:`), "" otherwise.
	MoveTo string
	// Body is the section's lines after its header and move line, verbatim: an update's hunk
	// markers, context, added and removed lines; an add's added lines.
	Body []string
}

// patchHeaders are the file headers of the apply_patch format, each with the operation it names.
var patchHeaders = []struct{ prefix, operation string }{
	{"*** Add File:", PatchCreate},
	{"*** Update File:", PatchModify},
	{"*** Delete File:", PatchDelete},
}

const patchMovePrefix = "*** Move to:"

// ParsePatch splits an apply_patch envelope into its file sections, in order: the one reading of
// the format every capture path and reader shares -- the hook adapters that record one event per
// file, the diff builder, the trace diff and `beacon git`'s evidence. A header with no path is no
// header. Text outside any section, and the envelope's own begin and end lines, are dropped.
//
// A line the open section takes as its file's text is that, whatever it reads like after its first
// character, as the apply_patch parser takes it: a context line of a file that documents the format
// (` *** Update File: foo.go`, ` *** End Patch`) neither closes the section nor opens another,
// which would record an edit of a file never touched and cut the real one. An update takes context
// (` `), added (`+`) and removed (`-`) lines; an add takes added lines; a delete has no body. Any
// other line is read as the format's own (a header, a move, a hunk marker), trimmed.
func ParsePatch(patch string) []PatchSection {
	var sections []PatchSection
	var current *PatchSection
	for _, line := range strings.Split(strings.ReplaceAll(patch, "\r\n", "\n"), "\n") {
		if current != nil && sectionTakes(current.Operation, line) {
			current.Body = append(current.Body, line)
			continue
		}
		trimmed := strings.TrimSpace(line)
		if operation, path, ok := patchHeader(trimmed); ok {
			sections = append(sections, PatchSection{Operation: operation, Path: path})
			current = &sections[len(sections)-1]
			continue
		}
		switch {
		case trimmed == "*** Begin Patch" || trimmed == "*** End Patch":
		case current == nil:
		case strings.HasPrefix(trimmed, patchMovePrefix):
			current.MoveTo = strings.TrimSpace(strings.TrimPrefix(trimmed, patchMovePrefix))
		default:
			current.Body = append(current.Body, line)
		}
	}
	return sections
}

// PatchPaths are the files an apply_patch envelope touches, each once, in order: every section's
// path and the destination of a move. A text that holds no envelope touches none.
func PatchPaths(patch string) []string {
	if !strings.Contains(patch, "*** Begin Patch") {
		return nil
	}
	var paths []string
	add := func(path string) {
		if path != "" && !slices.Contains(paths, path) {
			paths = append(paths, path)
		}
	}
	for _, section := range ParsePatch(patch) {
		add(section.Path)
		add(section.MoveTo)
	}
	return paths
}

// Header is the section's own header line, as the envelope wrote it.
func (s PatchSection) Header() string {
	for _, header := range patchHeaders {
		if header.operation == s.Operation {
			return header.prefix + " " + s.Path
		}
	}
	return ""
}

func patchHeader(trimmed string) (operation, path string, ok bool) {
	for _, header := range patchHeaders {
		if rest, found := strings.CutPrefix(trimmed, header.prefix); found {
			if path = strings.TrimSpace(rest); path == "" {
				return "", "", false
			}
			return header.operation, path, true
		}
	}
	return "", "", false
}

func sectionTakes(operation, line string) bool {
	if line == "" {
		return false
	}
	switch operation {
	case PatchModify:
		return strings.ContainsRune(" +-", rune(line[0]))
	case PatchCreate:
		return line[0] == '+'
	}
	return false
}
