package threatrules

import (
	"cmp"
	"fmt"
	"io/fs"
	"os"
	pathpkg "path"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// A rule pack is a directory of rules and the definitions beside them (see Library): files whose
// names say what they are, anywhere under it. Every reader of a pack (a directory linted or
// scanned, the rule store, the embedded baseline, a pack being installed or pulled) tells its
// files by PackFileKind, and the loaders find them with ReadPackFS, so that what counts as a pack
// file is decided once.

// FileKind is the kind of a pack file, told by its name.
type FileKind int

const (
	RuleFile FileKind = iota + 1
	CatalogFile
	PredicatesFile
	FrameworkFile
)

// The suffixes of the pack files' names, one for each kind.
const (
	RuleFileSuffix       = ".rule.yaml"
	CatalogFileSuffix    = ".catalog.yaml"
	PredicatesFileSuffix = ".predicates.yaml"
	FrameworkFileSuffix  = ".framework.yaml"
)

// Suffix is the suffix of the names of files of the kind.
func (k FileKind) Suffix() string {
	switch k {
	case RuleFile:
		return RuleFileSuffix
	case CatalogFile:
		return CatalogFileSuffix
	case PredicatesFile:
		return PredicatesFileSuffix
	case FrameworkFile:
		return FrameworkFileSuffix
	}
	return ""
}

// Definitions reports whether a file of the kind is one of a pack's definitions.
func (k FileKind) Definitions() bool { return k == CatalogFile || k == PredicatesFile }

// kindOf tells a file's kind by the suffix of its name alone.
func kindOf(name string) (FileKind, bool) {
	for _, k := range []FileKind{RuleFile, CatalogFile, PredicatesFile, FrameworkFile} {
		if strings.HasSuffix(name, k.Suffix()) {
			return k, true
		}
	}
	return 0, false
}

// PackFileKind returns the kind of a pack file by its name, a path within the pack with / or \
// separators; ok is false for any other file. It is false also for the AppleDouble files macOS
// writes beside a file it copies (._name, and anything under __MACOSX), which carry a pack file's
// name and none of its content.
func PackFileKind(name string) (kind FileKind, ok bool) {
	for _, part := range strings.FieldsFunc(name, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == "__MACOSX" || strings.HasPrefix(part, "._") {
			return 0, false
		}
	}
	return kindOf(name)
}

// Head is what a pack file says about itself, read leniently before it is decoded: the name it
// declares (a rule's id, a catalog's or a library's name) and the spec it needs.
type Head struct {
	Kind       FileKind
	Name, Spec string
}

// ReadHead reads the head of a pack file of the kind its name says. An error says the file is no
// YAML a head can be read from; the strict decode that follows reports it in full.
func ReadHead(name string, data []byte) (Head, error) {
	kind, ok := kindOf(name)
	if !ok {
		return Head{}, fmt.Errorf("%s: not a pack file (want %s, %s, %s or %s)", name, RuleFileSuffix, CatalogFileSuffix, PredicatesFileSuffix, FrameworkFileSuffix)
	}
	return readHead(kind, data)
}

func readHead(kind FileKind, data []byte) (Head, error) {
	var head struct {
		ID        string `yaml:"id"`
		Catalog   string `yaml:"catalog"`
		Library   string `yaml:"library"`
		Framework string `yaml:"framework"`
		Spec      string `yaml:"spec"`
	}
	err := yaml.Unmarshal(data, &head)
	h := Head{Kind: kind, Spec: head.Spec}
	switch kind {
	case RuleFile:
		h.Name = head.ID
	case CatalogFile:
		h.Name = head.Catalog
	case PredicatesFile:
		h.Name = head.Library
	case FrameworkFile:
		h.Name = head.Framework
	}
	return h, err
}

// Unsupported returns, for a file that declares a spec newer than this engine supports, the error
// a loader sets it aside with; nil otherwise. A malformed spec is the decoder's to report.
func (h Head) Unsupported() *UnsupportedSpecError {
	v, err := parseSpec(h.Spec)
	if err != nil || !v.newerThan(supportedSpec) {
		return nil
	}
	if h.Kind == RuleFile {
		return &UnsupportedSpecError{RuleID: h.Name, Required: h.Spec}
	}
	return &UnsupportedSpecError{Definitions: h.String(), Required: h.Spec}
}

// String names what the file declares: rule x, catalog x, library x, framework x.
func (h Head) String() string {
	what := map[FileKind]string{RuleFile: "rule", CatalogFile: "catalog", PredicatesFile: "library", FrameworkFile: "framework"}[h.Kind]
	return what + " " + cmp.Or(h.Name, "(no name)")
}

// StoreName returns the file name a definitions file is kept under in a flat store: the name the
// file declares (its catalog, or its library of predicates) and its suffix, so that two versions
// of the same definitions are one file, as two versions of a rule are. The declared name admits
// no path separator, so the result is a safe single path component.
func (h Head) StoreName() (string, error) {
	switch {
	case !h.Kind.Definitions():
		return "", fmt.Errorf("not a definitions file (want %s or %s)", CatalogFileSuffix, PredicatesFileSuffix)
	case !ValidID(h.Name):
		return "", fmt.Errorf("the definitions have no name (%s)", h)
	}
	return h.Name + h.Kind.Suffix(), nil
}

// PackFile is one file of a pack: its path within the pack (/-separated), its kind and its
// content.
type PackFile struct {
	Path string
	Kind FileKind
	Data []byte
}

// ReadPackFS returns the pack files in fsys, found anywhere under its root but in a hidden
// folder, sorted by path. A hidden folder holds no part of a pack: a checkout's .git, or the
// .install-* staging folder an earlier Beacon's interrupted install left in the store, whose
// copies would load as second rules with the same ids.
func ReadPackFS(fsys fs.FS) ([]PackFile, error) {
	var files []PackFile
	err := fs.WalkDir(fsys, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != "." && strings.HasPrefix(d.Name(), ".") {
				return fs.SkipDir
			}
			return nil
		}
		kind, ok := PackFileKind(path)
		if !ok {
			return nil
		}
		data, err := fs.ReadFile(fsys, path)
		if err != nil {
			return err
		}
		files = append(files, PackFile{Path: path, Kind: kind, Data: data})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

// Pack is a loaded rule pack: its rules, validated against its definitions, what was set aside
// for needing a newer spec than this engine supports (rules, definitions, and the rules that call
// a predicate of definitions set aside), and, for a store, the rules set aside because they do not
// load.
type Pack struct {
	Rules []*Rule
	// Library is the pack's definitions; nil for a pack that has none.
	Library *Library
	// Frameworks are the pack's compliance/security framework mappings, sorted by
	// framework id. Unknown rule ids are ignored at load time (so a baseline-only
	// install loads cleanly); CheckFrameworks enforces them during lint.
	Frameworks []*Framework
	Skipped    []SkippedRule
	// Invalid is set only by LoadStoreDir.
	Invalid []InvalidRule
}

// LoadPackDir loads the pack under root. A file it names, one set aside or one that fails, is
// named by root joined with its path within the pack. A predicate's Source is its file's path
// within the pack.
func LoadPackDir(root string) (*Pack, error) {
	files, err := ReadPackFS(os.DirFS(root))
	if err != nil {
		return nil, err
	}
	return loadPack(files, root, false)
}

// LoadStoreDir is LoadPackDir for a rule store, which holds rules that were each checked when
// they were installed and can stop loading later (a hand edit, an engine that changed): a rule
// that does not load, or declares the id of a rule loaded before it, is set aside in Invalid with
// its error rather than failing the load, so it does not stop every other rule. Definitions that
// do not load still fail it: no rule of the store can be read without them. Every reader of a
// store loads it this way, so they all run, and plan for, the same rules.
func LoadStoreDir(root string) (*Pack, error) {
	files, err := ReadPackFS(os.DirFS(root))
	if err != nil {
		return nil, err
	}
	return loadPack(files, root, true)
}

// LoadPackFS loads the pack in fsys, naming files by their paths within it.
func LoadPackFS(fsys fs.FS) (*Pack, error) {
	files, err := ReadPackFS(fsys)
	if err != nil {
		return nil, err
	}
	return loadPack(files, "", false)
}

// loadPack loads a pack's files: its definitions first, then each rule, decoded and validated
// against them, once. A file that needs a newer spec than this engine supports is set aside, and
// so is a rule that calls a predicate of definitions set aside; any other failure fails the load,
// naming the file, and so does a rule id declared twice, unless setAside sets those rules aside
// too (LoadStoreDir). Files are named under root.
func loadPack(files []PackFile, root string, setAside bool) (*Pack, error) {
	at := func(path string) string {
		if root == "" {
			return path
		}
		return filepath.Join(root, filepath.FromSlash(path))
	}
	var definitions []DefinitionFile
	for _, f := range files {
		if f.Kind.Definitions() {
			definitions = append(definitions, DefinitionFile{Name: f.Path, Data: f.Data})
		}
	}
	lib, skipped, err := NewLibrary(definitions)
	if err != nil {
		if root != "" {
			return nil, fmt.Errorf("%s: definitions: %w", root, err)
		}
		return nil, fmt.Errorf("definitions: %w", err)
	}
	for i := range skipped {
		skipped[i].Path = at(skipped[i].Path)
	}
	pack := &Pack{Library: lib, Skipped: skipped}
	seen := map[string]string{} // id -> path
	for _, f := range files {
		if f.Kind != RuleFile {
			continue
		}
		path := at(f.Path)
		// A store's copy of a rule is the first file by path that names its id, whether or not
		// it loads (StoreRuleID); the store installs over and removes that one, so it is the one
		// that runs, and a later file naming the id is set aside.
		if setAside {
			id := StoreRuleID(f)
			if prev, dup := seen[id]; dup {
				pack.Invalid = append(pack.Invalid, InvalidRule{Path: path, Err: fmt.Errorf("duplicate rule id %q in %s and %s", id, prev, path)})
				continue
			}
			seen[id] = path
		}
		rule, err := lib.decodeValid(path, f.Data)
		if unsupported, ok := AsUnsupportedSpec(err); ok {
			pack.Skipped = append(pack.Skipped, SkippedRule{Path: path, Err: unsupported})
			continue
		}
		if err != nil {
			if setAside {
				pack.Invalid = append(pack.Invalid, InvalidRule{Path: path, Err: err})
				continue
			}
			return nil, err
		}
		if setAside {
			pack.Rules = append(pack.Rules, rule)
			continue
		}
		if prev, dup := seen[rule.ID]; dup {
			return nil, fmt.Errorf("duplicate rule id %q in %s and %s", rule.ID, prev, path)
		}
		seen[rule.ID] = path
		pack.Rules = append(pack.Rules, rule)
	}
	seenFrameworks := map[string]string{} // framework id -> path
	for _, f := range files {
		if f.Kind != FrameworkFile {
			continue
		}
		path := at(f.Path)
		fw, err := DecodeFramework(f.Data)
		if err != nil {
			if setAside {
				pack.Invalid = append(pack.Invalid, InvalidRule{Path: path, Err: fmt.Errorf("%s: %w", path, err)})
				continue
			}
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if prev, dup := seenFrameworks[fw.Framework]; dup {
			dupErr := fmt.Errorf("duplicate framework %q in %s and %s", fw.Framework, prev, path)
			if setAside {
				pack.Invalid = append(pack.Invalid, InvalidRule{Path: path, Err: dupErr})
				continue
			}
			return nil, dupErr
		}
		seenFrameworks[fw.Framework] = path
		pack.Frameworks = append(pack.Frameworks, fw)
	}
	sort.Slice(pack.Frameworks, func(i, j int) bool { return pack.Frameworks[i].Framework < pack.Frameworks[j].Framework })
	return pack, nil
}

// StoreRuleID is the id a rule store holds the rule file f under: the id its head declares, or,
// where the head does not read or declares no valid id, its file name without RuleFileSuffix. Of
// several files a store holds under one id, the first by path (the order ReadPackFS gives) is the
// store's copy of the rule: the one LoadStoreDir loads, and the one rulestore installs over and
// removes. The others are set aside as duplicates.
func StoreRuleID(f PackFile) string {
	head, _ := ReadHead(f.Path, f.Data)
	if ValidID(head.Name) {
		return head.Name
	}
	return strings.TrimSuffix(pathpkg.Base(f.Path), RuleFileSuffix)
}
