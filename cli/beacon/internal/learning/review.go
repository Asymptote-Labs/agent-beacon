package learning

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

const (
	MemoryReviewNeedsReview = "needs_review"
	maxMemoryReviewPaths    = 32
	gitReviewTimeout        = 5 * time.Second
)

// MemoryReview is derived when a memory is read. It is deliberately not stored: a checkout can
// change without the reviewed lesson changing, and no missing path retires a memory automatically.
type MemoryReview struct {
	Status       string   `json:"status"`
	MissingPaths []string `json:"missing_paths"`
}

// ReviewedMemory is the stored memory plus any review signal derived from its current checkout.
// Retrieval is set only by memory show, which reads the runtime log for one memory; list and the
// dashboard leave it out rather than scan the log for every memory on every read.
type ReviewedMemory struct {
	asymptoteobserve.LearningMemoryV1
	Review    *MemoryReview    `json:"review,omitempty"`
	Retrieval *MemoryRetrieval `json:"retrieval,omitempty"`
}

// ReviewMemories checks path references in memories against the Git index. fallback is an
// operator-resolved CLI project: when its ID matches the memory, its checkout is tried first and
// the recorded root is the fallback. Relayed callers such as the dashboard pass an empty fallback,
// so request paths never reach the filesystem. Each distinct root is listed once, however many
// memories refer to it.
func ReviewMemories(memories []asymptoteobserve.LearningMemoryV1, fallback asymptoteobserve.LearningProjectV1) []ReviewedMemory {
	result := make([]ReviewedMemory, 0, len(memories))
	trees := make(map[string]gitTree)
	// One deadline for the whole review, however many roots it lists: the dashboard reviews on
	// every poll, and a root still unread when it passes is unknown, not missing.
	ctx, cancel := context.WithTimeout(context.Background(), gitReviewTimeout)
	defer cancel()
	for _, memory := range memories {
		reviewed := ReviewedMemory{LearningMemoryV1: memory}
		for _, root := range reviewProjectRoots(memory.Project, fallback) {
			tree, ok := trees[root]
			if !ok {
				tree = cachedGitTree(ctx, root)
				trees[root] = tree
			}
			if !tree.known {
				continue
			}
			paths := memoryPaths(memory, root)
			missing := make([]string, 0, len(paths))
			for _, reference := range paths {
				if !tree.contains(reference) {
					missing = append(missing, reference.path)
				}
			}
			if len(missing) > 0 {
				reviewed.Review = &MemoryReview{Status: MemoryReviewNeedsReview, MissingPaths: missing}
			}
			break
		}
		result = append(result, reviewed)
	}
	return result
}

// ReviewMemory is the single-record form used by memory show.
func ReviewMemory(memory asymptoteobserve.LearningMemoryV1, fallback asymptoteobserve.LearningProjectV1) ReviewedMemory {
	return ReviewMemories([]asymptoteobserve.LearningMemoryV1{memory}, fallback)[0]
}

func reviewProjectRoots(project, fallback asymptoteobserve.LearningProjectV1) []string {
	candidates := []asymptoteobserve.LearningProjectV1{project}
	if fallback.ID != "" && fallback.ID == project.ID {
		candidates = []asymptoteobserve.LearningProjectV1{fallback, project}
	}
	roots := make([]string, 0, len(candidates))
	seen := make(map[string]struct{}, len(candidates))
	for _, candidate := range candidates {
		if candidate.Path == "" {
			continue
		}
		root, err := filepath.Abs(candidate.Path)
		if err != nil {
			continue
		}
		root = filepath.Clean(root)
		if found := findGitRoot(root); found == root {
			if _, ok := seen[root]; !ok {
				seen[root] = struct{}{}
				roots = append(roots, root)
			}
		}
	}
	return roots
}

type gitTree struct {
	known       bool
	files       map[string]struct{}
	directories map[string]struct{}
	filesFold   map[string]struct{}
	dirsFold    map[string]struct{}
	gitlinks    map[string]struct{}
	filesByBase map[string][]string
	fileStems   map[string]struct{}
	dirsByBase  map[string][]string
	root        string
}

type memoryPath struct {
	path      string
	directory bool
	exact     bool
}

// gitTreeCache keeps each root's listing between reviews while its index file is unchanged, so a
// dashboard polling the same projects starts no git process until one of them changes.
var gitTreeCache = struct {
	sync.Mutex
	trees map[string]cachedTree
}{trees: make(map[string]cachedTree)}

const maxCachedGitTrees = 64

type cachedTree struct {
	index indexStamp
	tree  gitTree
}

// indexStamp identifies one version of a checkout's index file.
type indexStamp struct {
	modTime time.Time
	size    int64
}

func cachedGitTree(ctx context.Context, root string) gitTree {
	stamp, stamped := gitIndexStamp(root)
	if stamped {
		gitTreeCache.Lock()
		cached, ok := gitTreeCache.trees[root]
		gitTreeCache.Unlock()
		if ok && cached.index == stamp {
			return cached.tree
		}
	}
	tree := readGitTree(ctx, root)
	if stamped && tree.known {
		gitTreeCache.Lock()
		if len(gitTreeCache.trees) >= maxCachedGitTrees {
			clear(gitTreeCache.trees)
		}
		gitTreeCache.trees[root] = cachedTree{index: stamp, tree: tree}
		gitTreeCache.Unlock()
	}
	return tree
}

// gitIndexStamp is the modification time and size of root's index file, following a linked
// worktree's or submodule's `.git` file to its git directory. It reports false when the index
// cannot be found, and the tree is then read every time.
func gitIndexStamp(root string) (indexStamp, bool) {
	dotGit := filepath.Join(root, ".git")
	info, err := os.Lstat(dotGit)
	if err != nil {
		return indexStamp{}, false
	}
	gitDir := dotGit
	if !info.IsDir() {
		data, err := os.ReadFile(dotGit)
		if err != nil {
			return indexStamp{}, false
		}
		dir, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "gitdir:")
		if !ok {
			return indexStamp{}, false
		}
		gitDir = strings.TrimSpace(dir)
		if !filepath.IsAbs(gitDir) {
			gitDir = filepath.Join(root, gitDir)
		}
	}
	index, err := os.Stat(filepath.Join(gitDir, "index"))
	if err != nil {
		return indexStamp{}, false
	}
	return indexStamp{modTime: index.ModTime(), size: index.Size()}, true
}

// readGitTree asks Git for the index once instead of spawning one process per referenced path.
// The index is the deterministic local representation of the project's current Git tree and also
// works before the first commit. A timeout or failure means the checkout is unavailable, not that
// paths vanished.
func readGitTree(ctx context.Context, root string) gitTree {
	cmd := exec.CommandContext(ctx, "git", "-C", root, "ls-files", "--cached", "--stage", "-z")
	output, err := cmd.Output()
	if err != nil || ctx.Err() != nil {
		return gitTree{}
	}
	tree := gitTree{
		known:       true,
		files:       make(map[string]struct{}),
		directories: make(map[string]struct{}),
		filesFold:   make(map[string]struct{}),
		dirsFold:    make(map[string]struct{}),
		gitlinks:    make(map[string]struct{}),
		filesByBase: make(map[string][]string),
		fileStems:   make(map[string]struct{}),
		dirsByBase:  make(map[string][]string),
		root:        root,
	}
	for _, raw := range bytes.Split(output, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		metadata, name, ok := bytes.Cut(raw, []byte{'\t'})
		if !ok {
			continue
		}
		fields := bytes.Fields(metadata)
		if len(fields) != 3 {
			continue
		}
		path := filepath.ToSlash(string(name))
		if string(fields[0]) == "160000" {
			tree.gitlinks[path] = struct{}{}
		}
		tree.files[path] = struct{}{}
		tree.filesFold[strings.ToLower(path)] = struct{}{}
		base := strings.ToLower(filepath.Base(path))
		tree.filesByBase[base] = append(tree.filesByBase[base], path)
		if delimiter := strings.IndexAny(base, ".-_"); delimiter > 0 {
			tree.fileStems[base[:delimiter]] = struct{}{}
		}
		for dir := filepath.ToSlash(filepath.Dir(path)); dir != "."; dir = filepath.ToSlash(filepath.Dir(dir)) {
			if _, exists := tree.directories[dir]; exists {
				continue
			}
			tree.directories[dir] = struct{}{}
			tree.dirsFold[strings.ToLower(dir)] = struct{}{}
			base := strings.ToLower(filepath.Base(dir))
			tree.dirsByBase[base] = append(tree.dirsByBase[base], dir)
		}
	}
	return tree
}

func (t gitTree) contains(reference memoryPath) bool {
	path := strings.TrimSuffix(filepath.ToSlash(reference.path), "/")
	exact, exactFold, byBase := t.files, t.filesFold, t.filesByBase
	if reference.directory {
		exact, exactFold, byBase = t.directories, t.dirsFold, t.dirsByBase
	}
	if _, ok := exact[path]; ok {
		return true
	}
	if _, ok := exactFold[strings.ToLower(path)]; ok {
		return true
	}
	if t.inGitlink(path, reference.exact) || t.existsInWorktree(path) {
		return true
	}
	if reference.exact {
		return false
	}
	if !reference.directory && !strings.Contains(path, "/") && filepath.Ext(path) == "" &&
		knownMemoryFilename(strings.ToLower(path)) && t.containsBareKnownStem(path) {
		return true
	}
	for _, candidate := range byBase[strings.ToLower(filepath.Base(path))] {
		if hasPathSuffixFold(candidate, path) {
			return true
		}
	}
	return false
}

func (t gitTree) containsBareKnownStem(path string) bool {
	stem := strings.ToLower(filepath.Base(path))
	if _, ok := t.fileStems[stem]; ok {
		return true
	}
	entries, err := os.ReadDir(t.root)
	if err != nil {
		return false
	}
	for _, entry := range entries {
		name := entry.Name()
		if hasDelimitedStem(strings.ToLower(name), stem) && t.existsInWorktree(name) {
			return true
		}
	}
	return false
}

func hasDelimitedStem(name, stem string) bool {
	if len(name) <= len(stem) || !strings.HasPrefix(name, stem) {
		return false
	}
	switch name[len(stem)] {
	case '.', '-', '_':
		return true
	default:
		return false
	}
}

func (t gitTree) inGitlink(path string, exact bool) bool {
	for gitlink := range t.gitlinks {
		if strings.EqualFold(path, gitlink) || pathHasPrefixFold(path, gitlink) {
			return true
		}
		if exact {
			continue
		}
		for ancestor := path; ancestor != "."; ancestor = filepath.ToSlash(filepath.Dir(ancestor)) {
			if strings.EqualFold(ancestor, gitlink) || hasPathSuffixFold(gitlink, ancestor) {
				return true
			}
		}
	}
	return false
}

func (t gitTree) existsInWorktree(path string) bool {
	rel := filepath.FromSlash(path)
	joined := filepath.Join(t.root, rel)
	if !pathWithin(joined, t.root) {
		return false
	}
	parts := strings.Split(filepath.Clean(rel), string(filepath.Separator))
	current := t.root
	for index, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return false
		}
		if index < len(parts)-1 && (info.Mode()&os.ModeSymlink != 0 || !info.IsDir()) {
			return false
		}
	}
	return true
}

func hasPathSuffixFold(candidate, suffix string) bool {
	candidate = strings.ToLower(filepath.ToSlash(candidate))
	suffix = strings.ToLower(filepath.ToSlash(suffix))
	return candidate == suffix || strings.HasSuffix(candidate, "/"+suffix)
}

func pathHasPrefixFold(path, prefix string) bool {
	path = strings.ToLower(filepath.ToSlash(path))
	prefix = strings.TrimSuffix(strings.ToLower(filepath.ToSlash(prefix)), "/")
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// memoryPaths reads path references from the lesson the reviewer approved, never from evidence:
// an evidence summary is the trace's title, the session's first prompt cut at 80 bytes, which
// can name a file the session deleted or end in half a path, and approval cannot edit it.
func memoryPaths(memory asymptoteobserve.LearningMemoryV1, root string) []memoryPath {
	texts := []string{memory.Body}
	seen := make(map[string]int)
	paths := make([]memoryPath, 0, maxMemoryReviewPaths)
	for _, text := range texts {
		for _, token := range strings.FieldsFunc(text, func(r rune) bool {
			return unicode.IsSpace(r) || r == '`'
		}) {
			path, ok := parseMemoryPath(token, root)
			if !ok {
				continue
			}
			if index, ok := seen[path.path]; ok {
				// The same display path can come from relative and absolute references. Preserve
				// the stricter exact semantics if either occurrence was absolute.
				paths[index].exact = paths[index].exact || path.exact
				continue
			}
			seen[path.path] = len(paths)
			paths = append(paths, path)
			if len(paths) == maxMemoryReviewPaths {
				sortMemoryPaths(paths)
				return paths
			}
		}
	}
	sortMemoryPaths(paths)
	return paths
}

func sortMemoryPaths(paths []memoryPath) {
	sort.Slice(paths, func(i, j int) bool { return paths[i].path < paths[j].path })
}

// conservativeMemoryPath recognizes repository-relative path-shaped tokens. False positives are
// worse than misses here, so it ignores URLs, flags, home paths, variables, globs, parent traversal,
// relative backslash paths, Markdown links and package-like hosts. A slash token counts only when
// its last segment has a familiar extension or filename, or when a trailing slash explicitly names
// a directory. Host-native absolute paths count only inside root.
func conservativeMemoryPath(token, root string) (string, bool) {
	reference, ok := parseMemoryPath(token, root)
	return reference.path, ok
}

func parseMemoryPath(token, root string) (memoryPath, bool) {
	for previous := ""; token != previous; {
		previous = token
		token = strings.Trim(token, "`\"'(),;:!<>|\n\r\t")
		token = strings.TrimSuffix(token, ".")
	}
	directory := strings.HasSuffix(token, "/")
	if token == "" || len(token) > 240 {
		return memoryPath{}, false
	}
	exact := filepath.IsAbs(token)
	if exact {
		if root == "" || !pathWithin(token, root) {
			return memoryPath{}, false
		}
		rel, err := filepath.Rel(root, token)
		if err != nil {
			return memoryPath{}, false
		}
		token = filepath.ToSlash(rel)
	}
	if strings.HasPrefix(token, "/") {
		return memoryPath{}, false
	}
	if strings.ContainsAny(token, "\x00*?[]{}$%\\") ||
		strings.Contains(token, "](") || strings.Contains(token, "://") || strings.HasPrefix(token, "-") ||
		strings.HasPrefix(token, "~") || strings.HasPrefix(token, "../") || strings.Contains(token, "/../") ||
		strings.Contains(token, "=") || strings.HasPrefix(strings.ToLower(token), "www.") {
		return memoryPath{}, false
	}
	if len(token) >= 3 && token[1] == ':' && (token[2] == '/' || token[2] == '\\') {
		return memoryPath{}, false
	}
	token = strings.TrimPrefix(token, "./")
	token = filepath.ToSlash(filepath.Clean(token))
	if token == "" || token == "." || token == ".." || strings.HasPrefix(token, "../") {
		return memoryPath{}, false
	}
	if slash := strings.IndexByte(token, '/'); slash >= 0 {
		first := token[:slash]
		if strings.Contains(first, ".") && !strings.HasPrefix(first, ".") {
			return memoryPath{}, false
		}
	}
	base := strings.ToLower(filepath.Base(token))
	if !directory && !knownMemoryFilename(base) && !knownMemoryExtension(strings.ToLower(filepath.Ext(base))) {
		return memoryPath{}, false
	}
	if !directory && !strings.Contains(token, "/") && filepath.Ext(base) == ".js" {
		stem := strings.TrimSuffix(filepath.Base(token), filepath.Ext(token))
		for _, first := range stem {
			if unicode.IsUpper(first) {
				return memoryPath{}, false
			}
			break
		}
	}
	if directory {
		token += "/"
	}
	return memoryPath{path: token, directory: directory, exact: exact}, true
}
func knownMemoryFilename(name string) bool {
	switch name {
	case "dockerfile", "makefile", "readme", "license", "go.mod", "go.sum", "package.json", "cargo.toml", "cargo.lock":
		return true
	default:
		return false
	}
}

func knownMemoryExtension(ext string) bool {
	switch ext {
	case ".c", ".cc", ".conf", ".cpp", ".cs", ".css", ".env", ".go", ".h", ".hpp", ".html", ".ini", ".java", ".js", ".json", ".jsx", ".kt", ".kts", ".lock", ".md", ".mod", ".php", ".proto", ".py", ".rb", ".rs", ".scss", ".sh", ".sql", ".sum", ".swift", ".toml", ".ts", ".tsx", ".txt", ".xml", ".yaml", ".yml":
		return true
	default:
		return false
	}
}
