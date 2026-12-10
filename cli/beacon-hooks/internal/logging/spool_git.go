package logging

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// spoolGitignore, in <workspace>/.beacon/spool/, ignores everything there, itself included.
const spoolGitignore = "# Beacon staged hook events here; never commit them.\n*\n"

// ensureSpoolGitignore makes sure the workspace spool at spoolRoot (<workspace>/.beacon/spool)
// holds a .gitignore that ignores everything in it, and reports whether it does. Staging depends
// on it: the spool holds prompts, raw hook payloads and diffs, which an agent's `git add -A` must
// never pick up, and this file works however git is laid out -- a linked worktree, a .git the
// sandbox mounts read-only or not at all, a repository root above the mount -- every case
// ensureSpoolGitExclude cannot reach. Being the deepest ignore file, it overrides any negation
// higher up.
//
// It is created when missing. One already there is kept, never overwritten, but it counts only
// when it is a regular file that ignores `*` and negates nothing: a cloned repository can commit
// its own .beacon/spool/.gitignore to switch the protection off, and staging next to it would hand
// the session's prompts to the next commit.
func ensureSpoolGitignore(spoolRoot string) bool {
	if err := os.MkdirAll(spoolRoot, 0o700); err != nil {
		return false
	}
	path := filepath.Join(spoolRoot, ".gitignore")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err == nil {
		_, werr := f.WriteString(spoolGitignore)
		cerr := f.Close()
		return werr == nil && cerr == nil
	}
	if !os.IsExist(err) {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	ignoresAll := false
	for _, line := range strings.Split(string(data), "\n") {
		switch line = strings.TrimSpace(line); {
		case strings.HasPrefix(line, "!"):
			return false
		case line == "*":
			ignoresAll = true
		}
	}
	return ignoresAll
}

// ensureSpoolGitExclude hides a freshly created spool directory from `git status` by adding
// its workspace-relative path to the repository's .git/info/exclude, alongside the spool's own
// .gitignore (ensureSpoolGitignore), which also hides the .gitignore itself.
//
// The spool is telemetry that exists only while a sandboxed session is being captured, so an
// untracked `.beacon/spool/` showing up in an operator's status output for the duration
// is exactly the repository pollution the spool design has to avoid. .git/info/exclude is the
// mechanism git reserves for local, unshared ignores, and it is the same one Beacon's cloud setup
// script already uses for its repo-local files -- add-only, never removed, because an entry naming
// a path that no longer exists is inert.
//
// Everything here is best-effort: a missing or unwritable exclude file leaves the .gitignore
// alone to do the job. A linked worktree (.git is a file, not a directory) is skipped rather than
// resolved -- writing into a worktree's shared git dir from a telemetry hook is a step too far.
func ensureSpoolGitExclude(spoolDir string) {
	root := gitRootAbove(spoolDir)
	if root == "" {
		return
	}
	rel, err := filepath.Rel(root, spoolDir)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return
	}
	entry := filepath.ToSlash(rel) + "/"
	f, ok := openSpoolGitExclude(root)
	if !ok {
		return
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxGitExcludeBytes+1))
	if err != nil || len(data) > maxGitExcludeBytes {
		return
	}
	if excludeHasEntry(data, entry) {
		return
	}
	var out bytes.Buffer
	// A file that does not end in a newline would otherwise have the entry glued onto its
	// last line, silently ignoring it.
	if len(data) > 0 && data[len(data)-1] != '\n' {
		out.WriteByte('\n')
	}
	out.WriteString(entry)
	out.WriteByte('\n')
	_, _ = f.Write(out.Bytes())
}

// maxGitExcludeBytes bounds the .git/info/exclude ensureSpoolGitExclude reads. Real ones are a
// few lines; a larger one is left alone rather than read into a hook's memory.
const maxGitExcludeBytes = 1 << 20

// openSpoolGitExclude opens root's .git/info/exclude for reading and appending, creating it (and
// .git/info) when missing. The workspace is writable by the sandboxed agent, and hooks may run
// outside that sandbox, so whatever the agent plants under .git must not have the hook append to
// a file the agent could not reach itself:
//   - every name is resolved through an os.Root on the worktree, so no link (planted beforehand or
//     swapped in between a check and the open) leads outside it;
//   - .git/info must be a real directory and exclude must be the regular file at that name, before
//     and after the open, so a link cannot point the write at another file inside the worktree
//     either, such as .git/config;
//   - the file must be regular, so a FIFO cannot hang the hook (it is opened without blocking);
//   - it must have one link, so a hard link to a file elsewhere (~/.bashrc, another repository's
//     exclude) is refused.
func openSpoolGitExclude(root string) (*os.File, bool) {
	tree, err := os.OpenRoot(root)
	if err != nil {
		return nil, false
	}
	defer func() { _ = tree.Close() }()
	info := filepath.Join(".git", "info")
	switch fi, err := tree.Lstat(info); {
	case err == nil:
		if !fi.IsDir() {
			return nil, false
		}
	case os.IsNotExist(err):
		if err := tree.Mkdir(info, 0o755); err != nil {
			return nil, false
		}
	default:
		return nil, false
	}
	exclude := filepath.Join(info, "exclude")
	if li, err := tree.Lstat(exclude); err == nil && !li.Mode().IsRegular() {
		return nil, false
	} else if err != nil && !os.IsNotExist(err) {
		return nil, false
	}
	f, err := tree.OpenFile(exclude, os.O_RDWR|os.O_APPEND|os.O_CREATE|excludeOpenFlags, 0o644)
	if err != nil {
		return nil, false
	}
	// os.Root follows a link at the final name when it stays inside the worktree, so check after
	// opening that the name is still the regular file the descriptor holds: a link swapped in
	// between the Lstat above and the open shows here as a different file.
	fi, ferr := f.Stat()
	li, lerr := tree.Lstat(exclude)
	if ferr != nil || lerr != nil || !fi.Mode().IsRegular() || !li.Mode().IsRegular() || !os.SameFile(fi, li) || !singleLink(fi) {
		_ = f.Close()
		return nil, false
	}
	return f, true
}

// excludeHasEntry reports whether data already lists entry as one of its pattern lines.
// Comments and blank lines never match because the entry always ends in a slash.
func excludeHasEntry(data []byte, entry string) bool {
	for _, line := range bytes.Split(data, []byte("\n")) {
		if strings.TrimSpace(string(line)) == entry {
			return true
		}
	}
	return false
}

// gitRootAbove walks up from dir looking for the working tree that contains it, and returns
// the tree root, or "" when there is none above a directory whose .git is a file (a linked
// worktree: the shared git dir lives elsewhere and is not ours to edit).
func gitRootAbove(dir string) string {
	for {
		info, err := os.Lstat(filepath.Join(dir, ".git"))
		if err == nil {
			if info.IsDir() {
				return dir
			}
			return ""
		}
		if !os.IsNotExist(err) {
			return ""
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}
