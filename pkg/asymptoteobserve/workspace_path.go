package asymptoteobserve

import (
	"path"
	"strings"
)

// WorkspacePath is a tool call's file path as the absolute path it names: a path relative to the
// workspace is joined under root, the workspace root the runtime reported; a rooted path, or a path
// with no root to join it under, is kept as given (surrounding space and double quotes trimmed).
// The hook adapter and the session collector of a runtime that reports workspace-relative paths
// (Cline) both record through it, so one file has one file.path on both paths, and threat rules
// that match on absolute paths fire on that runtime's activity.
//
// Joining is skipped when no root was resolved: a wrong root would be worse than a relative path,
// because it names a file that was never touched.
//
// Deliberately not implemented with filepath.IsAbs and filepath.Join, which answer for the host
// Beacon is running on rather than for the path in the payload. Those are different questions here:
// Beacon runs on the host while the runtime may be addressing a workspace somewhere else, which is
// the ordinary case for VS Code Remote and WSL. On Windows, filepath.IsAbs("/home/u/repo/a.ts") is
// false, so an absolute POSIX path was joined onto the workspace root and recorded as
// "\\tmp\\project\\home\\u\\repo\\a.ts" -- a file nothing touched. Answering for the path itself
// also makes the result identical on every host.
func WorkspacePath(path, root string) string {
	path = strings.Trim(strings.TrimSpace(path), `"`)
	if path == "" || root == "" || IsRootedPath(path) {
		return path
	}
	return joinWorkspacePath(root, path)
}

// IsRootedPath reports whether a path names a location without needing a base, under either
// platform's convention: a POSIX absolute path, a UNC share, a Windows path rooted on the current
// volume, or a drive-qualified Windows path (C:\repo, C:/repo). "C:repo" is not rooted -- it is
// relative to that drive's working directory.
//
// Both conventions, always, because the payload decides the spelling and the host does not. A
// Windows path treated as relative and a POSIX path treated as relative fail the same way: the
// workspace root is prepended and the event names a file that was never touched.
func IsRootedPath(path string) bool {
	switch {
	case path == "":
		return false
	case path[0] == '/' || path[0] == '\\':
		return true
	case len(path) >= 3 && path[1] == ':' && (path[2] == '\\' || path[2] == '/'):
		letter := path[0] | 0x20
		return letter >= 'a' && letter <= 'z'
	default:
		return false
	}
}

// joinWorkspacePath joins a relative path under a root using the root's own separator, then
// collapses . and .. segments so the result is canonical.
//
// filepath.Join would use the host's separator, which mangles the result whenever the two disagree:
// a POSIX workspace root on a Windows host produced "\\tmp\\project\\src\\app.ts", a path that
// matches nothing and belongs to no filesystem. Taking the separator from the root keeps the
// recorded path in the same shape as the workspace it came from.
func joinWorkspacePath(root, rel string) string {
	separator := "/"
	if strings.Contains(root, "\\") && !strings.Contains(root, "/") {
		separator = "\\"
	}
	// Cleaning happens in slash space with the volume held aside, then reattached. A volume prefix
	// cannot go through path.Clean: a leading "//" collapses, turning a UNC share into a directory,
	// and "C:" is an ordinary segment that ".." can walk past -- which turned "C:\repo" plus
	// "..\..\..\x.ts" into the bare relative "x.ts", an absolute Windows path with no drive left
	// on it.
	volume, rootRest := splitPathVolume(root)
	// A root of "C:" carries no separator for the rule above to read, but a drive letter is
	// unambiguously Windows, so the recorded path is Windows-shaped rather than defaulting to
	// slashes. Only a bare drive reaches this: a UNC root always contains separators.
	if separator == "/" && volume != "" && !strings.ContainsAny(root, "/\\") {
		separator = "\\"
	}
	// A bare volume -- "\\\\server\\share" or "C:" with nothing after it -- leaves an empty remainder,
	// and path.Join drops empty elements, so the separator between root and relative path would
	// disappear: the share and the path would run together as "\\\\server\\sharesrc\\app.ts", naming
	// a file nothing touched. Substituting the root directory is also the right reading of the
	// value: a workspace root of "C:" means that drive's root, not a path relative to its working
	// directory.
	if volume != "" && rootRest == "" {
		rootRest = "/"
	}
	joined := path.Join(toSlashPath(rootRest), toSlashPath(rel))
	if separator != "/" {
		joined = strings.ReplaceAll(joined, "/", separator)
	}
	return volume + joined
}

// splitPathVolume separates a Windows volume prefix -- a drive letter or a UNC share -- from the
// rest of a path. Returns an empty volume for anything else, including every POSIX path.
func splitPathVolume(p string) (string, string) {
	if len(p) >= 2 && p[1] == ':' {
		if letter := p[0] | 0x20; letter >= 'a' && letter <= 'z' {
			return p[:2], p[2:]
		}
	}
	if len(p) >= 2 && isPathSeparator(p[0]) && isPathSeparator(p[1]) {
		rest := p[2:]
		server := strings.IndexAny(rest, "/\\")
		if server < 0 {
			return p, ""
		}
		share := strings.IndexAny(rest[server+1:], "/\\")
		if share < 0 {
			return p, ""
		}
		end := 2 + server + 1 + share
		return p[:end], p[end:]
	}
	return "", p
}

func toSlashPath(p string) string {
	return strings.ReplaceAll(p, "\\", "/")
}

func isPathSeparator(c byte) bool {
	return c == '/' || c == '\\'
}
