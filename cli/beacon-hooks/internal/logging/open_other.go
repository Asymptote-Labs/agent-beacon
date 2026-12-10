//go:build !unix

package logging

// excludeOpenFlags adds nothing off Unix; ensureSpoolGitExclude's Lstat checks refuse a link there.
const excludeOpenFlags = 0
