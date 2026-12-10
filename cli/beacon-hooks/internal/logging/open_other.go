//go:build !unix

package logging

import "os"

// excludeOpenFlags adds nothing off Unix; openSpoolGitExclude's os.Root refuses a link that leads
// out of the worktree there.
const excludeOpenFlags = 0

// singleLink is not checked off Unix, where FileInfo does not carry a link count.
func singleLink(os.FileInfo) bool { return true }
