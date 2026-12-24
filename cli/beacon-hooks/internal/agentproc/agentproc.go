// Package agentproc finds the program of the agent that ran this hook.
//
// Neither Claude Code nor Codex tells a hook where it is installed, but the hook is its descendant:
// the agent runs a shell, which runs the hook. The path of that ancestor says how the agent was
// installed (npm, a conda environment, an editor's extension) and which copy ran.
package agentproc

import (
	"os"
	"path/filepath"
	"sync"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// maxAncestors bounds the walk. The agent is one to three levels up: a shell, and a wrapper script
// when an administrator adds one.
const maxAncestors = 8

// process is one ancestor: the path of its program, "" when it cannot be read, and its parent.
type process struct {
	executable string
	parent     int
}

var (
	mu    sync.Mutex
	found = map[string]string{}
)

// Executable is the path of the nearest ancestor that is harness's own program, with symbolic links
// resolved, or "" when none is recognized. A hook writes several events, so the answer is kept.
func Executable(harness string) string {
	mu.Lock()
	defer mu.Unlock()
	path, ok := found[harness]
	if !ok {
		path = find(harness, os.Getppid(), inspect)
		found[harness] = path
	}
	return path
}

func find(harness string, pid int, inspect func(pid int) (process, bool)) string {
	for i := 0; i < maxAncestors && pid > 1; i++ {
		p, ok := inspect(pid)
		if !ok {
			return ""
		}
		// The path a program was started by can be a link (Homebrew's bin, ~/.local/bin); what it
		// points at names the install. Either may be the one with a recognizable name.
		if filepath.IsAbs(p.executable) {
			resolved, err := filepath.EvalSymlinks(p.executable)
			if err != nil {
				resolved = p.executable
			}
			if asymptoteobserve.IsHarnessExecutable(harness, p.executable) || asymptoteobserve.IsHarnessExecutable(harness, resolved) {
				return resolved
			}
		}
		pid = p.parent
	}
	return ""
}
