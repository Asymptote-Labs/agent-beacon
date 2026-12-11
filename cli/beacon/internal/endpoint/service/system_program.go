package service

import (
	"fmt"
	"os"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/rootexec"
)

// CheckSystemProgram refuses a program a system-mode unit would run as root when an account other
// than root could replace it (rootexec.Check): a Homebrew beacon, or the collector or Vector beside
// one, found first on the PATH sudo kept. Every WriteUnit of a system unit asks it before writing,
// and install asks it of the collector before it changes anything. It asks only when this process
// is root, the only account that can install a system unit, so tests that write system units into
// temporary directories as an ordinary account are unaffected. It is a no-op on Windows.
func CheckSystemProgram(userMode bool, program string) error {
	return checkSystemProgram(userMode, program)
}

// geteuid and checkSystemProgram are variables so tests can stand in for them.
var geteuid = os.Geteuid

var checkSystemProgram = func(userMode bool, program string) error {
	if userMode || geteuid() != 0 {
		return nil
	}
	if err := rootexec.Check(program); err != nil {
		return fmt.Errorf("refusing to install a system service: %w", err)
	}
	return nil
}
