package cmd

import (
	"errors"
	"fmt"
	"io/fs"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
)

// withSystemPrivilegeHint adds how to rerun with elevation to a permission error from a
// system-mode path, which otherwise surfaces as a bare "Access is denied" or "permission denied".
// Any other error, and any error in user mode, is returned unchanged.
func withSystemPrivilegeHint(err error, userMode bool) error {
	if err == nil || userMode || !errors.Is(err, fs.ErrPermission) {
		return err
	}
	return fmt.Errorf("%w\nthis changes the system-mode install and needs elevated privileges; %s", err, lifecycle.SystemPrivilegeHint())
}
