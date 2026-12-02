//go:build !windows

package asymptote

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/atomicfile"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/loggroup"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// logReadersGID is the readers group of a restricted log; tests, which cannot be root, use their own.
var logReadersGID = func() (int, error) {
	gid, found, err := loggroup.Lookup(loggroup.Name)
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, fmt.Errorf("the %s group does not exist", loggroup.Name)
	}
	return gid, nil
}

// writeSystemMetadataHashKey replaces the system key file with data, readable as the log is: by
// everyone beside a shared log (0644), by root and the readers group beside a restricted one
// (0640). Root writes it, so root owns it. The restricted file takes its group and mode before it
// is renamed into place, so it is never readable more widely.
func writeSystemMetadataHashKey(path string, data []byte, restricted bool) error {
	if !restricted {
		return atomicfile.Write(path, data, 0o644)
	}
	gid, err := logReadersGID()
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	err = tmp.Chmod(0o600)
	if err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Chown(-1, gid)
	}
	if err == nil {
		err = tmp.Chmod(asymptoteobserve.RestrictedRuntimeLogFileMode)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		_ = os.Remove(name)
	}
	return err
}

// setSystemMetadataHashKeyAccess gives the existing key file at path the access writeSystemMetadataHashKey
// would: 0644 beside a shared log, 0640 and the readers group beside a restricted one, narrowing to
// 0600 before it changes the group so it is never readable more widely on the way. It does not
// follow a link and does not read the file.
func setSystemMetadataHashKeyAccess(path string, restricted bool) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil {
		return err
	} else if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if !restricted {
		return f.Chmod(0o644)
	}
	gid, err := logReadersGID()
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if err := f.Chown(-1, gid); err != nil {
		return err
	}
	return f.Chmod(asymptoteobserve.RestrictedRuntimeLogFileMode)
}
