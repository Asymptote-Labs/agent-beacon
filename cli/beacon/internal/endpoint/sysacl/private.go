package sysacl

import (
	"fmt"
	"io"
)

// ReadPrivateFile reads a file of secrets an administrator wrote for an install to take in (the
// OTLP forward's headers file), refusing one that accounts other than its owner could read or
// change: on POSIX, one not owned by this process's account or with any group or other permission
// bit; on Windows, a link, or one owned by an account other than this one or the administrators, or
// whose DACL lets another account read, write or re-permission it. Errors name the file and the
// reason, never its content. A file larger than limit bytes is refused.
func ReadPrivateFile(path string, limit int64) ([]byte, error) {
	return readPrivateFile(path, limit)
}

// ReadTrustedFile reads a configuration file an administrator supplied for an install (such as a
// custom Vector config), refusing one that accounts other than its owner could modify: on POSIX,
// one not owned by this process's account or writable by group or others (perm & 0o022 != 0); on
// Windows, a link, or one owned by an account other than this one or the administrators, or whose
// DACL lets another account write, delete or re-permission it. Unlike ReadPrivateFile, read-only
// access for other accounts (such as 0644) is allowed. A file larger than limit bytes is refused.
func ReadTrustedFile(path string, limit int64) ([]byte, error) {
	return readTrustedFile(path, limit)
}

func readLimited(r io.Reader, path string, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return data, nil
}
