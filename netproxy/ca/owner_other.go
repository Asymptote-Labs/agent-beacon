//go:build !unix && !windows

package ca

import "os"

// makePrivateDir creates dir. Platforms with neither Unix modes nor Windows access lists have
// nothing more to set; the proxy runs on macOS and Windows.
func makePrivateDir(dir string) error { return os.MkdirAll(dir, 0o700) }

// setOwner leaves a file the account that wrote it.
func setOwner(string) error { return nil }

// checkPrivate refuses only a path that is a link or is not a directory (dir) or regular file.
func checkPrivate(path string, dir, _ bool) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if dir && !st.IsDir() || !dir && !st.Mode().IsRegular() {
		return notPlain(path, dir)
	}
	return nil
}
