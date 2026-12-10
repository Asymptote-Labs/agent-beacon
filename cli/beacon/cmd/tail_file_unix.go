//go:build !windows

package cmd

import "os"

func openTailLogFile(path string) (*os.File, error) {
	return os.Open(path)
}
