//go:build windows

package vectorcheckpoint

import (
	"os"

	"golang.org/x/sys/windows"
)

// DevInode is how Vector's device_and_inode fingerprint names the file at path on Windows: the
// volume serial number and the 64-bit file index.
func DevInode(path string) ([2]uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return [2]uint64{}, err
	}
	defer f.Close()
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil {
		return [2]uint64{}, err
	}
	return [2]uint64{uint64(info.VolumeSerialNumber), uint64(info.FileIndexHigh)<<32 | uint64(info.FileIndexLow)}, nil
}
