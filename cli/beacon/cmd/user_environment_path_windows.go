//go:build windows

package cmd

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// readUserEnvironmentPath reads the Path of the person whose profile folder is home from their own
// environment, HKU\<SID>\Environment. The SID is found in the ProfileList by its
// ProfileImagePath. The hive is loaded while the person is signed in, which is when the scheduled
// refresh and the package install set them up; otherwise it is empty.
func readUserEnvironmentPath(home string) string {
	if home == "" {
		return ""
	}
	list, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return ""
	}
	defer list.Close()
	sids, err := list.ReadSubKeyNames(-1)
	if err != nil {
		return ""
	}
	for _, sid := range sids {
		profile, err := registry.OpenKey(list, sid, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		image, _, err := profile.GetStringValue("ProfileImagePath")
		profile.Close()
		if err != nil {
			continue
		}
		if expanded, err := registry.ExpandString(image); err == nil {
			image = expanded
		}
		if !strings.EqualFold(filepath.Clean(image), filepath.Clean(home)) {
			continue
		}
		env, err := registry.OpenKey(registry.USERS, sid+`\Environment`, registry.QUERY_VALUE)
		if err != nil {
			return ""
		}
		defer env.Close()
		// Read unexpanded: its %VARIABLES% are the person's, which windowsUserBinDirs expands from
		// the profile environment the child was given, not SYSTEM's.
		path, _, err := env.GetStringValue("Path")
		if err != nil {
			return ""
		}
		return path
	}
	return ""
}
