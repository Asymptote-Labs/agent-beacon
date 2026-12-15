//go:build windows

package cmd

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// readUserEnvironment reads the environment of the person whose profile folder is home from
// HKU\<SID>\Environment: its Path and every other variable, so the Path's %VARIABLES% (pnpm's
// %PNPM_HOME%) expand to the person's values rather than SYSTEM's. The SID is found in the ProfileList by its
// ProfileImagePath. The hive is loaded while the person is signed in, which is when the scheduled
// refresh and the package install set them up; otherwise it is empty.
func readUserEnvironment(home string) userEnvironmentVars {
	if home == "" {
		return userEnvironmentVars{}
	}
	list, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return userEnvironmentVars{}
	}
	defer list.Close()
	sids, err := list.ReadSubKeyNames(-1)
	if err != nil {
		return userEnvironmentVars{}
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
			return userEnvironmentVars{}
		}
		defer env.Close()
		// Read unexpanded: their %VARIABLES% are the person's, which windowsUserBinDirs expands
		// from these values and the profile environment the child was given, not SYSTEM's.
		names, err := env.ReadValueNames(-1)
		if err != nil {
			return userEnvironmentVars{}
		}
		result := userEnvironmentVars{Vars: map[string]string{}}
		for _, name := range names {
			value, _, err := env.GetStringValue(name)
			if err != nil {
				continue
			}
			if strings.EqualFold(name, "Path") {
				result.Path = value
				continue
			}
			result.Vars[strings.ToUpper(name)] = value
		}
		return result
	}
	return userEnvironmentVars{}
}
