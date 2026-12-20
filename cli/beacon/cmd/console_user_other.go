//go:build !windows

package cmd

// The Windows lookups are unreachable here -- their callers dispatch on runtime.GOOS -- and exist
// so those callers compile as one piece rather than being split per platform for one branch each.

func windowsActiveConsoleUser() (consoleUserInfo, bool, error) {
	return consoleUserInfo{}, false, nil
}

func windowsActiveConsoleUsers() ([]consoleUserInfo, error) {
	return nil, nil
}

func windowsRunsAsSignedInPerson() bool {
	return false
}

func windowsSetsUpOthers() (bool, error) {
	return false, nil
}

func currentWindowsUser() (consoleUserInfo, bool, error) { return consoleUserInfo{}, false, nil }
