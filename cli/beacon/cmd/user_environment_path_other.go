//go:build !windows

package cmd

// readUserEnvironment has nothing to read off Windows, where a person's PATH is not kept in the
// registry.
func readUserEnvironment(string) userEnvironmentVars { return userEnvironmentVars{} }
