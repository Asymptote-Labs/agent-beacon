//go:build !windows

package cmd

// readUserEnvironmentPath has nothing to read off Windows, where a person's PATH is not kept in
// the registry.
func readUserEnvironmentPath(string) string { return "" }
