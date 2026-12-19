//go:build !windows

package managedtelemetry

func readMachinePolicyValue(string, string) (string, bool, error) { return "", false, nil }
