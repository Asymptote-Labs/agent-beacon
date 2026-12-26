//go:build !linux && !darwin && !windows

package agentproc

func inspect(int) (process, bool) { return process{}, false }

func codexProcesses() []int { return nil }

func environ(int) []string { return nil }
