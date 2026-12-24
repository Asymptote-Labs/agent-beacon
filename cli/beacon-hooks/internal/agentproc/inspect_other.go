//go:build !linux && !darwin && !windows

package agentproc

func inspect(int) (process, bool) { return process{}, false }
