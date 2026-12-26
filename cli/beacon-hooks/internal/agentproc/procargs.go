package agentproc

import (
	"bytes"
	"encoding/binary"
)

// parseProcArgs reads macOS's kern.procargs2: the argument count, the path the program was executed
// from, padding, the arguments, then the environment. The environment is read only when asked for.
func parseProcArgs(buf []byte, withEnv bool) (executable string, args, env []string) {
	if len(buf) <= 4 {
		return "", nil, nil
	}
	count := int(int32(binary.LittleEndian.Uint32(buf)))
	path, rest, _ := bytes.Cut(buf[4:], []byte{0})
	rest = bytes.TrimLeft(rest, "\x00")
	for ; count > 0 && len(rest) > 0; count-- {
		var arg []byte
		arg, rest, _ = bytes.Cut(rest, []byte{0})
		args = append(args, string(arg))
	}
	for withEnv && len(rest) > 0 && rest[0] != 0 {
		var entry []byte
		entry, rest, _ = bytes.Cut(rest, []byte{0})
		env = append(env, string(entry))
	}
	return string(path), args, env
}
