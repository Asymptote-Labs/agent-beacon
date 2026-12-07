package hookcmd

import "testing"

func TestExecutableIsTheProgramTheRuntimeStarts(t *testing.T) {
	for command, want := range map[string]string{
		"'/opt/beacon hooks/beacon-hooks' --platform cortex pre-tool":                    "/opt/beacon hooks/beacon-hooks",
		`& 'C:\Program Files\Beacon\beacon-hooks.exe' --platform cortex pre-tool`:        `C:\Program Files\Beacon\beacon-hooks.exe`,
		`"C:\Beacon\beacon-hooks.exe" --platform junie stop`:                             `C:\Beacon\beacon-hooks.exe`,
		"env BEACON_ENDPOINT_MODE=1 /usr/local/bin/beacon-hooks --platform hermes stop":  "/usr/local/bin/beacon-hooks",
		"BEACON_ENDPOINT_LOG=/tmp/l.jsonl /usr/local/bin/beacon-hooks --platform x stop": "/usr/local/bin/beacon-hooks",
		"":    "",
		"env": "",
	} {
		if got := Executable(command); got != want {
			t.Errorf("Executable(%q) = %q, want %q", command, got, want)
		}
	}
}
