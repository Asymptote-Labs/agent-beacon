package cmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// The Oh My Pi plugin decides which `write` calls are device calls before the mapper sees them: it
// drops the device's own re-report of a call whose write it forwards. asymptoteobserve.OMPDeviceCall
// is the authority on that decision, and the plugin's writtenDevice mirrors it. Both read this fixture, so
// a check added to one side and not the other fails here or in the plugin's test rather than
// recording a device call twice or under the name `write`. The call is read from the payload the
// way piToolCallOf reads it, before it resolves a device.
func TestOmpDeviceCallMatchesPluginFixture(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "plugins", "shared", "testdata", "omp-device-calls.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Case    string                 `json:"case"`
		Payload map[string]interface{} `json:"payload"`
		Device  string                 `json:"device"`
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("fixture has no cases")
	}
	for _, tc := range cases {
		t.Run(tc.Case, func(t *testing.T) {
			device := ""
			if dispatched, ok := asymptoteobserve.OMPDeviceCall(piToolName(tc.Payload), piToolInput(tc.Payload), firstMap(tc.Payload, "details")); ok {
				device = dispatched.Name
			}
			if device != tc.Device {
				t.Fatalf("device = %q, want %q", device, tc.Device)
			}
		})
	}
}
