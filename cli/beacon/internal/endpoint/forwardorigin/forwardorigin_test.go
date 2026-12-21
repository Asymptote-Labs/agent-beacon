package forwardorigin

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/vectorcheckpoint"
)

type recorded struct {
	origin  *vectorcheckpoint.Origin
	running bool
	err     error
}

func (r recorded) cloud(bool) (*vectorcheckpoint.Origin, bool, error) {
	return r.origin, r.running, r.err
}

func (r recorded) sentinel() (*vectorcheckpoint.Origin, bool, error) {
	return r.origin, r.running, r.err
}

// Every forwarder sends a file from the latest start any of them recorded in it, and a file none
// recorded whole. A forwarder that reads another log does not count, a user-mode endpoint has no
// Sentinel forwarder, and a forwarder whose start cannot be read, or was never recorded, makes
// what was sent unknown.
func TestSentIsWhereEveryForwarderBegins(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "runtime.jsonl")
	archive := logPath + ".1"
	for path, data := range map[string]string{archive: "{\"a\":1}\n{\"a\":2}\n", logPath: "{\"b\":1}\n"} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := vectorcheckpoint.RetainedFiles(logPath)
	if err != nil || len(files) != 2 {
		t.Fatalf("files = %v, %v", files, err)
	}
	origin := func(starts ...int64) *vectorcheckpoint.Origin {
		o := &vectorcheckpoint.Origin{LogPath: logPath, Starts: map[uint64]int64{}}
		for i, start := range starts {
			o.Starts[files[i].Checksum] = start
		}
		return o
	}
	none := recorded{}
	for name, tc := range map[string]struct {
		cloud, sentinel recorded
		userMode        bool
		want            map[string]int64
		ok              bool
	}{
		"no forwarder":                {none, none, false, nil, true},
		"Beacon Cloud":                {recorded{origin: origin(8), running: true}, none, false, map[string]int64{archive: 8}, true},
		"the later of two starts":     {recorded{origin: origin(8), running: true}, recorded{origin: origin(16, 8), running: true}, false, map[string]int64{archive: 16, logPath: 8}, true},
		"another log":                 {recorded{origin: &vectorcheckpoint.Origin{LogPath: filepath.Join(dir, "other.jsonl")}, running: true}, none, false, nil, true},
		"no Sentinel in user mode":    {none, recorded{err: errors.New("permission denied")}, true, nil, true},
		"Sentinel's state unreadable": {none, recorded{err: errors.New("permission denied")}, false, nil, false},
		"a start never recorded":      {recorded{running: true}, none, false, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			savedCloud, savedSentinel := cloudOrigin, sentinelOrigin
			cloudOrigin, sentinelOrigin = tc.cloud.cloud, tc.sentinel.sentinel
			t.Cleanup(func() { cloudOrigin, sentinelOrigin = savedCloud, savedSentinel })
			from, ok := Sent(logPath, tc.userMode)
			if ok != tc.ok || len(from)+len(tc.want) > 0 && !reflect.DeepEqual(from, tc.want) {
				t.Fatalf("Sent = %v, %t; want %v, %t", from, ok, tc.want, tc.ok)
			}
		})
	}
}
