package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Config is the settings file the installed daemon runs from (`beacon-netd --config <path>`).
// `beacon endpoint proxy` writes it into the daemon's state directory.
type Config struct {
	// Hosts are the hosts to decrypt; a leading dot also matches every host under it.
	Hosts []string `json:"hosts"`
	// CADir holds the proxy's CA, created when missing.
	CADir string `json:"ca_dir"`
	// LogPath is the runtime log the events are appended to.
	LogPath string `json:"log_path"`
	// RotateBytes rotates the log past this size; zero is the collector's default.
	RotateBytes int64 `json:"rotate_bytes,omitempty"`
	// ExcerptPlan is the rule store's excerpt plan, which says what of a cut text to keep.
	ExcerptPlan string `json:"excerpt_plan,omitempty"`
	// LaunchdSocket names the socket entry of the daemon's launchd job to listen on. launchd holds
	// it while the job is loaded, so no other account can take the port between runs.
	LaunchdSocket string `json:"launchd_socket,omitempty"`
	SystemdSocket bool   `json:"systemd_socket,omitempty"`
	// Listen is the loopback address to bind when there is no launchd socket.
	Listen string `json:"listen,omitempty"`
}

// defaultRotateBytes is the collector's runtime log rotation size.
const defaultRotateBytes = 10 << 20

// loadConfig reads a settings file, refusing one with unknown fields or missing settings, so a
// file written by a newer CLI fails loudly rather than running with parts ignored.
func loadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("%s: %w", path, err)
	}
	switch {
	case len(c.Hosts) == 0:
		return Config{}, fmt.Errorf("%s: no hosts", path)
	case !filepath.IsAbs(c.CADir):
		return Config{}, fmt.Errorf("%s: ca_dir must be an absolute path", path)
	case !filepath.IsAbs(c.LogPath):
		return Config{}, fmt.Errorf("%s: log_path must be an absolute path", path)
	case c.SystemdSocket && (c.Listen != "" || c.LaunchdSocket != ""):
		return Config{}, errors.New(path + ": systemd_socket cannot be combined with another listener")
	case !c.SystemdSocket && c.LaunchdSocket == "" && c.Listen == "":
		return Config{}, errors.New(path + ": neither launchd_socket nor listen")
	case c.RotateBytes < 0:
		return Config{}, fmt.Errorf("%s: rotate_bytes is negative", path)
	}
	if c.RotateBytes == 0 {
		c.RotateBytes = defaultRotateBytes
	}
	return c, nil
}
