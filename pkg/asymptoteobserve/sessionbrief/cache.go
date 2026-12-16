// Package sessionbrief shares the per-account consent and cache format between the CLI and hook.
package sessionbrief

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/accounthome"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/filelock"
)

const (
	MaxBytes      = 1200
	MaxAge        = time.Hour
	Header        = "[beacon] Last session here: "
	DisableMarker = ".beacon-context-off"
	settingsLimit = 64 * 1024
)

// AccountDirectory ignores HOME and other environment overrides from a repository or hook.
func AccountDirectory() string {
	home, err := accounthome.Dir()
	if err != nil || !filepath.IsAbs(home) {
		return ""
	}
	dir := home
	for _, part := range []string{".beacon", "endpoint"} {
		dir = filepath.Join(dir, part)
		if info, err := os.Lstat(dir); err == nil {
			if !info.IsDir() {
				return ""
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return ""
		}
	}
	return dir
}

// Repository identifies the local checkout, never another clone with the same remote.
func Repository(directory string) (string, error) {
	absolute, err := filepath.Abs(directory)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("not a directory: %s", directory)
	}
	for dir := resolved; ; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return dir, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		if filepath.Dir(dir) == dir {
			return "", nil
		}
	}
}

type Settings struct {
	Projects map[string]bool `json:"projects"`
}

func Load(dir string) (Settings, error) {
	var s Settings
	if dir == "" {
		return s, nil
	}
	data, _, err := readRegular(filepath.Join(dir, "context.json"), settingsLimit)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return Settings{}, err
	}
	return s, nil
}

func Set(dir, repo string, enabled bool) error {
	if dir == "" {
		return errors.New("cannot resolve account context settings")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, "context.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	lock, err := filelock.Exclusive(f)
	if err != nil {
		return err
	}
	defer lock.Release()
	s, err := Load(dir)
	if err != nil {
		return err
	}
	if s.Projects == nil {
		s.Projects = map[string]bool{}
	}
	if enabled {
		s.Projects[repo] = true
	} else {
		delete(s.Projects, repo)
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if len(data) > settingsLimit {
		return errors.New("context settings exceed size limit")
	}
	return replace(filepath.Join(dir, "context.json"), data)
}

// Vetoed tests only for existence. A repo can veto the brief, but no repo file grants consent.
func Vetoed(repo string) bool {
	_, err := os.Lstat(filepath.Join(repo, DisableMarker))
	return !errors.Is(err, os.ErrNotExist)
}

func cachePath(dir, repo string) string {
	return filepath.Join(dir, "context", fmt.Sprintf("%x.md", sha256.Sum256([]byte(repo))))
}

// Read returns exactly what may be sent, or empty if consent, checkout or cache cannot be verified.
// Check the small settings file before touching the checkout, so by default the hook stops there.
func Read(dir, cwd string, now time.Time) string {
	if !filepath.IsAbs(cwd) {
		return ""
	}
	s, err := Load(dir)
	if err != nil || len(s.Projects) == 0 {
		return ""
	}
	repo, err := Repository(cwd)
	if err != nil || !s.Projects[repo] || Vetoed(repo) {
		return ""
	}
	path := cachePath(dir, repo)
	if info, err := os.Lstat(filepath.Dir(path)); err != nil || !info.IsDir() {
		return ""
	}
	data, at, err := readRegular(path, MaxBytes)
	if age := now.Sub(at); err != nil || age < 0 || age > MaxAge || !valid(string(data)) {
		return ""
	}
	return string(data)
}

// Write publishes a fresh snapshot atomically. An empty brief removes the old snapshot.
func Write(dir, repo, text string) error {
	if dir == "" {
		return errors.New("cannot resolve account context cache")
	}
	path := cachePath(dir, repo)
	parent := filepath.Dir(path)
	if err := os.Mkdir(parent, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if info, err := os.Lstat(parent); err != nil || !info.IsDir() {
		return errors.New("context cache is not an account directory")
	}
	if text == "" {
		if err := os.Remove(path); !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if !valid(text) {
		return errors.New("invalid context brief")
	}
	return replace(path, []byte(text))
}

func valid(text string) bool {
	return len(text) <= MaxBytes && utf8.ValidString(text) && strings.HasPrefix(text, Header) && strings.HasSuffix(text, "\n")
}

func readRegular(path string, limit int) ([]byte, time.Time, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, time.Time{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > int64(limit) {
		return nil, time.Time{}, fmt.Errorf("invalid context file: %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, time.Time{}, err
	}
	if !os.SameFile(info, opened) {
		return nil, time.Time{}, fmt.Errorf("context file changed while opening: %s", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if len(data) > limit {
		return nil, time.Time{}, fmt.Errorf("context file exceeds size limit: %s", path)
	}
	return data, opened.ModTime(), err
}

func replace(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".context-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
