package supplychain

import (
	"sort"
	"time"
)

// Sighting is where and when a recorded command installed a package.
type Sighting struct {
	Time    time.Time `json:"time"`
	Harness string    `json:"harness,omitempty"`
	Session string    `json:"session,omitempty"`
}

// Recorded is one distinct package that recorded commands installed.
type Recorded struct {
	Package Package
	// Installs is how many recorded commands installed it. Events of one tool call (a runtime's
	// pre-tool record and its result, say) count once when the runtime names the call.
	Installs int
	First    Sighting
	Last     Sighting
}

// Recorder collects the packages a log's commands install, one entry per distinct package.
type Recorder struct {
	env   Environment
	byKey map[string]*Recorded
	order []string
	calls map[string]bool
	// Commands is how many commands were read, and Incomplete how many of them were not read
	// to their end.
	Commands, Incomplete int
}

// NewRecorder returns an empty Recorder that reads registry settings from env (FromLine).
func NewRecorder(env Environment) *Recorder {
	return &Recorder{env: env, byKey: map[string]*Recorded{}, calls: map[string]bool{}}
}

// Add reads one recorded command line, run in workingDir ("" when the record names none). When
// that directory is not named or is not on this machine its project config cannot be read, so
// every npm, PyPI and cargo package is held back (Environment.DirUnknown). call names the tool call it belongs to ("" when the runtime names
// none): a call already read is not read again, so its packages are counted once.
func (r *Recorder) Add(command, workingDir string, seen Sighting, call string) {
	if call != "" {
		if r.calls[call] {
			return
		}
		r.calls[call] = true
	}
	env := r.env
	env.Registries.WorkingDir = workingDir
	env.DirUnknown = workingDir == "" || !isDir(workingDir)
	line := FromLine(command, env)
	r.Commands++
	if line.Incomplete {
		r.Incomplete++
	}
	for _, p := range line.Packages {
		p.Command = 0
		key := recordedKey(p)
		rec, ok := r.byKey[key]
		if !ok {
			rec = &Recorded{Package: p, First: seen, Last: seen}
			r.byKey[key] = rec
			r.order = append(r.order, key)
		}
		rec.Installs++
		if seen.Time.Before(rec.First.Time) {
			rec.First = seen
		}
		if !seen.Time.Before(rec.Last.Time) {
			rec.Last = seen
		}
	}
}

// recordedKey is what makes two installs the same package: the ecosystem and the package URL,
// whatever spelling of the public registry the install named; or, for a package that is not sent,
// the spec, the registry and why, so a private package never merges with a public one.
func recordedKey(p Package) string {
	if p.PURL != "" {
		return p.Ecosystem + "\x00" + p.PURL
	}
	return p.Ecosystem + "\x00\x00" + p.Spec + "\x00" + p.Registry + "\x00" + p.Skipped
}

// Recorded returns every distinct package, most recently installed first.
func (r *Recorder) Recorded() []Recorded {
	out := make([]Recorded, 0, len(r.order))
	for _, key := range r.order {
		out = append(out, *r.byKey[key])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Last.Time.After(out[j].Last.Time) })
	return out
}
