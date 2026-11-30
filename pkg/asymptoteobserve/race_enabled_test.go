//go:build race

package asymptoteobserve

// raceEnabled reports whether the race detector is on, which slows code down by a factor that
// depends on what it does: timing tests skip.
const raceEnabled = true
