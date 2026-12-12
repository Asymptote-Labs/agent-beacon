//go:build !unix

package shareauto

// markerOpenFlags adds nothing off Unix, where a marker cannot be a FIFO that blocks an open.
const markerOpenFlags = 0
