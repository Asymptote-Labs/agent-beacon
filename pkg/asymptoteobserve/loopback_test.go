package asymptoteobserve

import "testing"

func TestIsLoopbackHost(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost":        true,
		"LOCALHOST:8080":   true,
		"127.0.0.1":        true,
		"127.0.0.1:8080":   true,
		"::1":              true,
		"[::1]":            true,
		"[::1]:8080":       true,
		"[localhost]":      false,
		"[127.0.0.1]":      false,
		"[::1":             false,
		"::1]":             false,
		"[[::1]]":          false,
		"example.com":      false,
		"192.168.1.1:8080": false,
	} {
		if got := IsLoopbackHost(host); got != want {
			t.Errorf("IsLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}
