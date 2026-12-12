package mcpserver

import (
	"crypto/subtle"
	"net/http"
	"strings"
)

// MinHTTPTokenLength is the shortest secret the HTTP transport accepts from --token-env. A
// generated token is 43 characters (256 bits, base64url).
const MinHTTPTokenLength = 32

// RequireBearer lets a request to /mcp through only when it carries
// `Authorization: Bearer <token>`, compared in constant time. The loopback address keeps other
// machines out but not other accounts on this one, and every tool answers from the serving
// account's runtime log and approved memory, so the secret is what keeps those accounts out.
// /health answers without it: it says only that a server is listening.
func RequireBearer(token string, next http.Handler) http.Handler {
	want := []byte(token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			next.ServeHTTP(w, r)
			return
		}
		got, ok := bearerToken(r.Header.Get("Authorization"))
		if !ok || len(want) == 0 || subtle.ConstantTimeCompare([]byte(got), want) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="beacon-mcp"`)
			writeHTTPError(w, http.StatusUnauthorized, "missing or invalid bearer token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func bearerToken(header string) (string, bool) {
	scheme, value, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	value = strings.TrimSpace(value)
	return value, value != ""
}
