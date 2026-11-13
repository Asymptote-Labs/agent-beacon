package gateway

import "testing"

// Credentials, signed identity assertions included, are kept out of recorded headers; the
// identity, session and request headers the gateway records are not.
func TestIsSecretHeader(t *testing.T) {
	for name, want := range map[string]bool{
		"Authorization":                      true,
		"x-api-key":                          true,
		"x-goog-api-key":                     true,
		"api_key":                            true,
		"ocp-apim-subscription-key":          true,
		"cf-access-jwt-assertion":            true,
		"x-goog-iap-jwt-assertion":           true,
		"x-amzn-oidc-data":                   true,
		"x-amzn-oidc-accesstoken":            true,
		"x-forwarded-access-token":           true,
		"x-db-password":                      true,
		"x-aws-access-key":                   true,
		"cookie":                             true,
		"x-auth-request-user":                false,
		"cf-access-authenticated-user-email": false,
		"x-goog-authenticated-user-email":    false,
		"x-amzn-oidc-identity":               false,
		"x-claude-code-session-id":           false,
		"x-user-id":                          false,
		"x-request-id":                       false,
		"user-agent":                         false,
	} {
		if got := IsSecretHeader(name); got != want {
			t.Errorf("IsSecretHeader(%q) = %t, want %t", name, got, want)
		}
	}
}

// Only an address no other host can reach is loopback.
func TestLoopback(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:4029": true, "[::1]:4029": true, "localhost:4029": true, "127.0.0.2:1": true,
		"0.0.0.0:4029": false, ":4029": false, "[::]:4029": false, "10.0.0.5:4029": false,
		"gateway.internal:4029": false, "127.0.0.1": false,
	} {
		if got := Loopback(addr); got != want {
			t.Errorf("Loopback(%q) = %t, want %t", addr, got, want)
		}
	}
}
