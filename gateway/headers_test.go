package gateway

import (
	"strings"
	"testing"
)

// Recorded headers leave out every header that may carry a credential, judged broadly by its
// name. A header that carries a credential or a signed assertion by definition, or one with a key,
// token, secret or password word anywhere in its name, is refused as an identity header, whose
// value every record would carry as the caller; a verified claim's header (Envoy's and Istio's
// x-jwt-claim-*) can name the caller. Every header refused as identity is also left out of records.
func TestHeaderClassifiers(t *testing.T) {
	for name, want := range map[string]struct{ dropped, credential bool }{
		"Authorization":             {true, true},
		"proxy-authorization":       {true, true},
		"cookie":                    {true, true},
		"x-api-key":                 {true, true},
		"x-goog-api-key":            {true, true},
		"ocp-apim-subscription-key": {true, true},
		"cf-access-jwt-assertion":   {true, true},
		"X-Goog-Iap-Jwt-Assertion":  {true, true},
		"x-amzn-oidc-data":          {true, true},
		"x-amzn-oidc-accesstoken":   {true, true},
		"x-forwarded-access-token":  {true, true},

		"api_key":                 {true, true},
		"x-db-password":           {true, true},
		"x-aws-access-key":        {true, true},
		"x-foo-token":             {true, true},
		"x-auth-token":            {true, true},
		"X-Vault-Token":           {true, true},
		"x-ms-token-aad-id-token": {true, true},
		"x-litellm-api-key":       {true, true},
		"x-client-secret":         {true, true},

		"x-jwt-claim-sub":    {true, false},
		"X-Jwt-Claim-Email":  {true, false},
		"x-jwt-payload":      {true, false},
		"x-user-credential":  {true, false},
		"x-saml-assertion":   {true, false},
		"x-jwt-claim-groups": {true, false},

		"x-auth-request-user":                {false, false},
		"cf-access-authenticated-user-email": {false, false},
		"x-goog-authenticated-user-email":    {false, false},
		"x-amzn-oidc-identity":               {false, false},
		"x-claude-code-session-id":           {false, false},
		"x-user-id":                          {false, false},
		"x-request-id":                       {false, false},
		"user-agent":                         {false, false},
	} {
		_, kept := ClientHeaders(map[string]string{name: "v"}, "")[strings.ToLower(name)]
		credential := IsCredentialHeader(name)
		if kept == want.dropped || credential != want.credential {
			t.Errorf("%q: recorded %t, refused as identity %t; want recorded %t, refused %t", name, kept, credential, !want.dropped, want.credential)
		}
		if credential && kept {
			t.Errorf("%q is refused as identity but recorded", name)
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
