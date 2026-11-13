package gateway

import "strings"

// IsSecretHeader reports whether a request header carries a credential, so an adapter leaves it
// out of Client.Headers: nothing downstream of an adapter ever needs a key or a cookie, and every
// record the pipeline writes would otherwise carry them. Signed assertions an identity-aware proxy
// forwards (Cloudflare Access's cf-access-jwt-assertion, Google IAP's x-goog-iap-jwt-assertion,
// AWS ALB's x-amzn-oidc-data) are credentials too: whoever holds one is the caller until it
// expires. The identity they assert belongs in a header of its own (the proxy's email or user
// header), which is not filtered.
func IsSecretHeader(name string) bool {
	name = strings.ToLower(name)
	switch name {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-amzn-oidc-data":
		return true
	}
	for _, s := range secretHeaderParts {
		if strings.Contains(name, s) {
			return true
		}
	}
	return false
}

// secretHeaderParts are the words that mark a header name as carrying a credential.
var secretHeaderParts = [...]string{
	"api-key", "api_key", "apikey", "token", "secret", "jwt", "assertion", "password", "passwd",
	"credential", "subscription-key", "access-key", "access_key", "private-key", "private_key",
}

// ClientHeaders copies headers for Client.Headers: names lowercased, credentials dropped, and
// values the gateway withheld (withheld != "" and equal to the value) left out, so a placeholder
// is never mistaken for the header's value.
func ClientHeaders(h map[string]string, withheld string) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		if IsSecretHeader(k) || (withheld != "" && v == withheld) {
			continue
		}
		out[strings.ToLower(k)] = v
	}
	return out
}
