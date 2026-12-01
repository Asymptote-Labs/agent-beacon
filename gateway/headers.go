package gateway

import "strings"

// Header names are classified twice, for two purposes whose errors cost opposite things, so each
// has its own rule. One classifier serving both refused the documented way to name a caller.
//
//   - Which header values recorded events leave out (ClientHeaders): broad, matching words anywhere
//     in a name. Leaving out a header that held no secret costs a record a header nobody reads;
//     keeping one that did puts the secret in every record.
//   - Which headers may not name the caller (IsCredentialHeader): narrow and exact. An identity
//     header is configured by the operator and recorded with every call, so only a header that
//     carries a credential by definition is refused; refusing one by its look (x-jwt-claim-sub, the
//     verified claim Envoy's jwt_authn and Istio put on a header) refused a valid configuration.

// IsCredentialHeader reports whether a header is one that carries a credential or a signed
// assertion by the protocol that defines it: whoever holds its value is the caller until it
// expires, so it can never be an identity header. Signed assertions an identity-aware proxy
// forwards (Cloudflare Access's cf-access-jwt-assertion, Google IAP's x-goog-iap-jwt-assertion,
// AWS ALB's x-amzn-oidc-data) are such headers; the identity they assert belongs in a header of
// its own (the proxy's email or user header). The names are listed exactly: a header only named
// like a credential is the operator's to name.
func IsCredentialHeader(name string) bool { return credentialHeader(strings.ToLower(name)) }

// credentialHeader is IsCredentialHeader for a lowercase name.
func credentialHeader(name string) bool {
	switch name {
	case "authorization", "proxy-authorization", "cookie", "set-cookie",
		// Provider and gateway API keys.
		"x-api-key", "api-key", "x-goog-api-key", "x-portkey-api-key", "ocp-apim-subscription-key",
		// Identity-aware proxies' signed assertions, tokens and secrets.
		"cf-access-jwt-assertion", "cf-access-token", "cf-access-client-secret",
		"x-goog-iap-jwt-assertion", "x-amzn-oidc-data", "x-amzn-oidc-accesstoken",
		"x-forwarded-access-token", "x-auth-request-access-token", "x-amz-security-token":
		return true
	}
	return false
}

// secretHeader reports whether a recorded event leaves out a header, by its lowercase name: a
// credential header, or one with a word that marks a credential anywhere in its name.
func secretHeader(name string) bool {
	if credentialHeader(name) {
		return true
	}
	for _, s := range secretHeaderParts {
		if strings.Contains(name, s) {
			return true
		}
	}
	return false
}

// secretHeaderParts are the words that mark a header name as perhaps carrying a credential.
var secretHeaderParts = [...]string{
	"api-key", "api_key", "apikey", "token", "secret", "jwt", "assertion", "password", "passwd",
	"credential", "subscription-key", "access-key", "access_key", "private-key", "private_key",
}

// ClientHeaders copies headers for Client.Headers: names lowercased, any that may carry a
// credential dropped (nothing downstream of an adapter ever needs a key or a cookie, and every
// record the pipeline writes would otherwise carry them), and values the gateway withheld
// (withheld != "" and equal to the value) left out, so a placeholder is never mistaken for the
// header's value.
func ClientHeaders(h map[string]string, withheld string) map[string]string {
	out := make(map[string]string, len(h))
	for k, v := range h {
		k = strings.ToLower(k)
		if secretHeader(k) || (withheld != "" && v == withheld) {
			continue
		}
		out[k] = v
	}
	return out
}
