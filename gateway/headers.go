package gateway

import "strings"

// Header names are classified twice, for two purposes whose errors cost opposite things, so each
// has its own rule.
//
//   - Which header values recorded events leave out (ClientHeaders): the broadest, matching every
//     word that may mark a credential anywhere in a name. Leaving out a header that held no secret
//     costs a record a header nobody reads; keeping one that did puts the secret in every record.
//   - Which headers may not name the caller (IsCredentialHeader): a header that carries a
//     credential or a signed assertion by the protocol that defines it, or whose name has a word
//     that marks a key, token, secret or password anywhere in it. An identity header's value is
//     written to every record as the caller (user.name, user.id), so a header named like one of
//     those (x-auth-token, x-vault-token, x-litellm-api-key) is refused. The words jwt, assertion
//     and credential are not matched in a name here, only listed in exact names
//     (cf-access-jwt-assertion): they also name the headers a verifying proxy puts a caller's
//     claims on (x-jwt-claim-sub, from Envoy's jwt_authn and Istio), which are what names the
//     caller.

// IsCredentialHeader reports whether a header may not name the caller: one that carries a
// credential or a signed assertion by the protocol that defines it (whoever holds its value is
// the caller until it expires), or one whose name has a key, token, secret or password word
// anywhere in it. Signed assertions an identity-aware proxy forwards (Cloudflare Access's
// cf-access-jwt-assertion, Google IAP's x-goog-iap-jwt-assertion, AWS ALB's x-amzn-oidc-data) are
// such headers; the identity they assert belongs in a header of its own (the proxy's email or
// user header).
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
	return containsAny(name, credentialWords[:])
}

// secretHeader reports whether a recorded event leaves out a header, by its lowercase name: one
// that may not name the caller, or one with a word that marks a signed assertion or a credential
// anywhere in its name.
func secretHeader(name string) bool {
	return credentialHeader(name) || containsAny(name, assertionWords[:])
}

// containsAny reports whether name contains any of words.
func containsAny(name string, words []string) bool {
	for _, w := range words {
		if strings.Contains(name, w) {
			return true
		}
	}
	return false
}

// credentialWords are the words that mark a header name as carrying a key, token, secret or
// password wherever they appear in it.
var credentialWords = [...]string{
	"api-key", "api_key", "apikey", "token", "secret", "password", "passwd",
	"subscription-key", "access-key", "access_key", "private-key", "private_key",
}

// assertionWords are the words that mark a header name as perhaps carrying a signed assertion or
// a credential, and that also name the headers a verifying proxy puts a caller's claims on
// (x-jwt-claim-sub): recorded events leave such headers out, but they may name the caller.
var assertionWords = [...]string{"jwt", "assertion", "credential"}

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
