package selfhost

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// MCP clients sign in to a remote server with OAuth 2.1: they read the protected-resource metadata
// (RFC 9728, which `beacon mcp connect` also checks before it registers the server), find the
// authorization server (RFC 8414), register themselves (RFC 7591), and run the authorization-code
// flow with PKCE. This server is all three for itself. The person approves each client in the
// browser, signed in as the admin, and chooses there whether it may write.

const (
	oauthAccessTTL            = time.Hour
	oauthRefreshTTL           = 90 * 24 * time.Hour
	authCodeTTL               = 2 * time.Minute
	maxOAuthClients           = 200
	maxRegistrationsPerClient = 16
	prefixOAuth               = "bcn_mcpa_"
)

type authCode struct {
	clientID    string
	redirectURI string
	challenge   string
	scopes      []string
	expires     time.Time
}

func (s *Server) mcpURL() string { return s.PublicURL() + "/mcp" }

func (s *Server) handleResourceMetadata(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 s.mcpURL(),
		"authorization_servers":    []string{s.PublicURL()},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{scopeMCPRead, scopeMCPWrite},
		"resource_name":            "Beacon (self-hosted)",
	})
}

func (s *Server) handleAuthServerMetadata(w http.ResponseWriter, r *http.Request) {
	base := s.PublicURL()
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                base,
		"authorization_endpoint":                base + "/oauth/authorize",
		"token_endpoint":                        base + "/oauth/token",
		"registration_endpoint":                 base + "/oauth/register",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none"},
		"scopes_supported":                      []string{scopeMCPRead, scopeMCPWrite},
	})
}

func oauthError(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

// validRedirect admits where a public client may be sent back to: https, http on loopback, or an
// application's own scheme. Schemes a browser runs or reads locally are refused.
func validRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Fragment != "" || len(raw) > 2048 {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u.Host != ""
	case "http":
		return isLoopbackHost(u.Hostname())
	case "javascript", "data", "file", "vbscript", "blob", "about", "chrome", "view-source":
		return false
	}
	return true
}

func isLoopbackHost(host string) bool {
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

// redirectAllowed reports whether a client registered redirectURI. A loopback redirect may use any
// port, since a native client binds one when it starts (RFC 8252 section 7.3).
func redirectAllowed(client OAuthClient, redirectURI string) bool {
	asked, err := url.Parse(redirectURI)
	if err != nil {
		return false
	}
	for _, registered := range client.RedirectURIs {
		if registered == redirectURI {
			return true
		}
		known, err := url.Parse(registered)
		if err != nil || known.Scheme != "http" || asked.Scheme != "http" {
			continue
		}
		if isLoopbackHost(known.Hostname()) && known.Hostname() == asked.Hostname() && known.Path == asked.Path && known.RawQuery == asked.RawQuery {
			return true
		}
	}
	return false
}

func (s *Server) handleOAuthRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		oauthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST only")
		return
	}
	var req struct {
		ClientName   string   `json:"client_name"`
		RedirectURIs []string `json:"redirect_uris"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.RedirectURIs) == 0 || len(req.RedirectURIs) > 10 {
		oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", "between one and ten redirect_uris are required")
		return
	}
	for _, redirect := range req.RedirectURIs {
		if !validRedirect(redirect) {
			oauthError(w, http.StatusBadRequest, "invalid_redirect_uri", "a redirect URI must be https, http on loopback, or an application scheme")
			return
		}
	}
	client, err := s.store.registerClient(req.ClientName, req.RedirectURIs, clientAddr(r), s.now())
	if errors.Is(err, errRegistrationLimit) {
		oauthError(w, http.StatusTooManyRequests, "temporarily_unavailable", err.Error())
		return
	}
	if err != nil {
		oauthError(w, http.StatusServiceUnavailable, "temporarily_unavailable", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id":                  client.ID,
		"client_id_issued_at":        client.CreatedAt.Unix(),
		"client_name":                client.Name,
		"redirect_uris":              client.RedirectURIs,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
}

// authorizeRequest is an authorization request that passed every check the approval page relies on.
type authorizeRequest struct {
	client      OAuthClient
	redirectURI string
	state       string
	challenge   string
	// offerWrite is whether the client asked for write access (or named no scope at all).
	offerWrite bool
}

// parseAuthorize validates an authorization request. Until the client and its redirect URI are
// known to match, a problem is shown to the person and never sent to the redirect URI.
func (s *Server) parseAuthorize(values url.Values) (authorizeRequest, string) {
	client, ok := s.store.client(values.Get("client_id"), s.now())
	if !ok {
		return authorizeRequest{}, "This app is not registered with this server. Start the connection again from the app."
	}
	req := authorizeRequest{client: client, redirectURI: values.Get("redirect_uri"), state: values.Get("state"), challenge: values.Get("code_challenge")}
	if req.redirectURI == "" && len(client.RedirectURIs) == 1 {
		req.redirectURI = client.RedirectURIs[0]
	}
	switch {
	case !redirectAllowed(client, req.redirectURI):
		return authorizeRequest{}, "The app asked to be sent back to an address it did not register."
	case values.Get("response_type") != "code":
		return authorizeRequest{}, "The app asked for a sign-in this server does not offer."
	case values.Get("code_challenge_method") != "S256" || len(req.challenge) < 32 || len(req.challenge) > 128:
		return authorizeRequest{}, "The app did not send a PKCE challenge, which this server requires."
	case len(req.state) > 1024:
		return authorizeRequest{}, "The app sent a state value that is too long."
	}
	scopes := strings.Fields(values.Get("scope"))
	req.offerWrite = len(scopes) == 0
	for _, scope := range scopes {
		if scope == scopeMCPWrite {
			req.offerWrite = true
		}
	}
	return req, ""
}

func redirectWith(redirectURI string, params map[string]string) string {
	u, err := url.Parse(redirectURI)
	if err != nil {
		return redirectURI
	}
	query := u.Query()
	for key, value := range params {
		if value != "" {
			query.Set(key, value)
		}
	}
	u.RawQuery = query.Encode()
	return u.String()
}

func (s *Server) handleOAuthAuthorize(w http.ResponseWriter, r *http.Request) {
	session, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil || !equalSecret(r.PostForm.Get("csrf"), session.csrf) {
			s.renderStatus(w, r, http.StatusForbidden, "Request refused", "This form expired. Go back and try again.")
			return
		}
	}
	values := r.URL.Query()
	if r.Method == http.MethodPost {
		values = r.PostForm
	}
	req, problem := s.parseAuthorize(values)
	if problem != "" {
		s.renderStatus(w, r, http.StatusBadRequest, "Cannot connect this app", problem)
		return
	}
	if r.Method != http.MethodPost {
		s.renderOAuthApproval(w, r, session, req, values)
		return
	}
	if r.PostForm.Get("action") != "approve" {
		http.Redirect(w, r, redirectWith(req.redirectURI, map[string]string{"error": "access_denied", "state": req.state}), http.StatusSeeOther)
		return
	}
	scopes := []string{scopeMCPRead}
	if req.offerWrite && r.PostForm.Get("write") == "on" {
		scopes = append(scopes, scopeMCPWrite)
	}
	code := randomString(32)
	s.mu.Lock()
	s.authCodes[hashSecret(code)] = &authCode{
		clientID:    req.client.ID,
		redirectURI: req.redirectURI,
		challenge:   req.challenge,
		scopes:      scopes,
		expires:     s.now().Add(authCodeTTL),
	}
	s.mu.Unlock()
	http.Redirect(w, r, redirectWith(req.redirectURI, map[string]string{"code": code, "state": req.state}), http.StatusSeeOther)
}

func (s *Server) handleOAuthToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		oauthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST only")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		_, _ = io.Copy(io.Discard, r.Body)
		oauthError(w, http.StatusBadRequest, "invalid_request", "the body is not a form")
		return
	}
	form := r.PostForm
	now := s.now()
	switch form.Get("grant_type") {
	case "authorization_code":
		key := hashSecret(form.Get("code"))
		s.mu.Lock()
		code := s.authCodes[key]
		delete(s.authCodes, key)
		s.mu.Unlock()
		switch {
		case code == nil || now.After(code.expires):
			oauthError(w, http.StatusBadRequest, "invalid_grant", "the authorization code is not valid")
		case code.clientID != form.Get("client_id") || code.redirectURI != form.Get("redirect_uri"):
			oauthError(w, http.StatusBadRequest, "invalid_grant", "the client or redirect URI does not match the authorization")
		case !equalSecret(s256(form.Get("code_verifier")), code.challenge):
			oauthError(w, http.StatusBadRequest, "invalid_grant", "the code verifier does not match")
		default:
			s.issueOAuthTokens(w, code.clientID, "grant_"+randomString(9), code.scopes)
		}
	case "refresh_token":
		refresh, ok := s.store.credential(form.Get("refresh_token"), now, kindRefresh)
		if !ok || (form.Get("client_id") != "" && form.Get("client_id") != refresh.ClientID) {
			oauthError(w, http.StatusBadRequest, "invalid_grant", "the refresh token is not valid")
			return
		}
		// Rotation: the old refresh token stops working, the grant goes on.
		s.store.retire(refresh.ID, now)
		s.issueOAuthTokens(w, refresh.ClientID, refresh.Grant, refresh.Scopes)
	default:
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "authorization_code and refresh_token are supported")
	}
}

func (s *Server) issueOAuthTokens(w http.ResponseWriter, clientID, grant string, scopes []string) {
	name := "MCP client"
	if client, ok := s.store.client(clientID, s.now()); ok && client.Name != "" {
		name = client.Name
	}
	now := s.now()
	access, _, err := s.store.mint(kindOAuth, prefixOAuth, name, scopes, oauthAccessTTL, clientID, grant, now)
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error", "could not store the token")
		return
	}
	refresh, _, err := s.store.mint(kindRefresh, prefixRefresh, name, scopes, oauthRefreshTTL, clientID, grant, now)
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error", "could not store the token")
		return
	}
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  access,
		"token_type":    "Bearer",
		"expires_in":    int(oauthAccessTTL / time.Second),
		"refresh_token": refresh,
		"scope":         strings.Join(scopes, " "),
	})
}
