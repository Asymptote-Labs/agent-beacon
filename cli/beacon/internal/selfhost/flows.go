package selfhost

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/asymptote"
)

// The CLI's two browser flows, `beacon login` and system-mode `beacon endpoint connect`, are the
// same PKCE round trip (internal/auth): the CLI registers a challenge and its loopback port, opens
// the approval page with only the state and the port, and redeems the one-time code the page's
// redirect delivers together with the verifier that never left its process.

const (
	flowLogin         = "login"
	flowEnroll        = "enroll"
	flowTTL           = 10 * time.Minute
	maxFlows          = 256
	maxFlowsPerClient = 16
	cliTokenTTL       = 90 * 24 * time.Hour
	// maxMCPTokens is how many personal MCP tokens can be active at once, as on Beacon Cloud.
	maxMCPTokens = 25
)

type flow struct {
	kind      string
	addr      string
	state     string
	challenge string
	port      int
	scopes    []string
	client    string
	device    asymptote.DeviceInfo
	created   time.Time
	// codeHash is set when the admin approves: the hash of the one-time exchange code.
	codeHash   string
	approvedAt time.Time
}

type flowInit struct {
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
	State               string `json:"state"`
	RedirectPort        int    `json:"redirect_port"`
	Client              struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		OS      string `json:"os"`
		Arch    string `json:"arch"`
	} `json:"client"`
	Scopes []string             `json:"scopes"`
	Device asymptote.DeviceInfo `json:"device"`
}

type flowExchange struct {
	ExchangeCode string `json:"exchange_code"`
	State        string `json:"state"`
	CodeVerifier string `json:"code_verifier"`
}

var errFlowLimit = errors.New("too many pending approvals, try again later")

func (s *Server) startFlow(kind, addr string, req flowInit) error {
	switch {
	case req.CodeChallengeMethod != "S256":
		return errors.New("code_challenge_method must be S256")
	case len(req.CodeChallenge) < 32 || len(req.CodeChallenge) > 128:
		return errors.New("code_challenge is missing or malformed")
	case len(req.State) < 16 || len(req.State) > 256:
		return errors.New("state is missing or malformed")
	case req.RedirectPort < 1 || req.RedirectPort > 65535:
		return errors.New("redirect_port is not a port")
	case kind == flowEnroll && strings.TrimSpace(req.Device.InstallID) == "":
		return errors.New("device.install_id is required")
	}
	f := &flow{
		kind:      kind,
		addr:      addr,
		state:     req.State,
		challenge: req.CodeChallenge,
		port:      req.RedirectPort,
		device:    req.Device,
		created:   s.now(),
		client:    clip(strings.TrimSpace(req.Client.Name+" "+req.Client.Version+" "+req.Client.OS+"/"+req.Client.Arch), 120),
	}
	if kind == flowLogin {
		f.scopes = grantable(req.Scopes)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Both init endpoints are public. Bound each peer's pending requests together,
	// and never discard a live approval to admit another request.
	pending := 0
	for key, existing := range s.flows {
		if f.created.Sub(existing.created) > flowTTL {
			delete(s.flows, key)
		} else if existing.addr == addr {
			pending++
		}
	}
	if _, taken := s.flows[req.State]; taken {
		return errors.New("state is already in use")
	}
	if pending >= maxFlowsPerClient || len(s.flows) >= maxFlows {
		return errFlowLimit
	}
	s.flows[req.State] = f
	return nil
}

// grantable keeps the scopes this server knows, in the CLI's order.
func grantable(asked []string) []string {
	var out []string
	for _, scope := range cliScopes {
		for _, want := range asked {
			if want == scope {
				out = append(out, scope)
				break
			}
		}
	}
	return out
}

// pendingFlow is the flow an approval page is about, or an explanation of why there is none.
func (s *Server) pendingFlow(kind, state string, port int) (flow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.flows[state]
	switch {
	case f == nil || f.kind != kind || s.now().Sub(f.created) > flowTTL:
		return flow{}, errors.New("This link has expired or was already used. Run the command again in your terminal.")
	case f.port != port:
		return flow{}, errors.New("This link does not match the request your terminal made. Run the command again.")
	}
	return *f, nil
}

// approveFlow records the admin's approval and returns the one-time code for the CLI's callback.
func (s *Server) approveFlow(kind, state string) (code string, port int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.flows[state]
	if f == nil || f.kind != kind || s.now().Sub(f.created) > flowTTL {
		return "", 0, errors.New("the request expired")
	}
	code = randomString(32)
	f.codeHash = hashSecret(code)
	f.approvedAt = s.now()
	return code, f.port, nil
}

func (s *Server) cancelFlow(kind, state string) (port int, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.flows[state]
	if f == nil || f.kind != kind {
		return 0, false
	}
	delete(s.flows, state)
	return f.port, true
}

// redeemFlow exchanges an approved flow's code and verifier for the flow itself, once. Any attempt
// that names the flow ends it, right or wrong.
func (s *Server) redeemFlow(kind string, req flowExchange) (flow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.flows[req.State]
	if f == nil || f.kind != kind {
		return flow{}, errors.New("unknown or expired request")
	}
	delete(s.flows, req.State)
	switch {
	case s.now().Sub(f.created) > flowTTL:
		return flow{}, errors.New("the request expired")
	case f.codeHash == "":
		return flow{}, errors.New("the request was not approved")
	case !equalSecret(hashSecret(req.ExchangeCode), f.codeHash):
		return flow{}, errors.New("the exchange code is not valid")
	case !equalSecret(s256(req.CodeVerifier), f.challenge):
		return flow{}, errors.New("the code verifier does not match")
	}
	return *f, nil
}

func s256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// callbackURL is where the CLI listens for the outcome: always this machine's loopback, on the
// port the CLI registered when it started the flow.
func callbackURL(port int, state, code, failure string) string {
	query := url.Values{"state": {state}}
	if code != "" {
		query.Set("exchange_code", code)
	}
	if failure != "" {
		query.Set("error", failure)
	}
	return fmt.Sprintf("http://127.0.0.1:%d/callback?%s", port, query.Encode())
}

func (s *Server) initFlow(w http.ResponseWriter, r *http.Request, kind string) {
	var req flowInit
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.startFlow(kind, clientAddr(r), req); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errFlowLimit) {
			status = http.StatusTooManyRequests
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "pending"})
}

// --- beacon login

func (s *Server) handleLoginInit(w http.ResponseWriter, r *http.Request) {
	s.initFlow(w, r, flowLogin)
}

type accountView struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name,omitempty"`
}

type organization struct {
	ID   string `json:"id"`
	Slug string `json:"slug,omitempty"`
	Name string `json:"name"`
}

// The one account and its one organization. The CLI requires both ids to be present.
const (
	accountID        = "user_selfhosted"
	organizationID   = "org_selfhosted"
	organizationName = "Self-hosted"
)

func (s *Server) account() accountView {
	email, name := s.store.identity()
	return accountView{ID: accountID, Email: email, Name: name}
}

func (s *Server) handleLoginExchange(w http.ResponseWriter, r *http.Request) {
	var req flowExchange
	if !readJSON(w, r, &req) {
		return
	}
	f, err := s.redeemFlow(flowLogin, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	token, cred, err := s.store.mint(kindCLI, prefixCLI, f.client, f.scopes, cliTokenTTL, "", "", s.now())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not store the sign-in")
		return
	}
	org := organization{ID: organizationID, Slug: "self-hosted", Name: organizationName}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":        token,
		"token_type":          "Bearer",
		"expires_at":          cred.ExpiresAt,
		"user":                s.account(),
		"organizations":       []organization{org},
		"active_organization": org,
		"scopes":              cred.Scopes,
	})
}

func (s *Server) handleLoginRevoke(w http.ResponseWriter, r *http.Request) {
	cred, ok := s.cliCredential(w, r, "", false)
	if !ok {
		return
	}
	_ = s.store.revokeCredential(cred.ID, s.now())
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

// --- beacon endpoint connect

func (s *Server) handleEnrollInit(w http.ResponseWriter, r *http.Request) {
	s.initFlow(w, r, flowEnroll)
}

func (s *Server) handleEnrollExchange(w http.ResponseWriter, r *http.Request) {
	var req flowExchange
	if !readJSON(w, r, &req) {
		return
	}
	f, err := s.redeemFlow(flowEnroll, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.enroll(w, f.device, f.approvedAt)
}

// handleEnrollAccount is user-mode connect: the signed-in CLI token authorizes a device key.
func (s *Server) handleEnrollAccount(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.cliCredential(w, r, scopeDeviceEnroll, false); !ok {
		return
	}
	var req struct {
		Device asymptote.DeviceInfo `json:"device"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Device.InstallID) == "" {
		writeError(w, http.StatusBadRequest, "device.install_id is required")
		return
	}
	s.enroll(w, req.Device, time.Time{})
}

func (s *Server) enroll(w http.ResponseWriter, info asymptote.DeviceInfo, approvedAt time.Time) {
	device, key, err := s.store.enrollDevice(info, approvedAt, s.now())
	if errors.Is(err, errDeviceRevoked) {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not store the device")
		return
	}
	writeJSON(w, http.StatusOK, asymptote.EnrollResult{
		DeviceID:         device.ID,
		DeviceKey:        key,
		KeyPrefix:        device.KeyPrefix,
		IngestURL:        s.PublicURL(),
		OrganizationID:   organizationID,
		OrganizationName: organizationName,
		Email:            s.account().Email,
		Scopes:           []string{"ingest:write"},
	})
}

// --- beacon mcp token create

func (s *Server) handleMCPTokenCreate(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.cliCredential(w, r, scopeMCPTokenCreate, false); !ok {
		return
	}
	var req struct {
		Name          string `json:"name"`
		ExpiresInDays int    `json:"expires_in_days"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	// A token the CLI mints is read-only, as on Beacon Cloud. One that can also write is made on
	// the MCP Access page.
	token, cred, err := s.mintMCPToken(req.Name, req.ExpiresInDays, []string{scopeMCPRead})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token": token,
		"access_token": map[string]any{
			"id":         cred.ID,
			"name":       cred.Name,
			"prefix":     cred.Prefix,
			"scopes":     cred.Scopes,
			"created_at": cred.CreatedAt,
			"expires_at": cred.ExpiresAt,
		},
		"mcp_url": s.mcpURL(),
	})
}

func (s *Server) mintMCPToken(name string, expiresInDays int, scopes []string) (string, Credential, error) {
	name = strings.TrimSpace(name)
	switch {
	case name == "":
		return "", Credential{}, errors.New("an MCP token needs a name")
	case len([]rune(name)) > 100:
		return "", Credential{}, errors.New("an MCP token name can be at most 100 characters")
	case expiresInDays < 0 || expiresInDays > 366:
		return "", Credential{}, errors.New("expiry must be between 0 (never) and 366 days")
	case len(s.store.credentials(s.now(), kindMCP)) >= maxMCPTokens:
		return "", Credential{}, fmt.Errorf("there are already %d active MCP tokens; revoke one first", maxMCPTokens)
	}
	return s.store.mint(kindMCP, prefixMCP, name, scopes, time.Duration(expiresInDays)*24*time.Hour, "", "", s.now())
}
