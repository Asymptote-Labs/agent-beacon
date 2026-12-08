// Package socketapi is the client for Socket.dev's package verdicts: whether a package release is
// known malware, which vulnerabilities (CVE and GHSA ids) affect it, what an organization's Socket
// policy says to do about it, and when it was published.
//
// Only an explicit command a person or agent runs may call it, as with Beacon Intel: hooks,
// plugins and background jobs never do, because a hook must not touch the network. A request
// carries only the package URLs the caller names and its User-Agent, plus the organization's API
// token on the organization routes; never a path, a command line or anything else from the
// machine. The token is held unexported, sent only as the Authorization header, and never written
// to an error, a log or any file.
//
// Two routes are used:
//
//   - Check, POST /v0/orgs/{org}/purl, needs an organization API token with the packages:list
//     scope. It answers for npm, PyPI, cargo, Go and more, with every alert Socket raises
//     (malware, vulnerabilities with their CVE and GHSA ids, and the rest), the action the
//     organization's policy sets for each, and the release's publication date.
//   - CheckMalware, POST /v1/packages/malware/checks, needs no account. It answers only for exact
//     npm releases, and only whether Socket has confirmed them as malware.
//
// Redirects are refused, so a request never leaves the configured host, answers are capped, and
// text from an answer is cut to one bounded printable line: callers treat it as data.
package socketapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/intelapi"
)

const (
	// DefaultBaseURL is Socket's API host. The v0 organization routes are documented on it. The
	// v1 malware route's documentation names no host; it is assumed to be the same one.
	DefaultBaseURL = "https://api.socket.dev"

	// MaxCheckBatch is the most package URLs one Check request carries (Socket's limit); Check
	// splits a longer list.
	MaxCheckBatch = 1024
	// MaxMalwareBatch is the most package URLs one CheckMalware request carries.
	MaxMalwareBatch = 100
	// MaxPURL is the longest package URL Socket accepts.
	MaxPURL = 2048

	maxResponseBytes = 4 << 20
	requestTimeout   = 30 * time.Second
)

// Environment variables FromEnv reads.
const (
	EnvToken   = "SOCKET_API_TOKEN"
	EnvOrg     = "SOCKET_ORG"
	EnvDisable = "BEACON_SOCKET"
	EnvURL     = "BEACON_SOCKET_URL"
)

// Statuses of a Verdict.
const (
	// StatusFound is a release Socket has analyzed.
	StatusFound = "found"
	// StatusPending is a release Socket knows and has not finished analyzing.
	StatusPending = "pending"
	// StatusNotFound is a release Socket has no record of. It never means safe.
	StatusNotFound = "not_found"
	// StatusUnknown is an answer that does not say either way (the malware route's unknown).
	StatusUnknown = "unknown"
	// StatusUnsupported is an ecosystem the route does not answer for.
	StatusUnsupported = "unsupported"
	// StatusError is a package URL Socket could not read or look up.
	StatusError = "error"
)

// Actions an organization's policy sets for an alert, strongest first. error is Socket's name for
// block.
const (
	ActionError   = "error"
	ActionWarn    = "warn"
	ActionMonitor = "monitor"
	ActionIgnore  = "ignore"
)

var actionRank = map[string]int{ActionIgnore: 1, ActionMonitor: 2, ActionWarn: 3, ActionError: 4}

// Verdict is what Socket says about one package URL.
type Verdict struct {
	// PURL is the package URL the caller asked about.
	PURL      string
	Ecosystem string
	Name      string
	Version   string
	Status    string
	// Action is the strongest action the organization's policy sets for any of the alerts
	// (error, warn, monitor, ignore), or "" when there is none (and always on the malware route).
	Action string
	// Malware is true for a release Socket has confirmed as malware: an alert of type malware on
	// the organization route, confirmed_malware on the malware route. An alert of an AI-detected
	// kind (gptMalware and the like) is among Alerts with its action, not Malware.
	Malware         bool
	Vulnerabilities []Vulnerability
	// PublishedAt is when the release was published, zero when Socket did not say.
	PublishedAt time.Time
	Alerts      []Alert
	// Error is Socket's reason for a StatusError, one bounded line.
	Error string
}

// Vulnerability is one vulnerability alert's identifiers and severity.
type Vulnerability struct {
	CVE      string
	GHSA     string
	Severity string
}

// Alert is one alert Socket raises on a release, as the organization's policy sees it.
type Alert struct {
	Type     string
	Severity string
	Category string
	Action   string
}

// Config is where a Client sends its requests and with which token.
type Config struct {
	BaseURL string
	Org     string
	Token   string
	// Disabled is set by BEACON_SOCKET=0.
	Disabled bool
}

// ConfigFromEnv reads SOCKET_API_TOKEN, SOCKET_ORG, BEACON_SOCKET (0, false or off disables) and
// BEACON_SOCKET_URL (another host: https, or http on a loopback host).
func ConfigFromEnv(getenv func(string) string) Config {
	cfg := Config{
		BaseURL: strings.TrimSpace(getenv(EnvURL)),
		Org:     strings.TrimSpace(getenv(EnvOrg)),
		Token:   strings.TrimSpace(getenv(EnvToken)),
	}
	switch strings.ToLower(strings.TrimSpace(getenv(EnvDisable))) {
	case "0", "false", "off", "no":
		cfg.Disabled = true
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultBaseURL
	}
	return cfg
}

// ErrDisabled is New's answer for a Config that BEACON_SOCKET=0 turned off.
var ErrDisabled = errors.New("Socket lookups are turned off (" + EnvDisable + "=0)")

// Client calls Socket's API.
type Client struct {
	baseURL    string
	org        string
	token      string
	httpClient *http.Client
	userAgent  string
}

// New returns a client for cfg. A nil httpClient gets one with a 30-second timeout; either way,
// redirects are never followed. A token without an organization is refused, since the token's
// only use is the organization routes.
func New(cfg Config, userAgent string, httpClient *http.Client) (*Client, error) {
	if cfg.Disabled {
		return nil, ErrDisabled
	}
	base, err := NormalizeBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if cfg.Token != "" && cfg.Org == "" {
		return nil, fmt.Errorf("%s is set but %s is not: name the Socket organization the token belongs to", EnvToken, EnvOrg)
	}
	if cfg.Org != "" && !orgSlug.MatchString(cfg.Org) {
		return nil, fmt.Errorf("%s %q is not an organization slug", EnvOrg, clipLine(cfg.Org, 64))
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: requestTimeout}
	}
	return &Client{baseURL: base, org: cfg.Org, token: cfg.Token, httpClient: httpClient, userAgent: userAgent}, nil
}

var orgSlug = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

// HasToken reports whether the client can use the organization route (Check).
func (c *Client) HasToken() bool { return c.token != "" && c.org != "" }

// NormalizeBaseURL accepts an https origin, or an http one on a loopback host, with no path,
// credentials, query or fragment, and returns it without a trailing slash.
func NormalizeBaseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%q is not an absolute URL", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("%q must be a bare origin such as %s", raw, DefaultBaseURL)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return "", fmt.Errorf("%q must use https (plain http is allowed only for loopback hosts)", raw)
		}
	default:
		return "", fmt.Errorf("%q must use https", raw)
	}
	return u.Scheme + "://" + u.Host, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// APIError is an answer other than 200 that is neither a rate limit nor an authorization refusal.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("Socket: %s (HTTP %d)", e.Message, e.StatusCode)
	}
	return fmt.Sprintf("Socket answered HTTP %d", e.StatusCode)
}

// RateLimitError is a 429: the token's hourly quota (or the anonymous route's limit) is spent.
// RetryAfter is how long Socket asked the caller to wait, zero when it did not say. The client
// never retries by itself.
type RateLimitError struct {
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string {
	if e.RetryAfter > 0 {
		return fmt.Sprintf("Socket's rate limit is reached; try again in %s", e.RetryAfter.Round(time.Second))
	}
	return "Socket's rate limit is reached; try again later"
}

// AuthError is a 401 or 403: the token is wrong or revoked, lacks the packages:list scope, or the
// plan does not include the route.
type AuthError struct {
	StatusCode int
	Message    string
}

func (e *AuthError) Error() string {
	reason := "the token was refused"
	if e.StatusCode == http.StatusForbidden {
		reason = "the token may not use this route (it needs the packages:list scope, on a plan that includes it)"
	}
	if e.Message != "" {
		return fmt.Sprintf("Socket: %s: %s (HTTP %d)", reason, e.Message, e.StatusCode)
	}
	return fmt.Sprintf("Socket: %s (HTTP %d)", reason, e.StatusCode)
}

func validatePURLs(purls []string) error {
	if len(purls) == 0 {
		return errors.New("name at least one package URL")
	}
	for i, p := range purls {
		if !strings.HasPrefix(p, "pkg:") || len(p) > MaxPURL || strings.ContainsAny(p, " \t\r\n") {
			return fmt.Errorf("package URL %d is not one Socket accepts: %q", i+1, clipLine(p, 120))
		}
	}
	return nil
}

// Check asks the organization route about purls, MaxCheckBatch at a time, and returns one Verdict
// per package URL in the order given. A package URL Socket answered nothing for is
// StatusNotFound. It needs a token (HasToken).
func (c *Client) Check(ctx context.Context, purls []string) ([]Verdict, error) {
	if !c.HasToken() {
		return nil, fmt.Errorf("Socket's organization route needs %s and %s", EnvToken, EnvOrg)
	}
	if err := validatePURLs(purls); err != nil {
		return nil, err
	}
	byPURL := map[string]*Verdict{}
	for start := 0; start < len(purls); start += MaxCheckBatch {
		batch := purls[start:min(start+MaxCheckBatch, len(purls))]
		components := make([]map[string]string, len(batch))
		for i, p := range batch {
			components[i] = map[string]string{"purl": p}
		}
		body, err := json.Marshal(map[string]any{"components": components})
		if err != nil {
			return nil, err
		}
		path := "/v0/orgs/" + url.PathEscape(c.org) + "/purl"
		// purlErrors and summary ask for the error and summary records, which the route may leave
		// out otherwise.
		params := url.Values{"alerts": {"true"}, "compact": {"true"}, "purlErrors": {"true"}, "summary": {"true"}}
		raw, err := c.post(ctx, path, params, body, true)
		if err != nil {
			return nil, err
		}
		if err := readPURLStream(raw, batch, byPURL); err != nil {
			return nil, err
		}
	}
	out := make([]Verdict, len(purls))
	for i, p := range purls {
		if v, ok := byPURL[p]; ok {
			out[i] = *v
			out[i].PURL = p
			continue
		}
		out[i] = Verdict{PURL: p, Status: StatusNotFound}
	}
	return out, nil
}

// socketArtifact is the part of a SocketArtifact record Check reads.
type socketArtifact struct {
	Type        string        `json:"type"`
	Namespace   string        `json:"namespace"`
	Name        string        `json:"name"`
	Version     string        `json:"version"`
	InputPURL   string        `json:"inputPurl"`
	PublishedAt string        `json:"publishedAt"`
	Alerts      []socketAlert `json:"alerts"`
}

type socketAlert struct {
	Type     string         `json:"type"`
	Severity string         `json:"severity"`
	Category string         `json:"category"`
	Action   string         `json:"action"`
	Props    map[string]any `json:"props"`
}

// readPURLStream reads the organization route's NDJSON answer to batch into byPURL: one
// SocketArtifact record per package, a purlError record for a package URL Socket could not read,
// and a summary record, which carries only counts.
//
// A record names the package URL it answers by inputPurl. One that does not is matched by the
// package URL built from its type, namespace, name and version: to a requested package URL with
// that version, or else to one that asks about the package without a version. A record that still
// matches nothing may be the answer for any requested package URL left without one, so each of
// those is StatusError, never not_found.
func readPURLStream(raw []byte, batch []string, byPURL map[string]*Verdict) error {
	versioned := map[string][]string{}
	versionless := map[string][]string{}
	for _, p := range batch {
		if key := purlKey(p, false); key != purlKey(p, true) {
			versioned[key] = append(versioned[key], p)
		} else {
			versionless[key] = append(versionless[key], p)
		}
	}
	unmatched := 0
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64<<10), maxResponseBytes)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var tagged struct {
			Type  string          `json:"_type"`
			Value json.RawMessage `json:"value"`
		}
		if err := json.Unmarshal(line, &tagged); err != nil {
			return fmt.Errorf("Socket: the answer is not one JSON record per line")
		}
		switch tagged.Type {
		case "summary":
			continue
		case "purlError":
			var e struct {
				Error     string `json:"error"`
				InputPURL string `json:"inputPurl"`
			}
			if json.Unmarshal(tagged.Value, &e) == nil && e.InputPURL != "" {
				byPURL[e.InputPURL] = &Verdict{PURL: e.InputPURL, Status: StatusError, Error: clipLine(e.Error, 200)}
			}
			continue
		case "":
		default:
			continue // a record kind this client does not know
		}
		var a socketArtifact
		if err := json.Unmarshal(line, &a); err != nil {
			return fmt.Errorf("Socket: decoding a package record: %w", err)
		}
		v := artifactVerdict(a)
		if a.InputPURL != "" {
			byPURL[a.InputPURL] = &v
			continue
		}
		var keys []string
		if a.Version != "" {
			keys = versioned[purlKey(recordPURL(a.Type, a.Namespace, a.Name, a.Version), false)]
		}
		if len(keys) == 0 {
			keys = versionless[purlKey(recordPURL(a.Type, a.Namespace, a.Name, ""), true)]
		}
		if len(keys) == 0 {
			unmatched++
			continue
		}
		for _, k := range keys {
			kv := v
			kv.PURL = k
			byPURL[k] = &kv
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("Socket: reading the answer: %w", err)
	}
	if unmatched > 0 {
		// A record that matched no request may be the answer for any request left without one.
		for _, p := range batch {
			if _, ok := byPURL[p]; !ok {
				byPURL[p] = &Verdict{PURL: p, Status: StatusError,
					Error: "Socket answered for a package this client could not match to its request, which may be this one"}
			}
		}
	}
	return nil
}

func artifactVerdict(a socketArtifact) Verdict {
	v := Verdict{
		PURL:      a.InputPURL,
		Ecosystem: clipLine(a.Type, 32),
		Name:      clipLine(joinName(a.Namespace, a.Name), 214),
		Version:   clipLine(a.Version, 128),
		Status:    StatusFound,
	}
	if t, err := time.Parse(time.RFC3339, strings.TrimSpace(a.PublishedAt)); err == nil {
		v.PublishedAt = t.UTC()
	}
	for _, al := range a.Alerts {
		switch al.Type {
		case "pendingScan":
			// Synthetic: Socket knows the package and has not finished analyzing it.
			v.Status = StatusPending
			continue
		case "notFound":
			v.Status = StatusNotFound
			continue
		}
		alert := Alert{
			Type:     clipLine(al.Type, 64),
			Severity: clipLine(al.Severity, 16),
			Category: clipLine(al.Category, 32),
			Action:   clipLine(al.Action, 16),
		}
		v.Alerts = append(v.Alerts, alert)
		if actionRank[alert.Action] > actionRank[v.Action] {
			v.Action = alert.Action
		}
		if alert.Type == "malware" {
			v.Malware = true
		}
		cve, ghsa := propString(al.Props, "cveId"), propString(al.Props, "ghsaId")
		if alert.Category == "vulnerability" || cve != "" || ghsa != "" {
			v.Vulnerabilities = append(v.Vulnerabilities, Vulnerability{CVE: cve, GHSA: ghsa, Severity: alert.Severity})
		}
	}
	return v
}

func joinName(namespace, name string) string {
	if namespace == "" {
		return name
	}
	return namespace + "/" + name
}

var advisoryID = regexp.MustCompile(`^(CVE-[0-9]{4}-[0-9]{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})$`)

func propString(props map[string]any, key string) string {
	s, _ := props[key].(string)
	if !advisoryID.MatchString(s) {
		return ""
	}
	return s
}

// CheckMalware asks the anonymous malware route about purls, MaxMalwareBatch at a time, and
// returns one Verdict per package URL in the order given. It answers only for exact npm releases;
// any other package URL is StatusUnsupported without being sent. It needs no token.
func (c *Client) CheckMalware(ctx context.Context, purls []string) ([]Verdict, error) {
	if err := validatePURLs(purls); err != nil {
		return nil, err
	}
	out := make([]Verdict, len(purls))
	var send []int
	for i, p := range purls {
		out[i] = Verdict{PURL: p, Ecosystem: purlType(p), Status: StatusUnsupported}
		if strings.HasPrefix(p, "pkg:npm/") && strings.Contains(strings.TrimPrefix(p, "pkg:npm/%40"), "@") {
			// Sent: unanswered until an answer says otherwise.
			out[i].Status = StatusNotFound
			send = append(send, i)
		}
	}
	for start := 0; start < len(send); start += MaxMalwareBatch {
		batch := send[start:min(start+MaxMalwareBatch, len(send))]
		packages := make([]map[string]string, len(batch))
		for k, i := range batch {
			packages[k] = map[string]string{"purl": purls[i]}
		}
		body, err := json.Marshal(map[string]any{"packages": packages})
		if err != nil {
			return nil, err
		}
		raw, err := c.post(ctx, "/v1/packages/malware/checks", nil, body, false)
		if err != nil {
			return nil, err
		}
		var answer struct {
			Results []struct {
				Index     int    `json:"index"`
				InputPURL string `json:"inputPurl"`
				Status    string `json:"status"`
			} `json:"results"`
		}
		if err := json.Unmarshal(raw, &answer); err != nil {
			return nil, fmt.Errorf("Socket: decoding the malware answer: %w", err)
		}
		for _, r := range answer.Results {
			if r.Index < 0 || r.Index >= len(batch) || purls[batch[r.Index]] != r.InputPURL {
				continue // an answer for a package this request did not name
			}
			v := &out[batch[r.Index]]
			switch r.Status {
			case "confirmed_malware":
				v.Status, v.Malware = StatusFound, true
			case "no_known_malware":
				v.Status = StatusFound
			case "unknown":
				v.Status = StatusUnknown
			case "unsupported":
				v.Status = StatusUnsupported
			default:
				v.Status = StatusError
			}
		}
	}
	return out, nil
}

// purlType is the type of a package URL: npm for pkg:npm/x.
func purlType(p string) string {
	t, _, _ := strings.Cut(strings.TrimPrefix(p, "pkg:"), "/")
	return clipLine(t, 32)
}

// post sends body to path and returns the answer's body. authorized adds the token.
func (c *Client) post(ctx context.Context, path string, params url.Values, body []byte, authorized bool) ([]byte, error) {
	target := c.baseURL + path
	if len(params) > 0 {
		target += "?" + params.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/x-ndjson, application/json")
	if c.userAgent != "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	if authorized {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	client := *c.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err // the URL holds nothing secret, but the cause is what matters
		}
		return nil, fmt.Errorf("Socket could not be reached: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("Socket: reading the answer: %w", err)
	}
	if len(raw) > maxResponseBytes {
		return nil, fmt.Errorf("Socket: the answer is larger than %d bytes", maxResponseBytes)
	}
	switch {
	case resp.StatusCode == http.StatusOK:
		return raw, nil
	case resp.StatusCode == http.StatusTooManyRequests:
		return nil, &RateLimitError{RetryAfter: retryAfter(resp.Header.Get("Retry-After"))}
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, &AuthError{StatusCode: resp.StatusCode, Message: c.message(raw)}
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return nil, &APIError{StatusCode: resp.StatusCode, Message: "redirected; redirects are not followed"}
	}
	return nil, &APIError{StatusCode: resp.StatusCode, Message: c.message(raw)}
}

// redacted stands where a server's message echoed the token.
const redacted = "[REDACTED]"

// minTokenPrefix is the shortest beginning of the token taken out of the end of a cut line.
const minTokenPrefix = 4

// message is an error body's message as one bounded line, with the token taken out before the
// message is cut or cleaned, should the server echo it: from the body as sent and from the
// message decoded, also where control characters were put inside the token; and a beginning of
// the token that the line's cut leaves at its end.
func (c *Client) message(raw []byte) string {
	if c.token == "" {
		return clipLine(errorMessage(raw), 300)
	}
	raw = bytes.ReplaceAll(raw, []byte(c.token), []byte(redacted))
	msg := strings.ReplaceAll(errorMessage(raw), c.token, redacted)
	stripped := strings.Map(func(r rune) rune {
		if intelapi.IsUnsafeRune(r) {
			return -1
		}
		return r
	}, msg)
	if strings.Contains(stripped, c.token) {
		msg = strings.ReplaceAll(stripped, c.token, redacted)
	}
	return c.redactCutToken(clipLine(msg, 300))
}

// redactCutToken takes a beginning of the token, of at least minTokenPrefix bytes, out of the end
// of a line, before the "…" of a cut.
func (c *Client) redactCutToken(line string) string {
	body, cut := strings.CutSuffix(line, "…")
	for n := min(len(c.token), len(body)); n >= minTokenPrefix; n-- {
		if strings.HasSuffix(body, c.token[:n]) {
			body = body[:len(body)-n] + redacted
			break
		}
	}
	if cut {
		body += "…"
	}
	return body
}

// errorMessage is the message of a JSON error body ({"error": {"message": ..}} or
// {"error": ".."} or {"message": ..}) as the server wrote it, or "" for any other body.
func errorMessage(raw []byte) string {
	var body struct {
		Error   json.RawMessage `json:"error"`
		Message string          `json:"message"`
	}
	if json.Unmarshal(raw, &body) != nil {
		return ""
	}
	var nested struct {
		Message string `json:"message"`
	}
	var flat string
	switch {
	case json.Unmarshal(body.Error, &nested) == nil && nested.Message != "":
		return nested.Message
	case json.Unmarshal(body.Error, &flat) == nil && flat != "":
		return flat
	}
	return body.Message
}

func retryAfter(h string) time.Duration {
	h = strings.TrimSpace(h)
	if h == "" {
		return 0
	}
	if secs, err := strconv.Atoi(h); err == nil && secs >= 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(h); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

// clipLine keeps text from an answer to one bounded printable line.
func clipLine(s string, max int) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		if r == ' ' || intelapi.IsUnsafeRune(r) {
			space = b.Len() > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	out := b.String()
	if utf8.RuneCountInString(out) > max {
		runes := []rune(out)
		out = string(runes[:max-1]) + "…"
	}
	return out
}
