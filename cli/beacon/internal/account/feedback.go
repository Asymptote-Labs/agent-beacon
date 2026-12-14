package account

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Feedback: `beacon feedback send` posts one bug report or piece of feedback the person reviewed and
// confirmed to `POST /v1/feedback` on the Beacon API host (ShareAPIBaseURL of the sign-in's service,
// so https://api.beacon.sh for beacon.sh). It is an explicit, user-initiated request; no hook or
// background job ever makes it.
//
// A report may be sent without a sign-in. With one that carries ScopeFeedbackWrite, the CLI token
// goes in the Authorization header so the report is attributed to the person and can link a shared
// trace of theirs. A sign-in without the scope, an expired one, or one for another service is not
// sent: the report goes anonymously, and the caller says so. Redirects are refused so the token is
// never resent somewhere else.

const (
	// FeedbackPath is the feedback API.
	FeedbackPath = "/v1/feedback"
	// feedbackMaxResponseBytes bounds what is read of a response.
	feedbackMaxResponseBytes = 64 << 10
)

// FeedbackSender says who a report is sent as.
type FeedbackSender struct {
	// APIBase is where the report goes.
	APIBase string
	// Token is the CLI token, or "" for an anonymous report. Never printed; String hides it.
	Token string
	// User is the signed-in user when Token is set.
	User User
	// Anonymous gives the reason a report goes without a sign-in, or "" when it is signed.
	Anonymous string
}

// String describes the sender without its token.
func (s FeedbackSender) String() string {
	if s.Token != "" {
		return "Beacon sign-in " + s.User.Email
	}
	return "anonymous"
}

// GoString keeps %#v from printing the token.
func (s FeedbackSender) GoString() string { return "account.FeedbackSender{" + s.String() + "}" }

// Signed reports whether the report is sent with a sign-in.
func (s FeedbackSender) Signed() bool { return s.Token != "" }

// Reasons a report is sent anonymously.
const (
	AnonymousRequested = "--anonymous was given"
	AnonymousNoSignIn  = "not signed in to Beacon"
	AnonymousExpired   = "the Beacon sign-in has expired"
	AnonymousNoScope   = "this Beacon sign-in cannot sign reports"
	AnonymousOtherHost = "the Beacon sign-in is for another service"
	AnonymousAPIURL    = "BEACON_API_URL names a host outside the sign-in's service"
	AnonymousUnread    = "the Beacon sign-in could not be read"
)

// ResolveFeedbackSenderOptions are the inputs ResolveFeedbackSender chooses between.
type ResolveFeedbackSenderOptions struct {
	// BaseURL is the --auth-url flag; empty means BEACON_AUTH_URL, then beacon.sh.
	BaseURL string
	// Anonymous is --anonymous: never send the sign-in.
	Anonymous bool
	// Load reads the stored sign-in; nil means Load.
	Load func() (*Session, error)
	// Getenv reads the environment; nil means no environment.
	Getenv func(string) string
	Now    time.Time
}

// ResolveFeedbackSender decides where a report goes and whether it carries the sign-in. It returns
// an error only when the destination itself is unusable (not https).
func ResolveFeedbackSender(opts ResolveFeedbackSenderOptions) (FeedbackSender, error) {
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	getenv := opts.Getenv
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	target := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if target == "" {
		target = strings.TrimRight(strings.TrimSpace(getenv(BaseURLEnv)), "/")
	}
	explicit := target != ""
	if target == "" {
		target = DefaultBaseURL
	}
	sender := FeedbackSender{APIBase: ShareAPIBaseURL(target, getenv)}
	if !secureURL(sender.APIBase) {
		return FeedbackSender{}, fmt.Errorf("refusing to send feedback to an insecure URL (%s)", sender.APIBase)
	}
	load := opts.Load
	if load == nil {
		load = Load
	}
	session, err := load()
	switch {
	case opts.Anonymous && err != nil:
		sender.Anonymous = AnonymousRequested
		return sender, nil
	case errors.Is(err, ErrNotSignedIn):
		sender.Anonymous = AnonymousNoSignIn
		return sender, nil
	case err != nil:
		sender.Anonymous = AnonymousUnread
		return sender, nil
	}
	// Where the report goes depends only on which service the person uses, never on whether the
	// sign-in can be sent: signed in to another service with nothing naming one, a report goes
	// there, anonymously if it must, rather than to beacon.sh.
	if !explicit && !sameBaseURL(session.BaseURL, DefaultBaseURL) {
		sender.APIBase = ShareAPIBaseURL(session.BaseURL, getenv)
		if !secureURL(sender.APIBase) {
			return FeedbackSender{}, fmt.Errorf("refusing to send feedback to an insecure URL (%s)", sender.APIBase)
		}
	}
	switch {
	case opts.Anonymous:
		sender.Anonymous = AnonymousRequested
	case explicit && !sameBaseURL(target, session.BaseURL):
		sender.Anonymous = AnonymousOtherHost
	case session.Expired(opts.Now):
		sender.Anonymous = AnonymousExpired
	case !hasScope(session.Scopes, ScopeFeedbackWrite):
		sender.Anonymous = AnonymousNoScope
	case !APIBelongsToService(sender.APIBase, session.BaseURL):
		// BEACON_API_URL points at a host of another service: the report still goes there, but
		// the sign-in does not.
		sender.Anonymous = AnonymousAPIURL
	default:
		sender.Token, sender.User = session.AccessToken, session.User
	}
	return sender, nil
}

// FeedbackResult is beacon-cloud's answer to a stored report.
type FeedbackResult struct {
	ID            string `json:"id"`
	Attributed    bool   `json:"attributed"`
	SharedTraceID string `json:"shared_trace_id,omitempty"`
	// Duplicate means the report was already stored (the same report_id sent again).
	Duplicate bool `json:"duplicate"`
}

// FeedbackRateLimitError is a 429: wait RetryAfter before sending again.
type FeedbackRateLimitError struct {
	RetryAfter time.Duration
	Detail     string
}

func (e *FeedbackRateLimitError) Error() string {
	if e.RetryAfter > 0 {
		return fmt.Sprintf("Beacon is taking no more reports from here for now; try again in %s", e.RetryAfter.Round(time.Second))
	}
	return "Beacon is taking no more reports from here for now; try again later"
}

// SendFeedback posts a beacon.feedback.v1 body. client may be nil.
func SendFeedback(ctx context.Context, sender FeedbackSender, body []byte, client *http.Client) (FeedbackResult, error) {
	if !secureURL(sender.APIBase) {
		return FeedbackResult{}, fmt.Errorf("refusing to send feedback to an insecure URL (%s)", sender.APIBase)
	}
	if client == nil {
		client = &http.Client{Timeout: defaultTimeout}
	}
	clientCopy := *client
	clientCopy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sender.APIBase+FeedbackPath, bytes.NewReader(body))
	if err != nil {
		return FeedbackResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", CLIClientName)
	if sender.Token != "" {
		req.Header.Set("Authorization", "Bearer "+sender.Token)
	}
	resp, err := clientCopy.Do(req)
	if err != nil {
		return FeedbackResult{}, fmt.Errorf("POST %s%s: %w", sender.APIBase, FeedbackPath, scrubURLError(err))
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(resp.Body, feedbackMaxResponseBytes))
	if err != nil {
		return FeedbackResult{}, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return FeedbackResult{}, fmt.Errorf("%s answered with a redirect (HTTP %d); not following it", sender.APIBase, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return FeedbackResult{}, feedbackStatusError(sender, resp, payload)
	}
	var result FeedbackResult
	if err := json.Unmarshal(payload, &result); err != nil {
		return FeedbackResult{}, fmt.Errorf("parse feedback response: %w", err)
	}
	if result.ID == "" {
		return FeedbackResult{}, errors.New("feedback response did not include a report id")
	}
	return result, nil
}

func feedbackStatusError(sender FeedbackSender, resp *http.Response, payload []byte) error {
	var failure struct {
		Detail string `json:"detail"`
		Error  string `json:"error"`
	}
	_ = json.Unmarshal(payload, &failure)
	detail := asymptoteobserve.FirstNonEmpty(failure.Detail, failure.Error, fmt.Sprintf("HTTP %d", resp.StatusCode))
	if sender.Token != "" {
		detail = strings.ReplaceAll(detail, sender.Token, "[REDACTED]")
	}
	detail = oneLine(detail, 300)
	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		limit := &FeedbackRateLimitError{Detail: detail}
		if seconds, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && seconds > 0 && seconds <= 86400 {
			limit.RetryAfter = time.Duration(seconds) * time.Second
		}
		return limit
	case http.StatusUnauthorized, http.StatusForbidden:
		if sender.Token != "" {
			return fmt.Errorf("Beacon refused the sign-in (%s): run `beacon login` again, or pass --anonymous", detail)
		}
		return fmt.Errorf("Beacon refused the report (%s)", detail)
	case http.StatusNotFound:
		if !jsonBody(payload) {
			return fmt.Errorf("%s has no feedback API (HTTP 404)", sender.APIBase)
		}
	}
	return fmt.Errorf("Beacon refused the report: %s", detail)
}

// oneLine keeps a server message to one bounded line before it reaches a terminal.
func oneLine(value string, max int) string {
	var b strings.Builder
	for _, r := range value {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			r = ' '
		}
		b.WriteRune(r)
		if b.Len() >= max {
			b.WriteString("…")
			break
		}
	}
	return strings.TrimSpace(b.String())
}
