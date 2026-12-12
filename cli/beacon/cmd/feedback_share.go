package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/account"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/handoff"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// `beacon feedback send --attach-share` shares the agent session the report is about to beacon.sh
// first, exactly as `beacon share` would (same session resolution, same projection and sanitizer,
// same idempotent upload), and links the shared trace to the report so the Beacon team can read
// what happened. Uploading a session is a bigger step than sending a few answers, so it is opt-in
// on its own flag, `--print` names the session and its size before anything is sent, and at a
// terminal it is a question of its own. A new trace is created with direct visibility (anyone
// with the link); a session already shared keeps the visibility it has. It needs a sign-in that
// can both send feedback and share traces: beacon.sh links a report only to a trace of its sender.

// feedbackShare is the session --attach-share will share.
type feedbackShare struct {
	subject shareSubject
	// plan is the copy of the session read for the review, under the trace's naming, and payload
	// what it uploads.
	plan    sharePlan
	payload sharePayload
	// readAt is when plan was read: the upload sends payload, the events the person was told
	// about, and none the session recorded after.
	readAt time.Time
	client *account.ShareClient
}

// feedbackShareSummary is the attachment as `send --print --json` describes it.
type feedbackShareSummary struct {
	ExternalID string `json:"external_id"`
	Harness    string `json:"harness"`
	SessionID  string `json:"session_id"`
	Events     int    `json:"events"`
	SelectedBy string `json:"selected_by,omitempty"`
}

func (s *feedbackShare) summary() feedbackShareSummary {
	return feedbackShareSummary{
		ExternalID: s.payload.ExternalID,
		Harness:    s.payload.harness(),
		SessionID:  s.subject.session.ID,
		Events:     len(s.payload.Events),
		SelectedBy: s.subject.selectedBy,
	}
}

// describe says what will be shared, for --print and the question at a terminal.
func (s *feedbackShare) describe() string {
	return fmt.Sprintf("%s session %s (%d events)%s", s.payload.harness(), s.subject.session.ID, len(s.payload.Events), shareSourceNote(s.subject))
}

// prepareFeedbackShare resolves the session and its payload and checks the credentials before
// anything is sent. sender is the report's sender: the trace must belong to the same person, on the
// same service.
func prepareFeedbackShare(sender account.FeedbackSender) (*feedbackShare, error) {
	if !sender.Signed() {
		return nil, fmt.Errorf("--attach-share needs a Beacon sign-in that can send feedback, because beacon.sh links a report only to its sender's trace (the report would go anonymously: %s); send the report without --attach-share", sender.Anonymous)
	}
	cred, err := account.ResolveShareCredential(account.ResolveShareCredentialOptions{
		BaseURL: feedbackOpts.authURL,
		Load:    feedbackAccountLoad,
		// No environment: an API key from BEACON_API_KEY may belong to another account, whose
		// trace beacon.sh would refuse to link to this report.
		Getenv: func(key string) string {
			if key == account.BaseURLEnv {
				return feedbackGetenv(key)
			}
			return ""
		},
		Now: feedbackNow(),
	})
	if err != nil {
		return nil, fmt.Errorf("--attach-share: %w", err)
	}
	// Defense in depth behind the environment filter above: the trace must be the sender's own.
	if cred.Source != account.CredentialSourceLogin || cred.User.ID != sender.User.ID {
		return nil, errors.New("--attach-share shares with the same Beacon sign-in that sends the report")
	}
	// The share client gets beacon share's own per-request budget: a batch of a large session can
	// take longer than a feedback post.
	client, err := account.NewShareClient(cred, shareHTTPClient)
	if err != nil {
		return nil, fmt.Errorf("--attach-share: %w", err)
	}
	if !sameAPIBase(client.BaseURL(), sender.APIBase) {
		return nil, fmt.Errorf("--attach-share: the trace would go to %s but the report to %s", client.BaseURL(), sender.APIBase)
	}
	harness := ""
	if value := strings.TrimSpace(feedbackOpts.shareHarness); value != "" && !strings.EqualFold(value, "auto") {
		if harness, err = handoff.ParseHarness(value); err != nil {
			return nil, fmt.Errorf("--share-harness: %w", err)
		}
	}
	subject, err := resolveShareSubject(harness, strings.TrimSpace(feedbackOpts.shareSession))
	if err != nil {
		return nil, fmt.Errorf("--attach-share: %w", err)
	}
	readAt := shareNow()
	plan, err := prepareShare(subject)
	if err != nil {
		return nil, fmt.Errorf("--attach-share: %w", err)
	}
	payload, err := plan.payload()
	if err != nil {
		return nil, fmt.Errorf("--attach-share: %w", err)
	}
	return &feedbackShare{subject: plan.subject, plan: plan, payload: payload, readAt: readAt, client: client}, nil
}

func sameAPIBase(a, b string) bool {
	return strings.EqualFold(strings.TrimRight(a, "/"), strings.TrimRight(b, "/"))
}

// upload shares the session and returns the trace's external id and URL: the id the trace was
// updated under, which for a session shared before its runtime's name had one spelling is the id
// that earlier share used (sharedTrace), so the report links the trace that holds the session.
func (s *feedbackShare) upload(ctx context.Context, errOut io.Writer) (string, string, error) {
	result, _, err := shareUpload(ctx, s.client, s.subject, shareUploadOptions{
		Visibility: asymptoteobserve.ShareVisibilityDirect,
		Record:     true,
		Prepared:   &s.plan,
		PreparedAt: s.readAt,
	})
	var recordErr *shareRecordError
	if errors.As(err, &recordErr) {
		fmt.Fprintf(errOut, "warning: %v\n", err)
		err = nil
	}
	if err != nil {
		return "", "", fmt.Errorf("share the session (nothing was sent to the feedback API; run the same command again to retry): %w", err)
	}
	if !slices.Contains(s.payload.traceIDs(), result.ExternalID) {
		return "", "", fmt.Errorf("beacon.sh shared %s, not %s", result.ExternalID, s.payload.ExternalID)
	}
	return result.ExternalID, result.SharedURL, nil
}

// feedbackAsk asks a yes/no question on in, which is read a line at a time so a second question
// gets the second line.
func feedbackAsk(errOut io.Writer, in *bufio.Reader, question string) bool {
	fmt.Fprint(errOut, question+" [y/N] ")
	line, err := in.ReadString('\n')
	if err != nil && line == "" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}
