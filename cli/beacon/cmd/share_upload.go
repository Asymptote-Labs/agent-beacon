package cmd

import (
	"context"
	"fmt"
	"time"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/account"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// shareUploadOptions configures shareUpload.
type shareUploadOptions struct {
	// Visibility is applied when the trace is created. An existing trace keeps its own unless
	// ExplicitVisibility says the person asked for this one (--visibility), as plain share does.
	Visibility         string
	ExplicitVisibility bool
	// ExplicitTitle keeps the payload's title for an existing trace (--title). Otherwise an
	// existing trace keeps its title, so a --title or a rename on beacon.sh is not replaced by the
	// derived one (keepSharedTitle).
	ExplicitTitle bool
	// Record writes the session.shared event after the upload.
	Record bool
	// Prepared, when set, is uploaded instead of a plan made now: the copy of the session the person
	// was shown and agreed to, read at PreparedAt, under the trace's naming, and nothing the
	// session recorded since.
	Prepared   *sharePlan
	PreparedAt time.Time
}

// shareRecordError is shareUpload's error when the upload succeeded and only writing the
// session.shared event failed; the result it returns with it is the upload's.
type shareRecordError struct{ err error }

func (e *shareRecordError) Error() string {
	return "shared, but the runtime log was not updated: " + e.err.Error()
}

func (e *shareRecordError) Unwrap() error { return e.err }

// sharePreparedCovered reports whether beacon.sh already holds everything a reviewed plan would send
// and more: the trace's last event is not among the plan's events, but the session as it is now
// (the same copy, the runtime log read again for a session read from it) names it, under the
// naming alignShare settles on for that copy, which it records. The returned plan is prepared
// under that naming, so only what the person reviewed is ever sent. Anything else is not covered,
// and alignShare decides as for any upload.
func sharePreparedCovered(prepared sharePlan, externalID string, state *asymptoteobserve.ShareTraceStateV1) (bool, sharePlan, error) {
	if state == nil || state.LastEventID == "" {
		return false, prepared, nil
	}
	current := prepared.subject
	if current.fromLog {
		fresh, err := resolveShareLog(current.session)
		if err != nil {
			return false, prepared, nil
		}
		fresh.selectedBy = current.selectedBy
		current = fresh
	}
	subject, events, err := shareEvents(current)
	if err != nil || subject.fromLog != prepared.subject.fromLog || subject.alternate != prepared.subject.alternate {
		return false, prepared, nil
	}
	live := prepared
	live.subject, live.events = subject, events
	aligned, _, err := alignShare(live, externalID, state)
	if err != nil || aligned.subject.fromLog != prepared.subject.fromLog || aligned.subject.alternate != prepared.subject.alternate {
		return false, prepared, nil
	}
	held, err := shareNamesEvent(prepared.events, aligned.key, state.LastEventID)
	if err != nil || held {
		return false, prepared, err
	}
	prepared.key = aligned.key
	return true, prepared, nil
}

// shareUpload creates or updates subject's shared trace, sending only what beacon.sh lacks. It is
// the path every non-interactive upload takes (the pre-push hook, --follow), so it applies the same
// rules as `beacon share refresh`: an existing trace is continued from the copy of the session and
// under the key its last event is named by (alignShare), and only the events after the last one
// beacon.sh holds are sent (ShareEventsAfter), which re-sends that last event and any tool call
// still open.
func shareUpload(ctx context.Context, client *account.ShareClient, subject shareSubject, opts shareUploadOptions) (shareResult, shareSubject, error) {
	readAt := shareNow()
	var plan sharePlan
	if opts.Prepared != nil {
		plan, readAt = *opts.Prepared, opts.PreparedAt
	} else {
		var err error
		if plan, err = prepareShare(subject); err != nil {
			return shareResult{}, subject, err
		}
	}
	subject = plan.subject
	payload, err := plan.payload()
	if err != nil {
		return shareResult{}, subject, err
	}
	payload, state, found, err := sharedTrace(ctx, client, payload)
	if err != nil {
		return shareResult{}, subject, err
	}
	externalID := payload.ExternalID
	pending := payload.Events
	if found {
		// covered: beacon.sh already holds everything the person was shown, and more (another
		// upload, --follow or the pre-push hook, carried the trace on while they read the review).
		covered := false
		if opts.Prepared != nil {
			if covered, plan, err = sharePreparedCovered(plan, payload.ExternalID, state); err != nil {
				return shareResult{}, subject, err
			}
		}
		changed := covered
		if !covered {
			if plan, changed, err = alignShare(plan, payload.ExternalID, state); err != nil {
				return shareResult{}, subject, err
			}
		}
		if changed {
			subject = plan.subject
			if payload, err = plan.payload(); err != nil {
				return shareResult{}, subject, err
			}
			payload.ExternalID = externalID
		}
		if opts.ExplicitVisibility && opts.Visibility != "" {
			payload.Trace.Visibility = opts.Visibility
		} else {
			payload.Trace.Visibility = ""
		}
		if !opts.ExplicitTitle {
			payload.Trace.Title = ""
		}
		if covered {
			pending = nil
		} else {
			pending = asymptoteobserve.ShareEventsAfter(payload.Events, state.LastEventID, state.MaxNumber)
		}
	} else if opts.Visibility != "" {
		payload.Trace.Visibility = opts.Visibility
	}
	if err := checkShareSecrets(ctx, payload.ExternalID, payload.Trace, pending); err != nil {
		return shareResult{}, subject, err
	}
	if (plan.deidentify || shareOpts.deidentify) && !plan.fwd.metadataOnly {
		if err := recordShareDeidentify(payload.ExternalID); err != nil {
			return shareResult{}, subject, err
		}
	}
	trace, err := client.PutTrace(ctx, payload.ExternalID, payload.Trace)
	if err != nil {
		return shareResult{}, subject, err
	}
	uploaded, err := client.PostEvents(ctx, payload.ExternalID, asymptoteobserve.ShareEventsBatchV1{Events: pending})
	if err != nil {
		return shareResult{}, subject, fmt.Errorf("upload events to %s: %w", trace.URL, err)
	}
	result := shareResult{
		TraceID:       trace.ID,
		ExternalID:    payload.ExternalID,
		SharedURL:     trace.URL,
		Visibility:    trace.Visibility,
		Harness:       payload.harness(),
		EventCount:    trace.EventCount,
		Uploaded:      len(pending),
		SelectedBy:    subject.selectedBy,
		SharedThrough: readAt,
	}
	if found {
		result.EventCount = state.EventCount
		result.sharedAt = state.CreatedAt
	}
	if uploaded.Batches > 0 {
		result.EventCount = uploaded.EventCount
	}
	if opts.Record {
		if err := recordShareEvent(subject.session, result, found); err != nil {
			return result, subject, &shareRecordError{err: err}
		}
	}
	return result, subject, nil
}
