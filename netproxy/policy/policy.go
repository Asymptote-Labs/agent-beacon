// Package policy is the seam where a build can decide whether a prompt may be sent. The open build
// decides nothing: AllowAll lets every prompt through, with no network request and no rules.
package policy

import (
	"context"

	"github.com/asymptote-labs/agent-beacon/netproxy/adapter"
)

// Request is a prompt about to be sent, held until the policy answers.
type Request struct {
	Source adapter.Source
	Prompt adapter.Prompt
}

// Decision is a policy's answer.
type Decision struct {
	// Deny stops the prompt: the app is answered with an error in its own format and the
	// request never reaches the host.
	Deny bool
	// Reason is shown to the person when the prompt is denied.
	Reason string
}

// Policy decides whether a prompt may be sent. Decide is called while the app waits, so it must
// answer quickly, and an error or a slow answer must be its own to turn into a decision.
type Policy interface {
	Decide(ctx context.Context, r Request) Decision
}

// AllowAll allows every prompt.
type AllowAll struct{}

// Decide allows r.
func (AllowAll) Decide(context.Context, Request) Decision { return Decision{} }
