// Package policy is the hook-side client for the Beacon policy seam. It consults
// an external provider named by BEACON_POLICY_PROVIDER for an allow/deny decision
// on an imminent tool call. It contains no enforcement decision logic of its own —
// it only asks and honors.
//
// The client is inert when no provider is configured, and fail-open on every
// error path (missing provider, marshal failure, exec failure, timeout, non-zero
// exit, malformed output), so the open Beacon build never blocks a tool call by
// default.
package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policycontract"
)

// ProviderEnv names the executable consulted for policy decisions. When unset or
// empty, the seam is disabled.
const ProviderEnv = "BEACON_POLICY_PROVIDER"

// Timeout bounds how long a hook waits for a provider decision before failing
// open. It is a package variable so tests can shorten it.
var Timeout = 2 * time.Second

// pipeWaitDelay is how long Evaluate waits, once the provider has exited or the
// timeout has killed it, for the provider's stdout pipe to close. A child the
// provider started keeps the pipe open (a shell script's commands are such
// children), and without a bound Run would wait for that child however long it
// runs, so the hook could outlast Timeout by the child's whole life.
const pipeWaitDelay = 200 * time.Millisecond

// execCommandContext is overridable in tests.
var execCommandContext = exec.CommandContext

// Request carries everything the client needs to consult the provider.
type Request struct {
	Phase    policycontract.Phase
	Platform string
	Event    asymptoteobserve.Event
}

// Enabled reports whether a provider is configured. Hooks use this to skip all
// candidate-building work on the default (no-provider) path.
func Enabled() bool {
	return strings.TrimSpace(os.Getenv(ProviderEnv)) != ""
}

// Evaluate consults the configured provider and returns its response. It is
// fail-open: on any error or when no provider is configured it returns an allow
// response.
func Evaluate(ctx context.Context, req Request) policycontract.Response {
	resp, _ := EvaluateAnswered(ctx, req)
	return resp
}

// EvaluateAnswered is Evaluate, also reporting whether the provider gave a real
// answer. answered is false on every fail-open path -- no provider, a marshal or
// exec failure, a timeout, a non-zero exit, unparsable output -- so a caller
// asking about several things at once can tell "the provider allowed it" from
// "the provider could not be asked".
func EvaluateAnswered(ctx context.Context, req Request) (resp policycontract.Response, answered bool) {
	allow := policycontract.Response{Decision: policycontract.DecisionAllow}

	provider := strings.TrimSpace(os.Getenv(ProviderEnv))
	if provider == "" {
		return allow, false
	}

	payload, err := json.Marshal(policycontract.Request{
		Version:  policycontract.Version,
		Phase:    req.Phase,
		Platform: req.Platform,
		Event:    req.Event,
	})
	if err != nil {
		return allow, false
	}

	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()

	cmd := execCommandContext(ctx, provider)
	cmd.Stdin = bytes.NewReader(payload)
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.WaitDelay = pipeWaitDelay
	// ErrWaitDelay means the provider exited 0 and only the pipe was still open:
	// its answer is complete, so it is honored rather than dropped.
	if err := cmd.Run(); err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		return allow, false
	}

	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &resp); err != nil {
		return allow, false
	}
	if !resp.Denied() {
		return allow, true
	}
	return resp, true
}
