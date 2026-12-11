package handoff

import (
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/antigravitysession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/claudesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/clinesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/codexsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/copilotsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/cursorsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/cursorusage"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/devincloud"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/devinsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/dshsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/factorysession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/fxsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/groksession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/harness2session"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/hermessession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/openclawsession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/opencodesession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/pisession"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/primesession"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// Every name a collector writes and every runtime handoff knows is canonical: a fixed point of
// asymptoteobserve.NormalizeHarnessName, the one form every reader compares runtimes in. A collector
// writing another spelling of a runtime -- Devin Cloud once wrote plain "devin", which names Devin
// CLI -- files its sessions under a runtime that is not theirs. Each alias a person types resolves
// to its runtime through the same function.
func TestHarnessNamesAreCanonical(t *testing.T) {
	collectors := map[string]string{
		"antigravitysession": antigravitysession.Harness,
		"claudesession":      claudesession.Harness,
		"clinesession":       clinesession.Harness,
		"codexsession":       codexsession.Harness,
		"copilotsession":     copilotsession.Harness,
		"cursorsession":      cursorsession.Harness,
		"cursorusage":        cursorusage.Harness,
		"devincloud":         devincloud.Harness,
		"devinsession":       devinsession.Harness,
		"dshsession":         dshsession.Harness,
		"factorysession":     factorysession.Harness,
		"fxsession":          fxsession.Harness,
		"groksession":        groksession.Harness,
		"harness2session":    harness2session.Harness,
		"hermessession":      hermessession.Harness,
		"openclawsession":    openclawsession.Harness,
		"opencodesession":    opencodesession.Harness,
		"pisession":          pisession.Harness,
		"primesession":       primesession.Harness,
	}
	for _, r := range runtimes {
		collectors["handoff "+RuntimeLabel(r.Harness)] = r.Harness
	}
	for owner, name := range collectors {
		if got := asymptoteobserve.NormalizeHarnessName(name); got != name {
			t.Errorf("%s writes harness %q, which normalizes to %q", owner, name, got)
		}
	}
	if devincloud.Harness == devinsession.Harness {
		t.Errorf("Devin Cloud and Devin CLI share harness %q", devinsession.Harness)
	}
	for _, r := range runtimes {
		for _, alias := range r.Aliases {
			if got := asymptoteobserve.NormalizeHarnessName(alias); got != r.Harness {
				t.Errorf("alias %q of %s normalizes to %q, want %q", alias, RuntimeLabel(r.Harness), got, r.Harness)
			}
		}
	}
}
