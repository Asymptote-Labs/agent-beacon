package cmd

import (
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/diagnostics"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
)

// A BEACON_POLICY_PROVIDER left over from before the seam was removed is reported, because the hooks
// no longer read it and nothing else would say that the provider stopped being asked.
func TestPolicyProviderCheckWarnsOnlyWhileTheVariableIsSet(t *testing.T) {
	for _, value := range []string{"", "  "} {
		if check, ok := policyProviderCheck(func(string) string { return value }); ok {
			t.Fatalf("BEACON_POLICY_PROVIDER=%q reported %+v, want no check", value, check)
		}
	}

	env := map[string]string{"BEACON_POLICY_PROVIDER": "/usr/local/bin/my-provider"}
	check, ok := policyProviderCheck(func(k string) string { return env[k] })
	if !ok || check.Name != "policy_provider_ignored" || check.Status != diagnostics.StatusWarn || check.Evidence != "policy_provider_ignored" {
		t.Fatalf("check = %+v, %v; want a policy_provider_ignored warning", check, ok)
	}
	if check.Action == "" {
		t.Fatal("check names no action")
	}

	plan := planDoctorFixes(doctorResult{Checks: []diagnostics.Check{check}}, lifecycle.Status{})
	if len(plan.Fixes) != 0 || len(plan.Skipped) != 1 || plan.Skipped[0].Action != "manual_fix" {
		t.Fatalf("plan = %+v, want one manual skip and no fix", plan)
	}
}
