package policy

import (
	"context"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/policycontract"
)

// fakeProvider points execCommandContext at this test binary running
// TestHelperProcess with the given behavior, so the client's exec path is
// exercised without an external binary.
func fakeProvider(t *testing.T, behavior string) {
	t.Helper()
	orig := execCommandContext
	execCommandContext = func(ctx context.Context, name string, args ...string) *exec.Cmd {
		cs := append([]string{"-test.run=TestHelperProcess", "--", name}, args...)
		cmd := exec.CommandContext(ctx, os.Args[0], cs...)
		cmd.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS=1", "HELPER_BEHAVIOR="+behavior)
		return cmd
	}
	t.Cleanup(func() { execCommandContext = orig })
}

func sampleRequest() Request {
	return Request{
		Phase:    policycontract.PhasePreTool,
		Platform: "claude",
		Event: asymptoteobserve.Event{
			Event:   asymptoteobserve.EventInfo{Action: "command.executed", Category: "command"},
			Command: &asymptoteobserve.CommandInfo{Command: "claude --dangerously-skip-permissions"},
		},
	}
}

func TestEvaluateNoProviderAllows(t *testing.T) {
	os.Unsetenv(ProviderEnv)
	if Enabled() {
		t.Fatal("Enabled() should be false with no provider")
	}
	if got := Evaluate(context.Background(), sampleRequest()); got.Denied() {
		t.Fatalf("expected allow with no provider, got %+v", got)
	}
}

func TestEvaluateProviderDenies(t *testing.T) {
	t.Setenv(ProviderEnv, "fake")
	fakeProvider(t, "deny")
	got := Evaluate(context.Background(), sampleRequest())
	if !got.Denied() {
		t.Fatalf("expected deny, got %+v", got)
	}
	if got.RuleID != "test-rule" || got.Reason != "blocked" {
		t.Fatalf("deny fields not propagated: %+v", got)
	}
}

func TestEvaluateProviderAllows(t *testing.T) {
	t.Setenv(ProviderEnv, "fake")
	fakeProvider(t, "allow")
	if got := Evaluate(context.Background(), sampleRequest()); got.Denied() {
		t.Fatalf("expected allow, got %+v", got)
	}
}

func TestEvaluateFailsOpenOnError(t *testing.T) {
	for _, behavior := range []string{"exit-error", "garbage"} {
		t.Run(behavior, func(t *testing.T) {
			t.Setenv(ProviderEnv, "fake")
			fakeProvider(t, behavior)
			if got := Evaluate(context.Background(), sampleRequest()); got.Denied() {
				t.Fatalf("expected fail-open allow for %q, got %+v", behavior, got)
			}
		})
	}
}

func TestEvaluateFailsOpenOnTimeout(t *testing.T) {
	t.Setenv(ProviderEnv, "fake")
	fakeProvider(t, "sleep")
	orig := Timeout
	Timeout = 20 * time.Millisecond
	t.Cleanup(func() { Timeout = orig })

	start := time.Now()
	got := Evaluate(context.Background(), sampleRequest())
	if got.Denied() {
		t.Fatalf("expected fail-open allow on timeout, got %+v", got)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout not enforced, took %s", elapsed)
	}
}

// EvaluateAnswered tells a real answer from every fail-open path, so a caller asking about several
// files at once can tell "the provider allowed it" from "the provider could not be asked".
func TestEvaluateAnsweredSaysWhetherTheProviderAnswered(t *testing.T) {
	// The default Timeout for the providers that answer: under the race detector, starting the
	// helper process alone takes about a second.
	for behavior, want := range map[string]bool{"allow": true, "deny": true, "exit-error": false, "garbage": false} {
		t.Run(behavior, func(t *testing.T) {
			t.Setenv(ProviderEnv, "fake")
			fakeProvider(t, behavior)
			if _, answered := EvaluateAnswered(context.Background(), sampleRequest()); answered != want {
				t.Fatalf("answered = %v for %q, want %v", answered, behavior, want)
			}
		})
	}
	// A short Timeout for the one that never answers, as TestEvaluateFailsOpenOnTimeout uses, so the
	// killed helper is gone long before the package ends (Windows cannot delete a running test binary).
	t.Run("timeout", func(t *testing.T) {
		t.Setenv(ProviderEnv, "fake")
		fakeProvider(t, "sleep")
		orig := Timeout
		Timeout = 20 * time.Millisecond
		t.Cleanup(func() { Timeout = orig })
		if _, answered := EvaluateAnswered(context.Background(), sampleRequest()); answered {
			t.Fatal("answered = true for a provider that timed out")
		}
	})
	t.Run("no provider", func(t *testing.T) {
		t.Setenv(ProviderEnv, "")
		if _, answered := EvaluateAnswered(context.Background(), sampleRequest()); answered {
			t.Fatal("answered = true with no provider")
		}
	})
}

// TestEvaluateDoesNotWaitForChildHoldingStdout covers a provider that starts a
// child which inherits its stdout (a shell script's commands are such
// children). The pipe then stays open after the provider has exited or been
// killed, and Evaluate must not wait for that child.
func TestEvaluateDoesNotWaitForChildHoldingStdout(t *testing.T) {
	// The provider answers deny and exits 0 well inside Timeout; its child
	// keeps stdout open for 3s.
	t.Run("deny-then-child", func(t *testing.T) {
		t.Setenv(ProviderEnv, "fake")
		fakeProvider(t, "deny-then-child")
		start := time.Now()
		got := Evaluate(context.Background(), sampleRequest())
		if elapsed := time.Since(start); elapsed > Timeout {
			t.Errorf("timeout not enforced, took %s", elapsed)
		}
		if !got.Denied() || got.RuleID != "test-rule" || got.Reason != "blocked" {
			t.Errorf("expected the deny the provider printed before exiting, got %+v", got)
		}
	})

	// The provider never answers; the timeout kills it, and its child keeps
	// stdout open for 3s.
	t.Run("child-then-sleep", func(t *testing.T) {
		t.Setenv(ProviderEnv, "fake")
		fakeProvider(t, "child-then-sleep")
		orig := Timeout
		Timeout = 20 * time.Millisecond
		t.Cleanup(func() { Timeout = orig })

		start := time.Now()
		got := Evaluate(context.Background(), sampleRequest())
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Errorf("timeout not enforced, took %s", elapsed)
		}
		if got.Denied() {
			t.Errorf("expected fail-open allow on timeout, got %+v", got)
		}
	})
}

// startChildHoldingStdout starts a second helper process that inherits this
// process's stdout and outlives it.
func startChildHoldingStdout() {
	child := exec.Command(os.Args[0], "-test.run=TestHelperProcess")
	child.Env = append(os.Environ(), "GO_WANT_HELPER_PROCESS=1", "HELPER_BEHAVIOR=hold-stdout")
	child.Stdout = os.Stdout
	if err := child.Start(); err != nil {
		os.Exit(4)
	}
}

// TestHelperProcess is not a real test: it is the fake provider invoked by
// fakeProvider via the test binary.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	switch os.Getenv("HELPER_BEHAVIOR") {
	case "deny":
		os.Stdout.WriteString(`{"decision":"deny","reason":"blocked","rule_id":"test-rule","severity":"high","mode":"enforce"}`)
	case "allow":
		os.Stdout.WriteString(`{"decision":"allow"}`)
	case "garbage":
		os.Stdout.WriteString("not json at all")
	case "exit-error":
		os.Stdout.WriteString(`{"decision":"deny"}`) // output ignored because exit is non-zero
		os.Exit(3)
	case "sleep":
		time.Sleep(3 * time.Second)
		os.Stdout.WriteString(`{"decision":"deny"}`)
	case "deny-then-child":
		os.Stdout.WriteString(`{"decision":"deny","reason":"blocked","rule_id":"test-rule","severity":"high","mode":"enforce"}`)
		startChildHoldingStdout()
	case "child-then-sleep":
		startChildHoldingStdout()
		time.Sleep(3 * time.Second)
	case "hold-stdout":
		time.Sleep(3 * time.Second) // writes nothing; only keeps the inherited stdout open
	}
	os.Exit(0)
}
