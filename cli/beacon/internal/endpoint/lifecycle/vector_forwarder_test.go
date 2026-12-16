package lifecycle

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/vectorforwarder"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/testenv"
)

func fakeCollectorForVectorTest(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "beacon-otelcol")
	script := "#!/bin/sh\nif [ \"$1\" = \"components\" ]; then echo \"exporters:\n  - name: beaconjson\"; exit 0; fi\nexit 0\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestInstallPreflightsInstallsReconcilesAndRemovesCustomVectorForwarder(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	collector := fakeCollectorForVectorTest(t)

	oldPre, oldInst, oldRec, oldRem, oldSt := preflightVectorForwarder, installVectorForwarder, reconcileVectorForwarder, removeVectorForwarder, vectorForwarderStatus
	t.Cleanup(func() {
		preflightVectorForwarder = oldPre
		installVectorForwarder = oldInst
		reconcileVectorForwarder = oldRec
		removeVectorForwarder = oldRem
		vectorForwarderStatus = oldSt
	})

	// 1. Preflight failure stops Install before writing endpoint config.
	preflightVectorForwarder = func(vectorforwarder.InstallOptions) error {
		return errors.New("vector validate rejected custom config")
	}
	installCalled := false
	installVectorForwarder = func(vectorforwarder.InstallOptions) (vectorforwarder.InstallResult, error) {
		installCalled = true
		return vectorforwarder.InstallResult{}, nil
	}
	_, err := Install(InstallOptions{
		UserMode:      true,
		Harnesses:     []string{},
		CollectorPath: collector,
		StartService:  false,
		ServiceKind:   service.KindSupervised,
		VectorForwarder: &VectorForwarderOptions{
			ConfigPath: "/tmp/bad.toml",
		},
	})
	if err == nil || installCalled {
		t.Fatalf("expected preflight failure before install: err=%v installCalled=%t", err, installCalled)
	}

	// 2. Valid --vector-config runs preflight and install.
	preflightVectorForwarder = func(vectorforwarder.InstallOptions) error { return nil }
	var gotInstall vectorforwarder.InstallOptions
	installVectorForwarder = func(o vectorforwarder.InstallOptions) (vectorforwarder.InstallResult, error) {
		gotInstall = o
		return vectorforwarder.InstallResult{
			Config:     "/home/user/.beacon/endpoint/forwarders/custom/vector.toml",
			NotStarted: o.NoStart,
		}, nil
	}
	res, err := Install(InstallOptions{
		UserMode:      true,
		Harnesses:     []string{},
		CollectorPath: collector,
		StartService:  false,
		ServiceKind:   service.KindSupervised,
		VectorForwarder: &VectorForwarderOptions{
			ConfigPath: "/tmp/custom.toml",
			VectorBin:  "/opt/beacon/bin/vector",
		},
	})
	if err != nil {
		t.Fatalf("Install with --vector-config: %v", err)
	}
	if gotInstall.ConfigPath != "/tmp/custom.toml" || gotInstall.VectorBin != "/opt/beacon/bin/vector" || !gotInstall.NoStart {
		t.Fatalf("install opts = %+v", gotInstall)
	}
	if res.VectorForwarderInstall == nil || !res.VectorForwarderInstall.NotStarted {
		t.Fatalf("result.VectorForwarderInstall = %+v", res.VectorForwarderInstall)
	}

	// 3. Subsequent Install without --vector-config reconciles instead of overwriting.
	reconcileCalled := false
	reconcileVectorForwarder = func(userMode, start bool) (vectorforwarder.ReconcileResult, error) {
		reconcileCalled = true
		return vectorforwarder.ReconcileResult{NotStarted: !start}, nil
	}
	res, err = Install(InstallOptions{
		UserMode:      true,
		Harnesses:     []string{},
		CollectorPath: collector,
		StartService:  false,
		ServiceKind:   service.KindSupervised,
	})
	if err != nil || !reconcileCalled || res.VectorForwarder == nil || !res.VectorForwarder.NotStarted {
		t.Fatalf("reconcile install: err=%v called=%t result=%+v", err, reconcileCalled, res.VectorForwarder)
	}

	// 4. --no-vector-forwarder removes it.
	var removedUserMode, removedKeepState bool
	removeCalled := false
	removeVectorForwarder = func(userMode, keepState bool) error {
		removeCalled = true
		removedUserMode = userMode
		removedKeepState = keepState
		return nil
	}
	res, err = Install(InstallOptions{
		UserMode:        true,
		Harnesses:       []string{},
		CollectorPath:   collector,
		StartService:    false,
		ServiceKind:     service.KindSupervised,
		VectorForwarder: &VectorForwarderOptions{Remove: true},
	})
	if err != nil || !removeCalled || !removedUserMode || removedKeepState || !res.VectorForwarderRemoved {
		t.Fatalf("remove via flag: err=%v called=%t user=%t keep=%t removed=%t", err, removeCalled, removedUserMode, removedKeepState, res.VectorForwarderRemoved)
	}

	// 5. Uninstall passes KeepConfig through to removeVectorForwarder.
	removeCalled = false
	if err := Uninstall(UninstallOptions{UserMode: true, KeepConfig: true}); err != nil {
		t.Fatalf("Uninstall(--keep-config): %v", err)
	}
	if !removeCalled || !removedKeepState {
		t.Fatalf("Uninstall(--keep-config) did not preserve vector forwarder state: called=%t keep=%t", removeCalled, removedKeepState)
	}
}

func TestInstallNonFatalPackageVectorConfigAndPostCommitLoadFailure(t *testing.T) {
	testenv.SetHome(t, t.TempDir())
	collector := fakeCollectorForVectorTest(t)

	oldPre, oldInst, oldRec := preflightVectorForwarder, installVectorForwarder, reconcileVectorForwarder
	t.Cleanup(func() {
		preflightVectorForwarder = oldPre
		installVectorForwarder = oldInst
		reconcileVectorForwarder = oldRec
	})

	// 1. Package install/upgrade (NonFatal=true) whose BEACON_VECTOR_CONFIG fails preflight:
	//    must NOT fail Install; instead warns and reconciles any existing stored forwarder.
	preflightVectorForwarder = func(vectorforwarder.InstallOptions) error {
		return errors.New("vector validate failed")
	}
	installCalled := false
	installVectorForwarder = func(vectorforwarder.InstallOptions) (vectorforwarder.InstallResult, error) {
		installCalled = true
		return vectorforwarder.InstallResult{}, nil
	}
	reconcileCalled := false
	reconcileVectorForwarder = func(bool, bool) (vectorforwarder.ReconcileResult, error) {
		reconcileCalled = true
		return vectorforwarder.ReconcileResult{Unchanged: true}, nil
	}
	res, err := Install(InstallOptions{
		UserMode:      true,
		Harnesses:     []string{},
		CollectorPath: collector,
		StartService:  false,
		ServiceKind:   service.KindSupervised,
		VectorForwarder: &VectorForwarderOptions{
			ConfigPath: "/etc/beacon/bad.toml",
			NonFatal:   true,
		},
	})
	if err != nil {
		t.Fatalf("NonFatal package install should not fail on rejected Vector config: %v", err)
	}
	if installCalled || !reconcileCalled || res.VectorForwarder == nil || res.VectorForwarder.Warning == "" {
		t.Fatalf("NonFatal fallback state: install=%t reconcile=%t vf=%+v", installCalled, reconcileCalled, res.VectorForwarder)
	}

	// 2. Post-commit installVectorForwarder failure (e.g. manager.Load() fails after preflight):
	//    must NOT abort Install with an empty result; returns completed InstallResult with Warning.
	preflightVectorForwarder = func(vectorforwarder.InstallOptions) error { return nil }
	installVectorForwarder = func(vectorforwarder.InstallOptions) (vectorforwarder.InstallResult, error) {
		return vectorforwarder.InstallResult{}, errors.New("systemctl restart failed")
	}
	res, err = Install(InstallOptions{
		UserMode:      true,
		Harnesses:     []string{},
		CollectorPath: collector,
		StartService:  false,
		ServiceKind:   service.KindSupervised,
		VectorForwarder: &VectorForwarderOptions{
			ConfigPath: "/etc/beacon/custom.toml",
		},
	})
	if err != nil {
		t.Fatalf("post-commit installVectorForwarder failure should record warning, not fail Install: %v", err)
	}
	if res.ManifestPath == "" || res.VectorForwarder == nil || res.VectorForwarder.Warning == "" {
		t.Fatalf("expected completed InstallResult with warning, got manifest=%q vf=%+v", res.ManifestPath, res.VectorForwarder)
	}
}
