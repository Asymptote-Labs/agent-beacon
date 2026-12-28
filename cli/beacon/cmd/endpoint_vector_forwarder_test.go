package cmd

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/lifecycle"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/service"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/sysacl"
	"github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/vectorforwarder"
)

func TestVectorForwarderOptionsValidation(t *testing.T) {
	saved := endpointOpts
	t.Cleanup(func() { endpointOpts = saved })

	reset := func() {
		endpointOpts.vectorConfig = ""
		endpointOpts.vectorBin = ""
		endpointOpts.noVectorForwarder = false
	}

	// Nothing set -> nil (keep existing forwarder).
	reset()
	if got, err := vectorForwarderOptions(); err != nil || got != nil {
		t.Fatalf("empty flags = %+v, %v; want nil, nil", got, err)
	}

	// --no-vector-forwarder alone -> Remove: true.
	reset()
	endpointOpts.noVectorForwarder = true
	if got, err := vectorForwarderOptions(); err != nil || got == nil || !got.Remove {
		t.Fatalf("--no-vector-forwarder = %+v, %v", got, err)
	}

	// Conflicts.
	reset()
	endpointOpts.noVectorForwarder = true
	endpointOpts.vectorConfig = "/etc/beacon/vector.toml"
	if _, err := vectorForwarderOptions(); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("conflict with --vector-config = %v", err)
	}

	reset()
	endpointOpts.noVectorForwarder = true
	endpointOpts.vectorBin = "/opt/beacon/bin/vector"
	if _, err := vectorForwarderOptions(); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
		t.Fatalf("conflict with --vector-bin = %v", err)
	}

	reset()
	endpointOpts.vectorBin = "/opt/beacon/bin/vector"
	if _, err := vectorForwarderOptions(); err == nil || !strings.Contains(err.Error(), "--vector-config is required") {
		t.Fatalf("--vector-bin alone = %v", err)
	}

	// Valid config file. It must be writable by its owner only; on Windows a mode cannot say that
	// (a file takes the ACL of the temp folder it is created in), so the file is written with an ACL
	// that lets only its owner and SYSTEM in, as forwarder_e2e_test.go writes its config.
	reset()
	cfgPath := filepath.Join(t.TempDir(), "custom.toml")
	if err := sysacl.WriteUserSecretFile(cfgPath, []byte("[sources.in]\ntype = \"demo_logs\"\n")); err != nil {
		t.Fatal(err)
	}
	endpointOpts.vectorConfig = cfgPath
	endpointOpts.vectorBin = "/opt/beacon/bin/vector"
	got, err := vectorForwarderOptions()
	if err != nil || got == nil || got.ConfigPath != cfgPath || got.VectorBin != "/opt/beacon/bin/vector" || got.Remove {
		t.Fatalf("valid flags = %+v, %v", got, err)
	}
	installOpts := endpointInstallOptions(endpointTargetSelection{}, service.KindAuto, nil, got)
	if installOpts.VectorForwarder != got {
		t.Fatalf("endpointInstallOptions did not carry VectorForwarder")
	}

	// Package installs (BEACON_INSTALL_SOURCE=package) mark NonFatal=true and defer unreadable/missing
	// source errors to lifecycle.Install so an upgrade warns rather than failing dpkg/rpm/MSI.
	t.Setenv("BEACON_INSTALL_SOURCE", "package")
	endpointOpts.vectorConfig = filepath.Join(t.TempDir(), "missing.toml")
	endpointOpts.vectorBin = ""
	pkgOpts, err := vectorForwarderOptions()
	if err != nil || pkgOpts == nil || !pkgOpts.NonFatal {
		t.Fatalf("package install vectorForwarderOptions = %+v, %v; want NonFatal=true, nil", pkgOpts, err)
	}
}

func TestVectorForwarderReconcileCommand(t *testing.T) {
	saved := endpointOpts
	oldRec, oldPriv := reconcileCustomVectorForwarder, vectorReconcileHasPrivileges
	t.Cleanup(func() {
		endpointOpts = saved
		reconcileCustomVectorForwarder = oldRec
		vectorReconcileHasPrivileges = oldPriv
	})

	// Unprivileged --system is refused.
	vectorReconcileHasPrivileges = func() bool { return false }
	cmd := newEndpointVectorCommand()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"reconcile", "--system"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "elevated privileges") {
		t.Fatalf("unprivileged reconcile = %v", err)
	}

	// Privileged --system runs reconcile and prints JSON.
	vectorReconcileHasPrivileges = func() bool { return true }
	var gotOpts vectorforwarder.ReconcileOptions
	reconcileCustomVectorForwarder = func(o vectorforwarder.ReconcileOptions) (vectorforwarder.ReconcileResult, error) {
		gotOpts = o
		return vectorforwarder.ReconcileResult{Restarted: true}, nil
	}
	endpointOpts.jsonOutput = false
	cmd = newEndpointVectorCommand()
	buf.Reset()
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"reconcile", "--system", "--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("privileged reconcile: %v", err)
	}
	if gotOpts.UserMode || !gotOpts.Restart {
		t.Fatalf("reconcile opts = %+v, want UserMode=false Restart=true", gotOpts)
	}
	var res vectorforwarder.ReconcileResult
	if err := json.Unmarshal(buf.Bytes(), &res); err != nil || !res.Restarted {
		t.Fatalf("json output = %q, err=%v", buf.String(), err)
	}
}

func TestVectorForwarderStatusAndReportLines(t *testing.T) {
	line := vectorForwarderStatusLine(vectorforwarder.Status{
		Installed:  true,
		ConfigPath: "/etc/beacon/endpoint/forwarders/custom/vector.toml",
		Service:    service.Status{Loaded: true, Running: true},
	})
	want := "Custom Vector forwarder: loaded=true running=true config=/etc/beacon/endpoint/forwarders/custom/vector.toml"
	if line != want {
		t.Fatalf("status line = %q, want %q", line, want)
	}

	var out, errOut bytes.Buffer
	reportVectorForwarder(&out, &errOut, lifecycle.InstallResult{
		VectorForwarderInstall: &vectorforwarder.InstallResult{
			Config:  "/etc/beacon/endpoint/forwarders/custom/vector.toml",
			Service: service.Status{Label: "beacon-vector-forwarder.service", Running: true},
		},
	})
	if !strings.Contains(out.String(), "Custom Vector forwarder: beacon-vector-forwarder.service (running=true") {
		t.Fatalf("install report = %q", out.String())
	}

	out.Reset()
	reportVectorForwarder(&out, &errOut, lifecycle.InstallResult{VectorForwarderRemoved: true})
	if strings.TrimSpace(out.String()) != "Custom Vector forwarder: removed" {
		t.Fatalf("remove report = %q", out.String())
	}
}

func TestPlannedInstallActionsIncludeCustomVectorForwarder(t *testing.T) {
	saved := endpointOpts
	t.Cleanup(func() { endpointOpts = saved })

	endpointOpts.vectorConfig = "/etc/beacon/custom.toml"
	endpointOpts.noVectorForwarder = false
	endpointOpts.noStart = false
	actions := plannedInstallActions(false, service.KindAuto, nil, nil)
	var sawFile, sawUnit, sawStart bool
	for _, a := range actions {
		if a.Action == "write_file" && strings.Contains(a.Message, "custom Vector") {
			sawFile = true
		}
		if a.Action == "write_unit" && strings.Contains(a.Message, "custom Vector") {
			sawUnit = true
		}
		if a.Action == "load_service" && strings.Contains(a.Message, "custom Vector") {
			sawStart = true
		}
	}
	if !sawFile || !sawUnit || !sawStart {
		t.Fatalf("planned actions missing custom Vector steps: file=%t unit=%t start=%t (%+v)", sawFile, sawUnit, sawStart, actions)
	}

	endpointOpts.vectorConfig = ""
	endpointOpts.noVectorForwarder = true
	actions = plannedInstallActions(true, service.KindAuto, nil, nil)
	sawRemove := false
	for _, a := range actions {
		if a.Action == "unload_service" && strings.Contains(a.Message, "custom Vector") {
			sawRemove = true
		}
	}
	if !sawRemove {
		t.Fatalf("planned actions missing custom Vector removal: %+v", actions)
	}
}
