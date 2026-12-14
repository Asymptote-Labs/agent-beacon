package cmd

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/cloudshuttle"
)

func TestDevinCloudPostToolSeedsRunIDAndUploadsToS3(t *testing.T) {
	setupHookConfigDirs(t)
	platformFlag = "devin-cli"
	t.Setenv("BEACON_DISABLE_GIT_METADATA", "1")

	uploaded := make(chan []byte, 4)
	var uploadPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("method = %s, want PUT", r.Method)
		}
		uploadPath = r.URL.Path
		reader, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Errorf("open gzip body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		defer reader.Close()
		body, err := io.ReadAll(reader)
		if err != nil {
			t.Errorf("read gzip body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		uploaded <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	tempDir := t.TempDir()
	prevSandbox := cloudshuttle.SandboxDir
	cloudshuttle.SandboxDir = tempDir
	t.Cleanup(func() { cloudshuttle.SandboxDir = prevSandbox })

	logPath := filepath.Join(tempDir, "runtime.jsonl")
	t.Setenv("BEACON_ENDPOINT_LOG", logPath)
	t.Setenv("BEACON_CLOUD_SHUTTLE_STATE", filepath.Join(tempDir, "shuttle-state.json"))
	t.Setenv("BEACON_ORIGIN", "cloud")
	t.Setenv("BEACON_RUN_PROVIDER", "devin_cloud")
	t.Setenv("BEACON_RUN_EPHEMERAL", "true")
	t.Setenv("BEACON_RUN_ID", "")
	t.Setenv("BEACON_CLOUD_UPLOAD", "s3")
	t.Setenv("BEACON_CLOUD_S3_BUCKET", "telemetry-bucket")
	t.Setenv("BEACON_CLOUD_S3_PREFIX", "agent-traces")
	t.Setenv("BEACON_CLOUD_S3_REGION", "us-east-1")
	t.Setenv("BEACON_CLOUD_S3_ENDPOINT", server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIATEST")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret")

	// Normal PreToolUse must record the invocation locally without triggering a synchronous
	// upload; PostToolUse ships both the invocation and result in one pass.
	runHookWithInput(t, runPreTool, map[string]interface{}{
		"hook_event_name": "PreToolUse",
		"session_id":      "devin-cloud-sess-42",
		"tool_use_id":     "exec_1",
		"tool_name":       "exec",
		"tool_input":      map[string]interface{}{"command": "echo hi"},
	})
	select {
	case unexpected := <-uploaded:
		t.Fatalf("PreToolUse should not upload synchronously, got %d bytes", len(unexpected))
	default:
	}

	// Exec PostToolUse should seed BEACON_RUN_ID from Devin's session_id, stamp its action block
	// under devin_cloud's contract, record command output and exit code, and upload immediately.
	runHookWithInput(t, runPostTool, map[string]interface{}{
		"hook_event_name": "PostToolUse",
		"session_id":      "devin-cloud-sess-42",
		"tool_use_id":     "exec_1",
		"tool_name":       "exec",
		"tool_input":      map[string]interface{}{"command": "echo hi"},
		"tool_response": map[string]interface{}{
			"success": true,
			"output":  "Output from command in shell a1b2c3:\nhi\n\nExit code: 0",
		},
	})

	body := <-uploaded
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	if len(lines) != 2 {
		t.Fatalf("uploaded %d lines (pre-tool + post-tool), want 2:\n%s", len(lines), body)
	}
	var ev map[string]interface{}
	if err := json.Unmarshal([]byte(lines[1]), &ev); err != nil {
		t.Fatalf("unmarshal event: %v", err)
	}
	if got := leaf(ev, "event", "action"); got != "command.executed" {
		t.Fatalf("event.action = %q, want command.executed", got)
	}
	if got := leaf(ev, "origin"); got != "cloud" {
		t.Fatalf("origin = %q, want cloud", got)
	}
	if got := leaf(ev, "run", "provider"); got != "devin_cloud" {
		t.Fatalf("run.provider = %q, want devin_cloud", got)
	}
	if got := leaf(ev, "run", "run_id"); got != "devin-cloud-sess-42" {
		t.Fatalf("run.run_id = %q, want devin-cloud-sess-42", got)
	}
	if !strings.Contains(uploadPath, "-devin_cloud-devin-cloud-sess-42.jsonl.gz") {
		t.Fatalf("uploadPath = %q, want -devin_cloud-devin-cloud-sess-42.jsonl.gz", uploadPath)
	}

	// Edit PostToolUse on the fast diff path must also upload and reuse the same object.
	runHookWithInput(t, runPostTool, map[string]interface{}{
		"hook_event_name": "PostToolUse",
		"session_id":      "devin-cloud-sess-42",
		"tool_name":       "edit",
		"tool_input": map[string]interface{}{
			"file_path":  "/workspace/main.go",
			"old_string": "old()",
			"new_string": "new()",
		},
		"tool_response": map[string]interface{}{
			"success": true,
			"output":  "The file /workspace/main.go has been updated.",
		},
	})

	body2 := <-uploaded
	lines2 := strings.Split(strings.TrimSpace(string(body2)), "\n")
	if len(lines2) != 3 {
		t.Fatalf("second upload had %d lines, want 3", len(lines2))
	}
	var editEv map[string]interface{}
	if err := json.Unmarshal([]byte(lines2[2]), &editEv); err != nil {
		t.Fatalf("unmarshal edit event: %v", err)
	}
	if got := leaf(editEv, "event", "action"); got != "file.modified" {
		t.Fatalf("second event.action = %q, want file.modified", got)
	}
	if got := leaf(editEv, "run", "run_id"); got != "devin-cloud-sess-42" {
		t.Fatalf("second event run.run_id = %q, want devin-cloud-sess-42", got)
	}

	// PermissionRequest must upload right away too, because the agent pauses waiting for an
	// answer and may never reach PostToolUse if denied or terminated.
	runHookWithInput(t, runPermissionRequest, map[string]interface{}{
		"hook_event_name": "PermissionRequest",
		"session_id":      "devin-cloud-sess-42",
		"tool_use_id":     "exec_2",
		"tool_name":       "exec",
		"tool_input":      map[string]interface{}{"command": "rm -rf /tmp/scratch"},
	})
	body3 := <-uploaded
	lines3 := strings.Split(strings.TrimSpace(string(body3)), "\n")
	if len(lines3) != 4 {
		t.Fatalf("third upload had %d lines, want 4", len(lines3))
	}
	var permEv map[string]interface{}
	if err := json.Unmarshal([]byte(lines3[3]), &permEv); err != nil {
		t.Fatalf("unmarshal permission event: %v", err)
	}
	if got := leaf(permEv, "event", "action"); got != "approval.requested" {
		t.Fatalf("third event.action = %q, want approval.requested", got)
	}
	// UserPromptSubmit carrying prompt_id must stamp a prompt action under devin_cloud's contract
	// (Reused call ids are grouped by occurrence at read time rather than stamped on single lines).
	runHookWithInput(t, runPromptSubmit, map[string]interface{}{
		"hook_event_name": "UserPromptSubmit",
		"session_id":      "devin-cloud-sess-42",
		"prompt_id":       "prompt-1",
		"prompt":          "fix the failing test",
	})
	body4 := <-uploaded
	lines4 := strings.Split(strings.TrimSpace(string(body4)), "\n")
	if len(lines4) != 5 {
		t.Fatalf("fourth upload had %d lines, want 5", len(lines4))
	}
	var promptEv map[string]interface{}
	if err := json.Unmarshal([]byte(lines4[4]), &promptEv); err != nil {
		t.Fatalf("unmarshal prompt event: %v", err)
	}
	if got := leaf(promptEv, "action", "kind"); got != "prompt" {
		t.Fatalf("fourth action.kind = %q, want prompt (devin_cloud action contract)", got)
	}
}
