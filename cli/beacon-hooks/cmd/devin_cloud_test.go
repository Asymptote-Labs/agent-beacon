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

	// Exec PostToolUse should seed BEACON_RUN_ID from Devin's session_id, record command output
	// and exit code, and upload immediately via cloudshuttle.
	runHookWithInput(t, runPostTool, map[string]interface{}{
		"hook_event_name": "PostToolUse",
		"session_id":      "devin-cloud-sess-42",
		"tool_name":       "exec",
		"tool_input":      map[string]interface{}{"command": "echo hi"},
		"tool_response": map[string]interface{}{
			"success": true,
			"output":  "Output from command in shell a1b2c3:\nhi\n\nExit code: 0",
		},
	})

	body := <-uploaded
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	if len(lines) != 1 {
		t.Fatalf("uploaded %d lines, want 1:\n%s", len(lines), body)
	}
	var ev map[string]interface{}
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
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
	if len(lines2) != 2 {
		t.Fatalf("second upload had %d lines, want 2", len(lines2))
	}
	var editEv map[string]interface{}
	if err := json.Unmarshal([]byte(lines2[1]), &editEv); err != nil {
		t.Fatalf("unmarshal edit event: %v", err)
	}
	if got := leaf(editEv, "event", "action"); got != "file.modified" {
		t.Fatalf("second event.action = %q, want file.modified", got)
	}
	if got := leaf(editEv, "run", "run_id"); got != "devin-cloud-sess-42" {
		t.Fatalf("second event run.run_id = %q, want devin-cloud-sess-42", got)
	}
}
