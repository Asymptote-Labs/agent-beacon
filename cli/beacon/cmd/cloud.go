package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	endpointhooks "github.com/asymptote-labs/agent-beacon/cli/beacon/internal/endpoint/hooks"
	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve/objectkey"
	"github.com/spf13/cobra"
)

var cloudOpts struct {
	binaryPath     string
	logPath        string
	version        string
	project        string
	bucket         string
	location       string
	region         string
	prefix         string
	serviceAccount string
	iamUser        string
	printOnly      bool
	apply          bool
	printEnv       bool
	safeHooks      bool
}

var cloudCmd = &cobra.Command{
	Use:   "cloud",
	Short: "Configure Beacon telemetry for provider-managed cloud agents",
}

var cloudClaudeWebCmd = &cobra.Command{
	Use:   "claude-web",
	Short: "Generate Claude Code on the web telemetry setup",
}

var cloudCursorCmd = &cobra.Command{
	Use:   "cursor",
	Short: "Generate Cursor cloud agent telemetry setup",
}

var cloudClaudeWebPrintHooksCmd = &cobra.Command{
	Use:          "print-hooks",
	Short:        "Print project-level Claude hook settings for a cloud sandbox",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(cloudOpts.binaryPath) == "" {
			return fmt.Errorf("--binary-path is required")
		}
		logPath, err := cloudLogPath(cloudOpts.logPath)
		if err != nil {
			return err
		}
		fmt.Print(renderClaudeWebHooks(cloudOpts.binaryPath, logPath))
		return nil
	},
}

var cloudClaudeWebPrintSetupCmd = &cobra.Command{
	Use:          "print-setup",
	Short:        "Print a Claude Code web environment setup script",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := checkCloudReleaseTag(cloudOpts.version); err != nil {
			return err
		}
		fmt.Print(renderClaudeWebSetup(cloudOpts.version))
		return nil
	},
}

var cloudCursorPrintHooksCmd = &cobra.Command{
	Use:          "print-hooks",
	Short:        "Print project-level Cursor hook settings for a cloud sandbox",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		if strings.TrimSpace(cloudOpts.binaryPath) == "" {
			return fmt.Errorf("--binary-path is required")
		}
		logPath, err := cloudLogPath(cloudOpts.logPath)
		if err != nil {
			return err
		}
		rendered, err := endpointhooks.RenderCursorCloudHooks(endpointhooks.CursorCloudOptions{
			BinaryPath: cloudOpts.binaryPath,
			LogPath:    logPath,
			SafeHooks:  cloudOpts.safeHooks,
		})
		if err != nil {
			return err
		}
		fmt.Print(rendered)
		return nil
	},
}

var cloudCursorPrintSetupCmd = &cobra.Command{
	Use:          "print-setup",
	Short:        "Print a Cursor cloud environment install script that installs Beacon and its hooks",
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := checkCloudReleaseTag(cloudOpts.version); err != nil {
			return err
		}
		rendered, err := renderCursorCloudSetup(cloudOpts.version, cloudOpts.safeHooks)
		if err != nil {
			return err
		}
		fmt.Print(rendered)
		return nil
	},
}

var cloudGCSCmd = &cobra.Command{
	Use:   "gcs",
	Short: "Configure GCS forwarding for cloud agent telemetry",
}

var cloudS3Cmd = &cobra.Command{
	Use:   "s3",
	Short: "Configure S3 forwarding for cloud agent telemetry",
}

var cloudGCSSetupCmd = &cobra.Command{
	Use:          "setup",
	Short:        "Create or print self-serve GCS setup for cloud agent telemetry",
	SilenceUsage: true,
	RunE:         runCloudGCSSetup,
}

var cloudS3SetupCmd = &cobra.Command{
	Use:          "setup",
	Short:        "Create or print self-serve S3 setup for cloud agent telemetry",
	SilenceUsage: true,
	RunE:         runCloudS3Setup,
}

func init() {
	rootCmd.AddCommand(cloudCmd)
	cloudCmd.AddCommand(cloudClaudeWebCmd)
	cloudCmd.AddCommand(cloudCursorCmd)
	cloudCmd.AddCommand(cloudGCSCmd)
	cloudCmd.AddCommand(cloudS3Cmd)
	cloudClaudeWebCmd.AddCommand(cloudClaudeWebPrintHooksCmd)
	cloudClaudeWebCmd.AddCommand(cloudClaudeWebPrintSetupCmd)
	cloudCursorCmd.AddCommand(cloudCursorPrintHooksCmd)
	cloudCursorCmd.AddCommand(cloudCursorPrintSetupCmd)
	cloudGCSCmd.AddCommand(cloudGCSSetupCmd)
	cloudS3Cmd.AddCommand(cloudS3SetupCmd)

	cloudClaudeWebPrintHooksCmd.Flags().StringVar(&cloudOpts.binaryPath, "binary-path", "", "Path to beacon-hooks inside the cloud sandbox")
	cloudClaudeWebPrintHooksCmd.Flags().StringVar(&cloudOpts.logPath, "log-path", "/tmp/beacon/runtime.jsonl", "Cloud sandbox runtime JSONL path")
	cloudClaudeWebPrintSetupCmd.Flags().StringVar(&cloudOpts.version, "version", "", "Beacon release tag to download, such as v0.0.50")
	cloudCursorPrintHooksCmd.Flags().StringVar(&cloudOpts.binaryPath, "binary-path", "", "Path to beacon-hooks inside the cloud sandbox")
	cloudCursorPrintHooksCmd.Flags().StringVar(&cloudOpts.logPath, "log-path", "/tmp/beacon/runtime.jsonl", "Cloud sandbox runtime JSONL path")
	cloudCursorPrintHooksCmd.Flags().BoolVar(&cloudOpts.safeHooks, "safe-hooks", false, "Skip Cursor cloud shell/edit-specific hooks while testing telemetry forwarding")
	cloudCursorPrintSetupCmd.Flags().StringVar(&cloudOpts.version, "version", "", "Beacon release tag to download, such as v0.0.50")
	cloudCursorPrintSetupCmd.Flags().BoolVar(&cloudOpts.safeHooks, "safe-hooks", false, "Skip Cursor cloud shell/edit-specific hooks while testing telemetry forwarding")

	cloudGCSSetupCmd.Flags().StringVar(&cloudOpts.project, "project", "", "Google Cloud project ID")
	cloudGCSSetupCmd.Flags().StringVar(&cloudOpts.bucket, "bucket", "", "GCS bucket for cloud agent telemetry")
	cloudGCSSetupCmd.Flags().StringVar(&cloudOpts.location, "location", "us-central1", "GCS bucket location when creating a bucket")
	cloudGCSSetupCmd.Flags().StringVar(&cloudOpts.prefix, "prefix", "agent-traces", "GCS object prefix for cloud telemetry")
	cloudGCSSetupCmd.Flags().StringVar(&cloudOpts.serviceAccount, "service-account", "beacon-cloud-trace-uploader", "Uploader service account ID or email")
	cloudGCSSetupCmd.Flags().BoolVar(&cloudOpts.printOnly, "print", false, "Print the gcloud commands without running them")
	cloudGCSSetupCmd.Flags().BoolVar(&cloudOpts.apply, "apply", false, "Run the gcloud setup commands")
	cloudGCSSetupCmd.Flags().BoolVar(&cloudOpts.printEnv, "print-env", false, "Print Claude web environment variables after setup")

	cloudS3SetupCmd.Flags().StringVar(&cloudOpts.bucket, "bucket", "", "S3 bucket for cloud agent telemetry")
	cloudS3SetupCmd.Flags().StringVar(&cloudOpts.region, "region", "us-east-1", "AWS region for the S3 bucket")
	cloudS3SetupCmd.Flags().StringVar(&cloudOpts.prefix, "prefix", "agent-traces", "S3 object prefix for cloud telemetry")
	cloudS3SetupCmd.Flags().StringVar(&cloudOpts.iamUser, "iam-user", "beacon-cloud-trace-uploader", "IAM user name for cloud telemetry uploads")
	cloudS3SetupCmd.Flags().BoolVar(&cloudOpts.printOnly, "print", false, "Print the AWS CLI commands without running them")
	cloudS3SetupCmd.Flags().BoolVar(&cloudOpts.apply, "apply", false, "Run the AWS setup commands")
	cloudS3SetupCmd.Flags().BoolVar(&cloudOpts.printEnv, "print-env", false, "Print Claude web environment variables after setup")
}

const cloudSandboxDir = "/tmp/beacon"

// cloudLogPath keeps the hook log where the cloud shuttle reads it: the shuttle uploads only files
// under cloudSandboxDir, so a log anywhere else would never be shipped.
func cloudLogPath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return cloudSandboxDir + "/runtime.jsonl", nil
	}
	clean := path.Clean(p)
	if !strings.HasPrefix(clean, cloudSandboxDir+"/") {
		return "", fmt.Errorf("--log-path %s must be under %s, the only directory the cloud shuttle uploads from", p, cloudSandboxDir)
	}
	return clean, nil
}

func renderClaudeWebHooks(binaryPath, logPath string) string {
	return renderClaudeCloudHooks(fmt.Sprintf("BEACON_ENDPOINT_MODE=1 BEACON_ENDPOINT_LOG=%s %s --platform claude", shellQuote(logPath), shellQuote(binaryPath)))
}

// renderClaudeCloudHooks is the Claude hook set for a cloud sandbox: every hook runs prefix, the
// beacon-hooks command line with its environment, followed by the hook's subcommand.
func renderClaudeCloudHooks(prefix string) string {
	hooks := map[string][]map[string]interface{}{
		"SessionStart": {
			{"hooks": []map[string]interface{}{{"type": "command", "command": prefix + " session-start"}}},
		},
		"UserPromptSubmit": {
			{"hooks": []map[string]interface{}{{"type": "command", "command": prefix + " prompt-submit", "timeout": 30}}},
		},
		"PreToolUse": {
			{"matcher": endpointhooks.ClaudePreToolUseMatcher, "hooks": []map[string]interface{}{{"type": "command", "command": prefix + " pre-tool"}}},
		},
		"PostToolUse": {
			{"matcher": "*", "hooks": []map[string]interface{}{{"type": "command", "command": prefix + " post-tool"}}},
		},
		"PostToolUseFailure": {
			{"matcher": "*", "hooks": []map[string]interface{}{{"type": "command", "command": prefix + " post-tool"}}},
		},
		"Stop": {
			{"hooks": []map[string]interface{}{{"type": "command", "command": prefix + " stop", "timeout": 45}}},
		},
		"SubagentStart": {
			{"hooks": []map[string]interface{}{{"type": "command", "command": prefix + " subagent-start"}}},
		},
		"SubagentStop": {
			{"hooks": []map[string]interface{}{{"type": "command", "command": prefix + " subagent-stop"}}},
		},
		"PermissionRequest": {
			{"matcher": "*", "hooks": []map[string]interface{}{{"type": "command", "command": prefix + " permission-request"}}},
		},
		"SessionEnd": {
			{"hooks": []map[string]interface{}{{"type": "command", "command": prefix + " session-end"}}},
		},
	}
	out := map[string]interface{}{"hooks": hooks}
	data, _ := json.MarshalIndent(out, "", "  ")
	return string(data) + "\n"
}

func renderClaudeWebSetup(version string) string {
	return fmt.Sprintf(`set -euo pipefail
mkdir -p /tmp/beacon/bin /tmp/beacon/logs

BEACON_VERSION=%q
OS="linux"
case "$(uname -m)" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;;
esac

ARCHIVE="beacon_${BEACON_VERSION#v}_${OS}_${ARCH}.tar.gz"
BASE="https://github.com/asymptote-labs/agent-beacon/releases/download/${BEACON_VERSION}"
curl -fsSL "${BASE}/${ARCHIVE}" -o "/tmp/beacon/${ARCHIVE}"
# Run as root, tar would keep the owner stored in the archive (a CI uid), and an account with that
# uid could replace the binaries the hooks run.
tar --no-same-owner -xzf "/tmp/beacon/${ARCHIVE}" -C /tmp/beacon/bin
chmod +x /tmp/beacon/bin/beacon /tmp/beacon/bin/beacon-hooks 2>/dev/null || true

REPO_ROOT="${BEACON_CLOUD_REPO_DIR:-}"
if [ -z "$REPO_ROOT" ]; then
  REPO_GIT_DIR="$(find /home/user -mindepth 2 -maxdepth 3 -type d -name .git -print -quit 2>/dev/null || true)"
  if [ -n "$REPO_GIT_DIR" ]; then
    REPO_ROOT="$(dirname "$REPO_GIT_DIR")"
  fi
fi
if [ -z "$REPO_ROOT" ] || [ ! -d "$REPO_ROOT" ]; then
  echo "Could not find Claude web repo root under /home/user" >&2
  exit 1
fi

mkdir -p "$REPO_ROOT/.claude"
cat >> "$REPO_ROOT/.git/info/exclude" <<'EOF'
.claude/settings.local.json
.claude/settings.json
EOF
/tmp/beacon/bin/beacon cloud claude-web print-hooks \
  --binary-path /tmp/beacon/bin/beacon-hooks \
  --log-path /tmp/beacon/runtime.jsonl > "$REPO_ROOT/.claude/settings.local.json"

echo "Beacon hooks installed at $REPO_ROOT/.claude/settings.local.json"
`, version)
}

// renderCursorCloudSetup is the install script for a Cursor cloud environment. Cursor runs it when it
// creates a Build, before any agent starts, and the Build keeps what it wrote. It installs
// beacon-hooks and writes the project hooks into the checkout, listed in .git/info/exclude so the
// agent never sees them as a change to commit: nothing is committed, and the hooks never run in
// anyone's local Cursor. A repository that commits its own .cursor/hooks.json is left alone.
//
// Writing the hooks here was tried once before and dropped, when Cursor ran the setup script after
// an agent had already loaded its hooks. Builds changed that order.
func renderCursorCloudSetup(version string, safeHooks bool) (string, error) {
	if err := checkCloudReleaseTag(version); err != nil {
		return "", err
	}
	hooks, err := endpointhooks.RenderCursorCloudHooks(endpointhooks.CursorCloudOptions{
		BinaryPath: "/tmp/beacon/bin/beacon-hooks",
		LogPath:    "/tmp/beacon/runtime.jsonl",
		SafeHooks:  safeHooks,
	})
	if err != nil {
		return "", err
	}
	if err := checkHereDocBody(hooks, cloudHooksDelimiter); err != nil {
		return "", err
	}
	return fmt.Sprintf(`#!/usr/bin/env bash
# Beacon for Cursor cloud agents. Paste into the environment's Install script.
set -euo pipefail
mkdir -p /tmp/beacon/bin

BEACON_VERSION=%q
OS="linux"
case "$(uname -m)" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;;
esac

ARCHIVE="beacon_${BEACON_VERSION#v}_${OS}_${ARCH}.tar.gz"
BASE="https://github.com/asymptote-labs/agent-beacon/releases/download/${BEACON_VERSION}"
curl -fsSL "${BASE}/${ARCHIVE}" -o "/tmp/beacon/${ARCHIVE}"
# Run as root, tar would keep the owner stored in the archive (a CI uid), and an account with that
# uid could replace the binary every hook runs.
tar --no-same-owner -xzf "/tmp/beacon/${ARCHIVE}" -C /tmp/beacon/bin beacon-hooks
rm -f "/tmp/beacon/${ARCHIVE}"
chmod +x /tmp/beacon/bin/beacon-hooks
echo "Beacon installed /tmp/beacon/bin/beacon-hooks"

REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
if git -C "$REPO_ROOT" ls-files --error-unmatch .cursor/hooks.json >/dev/null 2>&1; then
  echo "This repository commits its own .cursor/hooks.json, so Beacon left it alone."
  echo "Add Beacon's hooks to it: beacon cloud cursor print-hooks --binary-path /tmp/beacon/bin/beacon-hooks"
  exit 0
fi
mkdir -p "$REPO_ROOT/.cursor"
cat > "$REPO_ROOT/.cursor/hooks.json" <<'%[3]s'
%[2]s%[3]s
# info/exclude is never committed, so the agent does not see the hooks file as a change. Git reads
# it from the common directory, which --git-path names in a linked worktree too.
EXCLUDE="$(git -C "$REPO_ROOT" rev-parse --git-path info/exclude 2>/dev/null || true)"
case "$EXCLUDE" in
  "" | /*) ;;
  *) EXCLUDE="$REPO_ROOT/$EXCLUDE" ;;
esac
if [ -n "$EXCLUDE" ]; then
  mkdir -p "$(dirname "$EXCLUDE")"
  grep -qxF '.cursor/hooks.json' "$EXCLUDE" 2>/dev/null || echo '.cursor/hooks.json' >> "$EXCLUDE"
fi
echo "Beacon wrote $REPO_ROOT/.cursor/hooks.json"
`, version, hooks, cloudHooksDelimiter), nil
}

// cloudHooksDelimiter ends the here-document that carries the hooks file in a setup script.
const cloudHooksDelimiter = "BEACON_HOOKS"

// checkHereDocBody reports whether body can go into a script through a quoted here-document closed
// by delimiter. The shell expands nothing there and quotes are plain text, so only a line that is
// the delimiter itself could end it early, and the body must end in a newline for the delimiter to
// stand on its own line.
func checkHereDocBody(body, delimiter string) error {
	if !strings.HasSuffix(body, "\n") || strings.Contains("\n"+body, "\n"+delimiter+"\n") {
		return fmt.Errorf("hooks cannot be embedded in a %s here-document", delimiter)
	}
	return nil
}

// renderClaudeDropInSetup is the script an image build runs as root to record Claude Code in every
// container or VM started from the image: it installs beacon-hooks in binDir, makes /tmp/beacon
// the hooks' writable directory, and writes hooks, rendered for binDir/beacon-hooks, to the
// managed-settings drop-in dropIn. preamble is the provider's block of # comment lines, without a
// final newline, and curlHint says how to get curl onto that provider's image. bootSetup is empty
// or shell lines, each ending in a newline, that run after /tmp/beacon is made. All but version
// are constants of the caller: only version comes from the user.
func renderClaudeDropInSetup(version, preamble, curlHint, binDir, bootSetup, dropIn, hooks string) (string, error) {
	if err := checkCloudReleaseTag(version); err != nil {
		return "", err
	}
	if err := checkHereDocBody(hooks, cloudHooksDelimiter); err != nil {
		return "", err
	}
	mkdirs, binNote := binDir, ", and the root-owned bin directory,"
	if !strings.HasPrefix(binDir, cloudSandboxDir+"/") {
		mkdirs, binNote = cloudSandboxDir+" "+binDir, ""
	}
	return fmt.Sprintf(`#!/usr/bin/env bash
%[5]s
set -euo pipefail
# The agent may run as another account, which must read the binary and the hooks drop-in whatever
# umask the base image builds under.
umask 022
command -v curl >/dev/null || { echo %[6]s >&2; exit 1; }

BEACON_VERSION=%[1]q
OS="linux"
case "$(uname -m)" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;;
esac

ARCHIVE="beacon_${BEACON_VERSION#v}_${OS}_${ARCH}.tar.gz"
BASE="https://github.com/asymptote-labs/agent-beacon/releases/download/${BEACON_VERSION}"
mkdir -p %[8]s
curl -fsSL "${BASE}/${ARCHIVE}" -o "/tmp/beacon/${ARCHIVE}"
# Extracted as root, tar would keep the archive's owner (a CI uid), and an account with that uid
# could replace the binary every hook runs.
tar --no-same-owner -xzf "/tmp/beacon/${ARCHIVE}" -C %[7]s beacon-hooks
rm -f "/tmp/beacon/${ARCHIVE}"
chmod 0755 %[7]s %[7]s/beacon-hooks
# The agent may run as any account. The hooks write the log and the upload state here, so anyone may
# create files, and the sticky bit keeps them%[10]s from being replaced.
chmod 1777 /tmp/beacon
%[9]secho "Beacon installed %[7]s/beacon-hooks"

mkdir -p "$(dirname %[2]s)"
cat > %[2]s <<'%[4]s'
%[3]s%[4]s
echo "Beacon wrote %[2]s"
`, version, dropIn, hooks, cloudHooksDelimiter, preamble, shellQuote("Beacon needs curl: "+curlHint), binDir, mkdirs, bootSetup, binNote), nil
}

// cloudReleaseTag is the shape of a Beacon release tag. The setup scripts put the tag inside double
// quotes, where the shell would still run a $(...) or a backtick, so nothing else is accepted.
var cloudReleaseTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`)

func checkCloudReleaseTag(version string) error {
	if strings.TrimSpace(version) == "" {
		return fmt.Errorf("--version is required")
	}
	if !cloudReleaseTag.MatchString(version) {
		return fmt.Errorf("--version must be a Beacon release tag such as v1.3.60, got %q", version)
	}
	return nil
}

func runCloudGCSSetup(cmd *cobra.Command, args []string) error {
	if cloudOpts.project == "" {
		return fmt.Errorf("--project is required")
	}
	if cloudOpts.bucket == "" {
		return fmt.Errorf("--bucket is required")
	}
	if !cloudOpts.apply && !cloudOpts.printOnly {
		return fmt.Errorf("choose --print to review commands or --apply to run them")
	}
	email := serviceAccountEmail(cloudOpts.serviceAccount, cloudOpts.project)
	prefix := gcsUploaderPrefix(cloudOpts.prefix)
	if prefix != "" && gcsConditionFlag(gcsPrefixConditionExpression(cloudOpts.bucket, prefix), gcsPrefixConditionTitle, gcsPrefixConditionDescription) == "" {
		return fmt.Errorf("--prefix %q cannot be written into a gcloud --condition flag; remove its commas or its '^'", prefix)
	}
	if prefix == "" {
		fmt.Fprintln(os.Stderr, "warning: --prefix is empty, so the uploader gets roles/storage.objectUser on the whole bucket and its key can read, overwrite and delete every object in it; pass --prefix to limit it to one prefix")
	}
	commands := gcsSetupCommands(cloudOpts.project, cloudOpts.bucket, cloudOpts.location, email, serviceAccountID(cloudOpts.serviceAccount), prefix)
	if cloudOpts.printOnly {
		for _, command := range commands {
			fmt.Println(shellCommand(command...))
		}
	}
	if !cloudOpts.apply {
		return nil
	}
	if err := runGCloud("gcloud", "services", "enable", "storage.googleapis.com", "iam.googleapis.com", "--project", cloudOpts.project); err != nil {
		return err
	}
	if err := ensureGCSBucket(cloudOpts.project, cloudOpts.bucket, cloudOpts.location, prefix != ""); err != nil {
		return err
	}
	if err := ensureServiceAccount(cloudOpts.project, email, serviceAccountID(cloudOpts.serviceAccount)); err != nil {
		return err
	}
	wholeBucket := false
	if prefix != "" {
		existing, err := readUploaderBindings(cloudOpts.bucket, email)
		if err != nil {
			return err
		}
		if err := refuseOtherPrefixGrants(cloudOpts.bucket, email, prefix, existing); err != nil {
			return err
		}
		wholeBucket = existing.wholeBucket
	}
	if err := runGCloud(gcsUploaderBindingCommand(cloudOpts.bucket, email, prefix)...); err != nil {
		return err
	}
	if wholeBucket {
		fmt.Fprintf(os.Stderr, "warning: %s still holds roles/storage.objectUser on the whole bucket gs://%s from an earlier `beacon cloud gcs setup`, so its keys can still read, overwrite and delete every object in it. It is left in place because keys already handed out may upload outside %s/. Once nothing uploads with this account outside that prefix (give any other prefix its own --service-account), remove it with:\n  %s\n", email, cloudOpts.bucket, prefix, shellCommand(gcsRemoveUnconditionedBindingCommand(cloudOpts.bucket, email)...))
	}
	if cloudOpts.printEnv {
		keyPath, cleanup, err := createServiceAccountKey(cloudOpts.project, email)
		if err != nil {
			return err
		}
		defer cleanup()
		data, err := os.ReadFile(keyPath)
		if err != nil {
			return err
		}
		fmt.Printf("BEACON_CLOUD_GCS_BUCKET=%s\n", cloudOpts.bucket)
		fmt.Printf("BEACON_CLOUD_GCS_PREFIX=%s\n", prefix)
		fmt.Printf("BEACON_CLOUD_GCS_CREDENTIALS_B64=%s\n", base64.StdEncoding.EncodeToString(data))
	}
	return nil
}

func gcsSetupCommands(project, bucket, location, email, accountID, prefix string) [][]string {
	commands := [][]string{
		{"gcloud", "services", "enable", "storage.googleapis.com", "iam.googleapis.com", "--project", project},
		gcsDescribeBucketCommand(project, bucket),
		gcsCreateBucketCommand(project, bucket, location),
		{"gcloud", "iam", "service-accounts", "describe", email, "--project", project},
		{"gcloud", "iam", "service-accounts", "create", accountID, "--project", project, "--display-name", "Beacon cloud trace uploader"},
	}
	if prefix != "" {
		commands = append(commands, gcsGetIAMPolicyCommand(project, bucket))
	}
	return append(commands, gcsUploaderBindingCommand(bucket, email, prefix))
}

// The condition's title is the one terraform/gcs gives the endpoint writer's.
const (
	gcsPrefixConditionTitle       = "beacon-prefix-only"
	gcsPrefixConditionDescription = "Read and write objects only below the Beacon prefix."
)

// gcsUploaderPrefix normalizes --prefix exactly as the uploaders turn
// BEACON_CLOUD_GCS_PREFIX into object names (objectkey.CleanParts), so the
// condition covers the names they write.
func gcsUploaderPrefix(prefix string) string {
	return strings.Join(objectkey.CleanParts(prefix), "/")
}

// gcsPrefixConditionExpression limits a bucket binding to the objects below
// prefix, as terraform/gcs does for the endpoint writer.
func gcsPrefixConditionExpression(bucket, prefix string) string {
	name := "projects/_/buckets/" + bucket + "/objects/" + prefix + "/"
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(name)
	return `resource.name.startsWith("` + escaped + `")`
}

// gcsConditionFlag renders gcloud's --condition dictionary. gcloud splits it
// on commas, so when a value holds one it switches to a delimiter the values
// do not contain, with gcloud's ^DELIM^ escape (`gcloud topic escaping`).
func gcsConditionFlag(expression, title, description string) string {
	fields := []string{"expression=" + expression, "title=" + title, "description=" + description}
	values := strings.Join(fields, "")
	if !strings.Contains(values, ",") {
		return "--condition=" + strings.Join(fields, ",")
	}
	if !strings.Contains(values, "^") {
		for _, delim := range []string{";", "|", "~", "#", "!", "%", "+", "@"} {
			if !strings.Contains(values, delim) {
				return "--condition=^" + delim + "^" + strings.Join(fields, delim)
			}
		}
	}
	return ""
}

func gcsUploaderBindingCommand(bucket, email, prefix string) []string {
	command := []string{"gcloud", "storage", "buckets", "add-iam-policy-binding", "gs://" + bucket, "--member", "serviceAccount:" + email, "--role", "roles/storage.objectUser"}
	if prefix != "" {
		command = append(command, gcsConditionFlag(gcsPrefixConditionExpression(bucket, prefix), gcsPrefixConditionTitle, gcsPrefixConditionDescription))
	}
	return command
}

// gcsRemoveUnconditionedBindingCommand removes the whole-bucket grant that
// earlier versions of this helper made. Setup only prints it: keys of the
// account may still upload under other prefixes that grant covers.
func gcsRemoveUnconditionedBindingCommand(bucket, email string) []string {
	return []string{"gcloud", "storage", "buckets", "remove-iam-policy-binding", "gs://" + bucket, "--member", "serviceAccount:" + email, "--role", "roles/storage.objectUser", "--condition=None"}
}

func gcsDescribeBucketCommand(project, bucket string) []string {
	return []string{"gcloud", "storage", "buckets", "describe", "gs://" + bucket, "--project", project, "--format=value(uniform_bucket_level_access)"}
}

func gcsCreateBucketCommand(project, bucket, location string) []string {
	return []string{"gcloud", "storage", "buckets", "create", "gs://" + bucket, "--project", project, "--location", location, "--uniform-bucket-level-access"}
}

func gcsGetIAMPolicyCommand(project, bucket string) []string {
	return []string{"gcloud", "storage", "buckets", "get-iam-policy", "gs://" + bucket, "--project", project, "--format=json"}
}

type gcsIAMCondition struct {
	Expression string `json:"expression"`
	Title      string `json:"title"`
}

// gcsUploaderGrants is what the bucket's policy already gives the uploader as
// roles/storage.objectUser.
type gcsUploaderGrants struct {
	wholeBucket bool
	conditions  []gcsIAMCondition
}

func readUploaderBindings(bucket, email string) (gcsUploaderGrants, error) {
	args := gcsGetIAMPolicyCommand(cloudOpts.project, bucket)
	stdout, stderr, err := runGCloudOutput(args...)
	if err != nil {
		return gcsUploaderGrants{}, fmt.Errorf("%s failed: %w\n%s", shellCommand(args...), err, strings.TrimSpace(string(stdout)+string(stderr)))
	}
	var policy struct {
		Bindings []struct {
			Role      string           `json:"role"`
			Members   []string         `json:"members"`
			Condition *gcsIAMCondition `json:"condition"`
		} `json:"bindings"`
	}
	if err := json.Unmarshal(stdout, &policy); err != nil {
		return gcsUploaderGrants{}, fmt.Errorf("could not read the IAM policy of gs://%s from %s: %w", bucket, shellCommand(args...), err)
	}
	member := "serviceAccount:" + email
	var grants gcsUploaderGrants
	for _, binding := range policy.Bindings {
		if binding.Role != "roles/storage.objectUser" || !slices.Contains(binding.Members, member) {
			continue
		}
		if binding.Condition == nil {
			grants.wholeBucket = true
		} else {
			grants.conditions = append(grants.conditions, *binding.Condition)
		}
	}
	return grants, nil
}

// refuseOtherPrefixGrants keeps one uploader account to one prefix: every key
// of the account holds all of its grants, so adding a second prefix would let
// each prefix's key read and delete the other's objects.
func refuseOtherPrefixGrants(bucket, email, prefix string, grants gcsUploaderGrants) error {
	want := gcsPrefixConditionExpression(bucket, prefix)
	for _, condition := range grants.conditions {
		if condition.Expression == want {
			continue
		}
		return fmt.Errorf("%s already holds roles/storage.objectUser on gs://%s under another condition (%s: %s), and every key of the account holds both grants; pass a separate --service-account for prefix %s, or remove the other grant first", email, bucket, condition.Title, condition.Expression, prefix)
	}
	return nil
}

func runGCloud(args ...string) error {
	output, err := runGCloudCommand(args...)
	if err != nil {
		text := strings.TrimSpace(string(output))
		if isAlreadyExistsOutput(text) {
			return nil
		}
		if isGCSBucketIAMBinding(args) && serviceAccountNotPropagated(text) {
			var lastOutput []byte
			var lastErr error
			for i := 0; i < 6; i++ {
				time.Sleep(time.Duration(i+1) * 5 * time.Second)
				lastOutput, lastErr = runGCloudCommand(args...)
				if lastErr == nil {
					return nil
				}
				if !serviceAccountNotPropagated(strings.TrimSpace(string(lastOutput))) {
					break
				}
			}
			if lastErr != nil {
				return fmt.Errorf("%s failed after waiting for service account propagation: %w\n%s", shellCommand(args...), lastErr, strings.TrimSpace(string(lastOutput)))
			}
		}
		return fmt.Errorf("%s failed: %w\n%s", shellCommand(args...), err, text)
	}
	return nil
}

// runGCloudOutput returns gcloud's stdout and stderr apart. A command whose
// answer is read takes stdout alone: gcloud writes notices (available
// updates, quota project warnings) to stderr even when it succeeds.
var runGCloudOutput = func(args ...string) (stdout, stderr []byte, err error) {
	var out, errOut bytes.Buffer
	command := exec.Command(args[0], args[1:]...)
	command.Stdout = &out
	command.Stderr = &errOut
	err = command.Run()
	return out.Bytes(), errOut.Bytes(), err
}

func runGCloudCommand(args ...string) ([]byte, error) {
	stdout, stderr, err := runGCloudOutput(args...)
	return append(stdout, stderr...), err
}

// ensureGCSBucket creates the bucket when it is missing. An existing bucket
// must have uniform bucket-level access when the uploader's grant carries a
// prefix condition, because GCS refuses IAM conditions on a bucket with
// fine-grained ACLs; it is reported rather than widened to the whole bucket.
func ensureGCSBucket(project, bucket, location string, needUniformAccess bool) error {
	describe := gcsDescribeBucketCommand(project, bucket)
	stdout, stderr, err := runGCloudOutput(describe...)
	output := append(stdout, stderr...)
	if err == nil {
		if needUniformAccess && !strings.EqualFold(strings.TrimSpace(string(stdout)), "true") {
			return fmt.Errorf("bucket gs://%s does not have uniform bucket-level access, which the uploader's prefix condition needs; enable it with `gcloud storage buckets update gs://%s --uniform-bucket-level-access`, or pass a new bucket with --bucket", bucket, bucket)
		}
		return nil
	}
	if !isNotFoundOutput(string(output)) {
		return fmt.Errorf("%s failed: %w\n%s", shellCommand(describe...), err, strings.TrimSpace(string(output)))
	}
	return runGCloud(gcsCreateBucketCommand(project, bucket, location)...)
}

// ensureServiceAccount creates the uploader account when describe says it is missing. create can
// only make `<accountID>@<project>.iam.gserviceaccount.com`, so a missing account given as any
// other email (one in another project, say) is reported instead of creating a different account.
func ensureServiceAccount(project, email, accountID string) error {
	describe := []string{"gcloud", "iam", "service-accounts", "describe", email, "--project", project}
	output, err := runGCloudCommand(describe...)
	if err == nil {
		return nil
	}
	if !isNotFoundOutput(string(output)) {
		return fmt.Errorf("%s failed: %w\n%s", shellCommand(describe...), err, strings.TrimSpace(string(output)))
	}
	if !strings.EqualFold(email, serviceAccountEmail(accountID, project)) {
		return fmt.Errorf("service account %s does not exist, and setup can only create accounts in --project %s; create it first, or pass --service-account %s to have setup create %s", email, project, accountID, serviceAccountEmail(accountID, project))
	}
	return runGCloud("gcloud", "iam", "service-accounts", "create", accountID, "--project", project, "--display-name", "Beacon cloud trace uploader")
}

func isAlreadyExistsOutput(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "already exists") ||
		strings.Contains(lower, "already own it") ||
		strings.Contains(lower, "alreadyexists")
}

// isNotFoundOutput reports whether gcloud or the AWS CLI said the resource is missing. gcloud
// writes gRPC status codes with an underscore (`NOT_FOUND: Unknown service account`), which "not
// found" does not match.
func isNotFoundOutput(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "not found") ||
		strings.Contains(lower, "not_found") ||
		strings.Contains(lower, "does not exist") ||
		strings.Contains(lower, "matched no") ||
		strings.Contains(lower, "no urls matched") ||
		strings.Contains(lower, "nosuchbucket") ||
		strings.Contains(lower, "nosuchentity") ||
		strings.Contains(lower, "status code: 404") ||
		strings.Contains(lower, "404")
}

func isGCSBucketIAMBinding(args []string) bool {
	return len(args) >= 5 &&
		args[0] == "gcloud" &&
		args[1] == "storage" &&
		args[2] == "buckets" &&
		args[3] == "add-iam-policy-binding"
}

func serviceAccountNotPropagated(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "service account") && strings.Contains(lower, "does not exist")
}

func createServiceAccountKey(project, email string) (string, func(), error) {
	dir, err := os.MkdirTemp("", "beacon-cloud-gcs-")
	if err != nil {
		return "", func() {}, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	keyPath := filepath.Join(dir, "uploader.json")
	args := []string{"gcloud", "iam", "service-accounts", "keys", "create", keyPath, "--iam-account", email, "--project", project}
	output, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		cleanup()
		return "", func() {}, fmt.Errorf("%s failed: %w\n%s", shellCommand(args...), err, strings.TrimSpace(string(output)))
	}
	return keyPath, cleanup, nil
}

func serviceAccountEmail(value, project string) string {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "@") {
		return value
	}
	return value + "@" + project + ".iam.gserviceaccount.com"
}

func serviceAccountID(value string) string {
	value = strings.TrimSpace(value)
	if before, _, ok := strings.Cut(value, "@"); ok {
		return before
	}
	return value
}

func shellCommand(args ...string) string {
	parts := make([]string, 0, len(args))
	for _, arg := range args {
		parts = append(parts, shellQuote(arg))
	}
	return strings.Join(parts, " ")
}

func shellQuote(value string) string {
	if value == "" {
		return "''"
	}
	if strings.IndexFunc(value, func(r rune) bool {
		return !(r == '-' || r == '_' || r == '.' || r == '/' || r == ':' || r == '@' || r == '=' || r == ',' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'))
	}) == -1 {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}
