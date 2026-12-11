// Package runenv reads, from a hook's environment, the two things the hook's event writer and its
// cloud uploader must agree on: which runtime log the events go to, and which run they belong to.
//
// They were read twice, by internal/logging and internal/cloudshuttle, with different precedence:
// the writer took BEACON_ENDPOINT_LOG before BEACON_CLOUD_LOG_PATH and the uploader the other way
// round, so with both set events went to one file and the other was uploaded; and the uploader keyed
// a run that named no provider under claude_code_web while its events carried no run.provider at
// all. Both now read this package, so they cannot disagree.
package runenv

import (
	"os"
	"strconv"
	"strings"

	"github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"
)

// DefaultCloudProvider is the run provider of a cloud run that names none. Claude Code on the web
// is the cloud that runs Beacon's hooks without setting BEACON_RUN_PROVIDER: its run id is the
// CLAUDE_CODE_REMOTE_SESSION_ID it sets for every session.
const DefaultCloudProvider = "claude_code_web"

// First is the first of keys set to a non-blank value in the environment, trimmed, or "".
func First(keys ...string) string {
	for _, key := range keys {
		if value := strings.TrimSpace(os.Getenv(key)); value != "" {
			return value
		}
	}
	return ""
}

// LogPath is the runtime log the environment names, or "" when it names none.
//
// BEACON_ENDPOINT_LOG comes first: it is what `--log` sets, and a flag is the most specific
// statement of where this exact hook command writes (see applyEndpointFlagsToEnv in cmd). The cloud
// sandbox's BEACON_CLOUD_LOG_PATH and the two older spellings follow. The uploader reads the same
// answer, so it uploads the file the writer wrote.
func LogPath() string {
	return First("BEACON_ENDPOINT_LOG", "BEACON_CLOUD_LOG_PATH", "BEACON_LOG_PATH", "BEACON_RUNTIME_LOG")
}

// Cloud reports whether the hook says it runs in a cloud sandbox (BEACON_ORIGIN=cloud), the only
// place the cloud uploader acts. The marker comes from the same environment as BEACON_CLOUD_*, so
// it keeps a local install that happens to carry those variables from uploading; it does not stop
// a repository that sets both, which the uploader bounds by keeping to the sandbox's own files.
func Cloud() bool {
	return strings.TrimSpace(os.Getenv("BEACON_ORIGIN")) == "cloud"
}

// RunProvider is the provider of the run the hook runs in: BEACON_RUN_PROVIDER, or
// DefaultCloudProvider for a cloud run that names none, so the events of a run and the object they
// are uploaded under name the same provider.
func RunProvider() string {
	if provider := First("BEACON_RUN_PROVIDER"); provider != "" {
		return provider
	}
	if Cloud() {
		return DefaultCloudProvider
	}
	return ""
}

// RunID is the id of the run the hook runs in: BEACON_RUN_ID, or the remote session id Claude Code
// on the web sets.
func RunID() string {
	return First("BEACON_RUN_ID", "CLAUDE_CODE_REMOTE_SESSION_ID")
}

// Run is the CI or cloud run the hook runs in, from the BEACON_RUN_* environment, or nil outside
// one.
func Run() *asymptoteobserve.RunInfo {
	run := asymptoteobserve.RunInfo{
		Provider:   RunProvider(),
		RunID:      RunID(),
		RunAttempt: First("BEACON_RUN_ATTEMPT"),
		Workflow:   First("BEACON_RUN_WORKFLOW"),
		Job:        First("BEACON_RUN_JOB"),
		EventName:  First("BEACON_RUN_EVENT_NAME"),
		Commit:     First("BEACON_RUN_COMMIT"),
		Repository: First("BEACON_RUN_REPOSITORY"),
		Branch:     First("BEACON_RUN_BRANCH"),
		PR:         First("BEACON_RUN_PR"),
		PRNumber:   First("BEACON_RUN_PR_NUMBER"),
		Actor:      First("BEACON_RUN_ACTOR"),
	}
	if ephemeral := First("BEACON_RUN_EPHEMERAL"); ephemeral != "" {
		run.Ephemeral, _ = strconv.ParseBool(ephemeral)
	}
	if run == (asymptoteobserve.RunInfo{}) {
		return nil
	}
	return &run
}
