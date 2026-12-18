package claudesession

import (
	"strconv"
	"strings"
)

// recordedShellExitStatus uses Claude's result envelope. A tool error can be a
// denial or interruption rather than a shell exit, and stdout can say anything.
func recordedShellExitStatus(result map[string]interface{}, metadata interface{}) *int {
	failed, ok := result["is_error"].(bool)
	if !ok {
		return nil
	}
	if !failed {
		response, ok := metadata.(map[string]interface{})
		if !ok {
			return nil
		}
		interrupted, hasInterruption := response["interrupted"].(bool)
		_, hasStdout := response["stdout"].(string)
		_, hasStderr := response["stderr"].(string)
		if hasInterruption && !interrupted && hasStdout && hasStderr {
			return new(0)
		}
		return nil
	}

	content, ok := result["content"].(string)
	if !ok {
		return nil
	}
	response, _ := metadata.(string)
	failure, ok := strings.CutPrefix(response, "Error: ")
	if !ok {
		return nil
	}
	status, ok := strings.CutPrefix(content, "Exit code ")
	if !ok {
		return nil
	}
	// No valid status line needs more than three digits, CR and LF.
	line, _, ended := strings.Cut(status[:min(len(status), 5)], "\n")
	if !ended && len(status) > 3 {
		return nil
	}
	if ended {
		line = strings.TrimSuffix(line, "\r")
	}
	code, err := strconv.ParseUint(line, 10, 8)
	if err != nil || code == 0 || failure != content {
		return nil
	}
	return new(int(code))
}
