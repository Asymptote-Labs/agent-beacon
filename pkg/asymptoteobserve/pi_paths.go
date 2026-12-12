package asymptoteobserve

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

// ompDeviceScheme is the URI scheme through which Oh My Pi's read and write tools reach a tool
// device: `read xd://<tool>` returns the tool's documentation, and `write xd://<tool>` with a JSON
// payload calls it.
const ompDeviceScheme = "xd://"

// ompDeviceHelpContent matches a device write that asks for documentation rather than making a
// call: an empty payload, `?`, or `help`. It mirrors HELP_CONTENT_RE in Oh My Pi's tools/xdev.ts,
// which is how the runtime itself tells the two apart before anything has run.
var ompDeviceHelpContent = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`(?i)^\s*(\?|help)?\s*$`) })

// OMPDevice is the call of a tool device that an Oh My Pi `write xd://<tool>` carried: the tool
// that ran, the arguments it was given, and the details it reported.
type OMPDevice struct {
	Name    string
	Args    map[string]interface{}
	Details map[string]interface{}
}

// OMPDeviceCall resolves a write to `xd://<tool>` into the call of <tool> it carries, given the
// call's tool name, arguments and details.
//
// Oh My Pi exposes MCP tools and its optional built-in tools as devices rather than as top-level
// tools, so the model calls one by writing its arguments to the device's URI. Nothing is written
// anywhere: the write tool is the transport, and the device is the tool that ran. Recording the
// write as itself would put a file.created for `xd://mcp__…` in the log, and would name the call
// `write` -- a different tool from the one every other runtime records when its agent calls the same
// MCP server. So the call is recorded as the device: its name, the arguments it was given, and the
// details it reported, which the runtime nests under `details.xdev`.
//
// The runtime also reports most device calls a second time from inside the dispatch, as the
// device's own tool_call and tool_result under the same toolCallId. The Oh My Pi plugin forwards
// only the write's reports and drops that re-report (its writtenDevice mirrors this function and is
// pinned to it by plugins/shared/testdata/omp-device-calls.json), so the call lands in the log once.
// Devices the runtime handles in-process (report_issue, and its plan resolve/reject/propose devices)
// send no second report and are recorded from the write the same way.
//
// A help request is a documentation lookup, the same as reading the device's URI, and is left as
// the write it is. The hook and the session collectors both apply this rule, so a live record and a
// collected one of the same call agree.
func OMPDeviceCall(name string, args, details map[string]interface{}) (OMPDevice, bool) {
	if !strings.EqualFold(name, "write") {
		return OMPDevice{}, false
	}
	device, ok := strings.CutPrefix(stringField(args, "path"), ompDeviceScheme)
	if !ok || device == "" || strings.Contains(device, "/") {
		return OMPDevice{}, false
	}
	xdev := mapField(details, "xdev")
	if xdev != nil {
		if stringField(xdev, "mode") != "execute" {
			return OMPDevice{}, false
		}
	} else if ompDeviceHelpContent().MatchString(stringField(args, "content")) {
		return OMPDevice{}, false
	}

	dispatched := OMPDevice{Name: device, Args: mapField(xdev, "args"), Details: mapField(xdev, "inner")}
	if dispatched.Args == nil {
		// The tool_call and approval halves carry only the payload the model wrote. The result
		// carries the runtime's validated arguments instead, but not when validation is what failed.
		_ = json.Unmarshal([]byte(stringField(args, "content")), &dispatched.Args)
	}
	if dispatched.Args == nil {
		dispatched.Args = map[string]interface{}{}
	}
	return dispatched, true
}

// PiFilePath returns the filesystem path a Pi-family read, edit or write target names on goos, or
// "" when the target is not a file.
//
// Oh My Pi's read and write tools take URIs as well as paths: `https://` fetches a web page, and its
// internal schemes -- `artifact://`, `agent://`, `skill://`, `local://`, `proc://`, `xd://` and the
// rest -- address runtime resources such as a spilled tool output, a subagent's report, a background
// job, or a tool device. None of those is file activity, and recording one under file.path would put
// a value that is not a filesystem path into the field every file rule, git helper and SIEM query
// treats as one. The runtime draws the same line: it reports a read's source as a `path`, a `url` or
// an `internal` resource. A `file://` URI is a path spelled as a URI, and is recorded as the path;
// see FileURLPath. goos is the platform the runtime ran on, which decides how that URI reads.
func PiFilePath(target, goos string) string {
	scheme, _, ok := strings.Cut(target, "://")
	if !ok || !IsURIScheme(scheme) {
		return target
	}
	if !strings.EqualFold(scheme, "file") {
		return ""
	}
	return FileURLPath(target, goos)
}

// FileURLPath returns the path a `file://` URL names on goos, or "" when it names none.
//
// It follows Node's url.fileURLToPath, which is what these runtimes, written in TypeScript, use
// to turn the URL into the path they read. The two platforms disagree. On Windows,
// `file:///C:/Users/me/a.go` names `C:\Users\me\a.go` and `file://server/share/a.go` names the
// share `\\server\share\a.go`; a URL with no drive and no host names nothing. Elsewhere the
// URL's path is the path, and a URL with a host names nothing. An encoded separator never names a
// path on either. Taking the URL's path as written on Windows gave `/C:/Users/me/a.go`, which is
// not absolute there, and was then joined onto the working directory.
func FileURLPath(target, goos string) string {
	parsed, err := url.Parse(target)
	if err != nil || !strings.EqualFold(parsed.Scheme, "file") {
		return ""
	}
	host, escaped := parsed.Host, parsed.EscapedPath()
	if strings.EqualFold(host, "localhost") {
		host = ""
	}
	// `file://C:/a.go` puts the drive where a host would go; the URL standard reads it as the
	// path's drive letter.
	if len(host) == 2 && host[1] == ':' && IsDriveLetter(host[:1]) {
		escaped, host = "/"+host+escaped, ""
	}
	lower := strings.ToLower(escaped)
	if strings.Contains(lower, "%2f") || (goos == "windows" && strings.Contains(lower, "%5c")) {
		return ""
	}
	p, err := url.PathUnescape(escaped)
	if err != nil {
		return ""
	}
	if goos != "windows" {
		if host != "" {
			return ""
		}
		return p
	}
	p = strings.ReplaceAll(p, "/", `\`)
	if host != "" {
		return `\\` + host + p
	}
	if len(p) < 3 || !IsDriveLetter(p[1:2]) || p[2] != ':' {
		return ""
	}
	return p[1:]
}

// IsDriveLetter reports whether s is a single ASCII letter, as a Windows drive letter is.
func IsDriveLetter(s string) bool {
	return len(s) == 1 && (s[0] >= 'a' && s[0] <= 'z' || s[0] >= 'A' && s[0] <= 'Z')
}

// IsURIScheme reports whether s is an RFC 3986 scheme. A single letter is not accepted, so a
// Windows drive letter is never mistaken for one.
func IsURIScheme(s string) bool {
	if len(s) < 2 {
		return false
	}
	for i, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case i > 0 && (r >= '0' && r <= '9' || r == '+' || r == '-' || r == '.'):
		default:
			return false
		}
	}
	return true
}

func mapField(m map[string]interface{}, key string) map[string]interface{} {
	v, _ := m[key].(map[string]interface{})
	return v
}
