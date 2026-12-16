package netd

import (
	"fmt"
	"slices"
	"strings"
)

// App is one app beacon-netd can record: the hosts it decrypts for it, and whether `enable` records
// it without being told to.
type App struct {
	// Name is how `--apps` names the app.
	Name string `json:"name"`
	// Title names it for people.
	Title string `json:"title"`
	// Records says what is recorded of its chats.
	Records string `json:"records"`
	// Hosts are the hosts decrypted for it. The CA can sign for exactly the enabled apps' hosts.
	Hosts []string `json:"hosts"`
	// Default apps are recorded when `--apps` is not given. Any other is recorded only when named.
	Default bool `json:"default"`
}

// Apps are the apps beacon-netd has an adapter for, in the order they are listed.
var Apps = []App{
	{
		Name: "claude", Title: "Claude: the desktop app and claude.ai in a browser",
		Records: "prompts, reasoning summaries, tools and connectors used, replies",
		Hosts:   []string{"claude.ai"}, Default: true,
	},
	{
		Name: "chatgpt", Title: "ChatGPT: the desktop app and chatgpt.com in a browser",
		Records: "prompts, reasoning summaries, web searches, replies",
		Hosts:   []string{"chatgpt.com"}, Default: true,
	},
	{
		Name: "granola", Title: "Granola: questions asked about a meeting in the meeting-notes app",
		Records: "each question and answer, with the meeting's title, start time and participants; never the transcript or notes",
		Hosts:   []string{"stream.api.granola.ai"},
	},
	{
		Name: "perplexity", Title: "Perplexity: www.perplexity.ai in a browser",
		Records: "questions, the web searches Perplexity ran for them, answers",
		Hosts:   []string{"www.perplexity.ai"},
	},
	{
		// gemini.google.com serves the app; its answers stream over a WebChannel on
		// geminiweb-pa.clients6.google.com, which only Gemini uses.
		Name: "gemini", Title: "Gemini: gemini.google.com in a browser",
		Records: "prompts and replies",
		Hosts:   []string{"gemini.google.com", "geminiweb-pa.clients6.google.com"},
	},
	{
		// grok.com serves consumer chat. A leading-dot entry matches the apex and every host
		// under it (www.grok.com, …) in the PAC and the proxy host list. Grok Bot.app's agent
		// traffic uses Cursor hosts (api2.cursor.sh) and is not decrypted here; a program inside
		// Grok Bot.app that hits grok.com is still labeled grok_desktop.
		Name: "grok", Title: "Grok: grok.com in a browser",
		Records: "prompts, reasoning when streamed, and replies",
		Hosts:   []string{".grok.com"},
	},
}

// appNames are the names `--apps` accepts, for messages.
func appNames() string {
	names := make([]string, len(Apps))
	for i, a := range Apps {
		names[i] = a.Name
	}
	return strings.Join(names, ", ")
}

// DefaultApps are the apps recorded when `--apps` is not given.
func DefaultApps() []string {
	var out []string
	for _, a := range Apps {
		if a.Default {
			out = append(out, a.Name)
		}
	}
	return out
}

// ParseApps checks names against Apps and returns them in Apps' order, each once. Every app must be
// named: there is no "all", so an app added later is never recorded without being asked for.
func ParseApps(names []string) ([]string, error) {
	var out []string
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "" {
			continue
		}
		if _, ok := appByName(n); !ok {
			return nil, fmt.Errorf("beacon-netd has no app %q; the apps are %s (see `beacon endpoint proxy apps`)", n, appNames())
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no app named; the apps are %s", appNames())
	}
	slices.SortFunc(out, func(a, b string) int { return appIndex(a) - appIndex(b) })
	return out, nil
}

func appByName(name string) (App, bool) {
	for _, a := range Apps {
		if a.Name == name {
			return a, true
		}
	}
	return App{}, false
}

func appIndex(name string) int {
	for i, a := range Apps {
		if a.Name == name {
			return i
		}
	}
	return len(Apps)
}

// HostsFor are the hosts decrypted for the named apps, in order, each once.
func HostsFor(apps []string) []string {
	var out []string
	for _, n := range apps {
		a, _ := appByName(n)
		for _, h := range a.Hosts {
			if !slices.Contains(out, h) {
				out = append(out, h)
			}
		}
	}
	return out
}

// hostDomains are the DNS names a CA for these hosts carries: each entry without its leading
// dot, once, in order (same as proxy.Hosts.Domains).
func hostDomains(hosts []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, h := range hosts {
		d := strings.TrimPrefix(h, ".")
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

// caDomains are the DNS names a CA for these apps carries.
func caDomains(apps []string) []string { return hostDomains(HostsFor(apps)) }

// PlannedApps are the apps an enable given names (nil when `--apps` was not given) would record:
// those named, or the apps an earlier enable recorded, or DefaultApps. `enable` shows them before
// it asks for consent.
func PlannedApps(names []string) ([]string, error) {
	if names != nil {
		return ParseApps(names)
	}
	if s, err := ReadState(); err == nil && !s.Disabling {
		return recordedApps(s), nil
	}
	return DefaultApps(), nil
}

// Titles names apps for people.
func Titles(apps []string) []string {
	out := make([]string, 0, len(apps))
	for _, n := range apps {
		if a, ok := appByName(n); ok {
			title, _, _ := strings.Cut(a.Title, ":")
			out = append(out, title)
		}
	}
	return out
}

// Lookup returns the app with that name.
func Lookup(name string) (App, bool) { return appByName(name) }

// recordedApps are the apps a state records, or Claude alone for state written before beacon-netd
// recorded more than one app.
func recordedApps(s State) []string {
	if len(s.Apps) == 0 {
		return []string{"claude"}
	}
	return s.Apps
}
