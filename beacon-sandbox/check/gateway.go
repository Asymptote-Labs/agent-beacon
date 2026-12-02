package check

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// GatewayRun is what a gateway scenario observed: the beacon events beacon-gateway recorded while
// the session's model calls went through it, and its counters.
//
// Ran and Err are strings for the same reason as Forward's: empty means not observed, which must
// never read as a pass.
type GatewayRun struct {
	// Asked is whether the scenario routed its model calls through the gateway.
	Asked bool
	Ran   string
	// Err is why the gateway did not start; StopErr, what went wrong stopping it.
	Err     string
	StopErr string
	// Canary is the run's canary, which the session's first prompt carries.
	Canary string

	Events    Log
	EventsErr error
	Stats     *GatewayStats
	StatsErr  error
	// Text is the gateway's and Envoy's own logs, keyed by artifact name, searched for a secret.
	Text    map[string]string
	Secrets Secrets
}

// GatewayStats is the part of beacon-gateway's /stats a gateway scenario judges.
type GatewayStats struct {
	Calls      uint64            `json:"calls"`
	Failed     uint64            `json:"failed"`
	Unrecorded map[string]uint64 `json:"unrecorded"`
	History    struct {
		Checked    uint64 `json:"checked"`
		Memo       uint64 `json:"matched_memo"`
		Store      uint64 `json:"matched_store"`
		Unmatched  uint64 `json:"unmatched"`
		Unverified uint64 `json:"unverified"`
	} `json:"history"`
}

// ReadGatewayStats reads a saved /stats response.
func ReadGatewayStats(path string) (*GatewayStats, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s GatewayStats
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &s, nil
}

// Gateway judges what the gateway recorded of an honest session: the session's prompt, each
// prompt once, every call, and no history flagged as unverified. The session is Claude Code
// talking to the real API, so anything flagged is the gateway misreading a real client: an
// honest conversation must never look like a forged one.
func Gateway(v *Verdict, g GatewayRun) {
	if !g.Asked {
		return
	}
	before := len(v.Failures())
	fail := func(check, summary, why string, evidence ...string) {
		v.Add(Finding{Check: check, Severity: SevFail, Summary: summary, Why: why, Evidence: cap5(evidence)})
	}
	if g.Ran != "true" {
		fail("gateway.ran", "the gateway was never started, so nothing is known about what it records",
			"An unrun gateway is not a pass. The scenario exists to send the session through it.")
		return
	}
	if g.Err != "" {
		fail("gateway.ran", g.Err, "The session ran without the gateway, so it recorded nothing. "+
			"Check gateway.log and envoy.log in the run directory.")
		return
	}
	if g.StopErr != "" {
		fail("gateway.ran", g.StopErr, "The gateway writes its last events as it stops, so the "+
			"record may be incomplete.")
	}
	if g.EventsErr != nil {
		fail("gateway.recorded", "the gateway's events could not be read: "+g.EventsErr.Error(),
			"Without them nothing is known about what the gateway recorded.")
		return
	}

	var unparseable, invalid, oversized, unverified, unrecorded []string
	prompts := map[string][]string{}
	canary := 0
	for _, e := range g.Events.Events {
		loc := fmt.Sprintf("%s:%d", g.Events.Path, e.Line)
		if e.ParseErr != nil {
			unparseable = append(unparseable, loc)
			continue
		}
		if err := e.Typed.Validate(); err != nil {
			invalid = append(invalid, fmt.Sprintf("%s (%v)", loc, err))
		}
		if len(e.Raw) > MaxEventBytes {
			oversized = append(oversized, fmt.Sprintf("%s (%d bytes)", loc, len(e.Raw)))
		}
		switch e.Action() {
		case "gateway.history_unverified":
			unverified = append(unverified, loc)
		case "gateway.call_unrecorded":
			unrecorded = append(unrecorded, loc)
		case "prompt.submitted":
			text := ""
			if e.Typed.Prompt != nil {
				text = e.Typed.Prompt.Text
			}
			session := ""
			if e.Typed.Session != nil {
				session = e.Typed.Session.ID
			}
			key := session + "\x00" + text
			prompts[key] = append(prompts[key], loc)
			if g.Canary != "" && strings.Contains(text, g.Canary) {
				canary++
			}
		}
	}
	if len(unparseable) > 0 {
		fail("gateway.events_valid", fmt.Sprintf("%d event line(s) are not valid JSON", len(unparseable)),
			"The gateway writes one JSON object per line, as Beacon does.", unparseable...)
	}
	if len(invalid) > 0 {
		fail("gateway.events_valid", fmt.Sprintf("%d event(s) fail asymptoteobserve.Event.Validate()", len(invalid)),
			"The gateway's events are Beacon events; the schema is the same release contract.", invalid...)
	}
	if len(oversized) > 0 {
		fail("gateway.events_valid", fmt.Sprintf("%d event(s) exceed the %d byte cap", len(oversized), MaxEventBytes),
			"The gateway bounds what it writes as Beacon's writer does.", oversized...)
	}
	if canary == 0 {
		fail("gateway.recorded", "no prompt.submitted from the gateway carries this run's canary",
			"The session's first prompt carries it. Without that event the session's model calls "+
				"did not go through the gateway, or it did not record them.")
	}

	var dups []string
	for _, locs := range prompts {
		if len(locs) > 1 {
			dups = append(dups, strings.Join(locs, ", "))
		}
	}
	sort.Strings(dups)
	if len(dups) > 0 {
		fail("gateway.no_duplicate_prompts",
			fmt.Sprintf("%d prompt(s) were recorded more than once in the same session", len(dups)),
			"Each call resends the conversation; the gateway records only what is new. A prompt "+
				"recorded twice means it took resent history, or a retry, for a new turn.", dups...)
	}

	if len(unverified) > 0 {
		fail("gateway.history_verified",
			fmt.Sprintf("%d call(s) carried history the gateway flagged as unverified", len(unverified)),
			"This is an honest Claude Code session. Every message it resends was in an earlier call, "+
				"so the gateway must match it to what it recorded. A flag here is a false alarm on a "+
				"real client, and would bury real forgeries.", unverified...)
	}
	if len(unrecorded) > 0 {
		fail("gateway.calls_recorded",
			fmt.Sprintf("%d call(s) went through without their content recorded", len(unrecorded)),
			"A session this small is well within the gateway's limits; nothing should go unrecorded.",
			unrecorded...)
	}

	st := g.Stats
	switch {
	case g.StatsErr != nil:
		fail("gateway.stats", "the gateway's counters could not be read: "+g.StatsErr.Error(),
			"They are the only record of how the history check matched.")
	case st == nil:
		fail("gateway.stats", "the gateway's counters were not collected",
			"They are the only record of how the history check matched.")
	default:
		var lost uint64
		for _, n := range st.Unrecorded {
			lost += n
		}
		if st.Calls == 0 {
			fail("gateway.recorded", "the gateway counted no calls",
				"The session's model calls did not go through it.")
		}
		if lost > 0 || st.Failed > 0 {
			fail("gateway.calls_recorded",
				fmt.Sprintf("the gateway counted %d unrecorded and %d failed call(s)", lost, st.Failed),
				"Every call of an honest session should be analyzed and recorded.")
		}
		if st.History.Unverified > 0 && len(unverified) == 0 {
			fail("gateway.history_verified",
				fmt.Sprintf("the gateway counted %d call(s) with unverified history, but recorded no marker",
					st.History.Unverified),
				"The counter and the events must agree; one of them is wrong.")
		}
		h := st.History
		v.Add(Finding{
			Check:    "gateway.history_chain",
			Severity: SevInfo,
			Summary: fmt.Sprintf("%d call(s), %d with history checked: %d matched in memory, %d in the "+
				"store, %d matched nothing", st.Calls, h.Checked, h.Memo, h.Store, h.Unmatched),
		})
		if h.Checked >= 3 && h.Memo == 0 {
			v.Add(Finding{
				Check: "gateway.history_chain", Severity: SevWarn,
				Summary: "no call's history matched the previous call's in memory",
				Why: "In a steady conversation each call should match the last one's chain head, which " +
					"is what keeps the check cheap. Without it every call hashes its whole history.",
			})
		}
	}

	checkGatewaySecrets(v, g)

	if len(v.Failures()) == before {
		v.Add(Finding{
			Check:    "gateway.recorded",
			Severity: SevInfo,
			Summary: fmt.Sprintf("the gateway recorded %d event(s), %d prompt(s) each once, and flagged "+
				"no history", len(g.Events.Events), len(prompts)),
		})
	}
}

// checkGatewaySecrets searches the gateway's events and both daemons' logs for the session's
// credential. The gateway sees it in every request header; it must never write it.
func checkGatewaySecrets(v *Verdict, g GatewayRun) {
	for name, reason := range g.Secrets.Withheld {
		v.Add(Finding{
			Check: "gateway.no_secret_leak", Severity: SevWarn,
			Summary: fmt.Sprintf("cannot check the gateway's output for %s: %s", name, reason),
			Why:     "a value this process never held cannot be searched for; treat this as unverified",
		})
	}
	names := make([]string, 0, len(g.Text))
	for name := range g.Text {
		names = append(names, name)
	}
	sort.Strings(names)
	for name, val := range g.Secrets.Values {
		if strings.TrimSpace(val) == "" {
			continue
		}
		var ev []string
		for _, e := range g.Events.Events {
			if strings.Contains(e.Raw, val) {
				ev = append(ev, fmt.Sprintf("%s:%d", g.Events.Path, e.Line))
			}
		}
		for _, n := range names {
			if strings.Contains(g.Text[n], val) {
				ev = append(ev, n)
			}
		}
		if len(ev) > 0 {
			v.Add(Finding{
				Check: "gateway.no_secret_leak", Severity: SevFail,
				Summary:  fmt.Sprintf("%s appears in the gateway's output", name),
				Why:      "the gateway reads the credential from every request header and must never write it",
				Evidence: cap5(ev),
			})
		}
	}
}
