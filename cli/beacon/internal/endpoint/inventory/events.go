package inventory

import "github.com/asymptote-labs/agent-beacon/pkg/asymptoteobserve"

// Run is what an inventory event says about the run that wrote it, beside the scan's own
// generated_at and user_scope.
type Run struct {
	Runtimes []string
	// Trigger names what started the run (the scheduled job, an operator, a hook).
	Trigger string
	// Digest is the scan's SnapshotDigest, or the last one recorded when there was nobody's home
	// to scan; PreviousDigest is the last one recorded for the same home, empty on the first run.
	Digest, PreviousDigest string
	// Edition is the edition Beacon reports, on the heartbeat only; empty leaves it out.
	Edition string
}

// HeartbeatRaw is raw.inventory of an inventory.heartbeat event: the run, the scan's counts and
// user scope, and whether the inventory changed since the last run. It is everything a heartbeat
// writes there, so forwarding can account for each field it carries.
func HeartbeatRaw(result Result, run Run) map[string]interface{} {
	meta := runRaw(result, run)
	if run.Edition != "" {
		meta["edition"] = run.Edition
	}
	switch {
	case run.PreviousDigest == "":
		meta["change_reason"] = "initial"
	case run.PreviousDigest != run.Digest:
		meta["change_reason"] = "changed"
	default:
		meta["change_reason"] = "unchanged"
	}
	return meta
}

// SnapshotRaw is raw.inventory of an inventory.snapshot event: the run, the scan's counts and user
// scope, and the configs and skills that exist and every MCP server, as written. It is everything a
// snapshot writes there, so forwarding can account for each field it carries.
//
// The scanner has already redacted what it captures and cut file contents to maxContentBytes; an
// MCP server definition, whose keys come from the user's config, had the field-name and flag rules
// applied (redactStructured). CleanValue redacts every string in them again and leaves our own
// field names such as env_keys, a list of variable names, as they are. Its limit is
// maxContentBytes, so captured contents are not cut again, but never below the raw-field limit the
// event writer applies to other raw strings, so a small maxContentBytes does not cut paths, names
// and hashes.
func SnapshotRaw(result Result, run Run, maxContentBytes int) map[string]interface{} {
	limit := max(ContentLimit(maxContentBytes), asymptoteobserve.DefaultRawStringLimit)
	meta := runRaw(result, run)
	meta["configs"] = asymptoteobserve.CleanValue(existingConfigs(result.Configs), limit)
	meta["mcp_servers"] = asymptoteobserve.CleanValue(result.MCPServers, limit)
	meta["skills"] = asymptoteobserve.CleanValue(existingSkills(result.Skills), limit)
	return meta
}

// runRaw is what both inventory events write about the run and the scan.
func runRaw(result Result, run Run) map[string]interface{} {
	return map[string]interface{}{
		"generated_at":             result.GeneratedAt,
		"runtimes":                 run.Runtimes,
		"trigger":                  run.Trigger,
		"snapshot_digest":          run.Digest,
		"previous_snapshot_digest": run.PreviousDigest,
		"counts":                   CountsFor(result),
		// Metadata only (mode and hashes). It is what distinguishes a liveness heartbeat written
		// with nobody at the console from one for an unchanged inventory.
		"user_scope": result.UserScope,
	}
}
