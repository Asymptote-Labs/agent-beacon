// The one source of the debug line every Beacon runtime plugin but OpenCode's writes to stderr.
// Written into each of them by `bun run sync` (sync-shared.ts); see safe-clone.ts for why the
// plugins carry copies rather than importing it. OpenCode's plugin logs through the client of the
// plugin instance an event came from, or a file when it has none, so it keeps its own.
//
// The region expects each plugin to declare, outside it, `debugEnabled` -- read from the plugin's
// own BEACON_<RUNTIME>_DEBUG variable, which the runtime docs name -- and `debugPrefix`, the tag
// that tells its lines apart in a host's stderr.
//
// Edit the region here, never in a plugin, then run `bun run sync` in this directory.

declare const debugEnabled: boolean
declare const debugPrefix: string

// BEGIN shared/debug-log
// Generated from plugins/shared/debug-log.ts by `bun run sync`. Edit that file, not this block:
// `bun run check` fails when the two differ.

// debugLog writes one diagnostic line to the host's stderr when the plugin's debug variable is set,
// and nothing otherwise. Every failure a plugin swallows to keep the run it observes going is
// reported here, so it is the one place an operator can see why an event never reached the log.
function debugLog(message: string, extra?: unknown) {
  if (!debugEnabled) return
  try {
    // eslint-disable-next-line no-console
    console.error(debugPrefix, message, extra ?? "")
  } catch {
    // Debug logging must stay best-effort.
  }
}
// END shared/debug-log

export { debugLog }
