// The one source of how the Pi-family extensions -- Pi, Oh My Pi, Prime Agent and Senpi -- read the
// session, workspace and model off a handler context. Written into each of them by `bun run sync`
// (sync-shared.ts); see safe-clone.ts for why the plugins carry copies rather than importing it.
//
// The region calls the plugin's own debugLog, from the debug-log region, and joinModelProvider from
// the model-provider region, which every plugin carrying this one also carries.
//
// Edit the region here, never in a plugin, then run `bun run sync` in this directory.

import { joinModelProvider } from "./model-provider.ts"

declare function debugLog(message: string, extra?: unknown): void

// BEGIN shared/session-identity
// Generated from plugins/shared/session-identity.ts by `bun run sync`. Edit that file, not this
// block: `bun run check` fails when the two differ.

// What a Pi-family handler context offers for identity. Each extension's own context type extends
// this with the fields only its runtime has.
interface SessionContext {
  cwd?: string
  sessionManager?: {
    getSessionId?: () => string
    getCwd?: () => string
    getHeader?: () => { parentSession?: unknown; continuationOf?: unknown } | null | undefined
  }
  model?: { id?: string; name?: string; provider?: string }
}

// sessionIdentity lifts the session and workspace fields Beacon needs to the top level of the
// envelope.
//
// The runtimes keep them on the handler context rather than on the event, and the session id behind
// an accessor rather than as a property, so they have to be read per event: a session id captured
// once at extension load would be wrong after `/new`, a resume, a fork, or a tree navigation, all of
// which replace the session without reloading the extension.
//
// Each accessor is called defensively, even where a runtime's types mark it non-optional. An
// extension that loses its session id loses the field that groups every event of a run, so a
// throwing accessor costs that field rather than the event.
function sessionIdentity(ctx: SessionContext | undefined): Record<string, unknown> {
  const fields: Record<string, unknown> = {}
  if (!ctx) return fields
  const manager = ctx.sessionManager
  try {
    const sessionId = manager?.getSessionId?.()
    if (sessionId) fields.sessionId = sessionId
  } catch (err) {
    debugLog("session id could not be read", err)
  }
  let cwd = ctx.cwd
  if (!cwd) {
    try {
      cwd = manager?.getCwd?.()
    } catch (err) {
      debugLog("cwd could not be read", err)
    }
  }
  if (cwd) fields.cwd = cwd
  // The session this one continues, from the session file's header. A fork or branch names its
  // parent (`parentSession`, a transcript path or a session id depending on how it started), and Oh
  // My Pi, which moves to a new session id when another process writes its transcript, also names
  // the session it continues (`continuationOf`). The id changes mid-conversation with no
  // session_start, so without them the two halves read as unrelated sessions.
  try {
    const header = manager?.getHeader?.()
    for (const key of ["parentSession", "continuationOf"] as const) {
      const value = header?.[key]
      if (typeof value === "string" && value) fields[key] = value
    }
  } catch (err) {
    debugLog("session header could not be read", err)
  }
  const model = ctx.model
  if (model) {
    // The runtimes' Model carries an id and a provider separately. Joined here so the envelope's
    // `model` is one provider-prefixed string, matching how every other Beacon collection path
    // reports it.
    const name = model.id || model.name
    const joined = name ? joinModelProvider(model.provider, name) : ""
    if (joined) fields.model = joined
  }
  return fields
}
// END shared/session-identity

export { sessionIdentity }
export type { SessionContext }
