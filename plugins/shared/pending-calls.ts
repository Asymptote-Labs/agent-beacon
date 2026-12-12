// The one source of the per-call uid the Pi-family plugins that report reused call ids attach as
// beaconCallUid. Written into each of them by `bun run sync` (sync-shared.ts); see safe-clone.ts
// for why the plugins carry copies rather than importing it.
//
// The region uses rememberBounded from the bounded-map region, which every plugin carrying this one
// also carries.
//
// Edit the region here, never in a plugin, then run `bun run sync` in this directory.

import { rememberBounded } from "./bounded-map.ts"

// BEGIN shared/pending-calls
// Generated from plugins/shared/pending-calls.ts by `bun run sync`. Edit that file, not this block:
// `bun run check` fails when the two differ.

// How many in-flight tool calls are remembered at once.
//
// Bounded because an entry is cleared by the call's tool_result or its session's end, and a call
// that never produces one -- an aborted run, a session torn down mid-tool, a session `/new` left
// behind -- would otherwise stay for the life of the process. These runtimes run a handful of tools
// concurrently at most, so this is far above the working set and small enough that the worst case
// is a few kilobytes.
const maxPendingCalls = 64

// A tool call whose tool_call has been seen and whose tool_result has not.
interface PendingCall {
  // The uid minted for the call when it was proposed, sent as beaconCallUid with its tool_call and
  // its tool_result. The runtime gives a later call the id of an earlier one; the uid is what tells
  // the two calls apart in the log. A call whose result arrives after the extension lost it -- a
  // reload mid-call -- reaches the log without one, and is told apart by counting.
  uid: string
}

// pendingCallKey is the key a tool or approval event's call is remembered under: its session and
// the runtime's own call id. "" for an event that names no call, which is never remembered.
//
// Keyed by session as well as call id because these runtimes reuse call ids: a subagent's loop runs
// in the same process and issues ids of its own, so two sessions can each have a call pending under
// one id. Scoped by session, neither session's calls, nor its end, touch the other's.
function pendingCallKey(sessionId: string, event: Record<string, unknown>): string {
  return typeof event.toolCallId === "string" && event.toolCallId ? `${sessionId}\0${event.toolCallId}` : ""
}

// proposeCall remembers a call its tool_call proposed, with a uid minted for it, and returns the
// uid, or "" for a call that names no call id. `call` is whatever else the plugin keeps per call.
function proposeCall<T extends PendingCall>(pending: Map<string, T>, key: string, call: Omit<T, "uid">): string {
  if (!key) return ""
  const uid = crypto.randomUUID()
  rememberBounded(pending, key, { ...call, uid } as T, maxPendingCalls)
  return uid
}

// finishCall forgets a call its tool_result finished and returns the uid minted for it, or "" for a
// call the extension did not see proposed.
function finishCall(pending: Map<string, PendingCall>, key: string): string {
  const uid = pending.get(key)?.uid ?? ""
  pending.delete(key)
  return uid
}

// forgetSessionCalls forgets every call a session has pending. `/new`, a resume, a fork and a
// shutdown all end the run a session's calls belonged to, so trackCall calls this on session_start
// and session_shutdown: a call abandoned mid-flight is then never joined to a later call reusing
// its id when the session is picked up again.
function forgetSessionCalls(pending: Map<string, PendingCall>, sessionId: string) {
  const prefix = `${sessionId}\0`
  for (const key of pending.keys()) {
    if (key.startsWith(prefix)) pending.delete(key)
  }
}

// trackCall keeps `pending` in step with one event: a tool_call proposes its call and a tool_result
// finishes it, each envelope carrying the call's uid as beaconCallUid, and a session's start or end
// forgets the calls it had pending. `call` builds whatever else the plugin keeps per call, and is
// called only for a tool_call.
function trackCall<T extends PendingCall>(
  pending: Map<string, T>,
  event: Record<string, unknown> & { type: string },
  envelope: Record<string, unknown>,
  sessionId: string,
  call: () => Omit<T, "uid">,
) {
  if (event.type === "tool_call" || event.type === "tool_result") {
    const key = pendingCallKey(sessionId, event)
    const uid = event.type === "tool_call" ? proposeCall(pending, key, call()) : finishCall(pending, key)
    if (uid) envelope.beaconCallUid = uid
  } else if (event.type === "session_start" || event.type === "session_shutdown") {
    forgetSessionCalls(pending, sessionId)
  }
}
// END shared/pending-calls

export { finishCall, forgetSessionCalls, maxPendingCalls, pendingCallKey, proposeCall, trackCall }
export type { PendingCall }
