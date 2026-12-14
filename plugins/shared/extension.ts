// The one source of how a Pi-family extension -- Pi, Oh My Pi, Prime Agent and Senpi -- subscribes
// to its runtime's events and forwards each to Beacon. Written into each of them by `bun run sync`
// (sync-shared.ts); see safe-clone.ts for why the plugins carry copies rather than importing it.
//
// The region expects each extension to declare, outside it, `ExtensionContext` -- the handler
// context its runtime passes, SessionContext plus the fields only that runtime has -- and
// `createBeaconExtension`, which builds the extension from its event list, its identity and its
// step. It calls sendToBeacon and debugLog from the send-to-beacon and debug-log regions, which
// every extension carrying this one also carries.
//
// Edit the region here, never in a plugin, then run `bun run sync` in this directory.

import type { SessionContext } from "./session-identity.ts"

declare function sendToBeacon(
  payload: Record<string, unknown>,
  log: (message: string, extra?: unknown) => unknown,
): Promise<boolean>
declare function debugLog(message: string, extra?: unknown): void
type ExtensionContext = SessionContext
declare function createBeaconExtension(): { register(pi: ExtensionAPI): void }

// BEGIN shared/extension
// Generated from plugins/shared/extension.ts by `bun run sync`. Edit that file, not this block:
// `bun run check` fails when the two differ.

// The runtime's own event objects, narrowed to the `type` every one carries. The fields Beacon reads
// are checked where they are read.
//
// Declared here rather than imported from the runtime's package on purpose. The installed file sits
// in the runtime's extensions directory with no node_modules beside it, and the runtime loads it
// stripping types without resolving them. A value import would fail at load; a type import would
// resolve for nobody. Local structural types cost the compile-time link to the runtime's
// definitions and buy a file that loads wherever the runtime does.
type ExtensionEvent = Record<string, unknown> & { type: string }

type ExtensionAPI = {
  on: (event: string, handler: (event: ExtensionEvent, ctx: ExtensionContext) => Promise<void> | void) => void
}

// An extension's own work on one event before it is sent. It is handed the envelope that will be
// sent, which it may add to; the session id that envelope carries ("" for none); and the identity
// read off the context alone, for a payload built from that rather than from the event. It returns
// false to send nothing, having sent what the event needed itself or because the event records
// nothing.
type ExtensionStep = (
  event: ExtensionEvent,
  ctx: ExtensionContext,
  envelope: Record<string, unknown>,
  sessionId: string,
  fields: Record<string, unknown>,
) => Promise<boolean | void> | boolean | void

// createExtension subscribes to `events` and sends each, with the session `identity` reads off its
// context, to Beacon.
function createExtension(
  events: readonly string[],
  identity: (ctx: ExtensionContext | undefined) => Record<string, unknown>,
  step?: ExtensionStep,
) {
  const forward = async (event: ExtensionEvent, ctx: ExtensionContext) => {
    try {
      const fields = identity(ctx)
      // The event is spread last so a field it carries itself wins over the context's: `user_bash`
      // carries its own cwd, and Oh My Pi's approval events their own sessionId, and in each case
      // the event's is the one that describes this action.
      const envelope: Record<string, unknown> = { ...fields, ...event }
      const sessionId = typeof envelope.sessionId === "string" ? envelope.sessionId : ""
      if (step && (await step(event, ctx, envelope, sessionId, fields)) === false) return
      await sendToBeacon(envelope, debugLog)
    } catch (err) {
      // Unreachable in practice: sendToBeacon swallows its own failures. Kept because a handler
      // that rejects is a handler that can break the run it was observing.
      debugLog("handler failed", err)
    }
  }

  return {
    register(pi: ExtensionAPI) {
      for (const name of events) {
        // Every handler returns undefined. Beacon observes; it never blocks a tool call, revises a
        // tool's arguments, rewrites a prompt, transforms input, or replaces a message. The runtimes
        // read a returned object as a request to change behavior -- `{ block: true }` or `{ input }`
        // on tool_call, `{ action: "transform" }` on input, `{ content }` on tool_result,
        // `{ operations }` or `{ result }` on user_bash and user_python, `{ message }` on
        // message_end -- so returning nothing is what keeps the extension an observer. Enforcement
        // lives behind the policy provider seam in the hook adapter, not here.
        pi.on(name, forward)
      }
    },
    // Exposed so a test can assert the subscription list without a live runtime.
    subscribedEvents: [...events],
  }
}

// The runtime loads the default export; createBeaconExtension is exported for tests.
export default function beaconExtension(pi: ExtensionAPI) {
  createBeaconExtension().register(pi)
}
// END shared/extension

export { createExtension }
export type { ExtensionAPI, ExtensionEvent, ExtensionStep }
