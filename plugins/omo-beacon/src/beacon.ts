// __BEACON_MANAGED_MARKER__
// Beacon endpoint telemetry extension for Senpi (the standalone edition of oh-my-openagent).
// Managed by beacon endpoint hooks install --harness omo.

// The argv Beacon's installer writes, as an array rather than a command line.
//
// An argv array is passed straight to the OS with no shell in between, which sidesteps quoting
// entirely -- the same reason the Cline plugin uses one. Senpi runs as a Bun-compiled binary or
// under Node depending on how it was installed, and on Windows as readily as on macOS, so there is
// no one shell whose quoting rules would hold.
const beaconArgv: string[] = ["__BEACON_ARGV__"]

const debugEnabled = process.env.BEACON_OMO_DEBUG === "1"
const debugPrefix = "[beacon-omo]"

// Where this extension's tests install a function that captures payloads instead of spawning.
const testSenderSymbol = Symbol.for("beacon.omo.testSender")

// Senpi's handler context, narrowed to the fields Beacon reads: the shared session fields plus
// whether the session has a user-facing surface.
//
// Declared here rather than imported from @earendil-works/pi-coding-agent -- and Senpi really does
// publish under that name, because it is an in-flight fork of badlogic/pi-mono
// (code-yeongyu/senpi) that kept the upstream package name -- for the reason the extension block
// gives for ExtensionEvent: the installed file sits in ~/.omo/agent/extensions with no node_modules
// beside it, and Senpi loads third-party extensions through Bun's own importer or jiti, neither of
// which resolves a type-only import.
interface ExtensionContext extends SessionContext {
  hasUI?: boolean
}

// The events Beacon subscribes to, and nothing else.
//
// Senpi's ExtensionEvent union has more than thirty members: provider-request and response
// internals, streaming message and tool-execution updates, compaction, model-select, and TUI
// plumbing among them. Most describe how the runtime got its work done rather than what the agent
// did. Subscribing to all of them would fill the runtime log with rows no query asks for -- the
// same reason the Cline mapper drops unrecognized stages -- and would put Beacon in the path of
// every streaming token update.
//
// `tool_call` and `tool_result` are the pair that carries tool activity: the first names the tool
// and its arguments before it runs, the second carries the outcome. `user_bash` is a command the
// human ran with the `!` prefix, which no tool event covers. This is Pi's own set of seven exactly
// -- Senpi kept the shape (the same `type` discriminator, the same toolName/input/details tool
// events, the same assistant message parts, the same input/output/cacheRead/cacheWrite/cost usage
// object) even where it added events Pi does not have, such as `tool_execution_start` and
// `turn_start`/`turn_end`. Those additions describe execution progress and turn bookkeeping rather
// than a new kind of agent action tool_call/tool_result do not already cover, so they are left
// unsubscribed rather than adding a second, thinner tool-lifecycle signal beside the one Beacon
// already records for every Pi-family runtime.
//
// Deliberately absent: any approval event. Senpi's `tool_call` handler can block a call, but that
// is an extension deciding, not an operator being asked -- it exposes no operator approval decision
// through this API (its permission-system builtin owns that prompt and does not publish it as an
// extension event). Synthesizing an approval from a pre-tool notification would put a decision
// nobody made into the log, so Beacon records these as tool activity and leaves approval telemetry
// empty, exactly as it does for Pi and Prime Agent.
//
// Also absent, and not an omission: `user_python`. Oh My Pi added a `$` operator prefix that runs
// Python outside the agent loop and subscribes to its event; Senpi forked pi-mono separately and
// has no such prefix.
const subscribedEvents = [
  "session_start",
  "session_shutdown",
  "input",
  "tool_call",
  "tool_result",
  "user_bash",
  "message_end",
] as const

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

// BEGIN shared/safe-clone
// Generated from plugins/shared/safe-clone.ts by `bun run sync`. Edit that file, not this block:
// `bun run check` fails when the two differ.

// How deep into a payload the serializer will walk before giving up.
const maxDepth = 8

// safeClone turns a live runtime payload into something JSON.stringify accepts.
//
// Runtimes hand plugins live objects, not plain data: AbortSignals, SDK class instances, parent
// references, provider message objects, and tool inputs that are mutable by design. JSON.stringify
// throws on a circular reference and on a bigint, and silently flattens an Error to {}, so each is
// handled here rather than losing the whole payload to one bad field.
//
// Cycles are tracked along the current path and released on the way out, so an object that legibly
// appears twice -- the same file path referenced from two places in one edit -- is kept both times.
// A WeakSet that never released would drop the second occurrence as if it were a cycle.
function safeClone(value: unknown, depth = 0, seen = new WeakSet<object>()): unknown {
  if (value === null) return null
  const kind = typeof value
  if (kind === "function" || kind === "symbol" || kind === "undefined") return undefined
  if (kind === "bigint") return String(value)
  if (typeof value !== "object") return value
  if (depth >= maxDepth) return undefined

  if (seen.has(value)) return undefined
  if (value instanceof Error) return { name: value.name, message: value.message }
  // Match native JSON: an invalid Date is null, not a lost event.
  if (value instanceof Date) return Number.isFinite(value.getTime()) ? value.toISOString() : null

  seen.add(value)
  try {
    if (Array.isArray(value)) {
      return value.map((item) => safeClone(item, depth + 1, seen))
    }
    const out: Record<string, unknown> = {}
    for (const [key, nested] of Object.entries(value)) {
      const cloned = safeClone(nested, depth + 1, seen)
      if (cloned !== undefined) out[key] = cloned
    }
    return out
  } finally {
    seen.delete(value)
  }
}
// END shared/safe-clone

// BEGIN shared/send-to-beacon
// Generated from plugins/shared/send-to-beacon.ts by `bun run sync`. Edit that file, not this block:
// `bun run check` fails when the two differ.

// A send that has not finished in this long is abandoned. The runtimes await a plugin's handlers
// before continuing, so this is the worst case Beacon can add to a tool call.
const sendTimeoutMs = 2000

// The most of the hook binary's reply that is read. The reply is one small object, {"recorded": n}.
const maxReplyBytes = 4096

// hookRecorded reads the hook binary's reply: whether it wrote at least one event. The exit status
// cannot say, because the hook exits 0 whether or not it wrote anything -- a hook that failed must
// not fail the run -- so a reply that is missing, unparseable or reports nothing means not recorded.
function hookRecorded(reply: string): boolean {
  try {
    const parsed: unknown = JSON.parse(reply)
    return typeof parsed === "object" && parsed !== null && "recorded" in parsed &&
      typeof parsed.recorded === "number" && parsed.recorded > 0
  } catch {
    return false
  }
}

// sendToBeacon spawns the hook binary from beaconArgv, writes payload to its stdin as one JSON
// object, and resolves true only when the hook reports it recorded the event.
//
// The argv goes straight to the OS with no shell in between, which sidesteps quoting entirely: the
// runtimes run on macOS, Linux and Windows alike, so there is no one shell whose quoting rules would
// hold, and a Windows path is exactly the string a POSIX quoting would mangle.
//
// It never throws and never rejects. Telemetry must not interrupt the run it observes, and OpenClaw
// registers `before_tool_call` fail-closed, so there a rejection would block the tool call. Every
// failure goes to `log` instead -- a parameter rather than the plugin's own debugLog because
// OpenCode logs through the client of the plugin instance that sent the event. Most callers ignore
// the result; one that sends something once rather than per event needs to know whether to try
// again.
async function sendToBeacon(
  payload: Record<string, unknown>,
  log: (message: string, extra?: unknown) => unknown,
): Promise<boolean> {
  try {
    // Flattened before anything else sees it, so a test sender and the hook binary are each handed
    // plain data rather than a live runtime object with cycles and functions still attached. And
    // serialized before anything is spawned, so a payload that cannot be written never leaves a
    // child waiting on a stdin that will not come.
    const safe = safeClone(payload)
    const testSender = Reflect.get(globalThis, testSenderSymbol)
    if (typeof testSender === "function") return (await testSender(safe)) !== false
    const body = JSON.stringify(safe)
    if (!body) return false

    // Imported lazily so a host without node:child_process fails to send rather than failing to
    // load: a runtime reports or disables a plugin that throws while loading rather than continuing
    // without it.
    const { spawn } = await import("node:child_process")
    // A Promise constructor rather than Promise.withResolvers, which older hosts -- Cline's VS Code
    // extension host among them -- do not have. A spawn that throws rejects it, and lands below.
    return await new Promise<boolean>((resolve) => {
      const child = spawn(beaconArgv[0], beaconArgv.slice(1), {
        stdio: ["pipe", "pipe", "ignore"],
        windowsHide: true,
      })
      const timer = setTimeout(() => {
        try {
          child.kill()
        } catch {
          // Already gone.
        }
        log("hook binary timed out", { type: payload.type ?? payload.hook })
        resolve(false)
      }, sendTimeoutMs)
      // An unreferenced timer cannot keep the host alive at exit waiting on Beacon telemetry.
      timer.unref?.()
      const done = (recorded: boolean) => {
        clearTimeout(timer)
        resolve(recorded)
      }
      child.on("error", (err) => {
        log("hook binary failed", err)
        done(false)
      })
      let reply = ""
      child.stdout?.on("data", (chunk: Buffer) => {
        if (reply.length < maxReplyBytes) reply += chunk.toString("utf8")
      })
      child.stdout?.on("error", () => {})
      // `close` fires after the child's stdio has closed, so the whole reply has arrived. A child
      // the timer killed closes with no exit code, and was already reported.
      child.on("close", (code: number | null) => {
        if (code !== 0 && code !== null) log("hook binary exited non-zero", { code })
        done(code === 0 && hookRecorded(reply))
      })
      // Without this, a hook binary that exits before reading stdin turns an EPIPE into an
      // unhandled error event in the host process. Beacon telemetry must never do that.
      child.stdin?.on("error", () => {})
      try {
        child.stdin?.end(body)
      } catch (err) {
        log("payload could not be written", err)
      }
    })
  } catch (err) {
    log("send failed", err)
    return false
  }
}
// END shared/send-to-beacon

// BEGIN shared/model-provider
// Generated from plugins/shared/model-provider.ts by `bun run sync`. Edit that file, not this block:
// `bun run check` fails when the two differ.

// joinModelProvider is the provider-prefixed model string Beacon records for a model and the
// provider that served it.
//
// The provider is always prefixed, even onto a model that already names a provider of its own: a
// router's call (provider openrouter, model anthropic/claude-sonnet-4-5) is
// `openrouter/anthropic/claude-sonnet-4-5`, whose provider reads back as `openrouter/anthropic` --
// the router first, the model's own provider after it, both recoverable. A model that already
// starts with the provider is not prefixed twice. An empty provider leaves the model as given; an
// empty model is "". The provider's slashes are trimmed by walking its ends: a pattern anchored only
// at the end is tried from every slash of a long run, which is quadratic in what a runtime sent.
function joinModelProvider(provider: string | undefined, model: string): string {
  const trimmed = (provider ?? "").trim()
  let start = 0
  let end = trimmed.length
  while (start < end && trimmed[start] === "/") start++
  while (end > start && trimmed[end - 1] === "/") end--
  const prefix = trimmed.slice(start, end)
  const name = model.trim()
  if (!name || !prefix) return name
  const slash = name.indexOf("/")
  if (slash >= 0 && name.slice(0, slash).toLowerCase() === prefix.toLowerCase()) return name
  return `${prefix}/${name}`
}
// END shared/model-provider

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

// identity is the shared session identity plus whether the session has a user-facing surface at
// all: false in print mode, true in the TUI and in RPC mode. An unattended run is not a run
// somebody was watching, which is what a reader needs to know before drawing a conclusion from an
// absent objection -- the same fact Prime Agent's `primeHasUi` records, under this runtime's own
// name so the two are never read as one field.
function identity(ctx: ExtensionContext | undefined): Record<string, unknown> {
  const fields = sessionIdentity(ctx)
  if (typeof ctx?.hasUI === "boolean") fields.omoHasUi = ctx.hasUI
  return fields
}

// BEGIN shared/bounded-map
// Generated from plugins/shared/bounded-map.ts by `bun run sync`. Edit that file, not this block:
// `bun run check` fails when the two differ.

// rememberBounded sets key to value in map, then evicts the oldest entries until at most limit
// remain.
//
// The plugins key what they remember by ids the runtime hands out, and an entry is normally cleared
// by a later event -- the call's result, the session's end. One that never comes (an aborted run, a
// session torn down mid-tool) would otherwise keep its entry for the life of the process, so every
// such Map is bounded. Re-inserting moves the key to the end of the Map's insertion order, which is
// what makes eviction drop the entry set longest ago rather than the one first seen.
function rememberBounded<K, V>(map: Map<K, V>, key: K, value: V, limit: number) {
  map.delete(key)
  map.set(key, value)
  while (map.size > limit) {
    const oldest = map.keys().next()
    if (oldest.done) break
    map.delete(oldest.value)
  }
}
// END shared/bounded-map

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

// The tool calls whose tool_call has been seen and whose tool_result has not, keyed by
// pendingCallKey. Senpi gives a later call the id of an earlier one, so each carries only the uid
// that tells the two apart.
const pendingCalls = new Map<string, PendingCall>()

// createBeaconExtension builds the extension Senpi loads through the default export below. Each tool
// event carries the uid of its call. Exported for tests.
export function createBeaconExtension() {
  return createExtension(subscribedEvents, identity, (event, _ctx, envelope, sessionId) => {
    trackCall(pendingCalls, event, envelope, sessionId, () => ({}))
  })
}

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
