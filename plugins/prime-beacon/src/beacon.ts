// __BEACON_MANAGED_MARKER__
// Beacon endpoint telemetry extension for Prime Agent.
// Managed by beacon endpoint hooks install --harness prime.

// The argv Beacon's installer writes, as an array rather than a command line.
//
// An argv array is passed straight to the OS with no shell in between, which sidesteps quoting
// entirely -- the same reason the Cline plugin uses one. Prime Agent runs as a Bun-compiled binary
// or under Node depending on how it was installed, and on Windows as readily as on macOS, so there
// is no one shell whose quoting rules would hold.
const beaconArgv: string[] = ["__BEACON_ARGV__"]

const debugEnabled = process.env.BEACON_PRIME_DEBUG === "1"
const debugPrefix = "[beacon-prime]"

// Where this extension's tests install a function that captures payloads instead of spawning.
const testSenderSymbol = Symbol.for("beacon.prime.testSender")

// Prime Agent's handler context, narrowed to the fields Beacon reads: the shared session fields
// plus whether the session has a user-facing surface.
//
// Declared here rather than imported from @earendil-works/pi-coding-agent -- and Prime Agent really
// does publish under that name, because it is a hard fork of pi-mono that kept the upstream package
// names -- for the reason the extension block gives for ExtensionEvent: the installed file sits in
// ~/.prime/agent/extensions with no node_modules beside it, and Prime Agent loads it through jiti,
// which strips types without resolving them.
interface ExtensionContext extends SessionContext {
  hasUI?: boolean
}

// The events Beacon subscribes to, and nothing else.
//
// Prime Agent publishes upwards of forty event types: provider request and response internals,
// streaming message updates, compaction, refinement and tree-navigation signals, resource discovery
// and TUI plumbing. Most describe how the runtime got its work done rather than what the agent did.
// Subscribing to all of them would fill the runtime log with rows no query asks for -- the same
// reason the Cline mapper drops unrecognized stages -- and would put Beacon in the path of every
// streaming token update.
//
// `tool_call` and `tool_result` are the pair that carries tool activity: the first names the tool
// and its arguments before it runs, the second carries the outcome. On this runtime that is nearly
// everything, because its only default tool is `ipython` -- a persistent Python kernel through
// which the agent reads files, writes files and runs shell commands via a `bash()` helper -- so a
// cell's code and the diffs its kernel streams are the agent's actions rather than a detail of one
// tool. `user_bash` is a command the human ran with the `!` prefix, which no tool event covers.
//
// Deliberately absent: any approval event. Prime Agent's `tool_call` handler can block a call, but
// that is an extension deciding, not an operator being asked -- it exposes no operator approval
// decision through this API. Synthesizing an approval from a pre-tool notification would put a
// decision nobody made into the log, so Beacon records these as tool activity and leaves approval
// telemetry empty, exactly as it does for Pi and Cline.
//
// Also absent, and not an omission: `user_python`. Oh My Pi added a `$` operator prefix that runs
// Python outside the agent loop and subscribes to its event; Prime Agent forked pi-mono separately
// and has no such prefix. Its operator surface is `!` alone.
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
// all: false in print (`-p`) and JSON mode, true in interactive and RPC mode. Prime Agent exposes no
// `mode` string the way Pi and Oh My Pi do, and this is the fact those were read for -- an
// unattended run is not a run somebody was watching, which is what a reader needs to know before
// drawing a conclusion from an absent objection.
function identity(ctx: ExtensionContext | undefined): Record<string, unknown> {
  const fields = sessionIdentity(ctx)
  if (typeof ctx?.hasUI === "boolean") fields.primeHasUi = ctx.hasUI
  return fields
}

// createBeaconExtension builds the extension Prime Agent loads through the default export below.
// Its events are sent as they come, with nothing of the extension's own to add. Exported for tests.
export function createBeaconExtension() {
  return createExtension(subscribedEvents, identity)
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
