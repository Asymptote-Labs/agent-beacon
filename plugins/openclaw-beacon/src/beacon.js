// __BEACON_MANAGED_MARKER__
// Beacon endpoint telemetry plugin for OpenClaw Gateway.
// Managed by beacon endpoint hooks install --harness openclaw.

// The argv Beacon's installer writes, as an array rather than a command line.
//
// An argv array is passed straight to the OS with no shell in between, which sidesteps quoting
// entirely -- the same reason the Cline plugin and the Pi-family extensions use one. OpenClaw runs
// as a long-lived gateway on macOS, Linux and Windows alike, so there is no single shell whose
// quoting rules would hold.
const beaconArgv = ["__BEACON_ARGV__"]

const debugEnabled = process.env.BEACON_OPENCLAW_DEBUG === "1"
const debugPrefix = "[beacon-openclaw]"

// Where this plugin's tests install a function that captures payloads instead of spawning.
const testSenderSymbol = Symbol.for("beacon.openclaw.testSender")

// The hooks this plugin registers, and nothing else.
//
// OpenClaw publishes forty-one typed hooks. These ten are the ones that describe what the agent
// did; the rest describe how the gateway got its work done. The full reasoning for each exclusion
// lives beside supportedOpenClawHooks() in cli/beacon-hooks/cmd/supported_events_test.go, which
// pins the mapper half of this contract -- a name that disagrees between the two files produces no
// telemetry rather than an error, so both sides pin the list and a test asserts they match.
//
// Three exclusions are worth repeating here, because they are about what this plugin is allowed to
// be rather than about payload volume. `before_prompt_build` and `agent_turn_prepare` are prompt
// *injection* hooks; `inbound_claim` and the claim-kind delivery hooks can swallow a message
// outright; and `skill_proposal_evaluate` makes its handler a voting evaluator on whether a skill
// may be installed. Beacon observes. Registering any of them would ask OpenClaw for a power Beacon
// must not hold, and would do so silently.
const subscribedHooks = [
  "session_start",
  "session_end",
  "message_received",
  "before_tool_call",
  "after_tool_call",
  "llm_output",
  "before_compaction",
  "after_compaction",
  "subagent_spawned",
  "subagent_ended",
]

// The hooks whose handler must never make OpenClaw wait.
//
// `before_tool_call` is registered fail-closed by OpenClaw itself: its default failure policy for
// this hook is "fail-closed", so a handler that throws or exceeds its timeout *blocks the tool
// call*. Beacon telemetry must never be able to stop an agent from working, so this handler
// dispatches its send and returns synchronously, without awaiting and without a promise for
// OpenClaw to wait on. The gateway is a long-lived process, so an unawaited child still runs to
// completion. The shared send's 2 s timeout is well under OpenClaw's 15 s default hook budget, so
// it only bounds the observe hooks.
//
// The cost is ordering: a `tool.invoked` row can land in the log after the `tool.completed` row
// for the same call. That is acceptable because ordering was never the join -- `gen_ai.tool.call.id`
// is, and both halves carry it.
const nonBlockingHooks = new Set(["before_tool_call"])

// How many in-flight tool calls the apply_patch enrichment below will remember at once.
//
// An entry is consumed by its own `after_tool_call`, so this bound only has to cover calls that
// never produce one -- an aborted run, a session torn down mid-tool, a gateway shutting down
// between the two halves. Those are reclaimed by oldest-first eviction here and by nothing else:
// no lifecycle hook clears this map, deliberately, because in a gateway every session boundary
// belongs to *one* of the conversations in flight and clearing on it would discard the others'
// live state. A gateway fans several conversations into one process, so this is set well above a
// single agent's working set and is still only a few kilobytes at worst.
const maxPendingToolCalls = 256

// rememberDerivedPaths records the destination paths OpenClaw derived for a proposed tool call,
// keyed by OpenClaw's own tool call id.
//
// This exists for one reason: `before_tool_call` carries `derivedPaths` and `after_tool_call` does
// not. `apply_patch` takes the whole patch envelope as a single string argument, so without those
// paths a completed patch is a tool call with a blob attached and no file rows at all -- and every
// file-scoped detection Beacon ships matches on `file.path`.
//
// The join is OpenClaw's own call id rather than a timestamp or a guess, and both halves fire in
// this same process, so remembering the value until the call completes is exact. That id is either
// the provider's own (`call_...`, `toolu_...`) or `openclaw-<randomUUID()>`, so it is unique across
// every conversation the gateway is serving and two sessions cannot collide on one entry.
function rememberDerivedPaths(pending, event) {
  const id = typeof event?.toolCallId === "string" ? event.toolCallId : ""
  if (!id || !Array.isArray(event.derivedPaths) || event.derivedPaths.length === 0) return
  rememberBounded(pending, id, event.derivedPaths, maxPendingToolCalls)
}

// takeDerivedPaths returns and forgets the paths remembered for a completed call.
//
// Absent rather than guessed when the call is unknown: a patch event enriched with some other
// call's paths would be worse than one with none, because it would read as evidence that those
// files changed.
function takeDerivedPaths(pending, event) {
  const id = typeof event?.toolCallId === "string" ? event.toolCallId : ""
  if (!id) return undefined
  const paths = pending.get(id)
  pending.delete(id)
  return paths
}

// BEGIN shared/debug-log
// Generated from plugins/shared/debug-log.ts by `bun run sync`. Edit that file, not this block:
// `bun run check` fails when the two differ.

// debugLog writes one diagnostic line to the host's stderr when the plugin's debug variable is set,
// and nothing otherwise. Every failure a plugin swallows to keep the run it observes going is
// reported here, so it is the one place an operator can see why an event never reached the log.
function debugLog(message, extra) {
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
function safeClone(value, depth = 0, seen = new WeakSet()) {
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
    const out = {}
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
function hookRecorded(reply) {
  try {
    const parsed = JSON.parse(reply)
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
  payload,
  log,
) {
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
    return await new Promise((resolve) => {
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
      const done = (recorded) => {
        clearTimeout(timer)
        resolve(recorded)
      }
      child.on("error", (err) => {
        log("hook binary failed", err)
        done(false)
      })
      let reply = ""
      child.stdout?.on("data", (chunk) => {
        if (reply.length < maxReplyBytes) reply += chunk.toString("utf8")
      })
      child.stdout?.on("error", () => {})
      // `close` fires after the child's stdio has closed, so the whole reply has arrived. A child
      // the timer killed closes with no exit code, and was already reported.
      child.on("close", (code) => {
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
function rememberBounded(map, key, value, limit) {
  map.delete(key)
  map.set(key, value)
  while (map.size > limit) {
    const oldest = map.keys().next()
    if (oldest.done) break
    map.delete(oldest.value)
  }
}
// END shared/bounded-map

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
function joinModelProvider(provider, model) {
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

// identity lifts the session and workspace fields Beacon needs out of the hook context.
//
// Read per event rather than captured once at load, because a gateway process serves many
// conversations at once: a session id cached at registration would label every later event with
// whichever conversation happened to be first.
//
// `sessionKey` is carried alongside `sessionId` rather than instead of it. The two are not
// interchangeable -- `sessionKey` is the canonical conversation, stable across the session-id
// rotation a compaction causes, while `sessionId` is one generation of it. Beacon groups events by
// the session and keeps the conversation key beside them.
//
// `workspaceDir` is absent for a chat turn that never touched a repository, and is left absent
// rather than defaulted to the gateway's own working directory, which would attribute the work to
// wherever the daemon happened to be started.
function identity(ctx) {
  const fields = {}
  if (!ctx || typeof ctx !== "object") return fields
  for (const [target, source] of [
    ["sessionId", "sessionId"],
    ["sessionKey", "sessionKey"],
    ["runId", "runId"],
    ["agentId", "agentId"],
    ["channel", "channel"],
    ["accountId", "accountId"],
    ["trigger", "trigger"],
  ]) {
    const value = ctx[source]
    if (typeof value === "string" && value) fields[target] = value
  }
  if (typeof ctx.workspaceDir === "string" && ctx.workspaceDir) fields.cwd = ctx.workspaceDir
  // OpenClaw keeps the provider and the model id apart on the hook context. Joined here into the
  // one provider-prefixed string every other Beacon collection path reports, which the writer
  // then splits back into the canonical model name and `gen_ai.provider.name`. Sending the bare
  // model id would leave the provider unrecorded, and a gateway routes one model through several.
  if (typeof ctx.modelId === "string" && ctx.modelId) {
    const model = joinModelProvider(typeof ctx.modelProviderId === "string" ? ctx.modelProviderId : "", ctx.modelId)
    if (model) fields.model = model
  }
  return fields
}

// buildEnvelope assembles what the hook binary reads from stdin.
//
// The hook event stays nested under `event` rather than being spread onto the envelope. OpenClaw
// hands a handler `(event, ctx)` as two objects whose field names overlap -- `runId`, `sessionKey`
// and `sessionId` are on both -- and `before_tool_call` carries a `params` object whose keys belong
// to the model rather than to OpenClaw. A flattened envelope would let a tool argument named
// `sessionId` overwrite the session the event belongs to. One level of nesting makes that
// impossible, and the mapper is written against it.
function buildEnvelope(hook, event, ctx) {
  const envelope = identity(ctx)
  envelope.hook = hook
  // A hook whose event carries its own session identity wins over the context's: `session_start`,
  // `session_end` and `message_received` each name the session they are about, and the context is
  // the more general answer.
  if (event && typeof event === "object") {
    for (const key of ["sessionId", "sessionKey", "runId"]) {
      const value = event[key]
      if (typeof value === "string" && value) envelope[key] = value
    }
  }
  envelope.event = event ?? {}
  return envelope
}

// createBeaconPlugin is exported for tests; OpenClaw loads the default export below.
export function createBeaconPlugin() {
  // Per plugin instance rather than per module. OpenClaw loads the plugin once, so this is the
  // same lifetime in production, and it keeps one instance's in-flight calls out of another's.
  const pendingDerivedPaths = new Map()

  const handlerFor = (hook) => (event, ctx) => {
    let envelope
    try {
      envelope = buildEnvelope(hook, event, ctx)

      if (hook === "before_tool_call") {
        rememberDerivedPaths(pendingDerivedPaths, event)
      } else if (hook === "after_tool_call") {
        // OpenClaw does not repeat `derivedPaths` on the completion, so the value remembered from
        // the proposal is attached here under the same key the mapper already reads.
        const derived = takeDerivedPaths(pendingDerivedPaths, event)
        if (derived !== undefined && envelope.event && typeof envelope.event === "object") {
          envelope.event = { ...envelope.event, derivedPaths: derived }
        }
      }
      // No session lifecycle hook clears pendingDerivedPaths, and that is deliberate. A gateway
      // serves many conversations in one process, so a `session_end` belongs to one of them --
      // clearing on it would discard the paths of every apply_patch in flight for every *other*
      // conversation, and their completions would then be recorded with no file rows at all.
      // Compaction also ends a session, so this would fire in ordinary operation rather than only
      // at shutdown. There is nothing to protect against by clearing: the key is a per-call id
      // OpenClaw never reuses, so a stale entry cannot be joined to a later call, and the bound
      // above reclaims it.
    } catch (err) {
      // Unreachable in practice, and caught anyway: a throw here on `before_tool_call` would block
      // the tool call, because OpenClaw registers that hook fail-closed.
      debugLog("envelope could not be built", err)
      return undefined
    }

    if (nonBlockingHooks.has(hook)) {
      // Dispatched without awaiting and without returning a promise. See nonBlockingHooks.
      void sendToBeacon(envelope, debugLog)
      return undefined
    }
    // Returns a promise that always resolves to undefined. OpenClaw reads a returned object on its
    // modify-kind hooks as a request to change behavior; returning nothing is what keeps this
    // plugin an observer. Enforcement lives behind the policy provider seam in the hook adapter,
    // not here.
    return sendToBeacon(envelope, debugLog).then(() => undefined)
  }

  return {
    register(api) {
      for (const hook of subscribedHooks) {
        api.on(hook, handlerFor(hook))
      }
    },
    // Exposed so a test can assert the subscription list without a live gateway.
    subscribedHooks: [...subscribedHooks],
  }
}

export default {
  id: "beacon-endpoint",
  name: "Beacon Endpoint Telemetry",
  description: "Records OpenClaw agent activity to the local Beacon endpoint log.",
  register(api) {
    createBeaconPlugin().register(api)
  },
}
