// __BEACON_MANAGED_MARKER__
// Beacon endpoint telemetry plugin for Amp.
// Managed by beacon endpoint hooks install --harness amp.

// Shown in Amp's plugin settings. Amp reads it only as a static string literal of at most 300
// characters.
export const description = "Records this machine's Amp activity to the local Beacon endpoint log. Observes only: never blocks, rewrites or delays a tool beyond a two-second cap."

// The argv Beacon's installer writes, as an array rather than a command line, so the binary is
// spawned with no shell in between and a path needs no quoting on any platform.
const beaconArgv: string[] = ["__BEACON_ARGV__"]

const debugEnabled = process.env.BEACON_AMP_DEBUG === "1"
const debugPrefix = "[beacon-amp]"

// Where this plugin's tests install a function that captures payloads instead of spawning.
const testSenderSymbol = Symbol.for("beacon.amp.testSender")

// Amp's plugin event objects, narrowed to the fields Beacon reads. Declared here rather than
// imported from @ampcode/plugin: the installed file sits in ~/.config/amp/plugins with no
// node_modules beside it, and a type import resolves for nobody there.
type ThreadRef = { id?: string }
type AmpEvent = Record<string, unknown> & { thread?: ThreadRef }

interface AmpMessage {
  role?: string
  id?: unknown
  createdAt?: string
  stopReason?: string
  usage?: unknown
  content?: Array<Record<string, unknown>>
}

interface AmpURI {
  toString(): string
}

interface AmpPluginAPI {
  on: (event: string, handler: (event: AmpEvent, ctx: unknown) => unknown) => unknown
  system?: { workspaceRoot?: AmpURI | null }
  helpers?: { filePathFromURI?: (uri: AmpURI) => string }
}

// The events Beacon subscribes to, and nothing else. These five are the whole of Amp's plugin
// event surface but `changes.prompt`, which only lets a plugin add to the Ship prompt.
//
// Deliberately absent: any approval. Amp asks the operator before some tool calls, but the plugin
// API exposes neither the question nor the answer, so Beacon records tool activity and no approvals
// rather than synthesizing a decision nobody made.
const subscribedEvents = ["session.start", "agent.start", "tool.call", "tool.result", "agent.end"] as const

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

// workspaceRoot is the directory Amp reports as the open workspace, or undefined when Amp runs
// without one. Read per event: Amp reloads plugins when the workspace changes, but reading it late
// costs nothing.
function workspaceRoot(amp: AmpPluginAPI): string | undefined {
  try {
    const root = amp.system?.workspaceRoot
    if (!root) return undefined
    const path = amp.helpers?.filePathFromURI?.(root)
    return path || undefined
  } catch (err) {
    debugLog("workspace root could not be read", err)
    return undefined
  }
}

// summarizeTurn reduces agent.end's messages to what the tool events did not already record: each
// assistant message's visible text, reasoning and token usage. Amp hands the handler every message
// of the turn, tool inputs and outputs included, and forwarding them whole would store each tool
// result a second time.
function summarizeTurn(messages: unknown): Array<Record<string, unknown>> {
  if (!Array.isArray(messages)) return []
  const out: Array<Record<string, unknown>> = []
  for (const item of messages as AmpMessage[]) {
    if (!item || item.role !== "assistant") continue
    const blocks = Array.isArray(item.content) ? item.content : []
    const text = blocks
      .filter((block) => block?.type === "text" && typeof block.text === "string")
      .map((block) => block.text as string)
      .join("\n")
    const reasoning = blocks
      .filter((block) => block?.type === "thinking" && typeof block.thinking === "string")
      .map((block) => block.thinking as string)
      .join("\n")
    const summary: Record<string, unknown> = { id: item.id }
    if (item.createdAt) summary.createdAt = item.createdAt
    if (item.stopReason) summary.stopReason = item.stopReason
    if (item.usage) summary.usage = item.usage
    if (text) summary.text = text
    if (reasoning) summary.reasoning = reasoning
    out.push(summary)
  }
  return out
}

// createBeaconPlugin is exported for tests; Amp loads the default export below.
export function createBeaconPlugin() {
  // The id of the user message that started each thread's current turn, set on agent.start and
  // attached to every event until agent.end, so a tool call says which prompt it served.
  const turns = new Map<string, string>()

  const envelope = (amp: AmpPluginAPI, type: string, event: AmpEvent): Record<string, unknown> => {
    const threadId = typeof event?.thread?.id === "string" ? event.thread.id : undefined
    const fields: Record<string, unknown> = { ...event, type }
    if (threadId) {
      fields.sessionId = threadId
      const turn = turns.get(threadId)
      if (turn !== undefined) fields.promptId = turn
    }
    const cwd = workspaceRoot(amp)
    if (cwd) fields.cwd = cwd
    if (typeof event?.toolUseID === "string") fields.toolUseId = event.toolUseID
    return fields
  }

  const forward = async (amp: AmpPluginAPI, type: string, event: AmpEvent) => {
    try {
      let payload = envelope(amp, type, event)
      if (type === "agent.end") {
        const { messages, ...rest } = payload
        payload = { ...rest, assistant: summarizeTurn(messages) }
      }
      await sendToBeacon(payload, debugLog)
    } catch (err) {
      debugLog("handler failed", err)
    }
  }

  return {
    register(amp: AmpPluginAPI) {
      // Every handler resolves to the answer that changes nothing, whatever happens inside it.
      //
      // tool.call is a request: Amp runs the tool on `allow`, and reads `error` as a reason to stop
      // the thread. So the handler catches everything and always answers `allow` -- a Beacon that
      // cannot record must never stop the agent it observes. Beacon has no policy decision to make
      // here; the policy provider seam lives in the hook adapter's pre-tool path, which Amp does
      // not call.
      amp.on("session.start", async (event) => {
        await forward(amp, "session.start", event)
      })
      amp.on("agent.start", async (event) => {
        try {
          const threadId = event?.thread?.id
          if (typeof threadId === "string" && event.id !== undefined && event.id !== null) {
            turns.set(threadId, String(event.id))
          }
        } catch (err) {
          debugLog("turn could not be tracked", err)
        }
        await forward(amp, "agent.start", event)
        return {}
      })
      amp.on("tool.call", async (event) => {
        await forward(amp, "tool.call", event)
        return { action: "allow" }
      })
      amp.on("tool.result", async (event) => {
        await forward(amp, "tool.result", event)
        return undefined
      })
      amp.on("agent.end", async (event) => {
        await forward(amp, "agent.end", event)
        try {
          const threadId = event?.thread?.id
          if (typeof threadId === "string") turns.delete(threadId)
        } catch {
          // Nothing to clean up.
        }
        return undefined
      })
    },
    subscribedEvents: [...subscribedEvents],
  }
}

export default function beaconPlugin(amp: AmpPluginAPI) {
  createBeaconPlugin().register(amp)
}
