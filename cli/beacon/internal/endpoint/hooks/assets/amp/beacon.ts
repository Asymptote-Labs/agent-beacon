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

// A send that has not finished in this long is abandoned. Amp awaits a tool.call handler before
// it runs the tool, so this is the most Beacon can add to one tool call.
const sendTimeoutMs = 2000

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

function debugLog(message: string, extra?: unknown) {
  if (!debugEnabled) return
  try {
    // eslint-disable-next-line no-console
    console.error("[beacon-amp]", message, extra ?? "")
  } catch {
    // Debug logging must stay best-effort.
  }
}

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

async function sendToBeacon(payload: Record<string, unknown>): Promise<void> {
  const safe = safeClone(payload)

  const testSender = (globalThis as Record<symbol, unknown>)[Symbol.for("beacon.amp.testSender")]
  if (typeof testSender === "function") {
    await (testSender as (value: unknown) => unknown)(safe)
    return
  }

  let body: string
  try {
    body = JSON.stringify(safe)
  } catch (err) {
    debugLog("payload could not be serialized", err)
    return
  }
  if (!body) return

  try {
    // Imported lazily so a host without node:child_process fails to send rather than failing to
    // load the plugin.
    const { spawn } = await import("node:child_process")
    await new Promise<void>((resolve) => {
      let settled = false
      const finish = () => {
        if (settled) return
        settled = true
        resolve()
      }
      let child
      try {
        child = spawn(beaconArgv[0], beaconArgv.slice(1), {
          stdio: ["pipe", "ignore", "ignore"],
          windowsHide: true,
        })
      } catch (err) {
        debugLog("hook binary could not be spawned", err)
        finish()
        return
      }
      const timer = setTimeout(() => {
        try {
          child.kill()
        } catch {
          // Already gone.
        }
        debugLog("hook binary timed out", { type: payload?.type })
        finish()
      }, sendTimeoutMs)
      if (typeof timer.unref === "function") timer.unref()
      const done = () => {
        clearTimeout(timer)
        finish()
      }
      child.on("error", (err) => {
        debugLog("hook binary failed", err)
        done()
      })
      child.on("close", done)
      // A hook binary that exits before reading stdin must not become an unhandled EPIPE in Amp.
      child.stdin?.on("error", () => {})
      try {
        child.stdin?.end(body)
      } catch (err) {
        debugLog("payload could not be written", err)
      }
    })
  } catch (err) {
    debugLog("send failed", err)
  }
}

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
      await sendToBeacon(payload)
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
