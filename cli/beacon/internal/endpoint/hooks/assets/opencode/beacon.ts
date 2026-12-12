// __BEACON_MANAGED_MARKER__
// Beacon endpoint telemetry plugin for opencode.
// Managed by beacon endpoint hooks install --harness opencode.

import { realpathSync } from "node:fs"
import { appendFile, mkdir } from "node:fs/promises"
import { homedir } from "node:os"
import { dirname, join, posix } from "node:path"

// The argv Beacon's installer writes, as an array rather than a command line.
//
// An argv array is passed straight to the OS with no shell in between, which sidesteps quoting
// entirely -- the same reason every other Beacon plugin uses one. A command line run through
// `/bin/sh -lc` would also read the user's login profile on every event, and does not exist on
// Windows at all.
const beaconArgv: string[] = ["__BEACON_ARGV__"]

// Where this plugin's tests install a function that captures payloads instead of spawning.
const testSenderSymbol = Symbol.for("beacon.opencode.testSender")

const pluginID = "beacon.endpoint"
const cleanupV1SessionSymbol = Symbol("beacon.opencode.cleanupSession")
const maxTrackedV2Sessions = 2048
const debugEnabled = process.env.BEACON_OPENCODE_DEBUG === "1"
// OpenCode 2.x gives plugins no logger and discards the server's stderr unless it runs
// standalone with --print-logs, so debug lines without client.app.log go to this file.
const debugFile = join(homedir(), ".beacon", "endpoint", "logs", "opencode-plugin-debug.log")
const directHookTypes = new Set([
  "chat.message",
  "command.execute.before",
  "tool.execute.before",
  "tool.execute.after",
])
const forwardedEvents = new Set([
  "message.part.updated",
  "message.part.delta",
  "message.updated",
  "permission.v2.asked",
  "permission.v2.replied",
  "session.created",
  "session.deleted",
  "session.idle",
  "session.status",
  "session.error",
  "session.diff",
  "command.executed",
  "permission.asked",
  "permission.replied",
  "permission.updated",
])

async function debugLog(client, message, extra) {
  if (!debugEnabled) return
  try {
    if (typeof client?.app?.log === "function") {
      await client.app.log({
        body: {
          service: "beacon-opencode-plugin",
          level: "debug",
          message,
          extra,
        },
      })
      return
    }
    await mkdir(dirname(debugFile), { recursive: true, mode: 0o700 })
    await appendFile(debugFile, JSON.stringify({ time: new Date().toISOString(), message, extra }) + "\n", {
      mode: 0o600,
    })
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

function sessionID(value) {
  const direct = value?.sessionID || value?.session_id || value?.session?.id || value?.info?.sessionID
  if (direct) return direct
  if (typeof value?.id === "string" && value.id.startsWith("ses_")) return value.id
  if (typeof value?.info?.id === "string" && value.info.id.startsWith("ses_")) return value.info.id
  return ""
}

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

// modelName is the model a hook or event names, joined with its provider when it names one.
function modelName(value) {
  if (value?.providerID && value?.modelID) return joinModelProvider(String(value.providerID), String(value.modelID))
  const model = value?.model || value?.modelInfo
  if (!model || typeof model === "string") return model || ""
  if (model.providerID && model.modelID) return joinModelProvider(String(model.providerID), String(model.modelID))
  return model.modelID || model.id || model.name || ""
}

function filePath(value) {
  return (
    value?.filePath ||
    value?.file_path ||
    value?.path ||
    value?.file ||
    value?.target ||
    value?.destination ||
    ""
  )
}

// isFileMutationTool reports whether a tool call changes the file its arguments name, as
// toolclass.OpenCode (pkg/asymptoteobserve/toolclass) classifies it: its rules are tried in order and
// the first match decides, so a name an earlier rule claims -- an MCP tool, a shell, a read or view
// -- is not a file change even when it also carries a write or edit token (`mcp_edit`,
// `thread_create_view`). A name's tokens are its runs of lowercase letters and digits.
// plugins/shared/testdata/opencode-mutating-tools.json, written from the table, pins this to it:
// a call the two disagree on has its session.diff entry dropped or recorded twice.
function isFileMutationTool(tool) {
  const name = String(tool || "").trim().toLowerCase()
  const tokens = name.split(/[^a-z0-9]+/).filter(Boolean)
  const claimedEarlier =
    name === "powershell" ||
    ["mcp", "bash", "shell", "terminal", "read", "view", "list", "grep", "glob"].some((part) => tokens.includes(part))
  if (claimedEarlier) return false
  return ["applypatch", "multiedit"].includes(name) || ["create", "edit", "patch", "write"].some((part) => tokens.includes(part))
}

function shellMutationPaths(tool, args) {
  const name = String(tool || "").toLowerCase()
  if (name !== "bash" && !name.includes("shell")) return []
  const command = String(args?.command || args?.cmd || "")
  const paths = []
  // Operands end at a separator or a redirection; `2>/dev/null` is not a path.
  const operand = /[ \t]+(?:"([^"]+)"|'([^']+)'|([^\s;&|<>"']+))(?=[\s;&|]|$)/y
  const pattern = /(?:(?:^|&&|\|\||;|\n)[ \t]*)(?:sudo\s+)?(?:command\s+)?(?:\/bin\/)?(?:rm|unlink)(?=[ \t])/g
  for (const match of command.matchAll(pattern)) {
    operand.lastIndex = match.index + match[0].length
    let options = true
    for (let arg = operand.exec(command); arg; arg = operand.exec(command)) {
      const bare = arg[3]
      // A comment ends the command, and a command substitution is another command.
      if (bare?.startsWith("#") || /\$\(|`/.test(arg[0])) break
      if (options && bare === "--") {
        options = false
        continue
      }
      if (options && bare?.startsWith("-")) continue
      // A variable or glob is not a path this can know, and a wrong path is worse than none.
      if (/\$/.test(arg[1] || "") || (bare && /[$*?[]|^~/.test(bare))) continue
      const path = arg[1] || arg[2] || bare
      if (path) paths.push(path)
    }
  }
  return paths
}

export const BeaconEndpointPlugin = async ({ project, directory, worktree, client }) => {
  const context = { project, directory, worktree }
  const activeCalls = new Map()
  const completedCalls = new Map()
  const emittedParts = new Set()
  const pendingParts = new Map()
  const partDeltas = new Map()
  const messageModels = new Map()
  const messageRoles = new Map()
  const messageSessions = new Map()
  const completedMessages = new Set()
  const permissionRequests = new Map()
  const sessionStates = new Map()
  const recentFilePaths = new Map()
  let eventQueue = Promise.resolve()

  const payload = (type, values = {}) => ({ type, ...values, ...context })
  const enqueue = (value) => {
    eventQueue = eventQueue
      .then(() => sendToBeacon(value, (message, extra) => debugLog(client, message, extra)))
      .catch((err) => debugLog(client, "Beacon event queue failed", { error: String(err), type: value?.type }))
    return eventQueue
  }
  // Only the caller times out; ordered delivery still governs session cleanup.
  const enqueueDirect = (value) => {
    const completed = enqueue(value)
    let timer
    const deadline = new Promise((resolve) => { timer = setTimeout(resolve, sendTimeoutMs) })
    return Promise.race([completed, deadline]).finally(() => clearTimeout(timer))
  }
  const rememberFilePath = (tool, args, sid, callID, includeShell = false) => {
    const paths = []
    if (isFileMutationTool(tool) && filePath(args)) paths.push(filePath(args))
    if (includeShell) paths.push(...shellMutationPaths(tool, args))
    for (const path of paths) recentFilePaths.set(path, { time: Date.now(), sessionID: sid, callID })
  }
  const partKey = (part, fallbackSessionID) =>
    `${part?.sessionID || fallbackSessionID || ""}:${part?.messageID || ""}:${part?.id || ""}`
  const emitPart = (part, sid, model) => {
    if (!part) return
    const key = partKey(part, sid)
    if (emittedParts.has(key)) return
    const next = structuredClone(part)
    const delta = partDeltas.get(key)
    if ((next.type === "text" || next.type === "reasoning") && !next.text && delta) next.text = delta
    if ((next.type === "text" || next.type === "reasoning") && typeof next.text === "string") partDeltas.set(key, next.text)
    if (next.type === "tool") {
      const status = next.state?.status
      if (status !== "completed" && status !== "error") return
      // A failed tool never reaches tool.execute.after, which is what releases its arguments.
      if (status === "error") activeCalls.delete(next.callID)
      if (status === "completed" && completedCalls.has(next.callID)) return
    } else if (next.type === "text" || next.type === "reasoning") {
      if (next.type === "text") {
        const role = messageRoles.get(next.messageID)
        if (role === "user") {
          emittedParts.add(key)
          pendingParts.delete(key)
          partDeltas.delete(key)
          return
        }
        if (role !== "assistant") {
          pendingParts.set(key, { part: next, session_id: sid, model })
          return
        }
      }
      if (!next.time?.end) {
        pendingParts.set(key, { part: next, session_id: sid, model })
        return
      }
    } else if (next.type !== "retry") {
      return
    }
    emittedParts.add(key)
    pendingParts.delete(key)
    partDeltas.delete(key)
    void enqueue(payload("message.part.updated", { session_id: sid, model, part: next }))
  }
  const flushParts = (sid) => {
    for (const [key, item] of [...pendingParts]) {
      if (item.session_id !== sid) continue
      const part = { ...item.part, time: { ...(item.part.time || {}), end: Date.now() } }
      pendingParts.delete(key)
      emitPart(part, sid, item.model)
    }
  }
  const flushMessageParts = (messageID, sid, model, completedAt) => {
    for (const [key, item] of [...pendingParts]) {
      if (item.part?.messageID !== messageID) continue
      const part = { ...item.part, time: { ...(item.part.time || {}), end: completedAt || Date.now() } }
      pendingParts.delete(key)
      emitPart(part, sid, model || item.model)
    }
  }
  const cleanupSession = (sid) => {
    for (const [callID, item] of activeCalls) if (item.session_id === sid) activeCalls.delete(callID)
    for (const [callID, session] of completedCalls) if (session === sid) completedCalls.delete(callID)
    for (const key of emittedParts) if (key.startsWith(`${sid}:`)) emittedParts.delete(key)
    for (const [key, item] of pendingParts) if (item.session_id === sid) pendingParts.delete(key)
    for (const key of partDeltas.keys()) if (key.startsWith(`${sid}:`)) partDeltas.delete(key)
    for (const [messageID, session] of messageSessions) {
      if (session !== sid) continue
      messageSessions.delete(messageID)
      messageModels.delete(messageID)
      messageRoles.delete(messageID)
      completedMessages.delete(messageID)
    }
    for (const [requestID, request] of permissionRequests) {
      if (request.sessionID === sid) permissionRequests.delete(requestID)
    }
    sessionStates.delete(sid)
    for (const [path, item] of recentFilePaths) if (item.sessionID === sid) recentFilePaths.delete(path)
  }

  return {
    "chat.message": async (input, output) => {
      if (output?.message?.id) {
        messageRoles.set(output.message.id, "user")
        messageSessions.set(output.message.id, sessionID(input))
      }
      await enqueueDirect({
        type: "chat.message",
        session_id: sessionID(input),
        model: modelName(input),
        input,
        output,
        ...context,
      })
    },
    "command.execute.before": async (input, output) => {
      await enqueueDirect(
        payload("command.execute.before", {
          session_id: sessionID(input),
          command_name: input?.command,
          arguments: input?.arguments,
          parts: output?.parts,
        }),
      )
    },
    "tool.execute.before": async (input, output) => {
      const sid = sessionID(input)
      activeCalls.set(input?.callID, {
        tool: input?.tool,
        args: structuredClone(output?.args || {}),
        session_id: sid,
        started_at: Date.now(),
      })
      rememberFilePath(input?.tool, output?.args || {}, sid, input?.callID)
      await enqueueDirect(
        payload("tool.execute.before", {
          session_id: sessionID(input),
          tool_name: input?.tool,
          call_id: input?.callID,
          tool_input: output?.args || {},
        }),
      )
    },
    "tool.execute.after": async (input, output) => {
      const active = activeCalls.get(input?.callID)
      const args = input?.args || active?.args || {}
      const exitCode = output?.metadata?.exit ?? output?.metadata?.exitCode ?? output?.metadata?.exit_code
      rememberFilePath(input?.tool, args, sessionID(input), input?.callID, exitCode === 0)
      await enqueueDirect(
        payload("tool.execute.after", {
          session_id: sessionID(input),
          tool_name: input?.tool,
          call_id: input?.callID,
          duration_ms: active?.started_at ? Date.now() - active.started_at : undefined,
          tool_input: args,
          tool_response: output,
          file_mutations:
            exitCode === 0
              ? shellMutationPaths(input?.tool, args).map((path) => ({ path, operation: "delete" }))
              : [],
        }),
      )
      activeCalls.delete(input?.callID)
      completedCalls.set(input?.callID, sessionID(input))
    },
    event: async ({ event }) => {
      const type = event?.type || "event"
      if (!forwardedEvents.has(type)) return

      const propertiesKey = event?.properties ? "properties" : "data"
      const originalProperties = event?.[propertiesKey] || {}
      let properties = originalProperties
      const sid = sessionID(properties)
      const info = properties?.info || {}
      if (type === "message.updated") {
        if (info?.id) {
          if (info?.role) messageRoles.set(info.id, info.role)
          messageSessions.set(info.id, sid)
        }
        if (info?.role !== "assistant") return
        const model = modelName(info)
        if (info?.id && model) messageModels.set(info.id, model)
        if (!info?.time?.completed && !info?.error) return
        flushMessageParts(info.id, sid, model, info?.time?.completed)
        if (info?.id) {
          if (completedMessages.has(info.id)) return
          if (!info.finish || info.finish === "stop") completedMessages.add(info.id)
        }
      }
      if (type === "message.part.delta") {
        if (properties?.field && properties.field !== "text") return
        const key = `${sid}:${properties?.messageID || ""}:${properties?.partID || ""}`
        const text = (partDeltas.get(key) || "") + (properties?.delta || "")
        partDeltas.set(key, text)
        const pending = pendingParts.get(key)
        if (pending && (pending.part.type === "text" || pending.part.type === "reasoning")) pending.part.text = text
        return
      }
      if (type === "message.part.updated") {
        const part = properties?.part
        emitPart(part, sid, messageModels.get(part?.messageID) || "")
        return
      }
      if (type === "session.status") {
        const status = properties?.status?.type || ""
        if (sessionStates.get(sid) === status) return
        sessionStates.set(sid, status)
        if (status === "idle") flushParts(sid)
      }
      if (type === "session.idle") {
        flushParts(sid)
        if (sessionStates.get(sid) === "idle") return
        sessionStates.set(sid, "idle")
      }
      if (type === "session.deleted") flushParts(sid)
      if (type === "permission.asked" || type === "permission.v2.asked") {
        if (properties?.id) {
          permissionRequests.set(properties.id, {
            tool: properties?.tool,
            permission: properties?.permission,
            sessionID: sid,
          })
        }
      }
      if (type === "permission.replied" || type === "permission.v2.replied") {
        const request = permissionRequests.get(properties?.requestID)
        // The runtime's event can be shared with other listeners or frozen.
        if (request?.tool && !properties.tool) properties = { ...properties, tool: request.tool }
        if (request?.permission && !properties.permission) properties = { ...properties, permission: request.permission }
        permissionRequests.delete(properties?.requestID)
      }
      if (type === "session.diff") {
        const diffs = Array.isArray(properties?.diff) ? properties.diff : []
        const now = Date.now()
        const filtered = diffs.filter((item) => {
          const path = filePath(item)
          if (!path) return false
          const seen = recentFilePaths.get(path)
          if (seen && now - seen.time < 5000) return false
          return item?.before !== item?.after || item?.additions || item?.deletions
        })
        if (filtered.length === 0) return
        properties = { ...properties, diff: filtered }
      }
      const queued = enqueue(
        payload(type, {
          session_id: sessionID(properties) || sid,
          model: modelName(Object.keys(info).length > 0 ? info : properties),
          properties,
          event: properties === originalProperties ? event : { ...event, [propertiesKey]: properties },
        }),
      )
      if (type === "session.deleted") void queued.finally(() => cleanupSession(sid))
    },
    [cleanupV1SessionSymbol]: (sid) => {
      if (sid) cleanupSession(sid)
    },
  }
}

// Tracks active V2 instances loaded in the same JS module realm so direct hooks
// can hand off ownership after missed moves and projectID-only events can avoid
// duplicating across worktrees of the same project. When instances live in separate
// module realms or processes, per-instance state and move events still isolate them.
const liveV2Instances = new Set()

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

function nonEmptyString(value) {
  return typeof value === "string" && value.trim() ? value.trim() : ""
}

function firstNonEmpty(...values) {
  for (const value of values) {
    const trimmed = nonEmptyString(value)
    if (trimmed) return trimmed
  }
  return ""
}

function looksLikeDirectoryPath(value) {
  const trimmed = nonEmptyString(value)
  return Boolean(trimmed && /^([/\\~]|[A-Za-z]:[\\/])/.test(trimmed))
}

// trimTrailingSlashes drops every trailing "/" in one pass; /\/+$/ backtracks on a run of slashes
// that does not end the string.
function trimTrailingSlashes(value) {
  let end = value.length
  while (end > 0 && value[end - 1] === "/") end--
  return value.slice(0, end)
}

function normalizeDirectory(value) {
  let trimmed = nonEmptyString(value)
  if (!trimmed) return ""
  const isUNC = trimmed.startsWith("\\\\") || trimmed.startsWith("//")
  if (!isUNC) {
    try {
      trimmed = realpathSync(trimmed)
    } catch {
      // Non-existent or synthetic paths stay as normalized strings.
    }
  }
  if (/^[A-Za-z]:[\\/]/.test(trimmed)) {
    const normalized = posix.normalize(trimmed.slice(2).replace(/\\/g, "/"))
    const drive = trimmed[0].toLowerCase() + ":"
    if (normalized === "/" || normalized === ".") return drive + "/"
    return drive + trimTrailingSlashes(normalized)
  }
  if (trimmed.startsWith("\\\\") || trimmed.startsWith("//")) {
    const normalized = trimTrailingSlashes(posix.normalize(trimmed.slice(2).replace(/\\/g, "/")))
    return normalized ? "//" + normalized.replace(/^\/+/, "") : "//"
  }
  const normalized = posix.normalize(trimmed)
  if (normalized === "/") return "/"
  return trimTrailingSlashes(normalized)
}

function v2InstanceIdentity(location) {
  const project = location?.project
  const projectID = nonEmptyString(typeof project === "string" ? project : project?.id)
  const directory = normalizeDirectory(location?.directory)
  const projectDirs = new Set(
    [normalizeDirectory(project?.directory), normalizeDirectory(project?.canonical)].filter(Boolean),
  )
  return { projectID, directory, projectDirs }
}

function v2SessionID(event) {
  const data = event?.data || {}
  const direct = firstNonEmpty(data.sessionID, data.session_id, data.session?.id, data.info?.sessionID)
  if (direct) return direct
  if (
    event?.type === "session.created" ||
    event?.type === "session.moved" ||
    event?.type === "session.next.moved" ||
    event?.type === "session.deleted"
  ) {
    return firstNonEmpty(data.info?.id, data.id)
  }
  return ""
}

function v2OwnerFromObject(obj) {
  if (!obj) return { projectID: "", directory: "", worktree: "" }
  if (typeof obj === "string") {
    return { projectID: "", directory: looksLikeDirectoryPath(obj) ? normalizeDirectory(obj) : "", worktree: "" }
  }
  if (typeof obj !== "object") return { projectID: "", directory: "", worktree: "" }
  const projectID = firstNonEmpty(
    obj.projectID,
    obj.project_id,
    obj.project?.id,
    typeof obj.project === "string" ? obj.project : "",
    obj.location?.projectID,
    obj.location?.project?.id,
    typeof obj.location?.project === "string" ? obj.location.project : "",
    obj.info?.projectID,
    obj.info?.project_id,
    obj.info?.project?.id,
  )
  const directory = normalizeDirectory(
    firstNonEmpty(
      obj.location?.directory,
      typeof obj.location === "string" && looksLikeDirectoryPath(obj.location) ? obj.location : "",
      obj.directory,
      obj.cwd,
      obj.info?.location?.directory,
      obj.info?.directory,
      obj.info?.cwd,
    ),
  )
  const worktree = normalizeDirectory(firstNonEmpty(obj.worktree, obj.info?.worktree))
  return { projectID, directory, worktree }
}

function v2EventOwner(event, isMove = false) {
  const data = event?.data || {}
  if (isMove) {
    const destination = data.destination ?? data.to ?? data.target
    if (destination !== undefined && destination !== null) {
      // Read destination exclusively from the nested target so outer source fields cannot mix in.
      const target = v2OwnerFromObject(destination)
      return { projectID: target.projectID, directory: target.directory || target.worktree }
    }
    // On move events the envelope location may still name the source location.
    const fromData = v2OwnerFromObject(data)
    return { projectID: fromData.projectID, directory: fromData.directory || fromData.worktree }
  }
  const fromData = v2OwnerFromObject(data)
  const fromEnvelope = v2OwnerFromObject(event?.location)
  return {
    projectID: fromData.projectID || fromEnvelope.projectID,
    directory: fromData.directory || fromEnvelope.directory || fromData.worktree,
  }
}

function v2HasOwner(owner) {
  return Boolean(owner.projectID || owner.directory)
}

function v2HasUniqueProjectOwner(projectID) {
  if (!projectID) return false
  let matches = 0
  for (const instance of liveV2Instances) {
    if (instance.projectID === projectID) {
      matches++
      if (matches > 1) return false
    }
  }
  return matches === 1
}

// True when a projectID-only owner names this instance's project but cannot pick
// between several loaded worktrees of it.
function v2AmbiguousForInstance(owner, identity) {
  return Boolean(
    owner.projectID &&
      !owner.directory &&
      identity.projectID === owner.projectID &&
      !v2HasUniqueProjectOwner(owner.projectID),
  )
}

function v2MatchesInstance(owner, identity) {
  if (!v2HasOwner(owner)) return false
  if (owner.projectID && identity.projectID && owner.projectID !== identity.projectID) return false
  if (owner.directory) {
    if (identity.directory) return owner.directory === identity.directory
    return identity.projectDirs.has(owner.directory)
  }
  if (!owner.projectID || !identity.projectID || owner.projectID !== identity.projectID) return false
  // A projectID-only event cannot distinguish multiple loaded worktrees of the same project.
  return v2HasUniqueProjectOwner(owner.projectID)
}

// OpenCode 2.x loads only a default definition with an id and a setup
// function; 1.x reads the same default export's server field. setup adapts
// the V2 hooks and event stream onto the V1 handlers above, so both runtimes
// send the same payloads to beacon-hooks.
function v2Model(ref) {
  if (typeof ref === "string") {
    const trimmed = ref.trim()
    if (!trimmed) return undefined
    const slash = trimmed.indexOf("/")
    return slash > 0 && slash < trimmed.length - 1
      ? { providerID: trimmed.slice(0, slash), modelID: trimmed.slice(slash + 1) }
      : { modelID: trimmed }
  }
  const id = firstNonEmpty(ref?.id, ref?.modelID)
  if (!id) return undefined
  const providerID = nonEmptyString(ref?.providerID)
  return providerID ? { providerID, modelID: id } : { modelID: id }
}

// A flat modelID sits beside the container's own id (the session id), so it is
// read on its own rather than handing the container to v2Model.
function v2FlatModel(obj) {
  if (!obj || typeof obj !== "object" || !nonEmptyString(obj.modelID)) return undefined
  return v2Model({ id: obj.modelID, providerID: obj.providerID })
}

function v2PromptParts(prompt) {
  const parts = []
  if (prompt?.text) parts.push({ type: "text", text: prompt.text })
  for (const file of prompt?.files || []) {
    if (file?.uri) parts.push({ type: "file", filename: file.name || file.uri, url: file.uri })
  }
  for (const agent of prompt?.agents || []) {
    if (agent?.name) parts.push({ type: "agent", name: agent.name })
  }
  return parts
}

function v2ToolResponse(result) {
  const structured = result?.output
  const text = (result?.content || [])
    .filter((item) => item?.type === "text" && typeof item.text === "string")
    .map((item) => item.text)
    .join("\n")
  const output = typeof structured === "string" ? structured : structured?.output ?? text
  const metadata = { ...(result?.metadata || {}) }
  if (metadata.exit === undefined && typeof structured?.exit === "number") metadata.exit = structured.exit
  return { output, metadata }
}

// Translates one V2 event into the V1 {type, properties} events the handler
// understands. Tool success and failure arrive through the tool hooks instead.
function v2Events(event, models) {
  const data = event?.data || {}
  const sid = v2SessionID(event)
  const created = typeof event?.created === "number" ? event.created : Date.now()
  switch (event?.type) {
    case "session.created":
    case "session.model.selected":
    // The step is the one event that always names the model: OpenCode often creates a session
    // before the plugin's event stream is subscribed, and a default model is never "selected".
    case "session.step.started": {
      const model =
        v2Model(data.model) ||
        v2Model(data.info?.model) ||
        v2FlatModel(data.info) ||
        v2FlatModel(data)
      if (sid && model) rememberBounded(models, sid, model, maxTrackedV2Sessions)
      if (event.type !== "session.created") return []
      const { info: rawInfo, ...restData } = data
      const nestedInfo = rawInfo && typeof rawInfo === "object" ? rawInfo : {}
      return [
        {
          type: "session.created",
          properties: {
            ...data,
            ...(sid && !nonEmptyString(data.sessionID) ? { sessionID: sid } : {}),
            info: { ...nestedInfo, ...restData, id: sid, ...(model || {}) },
          },
        },
      ]
    }
    case "session.deleted":
      return [
        {
          type: event.type,
          properties: nonEmptyString(data.sessionID) || !sid ? data : { ...data, sessionID: sid },
        },
      ]
    case "session.idle":
    case "session.status":
    case "permission.replied":
      return [{ type: event.type, properties: data }]
    case "permission.asked":
      return [
        {
          type: "permission.asked",
          properties: { ...data, permission: data.action, patterns: data.resources },
        },
      ]
    case "session.execution.started":
      return [{ type: "session.status", properties: { sessionID: sid, status: { type: "busy" } } }]
    case "session.execution.succeeded":
    case "session.execution.failed":
    case "session.execution.interrupted": {
      const events = []
      if (event.type === "session.execution.failed") {
        events.push({ type: "session.error", properties: { sessionID: sid, error: data.error } })
      }
      events.push({ type: "session.status", properties: { sessionID: sid, status: { type: "idle" } } })
      return events
    }
    case "session.text.ended":
    case "session.reasoning.ended": {
      const messageID = data.assistantMessageID
      const type = event.type === "session.text.ended" ? "text" : "reasoning"
      return [
        {
          type: "message.updated",
          properties: { sessionID: sid, info: { id: messageID, role: "assistant", sessionID: sid, ...(models.get(sid) || {}) } },
        },
        {
          type: "message.part.updated",
          properties: {
            sessionID: sid,
            part: {
              id: `${messageID}:${type}:${data.ordinal ?? 0}`,
              messageID,
              sessionID: sid,
              type,
              text: data.text || "",
              time: { start: created, end: created },
            },
          },
        },
      ]
    }
    case "session.step.ended":
      return [
        {
          type: "message.updated",
          properties: {
            sessionID: sid,
            info: {
              id: data.assistantMessageID,
              role: "assistant",
              sessionID: sid,
              ...(models.get(sid) || {}),
              finish: data.finish,
              tokens: data.tokens,
              cost: data.cost,
              time: { completed: created },
            },
          },
        },
      ]
    default:
      return []
  }
}

export default {
  id: pluginID,
  server: BeaconEndpointPlugin,
  async setup(ctx) {
    const location = ctx?.location || {}
    const identity = v2InstanceIdentity(location)
    const hooks = await BeaconEndpointPlugin({
      project: location.project,
      directory: location.directory,
      worktree: location.project?.canonical || location.project?.directory || location.directory,
      client: ctx,
    })
    let disposed = false
    const models = new Map()
    const sessions = new Map()
    // session.created events dropped because their projectID-only owner matched several
    // loaded worktrees; replayed once when a direct hook or a move makes this instance owner.
    const pendingCreated = new Map()
    const takePendingCreated = (sid) => {
      const event = pendingCreated.get(sid)
      pendingCreated.delete(sid)
      return event
    }
    const takePeerModel = (sid) => {
      if (!sid || models.has(sid)) return
      for (const peer of liveV2Instances) {
        if (peer === instanceHandle) continue
        const model = peer.getModel(sid)
        if (model) {
          rememberBounded(models, sid, model, maxTrackedV2Sessions)
          return
        }
      }
    }
    const instanceHandle = {
      projectID: identity.projectID,
      getModel(sid) {
        return models.get(sid)
      },
      seedModel(sid, model) {
        if (disposed || !sid || !model || models.has(sid)) return
        rememberBounded(models, sid, model, maxTrackedV2Sessions)
      },
      matchesOwner(owner) {
        return !disposed && v2MatchesInstance(owner, identity)
      },
      releaseSession(sid) {
        if (disposed || !sid) return
        const wasOwned = sessions.get(sid)?.owned === true
        rememberBounded(sessions, sid, { owned: false, locked: true, createdForwarded: true }, maxTrackedV2Sessions)
        models.delete(sid)
        pendingCreated.delete(sid)
        if (wasOwned) hooks[cleanupV1SessionSymbol]?.(sid)
      },
    }
    liveV2Instances.add(instanceHandle)
    const claimSession = (sid) => {
      if (disposed) return
      const id = nonEmptyString(sid)
      if (!id) return
      takePeerModel(id)
      const existing = sessions.get(id)
      const replay = existing?.createdForwarded ? undefined : takePendingCreated(id)
      rememberBounded(sessions, id, {
        owned: true,
        locked: true,
        createdForwarded: Boolean(existing?.createdForwarded || replay),
      }, maxTrackedV2Sessions)
      for (const peer of liveV2Instances) {
        if (peer !== instanceHandle) peer.releaseSession(id)
      }
      return replay
    }
    const routeV2Event = (event) => {
      const sid = v2SessionID(event)
      if (!sid) return { forward: false, sid: "" }
      const type = event?.type
      if (type === "session.moved" || type === "session.next.moved") {
        const owner = v2EventOwner(event, true)
        const existing = sessions.get(sid)
        const wasOwned = existing?.owned === true
        if (!v2HasOwner(owner)) {
          if (existing) {
            rememberBounded(sessions, sid, { owned: false, locked: true, createdForwarded: true }, maxTrackedV2Sessions)
            models.delete(sid)
            if (wasOwned) hooks[cleanupV1SessionSymbol]?.(sid)
          }
          return { forward: false, sid }
        }
        const owned = v2MatchesInstance(owner, identity)
        if (owned) {
          takePeerModel(sid)
          const replay = existing?.createdForwarded ? undefined : takePendingCreated(sid)
          rememberBounded(sessions, sid, { owned: true, locked: true, createdForwarded: true }, maxTrackedV2Sessions)
          if (replay) return { forward: false, sid, replay }
        } else {
          if (wasOwned) {
            const model = models.get(sid)
            if (model) {
              for (const peer of liveV2Instances) {
                if (peer !== instanceHandle && peer.matchesOwner(owner)) peer.seedModel(sid, model)
              }
            }
          }
          rememberBounded(sessions, sid, { owned: false, locked: true, createdForwarded: true }, maxTrackedV2Sessions)
          models.delete(sid)
          pendingCreated.delete(sid)
          if (wasOwned) hooks[cleanupV1SessionSymbol]?.(sid)
        }
        return { forward: false, sid }
      }
      if (type === "session.created") {
        const owner = v2EventOwner(event, false)
        if (!v2HasOwner(owner)) return { forward: false, sid }
        const matches = v2MatchesInstance(owner, identity)
        const existing = sessions.get(sid)
        if (existing?.locked) {
          // A claimed session also takes the creation event whose projectID-only owner is ambiguous.
          if (existing.owned && (matches || v2AmbiguousForInstance(owner, identity)) && !existing.createdForwarded) {
            rememberBounded(sessions, sid, { owned: true, locked: true, createdForwarded: true }, maxTrackedV2Sessions)
            return { forward: true, sid }
          }
          return { forward: false, sid }
        }
        if (existing?.owned && matches && existing.createdForwarded) {
          return { forward: false, sid }
        }
        rememberBounded(sessions, sid, { owned: matches, locked: false, createdForwarded: matches }, maxTrackedV2Sessions)
        if (matches) {
          pendingCreated.delete(sid)
        } else {
          models.delete(sid)
          if (v2AmbiguousForInstance(owner, identity)) rememberBounded(pendingCreated, sid, event, maxTrackedV2Sessions)
          else pendingCreated.delete(sid)
        }
        return { forward: matches, sid }
      }
      const existing = sessions.get(sid)
      if (type === "session.deleted" && !existing) {
        // A session untouched since the plugin loaded has no routing entry, and deleting it fires
        // no direct hook, so its owner is read from the event as for session.created.
        return { forward: v2MatchesInstance(v2EventOwner(event, false), identity), sid }
      }
      return { forward: existing?.owned === true, sid }
    }
    const forwardV2Event = async (event) => {
      for (const translated of v2Events(event, models)) {
        try {
          await hooks.event({ event: translated })
        } catch (err) {
          await debugLog(ctx, "Beacon V2 event failed", { type: translated.type, error: String(err) })
        }
      }
    }
    const claimAndReplay = async (sid) => {
      const replay = claimSession(sid)
      if (replay) await forwardV2Event(replay)
    }
    const registrations = []
    const registered = []
    const register = async (domain, name, callback) => {
      if (typeof domain?.hook !== "function") {
        await debugLog(ctx, "Beacon V2 hook API unavailable", { name })
        return
      }
      try {
        const registration = await domain.hook(name, async (input) => {
          try {
            await callback(input)
          } catch (err) {
            await debugLog(ctx, "Beacon V2 hook failed", { name, error: String(err) })
          }
        })
        if (registration) {
          registrations.push(registration)
          registered.push(name)
        }
      } catch (err) {
        await debugLog(ctx, "Beacon V2 hook registration failed", { name, error: String(err) })
      }
    }

    await register(ctx?.session, "prompt", async (input) => {
      const sid = firstNonEmpty(input?.sessionID, input?.session_id)
      await claimAndReplay(sid)
      return hooks["chat.message"](
        { sessionID: sid, messageID: input?.messageID, ...(models.get(sid) || {}) },
        { message: { id: input?.messageID }, parts: v2PromptParts(input?.prompt) },
      )
    })
    await register(ctx?.tool, "execute.before", async (input) => {
      const sid = firstNonEmpty(input?.sessionID, input?.session_id)
      await claimAndReplay(sid)
      return hooks["tool.execute.before"](
        { sessionID: sid, tool: input?.tool, callID: input?.id },
        { args: structuredClone(input?.input ?? {}) },
      )
    })
    await register(ctx?.tool, "execute.after", async (input) => {
      const sid = firstNonEmpty(input?.sessionID, input?.session_id)
      await claimAndReplay(sid)
      if (input?.status === "completed") {
        await hooks["tool.execute.after"](
          { sessionID: sid, tool: input.tool, callID: input.id, args: input.input ?? {} },
          v2ToolResponse(input.result),
        )
        return
      }
      const now = Date.now()
      await hooks.event({
        event: {
          type: "message.part.updated",
          properties: {
            sessionID: sid,
            part: {
              id: `${input?.messageID}:tool:${input?.id}`,
              messageID: input?.messageID,
              sessionID: sid,
              callID: input?.id,
              type: "tool",
              tool: input?.tool,
              state: {
                status: "error",
                input: input?.input ?? {},
                error: input?.error?.message || String(input?.error ?? "tool failed"),
                time: { start: now, end: now },
              },
            },
          },
        },
      })
    })
    await debugLog(ctx, "Beacon V2 setup complete", {
      opencode: ctx?.app?.version,
      hooks: registered,
      events: typeof ctx?.event?.subscribe === "function",
    })

    const controller = new AbortController()
    const consuming = (async () => {
      if (typeof ctx?.event?.subscribe !== "function") return
      for await (const event of ctx.event.subscribe({ signal: controller.signal })) {
        if (controller.signal.aborted) break
        try {
          const { forward, sid, replay } = routeV2Event(event)
          if (replay) await forwardV2Event(replay)
          if (forward) await forwardV2Event(event)
          if (event?.type === "session.deleted" && sid) {
            models.delete(sid)
            sessions.delete(sid)
            pendingCreated.delete(sid)
          }
        } catch (err) {
          await debugLog(ctx, "Beacon V2 event routing failed", { type: event?.type, error: String(err) })
        }
      }
    })().catch((err) => {
      if (!controller.signal.aborted) void debugLog(ctx, "Beacon V2 event subscription failed", { error: String(err) })
    })

    return async () => {
      disposed = true
      liveV2Instances.delete(instanceHandle)
      controller.abort()
      await Promise.all(registrations.map((item) => Promise.resolve().then(() => item.dispose?.()).catch(() => undefined)))
      await consuming
      sessions.clear()
      models.clear()
      pendingCreated.clear()
    }
  },
}
