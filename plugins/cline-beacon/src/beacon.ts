// __BEACON_MANAGED_MARKER__
// Beacon endpoint telemetry plugin for Cline.
// Managed by beacon endpoint hooks install --harness cline.

// The argv Beacon's installer writes, as an array rather than a command line.
//
// Cline plugins run inside whichever host loaded them -- the VS Code extension host, a JetBrains
// plugin host, or the CLI -- so the hook may be spawned on Windows as readily as on macOS. An argv
// array is passed straight to the OS with no shell in between, which sidesteps quoting entirely: a
// POSIX-quoted command line is not valid in cmd.exe, and a Windows path inside double quotes is
// still expanded by bash.
const beaconArgv: string[] = ["__BEACON_ARGV__"]

const debugEnabled = process.env.BEACON_CLINE_DEBUG === "1"
const debugPrefix = "[beacon-cline]"

// Where this plugin's tests install a function that captures payloads instead of spawning.
const testSenderSymbol = Symbol.for("beacon.cline.testSender")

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

// Fields Beacon needs at the top level of the envelope, lifted out of wherever the context keeps
// them.
//
// Best-effort by design: Cline documents the base fields every hook receives, but not where each
// handler's context puts them, so several shapes are tried and a miss costs the field rather than
// the event. The hook adapter reads the same names, so anything missed here is still recoverable
// from the forwarded context.
function asRecord(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}

function identity(context: Record<string, unknown> | undefined): Record<string, unknown> {
  if (!context) return {}
  const task = asRecord(context.task ?? context.run)
  // The setup context is reported to carry the workspace under an object of its own rather than at
  // the top level. Read in addition to the top level, not instead of it: the two hook surfaces do
  // not agree on shape, and this is the only place the workspace is guaranteed to appear at all --
  // a miss here costs the working directory, the repository and the branch on every event of the
  // task, which is what makes it worth reading more than one spelling.
  const workspace = asRecord(context.workspaceInfo ?? context.workspace_info ?? context.workspace)
  const fields: Record<string, unknown> = {}
  const taskId = context.taskId ?? context.taskID ?? context.task_id ?? task.id ?? task.taskId
  if (taskId) fields.taskId = taskId
  // SDK lifecycle hooks may carry only a run snapshot. The stable session ID
  // comes from the plugin setup context and groups events across runs.
  const sessionId = context.sessionId ?? context.session_id ?? asRecord(context.session).sessionId
  if (sessionId) fields.sessionId = sessionId
  const roots =
    context.workspaceRoots ??
    context.workspace_roots ??
    context.workspaceFolders ??
    workspace.workspaceRoots ??
    workspace.roots
  if (roots) fields.workspaceRoots = roots
  const cwd =
    context.cwd ??
    context.workingDirectory ??
    context.working_directory ??
    workspace.rootPath ??
    workspace.root_path ??
    workspace.cwd ??
    workspace.path
  if (cwd) fields.cwd = cwd
  const version = context.clineVersion ?? context.cline_version ?? context.version
  if (version) fields.clineVersion = version
  return fields
}

type HookContext = Record<string, unknown> | undefined

export function createBeaconPlugin() {
  let base: Record<string, unknown> = {}

  const forward = async (type: string, context: HookContext) => {
    try {
      await sendToBeacon({ ...base, ...identity(context), ...(context ?? {}), type }, debugLog)
    } catch (err) {
      // Unreachable in practice: sendToBeacon swallows its own failures. Kept because a hook that
      // rejects is a hook that can break the run it was observing.
      debugLog("hook failed", err)
    }
  }

  return {
    name: "beacon-endpoint",
    manifest: { capabilities: ["hooks"] },

    // The setup context carries the workspace identity for every later hook, so it is captured
    // once rather than re-derived per event.
    setup(_api: unknown, context: HookContext) {
      base = identity(context)
    },

    hooks: {
      // Every handler returns undefined. Beacon observes; it never cancels a tool call, modifies a
      // prompt, or rewrites a tool result. Enforcement lives behind the policy provider seam in the
      // hook adapter, not here.
      beforeRun: (context: HookContext) => forward("beforeRun", context),
      beforeTool: (context: HookContext) => forward("beforeTool", context),
      afterTool: (context: HookContext) => forward("afterTool", context),
      afterRun: (context: HookContext) => forward("afterRun", context),
    },
  }
}

export const BeaconEndpointPlugin = createBeaconPlugin()

export default BeaconEndpointPlugin
