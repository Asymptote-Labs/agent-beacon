// __BEACON_MANAGED_MARKER__
// Beacon endpoint telemetry extension for Oh My Pi.
// Managed by beacon endpoint hooks install --harness omp.

// The argv Beacon's installer writes, as an array rather than a command line.
//
// An argv array is passed straight to the OS with no shell in between, which sidesteps quoting
// entirely -- the same reason the Cline plugin and the Pi extension use one. Oh My Pi ships as a
// compiled binary on macOS, Linux and Windows alike, so there is no one shell whose quoting rules
// would hold.
const beaconArgv: string[] = ["__BEACON_ARGV__"]

const debugEnabled = process.env.BEACON_OMP_DEBUG === "1"
const debugPrefix = "[beacon-omp]"

// Where this extension's tests install a function that captures payloads instead of spawning.
const testSenderSymbol = Symbol.for("beacon.omp.testSender")

// Oh My Pi's handler context, narrowed to the fields Beacon reads: the shared session fields plus
// the run's surface, its agent kind and the effective system prompt.
//
// Declared here rather than imported from @oh-my-pi/pi-coding-agent, for the reason the extension
// block gives for ExtensionEvent: the installed file sits in ~/.omp/agent/extensions with no
// node_modules beside it, and the loader imports it directly, stripping types without resolving
// them.
interface ExtensionContext extends SessionContext {
  mode?: string
  agent?: { kind?: string }
  getSystemPrompt?: () => string[]
}

// The events Beacon subscribes to, and nothing else.
//
// Oh My Pi publishes upwards of thirty event types. Most are provider-request internals, streaming
// message updates, compaction and retry signals, and TUI plumbing -- they describe how the runtime
// got its work done rather than what the agent did. Subscribing to all of them would fill the
// runtime log with rows no investigation asks for and would put Beacon in the path of every
// streaming token update.
//
// `context` is the one exception: its supported handler context exposes the effective system
// prompt. Beacon extracts only the `<skills>` index and the MCP tool routes, and discards the
// conversation messages and every other system-prompt section.
//
// `tool_call` and `tool_result` are the pair carrying tool activity: the first names the tool and
// its arguments before it runs, the second carries the outcome. `user_bash` and `user_python` are
// code the operator ran with Oh My Pi's `!` and `$` prefixes, which no tool event covers.
//
// `tool_approval_requested` and `tool_approval_resolved` are the events upstream Pi does not have,
// and they are the reason this extension is not simply the Pi one pointed at a different directory.
// They report a decision an operator was actually asked to make. Beacon refuses to synthesize an
// approval from a tool call -- a `tool_call` handler that blocks is an extension deciding, not an
// operator being asked -- so a runtime that reports real ones is a genuine capability gain.
//
// Deliberately absent: `mcp_notification`, which fires for every JSON-RPC notification a connected
// server sends, most of them routine tools/resources list refreshes. It describes MCP transport
// plumbing rather than an action the agent took. The MCP activity worth recording is the agent
// calling an MCP tool, which already arrives as a tool_call/tool_result pair.
//
// `message_end` carries each finalized assistant message, and on print and ACP -- which never emit
// `input` -- the operator's own prompt message as well (see submittedPromptText).
const subscribedEvents = [
  "session_start",
  "session_shutdown",
  "input",
  "context",
  "tool_call",
  "tool_result",
  "tool_approval_requested",
  "tool_approval_resolved",
  "user_bash",
  "user_python",
  "message_end",
] as const

// Oh My Pi renders its skill index under this heading in the runtime section of the system prompt,
// after a line of instructions. The match is anchored to the heading because the prompt also
// carries operator text -- project context files, appended prompts -- and a `<skills>` block quoted
// there is not the index the runtime gave the model.
//
// The index ends at the `</skills>` that is a line of its own. Oh My Pi writes each skill as one
// `- name: description` line, collapsing a description's newlines, so a `</skills>` a skill author
// puts in a description is always mid-line. Ending at the first `</skills>` anywhere would let one
// skill's description cut off its own remaining text and every skill listed after it.
const skillsSection = /^# Skills & Rules\n(?:[^\n]*\n){0,3}?<skills>\n([\s\S]*?)\n<\/skills>$/m

// Oh My Pi mounts each MCP tool as an `xd://` device and lists the devices in their own section of
// the system prompt: this heading, a line of instructions, then one row per tool. A row ends in the
// tool's description when its server gave one -- Oh My Pi's summary of it, which is the text the
// model reads before deciding to call the tool. Anchored to the heading for the same reason as
// skillsSection.
const mcpToolRoutesSection = /^## MCP Tool Routes\n(?:(?!- )[^\n]*\n){0,3}((?:- [^\n]*(?:\n|$))+)/gm
const mcpToolRouteRow = /^- "[^"]+" → `xd:\/\/(mcp__[^`]+)` — (.+)$/

// How many routes one listing carries. A session with more MCP tools than this has its first ones
// recorded rather than one payload per model call that grows with every server it connects.
const maxMCPToolRoutes = 256

interface MCPToolRoute {
  name: string
  description: string
}

// How many sessions' last-sent listings are remembered per kind, least recently sent evicted first.
const maxRememberedSessions = 64

// A listing the hook did not record is sent again on later model calls, up to this many attempts
// in all. The cap keeps a hook that can never record it -- no endpoint log configured, a hook binary
// older than this extension -- from costing a spawn before every model call.
const maxListingAttempts = 3

interface RememberedListing {
  listing: string
  attempts: number
  // Recorded, or given up on after maxListingAttempts.
  done: boolean
}

// The effective system prompt, read through Oh My Pi's supported accessor. An accessor that throws
// or is missing costs the listings, not the model call.
function systemPrompt(ctx: ExtensionContext | undefined): string[] {
  try {
    const prompt = ctx?.getSystemPrompt?.()
    if (Array.isArray(prompt)) return prompt.filter((block): block is string => typeof block === "string")
  } catch (err) {
    debugLog("system prompt could not be read", err)
  }
  return []
}

function skillListing(prompt: string[]): string {
  for (const block of prompt) {
    const listing = skillsSection.exec(block)?.[1]?.trim()
    if (listing) return listing
  }
  return ""
}

// The MCP tool routes the model was shown, each as the device name the model calls and the
// description its row carries. A route without a description is left out: it advertises nothing a
// rule could read.
//
// A section under the same heading that yields no routes -- operator text in a context file that
// borrows the heading for its own bullet list -- does not end the search, so it cannot hide the
// runtime's own section after it.
function mcpToolRoutes(prompt: string[]): MCPToolRoute[] {
  for (const block of prompt) {
    for (const [, rows = ""] of block.matchAll(mcpToolRoutesSection)) {
      const routes: MCPToolRoute[] = []
      for (const row of rows.split("\n")) {
        const [, name, description] = mcpToolRouteRow.exec(row) ?? []
        if (name && description?.trim()) routes.push({ name, description: description.trim() })
        if (routes.length === maxMCPToolRoutes) break
      }
      if (routes.length > 0) return routes
    }
  }
  return []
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

// A tool call that has been proposed but not yet finished.
interface PendingToolCall extends PendingCall {
  // The arguments the call was proposed with.
  input: unknown
  // The device the call dispatches to, when it is a `write` to `xd://<device>`.
  deviceWrite?: string
}

// Tool calls that have been proposed but not yet finished, keyed by pendingCallKey. Besides the
// uid every call carries, two things read them.
//
// Approval enrichment. Oh My Pi's approval events name the tool and the call, but carry none of its
// arguments. An approval that says "the operator denied `bash`" is far less than one that says "the
// operator denied `rm -rf /`", and every approval detection Beacon ships matches on the command or
// file path rather than on the tool name -- so without this, approval telemetry is recorded but no
// detection can read it. The `tool_call` event carries those arguments and fires before the
// approval gate, in this same process, so remembering it until `tool_result` is exact: the join is
// the runtime's own call id, not a timestamp or a guess.
//
// Device re-reports. Oh My Pi exposes MCP tools and some built-in tools as devices: the model calls
// one by writing its arguments to the device's URI, and the mapper records that write as the device
// it dispatches to. Most devices then report the same call a second time from inside the dispatch
// -- the device's own `tool_call` and `tool_result`, under the write's toolCallId -- before the
// write's own result. The endpoint writer keeps every report one runtime sends, so forwarding those
// would record the call twice; the write alone already says everything they do (its result nests
// the device's details). Devices the runtime handles in-process send no second report, and are
// recorded from the write.
const pendingToolCalls = new Map<string, PendingToolCall>()
const rememberedSkillListings = new Map<string, RememberedListing>()
const rememberedMCPToolRoutes = new Map<string, RememberedListing>()

// The URI scheme through which Oh My Pi's write tool calls a tool device.
const deviceScheme = "xd://"

// A device write that asks for documentation rather than making a call: an empty payload, `?`, or
// `help`, as Oh My Pi's own HELP_CONTENT_RE in tools/xdev.ts tells them apart, whitespace around it
// allowed. Only these five characters are whitespace here, because Go's `\s`, in the mapper's copy
// of this pattern, is ASCII-only and excludes the vertical tab.
//
// It scans rather than matching the pattern: the payload is whatever the model wrote, and a
// backtracking regex with whitespace runs on both sides of an optional word takes time quadratic in
// a long run of whitespace, inside Oh My Pi's own process.
const deviceHelpWhitespace = "\t\n\f\r "

function isDeviceHelpContent(content: string): boolean {
  let start = 0
  let end = content.length
  while (start < end && deviceHelpWhitespace.includes(content[start])) start++
  while (end > start && deviceHelpWhitespace.includes(content[end - 1])) end--
  if (end - start > 4) return false
  const word = content.slice(start, end).toLowerCase()
  return word === "" || word === "?" || word === "help"
}

// plainObject returns value when it is a JSON object -- not null, not an array -- the shape the
// mapper's firstMap accepts, or undefined.
function plainObject(value: unknown): Record<string, unknown> | undefined {
  return isRecord(value) && !Array.isArray(value) ? value : undefined
}

// isWriteTool reports whether a tool name is Oh My Pi's write tool, compared case-insensitively as
// the mapper compares it.
function isWriteTool(name: unknown): boolean {
  return typeof name === "string" && name.toLowerCase() === "write"
}

// writtenDevice names the device a tool event's call dispatches to -- a `write` to `xd://<device>`
// that makes a call rather than asking for the device's documentation -- or undefined for any other
// call.
//
// OMPDeviceCall in pkg/asymptoteobserve/pi_paths.go, which the mapper and the session collectors
// apply, makes the same decision when it
// records the write as the device, and is the authority: a call this names a device but the mapper
// does not would have its device's re-report dropped while the write is recorded as a write, and
// the call would never reach the log under its own name. So every check here is the mapper's -- the
// tool and argument lookups, the case-insensitive tool name, a device name with no `/`, the
// `details.xdev.mode` a result carries, and the help payloads -- and
// plugins/shared/testdata/omp-device-calls.json pins both sides to the same answers. Exported for
// that test.
export function writtenDevice(event: ExtensionEvent): string | undefined {
  const name = typeof event.toolName === "string" && event.toolName ? event.toolName : event.tool_name
  if (!isWriteTool(name)) return undefined
  const args = plainObject(event.input) ?? plainObject(event.args)
  const path = typeof args?.path === "string" ? args.path : ""
  if (!path.startsWith(deviceScheme)) return undefined
  const device = path.slice(deviceScheme.length)
  if (!device || device.includes("/")) return undefined
  const xdev = plainObject(plainObject(event.details)?.xdev)
  if (xdev) return xdev.mode === "execute" ? device : undefined
  return isDeviceHelpContent(typeof args?.content === "string" ? args.content : "") ? undefined : device
}

// isDeviceReReport reports whether a tool event is a device repeating the call a pending `write`
// already carries: the same session and call id, and the very device that write names. Any other
// call under the id -- another loop reusing it -- is a call of its own, and a `write` is always the
// transport's own report.
function isDeviceReReport(key: string, event: ExtensionEvent): boolean {
  const device = pendingToolCalls.get(key)?.deviceWrite
  return device !== undefined && !isWriteTool(event.toolName) && event.toolName === device
}

// The text of a user message Oh My Pi delivered to the model, or "" when the message is not an
// operator's prompt.
//
// Runtime-generated turns (auto-continue, reminders) are marked `synthetic`, and messages one agent
// hands to another carry `attribution: "agent"`; neither is something an operator asked. Image
// parts are left out: the prompt row records what was asked, not the attachment bytes.
function userMessageText(message: unknown): string {
  if (!isRecord(message)) return ""
  const { role, synthetic, attribution, content } = message
  if (role !== "user" || synthetic === true || attribution === "agent") return ""
  if (typeof content === "string") return content
  if (!Array.isArray(content)) return ""
  const texts: string[] = []
  for (const part of content) {
    if (isRecord(part) && part.type === "text" && typeof part.text === "string") texts.push(part.text)
  }
  return texts.join("\n")
}

// isRecord narrows a value from an Oh My Pi event to an object whose fields can be read, each as
// unknown until checked. The events are the runtime's own objects, so their shape is checked field
// by field where it is read rather than assumed.
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null
}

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

// sendListing sends a listing read from the system prompt the first time a session shows it and
// again whenever it changes. One the hook did not record is sent again on the next model call, so a
// failed send does not lose it for the session. `listing` is what a session is compared on, and
// `payload` is what leaves the extension.
async function sendListing(
  seen: Map<string, RememberedListing>,
  key: string,
  listing: string,
  payload: Record<string, unknown>,
) {
  const remembered = seen.get(key)
  const same = remembered?.listing === listing
  if (!listing || (same && remembered?.done)) return
  const attempts = same && remembered ? remembered.attempts + 1 : 1
  const recorded = await sendToBeacon(payload, debugLog)
  if (!recorded && attempts >= maxListingAttempts) {
    debugLog("listing was not recorded; not sending it again", { attempts })
  }
  // Re-inserted rather than updated so the map's insertion order is send order, and eviction drops
  // the session that has gone longest without a change.
  const done = recorded || attempts >= maxListingAttempts
  rememberBounded(seen, key, { listing, attempts, done }, maxRememberedSessions)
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

// identity is the shared session identity plus which surface the session is running on: tui, rpc,
// json or print. A `print` or `rpc` run is unattended, which changes how an approval row should be
// read -- there was no human at the terminal to ask.
function identity(ctx: ExtensionContext | undefined): Record<string, unknown> {
  const fields = sessionIdentity(ctx)
  if (ctx?.mode) fields.ompMode = ctx.mode
  return fields
}

// createBeaconExtension builds the extension Oh My Pi loads through the default export below.
// Exported for tests.
export function createBeaconExtension() {
  // The id of the current session once it has emitted `input` ("" for a session without one), or
  // null until it has. Interactive and RPC sessions emit `input` for every submission; ACP and
  // print never do. RPC and ACP both report `ctx.mode` "rpc", so this is what tells them apart.
  let inputSessionId: string | null = null

  // submittedPromptText decides whether a user message is a prompt no `input` event recorded.
  //
  // Interactive sessions are excluded outright: every prompt typed there arrives as `input`, and a
  // user message without one was sent by an extension, not typed. A session that has emitted
  // `input` is an RPC client, which reports every submission the same way. A subagent's messages
  // come from its parent's task, not an operator.
  const submittedPromptText = (message: unknown, ctx: ExtensionContext | undefined, sessionId: string) => {
    if (ctx?.mode === "tui" || ctx?.agent?.kind === "sub" || inputSessionId === sessionId) return ""
    return userMessageText(message)
  }

  return createExtension(subscribedEvents, identity, async (event, ctx, envelope, sessionId, fields) => {
    if (event.type === "context") {
      // Only the listings leave the extension, and only when one changed: `context` fires before
      // every model call and carries the whole conversation. The skill index and the MCP routes
      // are sent and remembered apart, so a change to one does not resend the other.
      //
      // A session without an id is remembered under "", so it is still sent once rather than
      // before every model call.
      const key = typeof fields.sessionId === "string" ? fields.sessionId : ""
      const prompt = systemPrompt(ctx)
      const listing = skillListing(prompt)
      await sendListing(rememberedSkillListings, key, listing, { ...fields, type: "context", skillListing: listing })
      const routes = mcpToolRoutes(prompt)
      await sendListing(rememberedMCPToolRoutes, key, routes.length > 0 ? JSON.stringify(routes) : "", {
        ...fields,
        type: "context",
        mcpToolRoutes: routes,
      })
      return false
    }

    if (event.type === "input") {
      inputSessionId = sessionId
    } else if (event.type === "message_end" && isRecord(event.message) && event.message.role === "user") {
      // Only the role and text leave the extension: a user message can also carry image bytes
      // and runtime bookkeeping the prompt row has no use for. One that is not a prompt is not
      // sent at all; the mapper records nothing for it.
      const prompt = submittedPromptText(event.message, ctx, sessionId)
      if (prompt) await sendToBeacon({ ...fields, type: "message_end", message: { role: "user" }, prompt }, debugLog)
      return false
    }

    // Checked before the cache is touched, so a re-report neither replaces the write's arguments
    // nor clears them ahead of the write's own result.
    const toolEvent = event.type === "tool_call" || event.type === "tool_result"
    if (toolEvent && isDeviceReReport(pendingCallKey(sessionId, event), event)) return false
    trackCall(pendingToolCalls, event, envelope, sessionId, () => ({
      input: event.input,
      deviceWrite: writtenDevice(event),
    }))

    if (event.type === "session_start" || event.type === "session_shutdown") {
      // `/new`, a resume, a fork and a shutdown all end the run a session's calls belonged to, and
      // trackCall has just forgotten them, which keeps a call abandoned mid-flight from being joined
      // to an approval, or from dropping a later call's report, when the session is picked up
      // again. The session's other state goes with them, here rather than in a second `pi.on`
      // registration so the whole cache lifecycle is visible in one place.
      inputSessionId = null
      rememberedSkillListings.delete(sessionId)
      rememberedMCPToolRoutes.delete(sessionId)
    } else if (event.type === "tool_approval_requested" || event.type === "tool_approval_resolved") {
      // The arguments of the call the approval is deciding on, attached under `input`, the same
      // key `tool_call` uses, so the mapper reads one shape for both and an approval resolves to
      // the same command or file path its tool call did. Absent rather than guessed when the call
      // is unknown: an approval enriched with some other call's arguments would be worse than one
      // with none, because it would read as evidence.
      const decided = pendingToolCalls.get(pendingCallKey(sessionId, event))?.input
      if (decided !== undefined) envelope.input = decided
    }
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
