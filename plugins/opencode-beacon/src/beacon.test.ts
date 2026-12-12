import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import BeaconDefinition, { BeaconEndpointPlugin } from "./beacon"

const payloads: any[] = []
const senderKey = Symbol.for("beacon.opencode.testSender")

const nextTurn = () => new Promise<void>((resolve) => setImmediate(resolve))
function deferred() {
  let resolve!: () => void
  const promise = new Promise<void>((done) => { resolve = done })
  return { promise, resolve }
}

function controlledDeadlines() {
  const originalSet = globalThis.setTimeout
  const originalClear = globalThis.clearTimeout
  const pending = new Map<any, { callback: () => void, at: number }>()
  const handles = new Set<any>()
  let now = 0
  globalThis.setTimeout = ((callback: () => void, delay: number) => {
    const handle = {}
    handles.add(handle)
    pending.set(handle, { callback, at: now + delay })
    return handle
  }) as any
  globalThis.clearTimeout = ((handle: any) => {
    if (handles.has(handle)) pending.delete(handle)
    else originalClear(handle)
  }) as any
  return {
    advance(ms: number) {
      now += ms
      for (const [handle, item] of [...pending]) {
        if (item.at > now) continue
        pending.delete(handle)
        item.callback()
      }
    },
    pending: () => pending.size,
    restore() { globalThis.setTimeout = originalSet; globalThis.clearTimeout = originalClear },
  }
}

beforeEach(() => {
  payloads.length = 0
  ;(globalThis as any)[senderKey] = async (payload: any) => payloads.push(structuredClone(payload))
})

afterEach(() => {
  delete (globalThis as any)[senderKey]
})

test.each(["synchronous", "asynchronous"])("disposes every V2 hook after a %s cleanup failure", async (kind) => {
  const disposed: string[] = []
  const register = async (name: string) => ({
    dispose() {
      disposed.push(name)
      if (name === "prompt") {
        if (kind === "synchronous") throw new Error("synthetic disposal failure")
        return Promise.reject(new Error("synthetic disposal failure"))
      }
    },
  })
  const dispose = await BeaconDefinition.setup({
    session: { hook: register },
    tool: { hook: register },
    event: { async *subscribe() {} },
  } as any)
  await expect(dispose()).resolves.toBeUndefined()
  expect(disposed).toEqual(["prompt", "execute.before", "execute.after"])
})

async function plugin() {
  return BeaconEndpointPlugin({
    project: { id: "project-1" },
    directory: "/repo",
    worktree: "/repo",
    client: { app: { log: async () => true } },
  } as any)
}

describe("BeaconEndpointPlugin", () => {
  test.each(["text", "reasoning"])("keeps later %s deltas when idle flushes a pending snapshot", async (type) => {
    const hooks = await plugin()
    await hooks.event!({ event: { type: "message.updated", properties: { sessionID: "ses_stream", info: { id: "msg_stream", role: "assistant" } } } } as any)
    await hooks.event!({ event: { type: "message.part.updated", properties: { sessionID: "ses_stream", part: { id: "part_stream", messageID: "msg_stream", type, text: "prefix", time: { start: 1 } } } } } as any)
    await hooks.event!({ event: { type: "message.part.delta", properties: { sessionID: "ses_stream", messageID: "msg_stream", partID: "part_stream", field: "metadata", delta: "not text" } } } as any)
    await hooks.event!({ event: { type: "message.part.delta", properties: { sessionID: "ses_stream", messageID: "msg_stream", partID: "part_stream", field: "text", delta: " suffix" } } } as any)
    await hooks.event!({ event: { type: "session.idle", properties: { sessionID: "ses_stream" } } } as any)
    await hooks["command.execute.before"]!({ sessionID: "ses_stream", command: "drain" }, {})
    expect(payloads.filter(item => item.type === "message.part.updated")).toEqual([
      expect.objectContaining({ part: expect.objectContaining({ type, text: "prefix suffix" }) }),
    ])
  })

  test("keeps deltas accumulated before and after an empty pending snapshot", async () => {
    const hooks = await plugin()
    const delta = (text: string) => ({ event: { type: "message.part.delta", properties: { sessionID: "ses_stream", messageID: "msg_stream", partID: "part_stream", field: "text", delta: text } } })
    await hooks.event!(delta("first") as any)
    await hooks.event!({ event: { type: "message.part.updated", properties: { sessionID: "ses_stream", part: { id: "part_stream", messageID: "msg_stream", type: "text", text: "", time: { start: 1 } } } } } as any)
    await hooks.event!(delta(" second") as any)
    await hooks.event!({ event: { type: "message.updated", properties: { sessionID: "ses_stream", info: { id: "msg_stream", role: "assistant", time: { completed: 2 } } } } } as any)
    await hooks["command.execute.before"]!({ sessionID: "ses_stream", command: "drain" }, {})
    expect(payloads.filter(item => item.type === "message.part.updated")).toEqual([
      expect.objectContaining({ part: expect.objectContaining({ text: "first second" }) }),
    ])
  })

  test("prefers a completed authoritative snapshot over earlier deltas", async () => {
    const hooks = await plugin()
    await hooks.event!({ event: { type: "message.updated", properties: { sessionID: "ses_stream", info: { id: "msg_stream", role: "assistant" } } } } as any)
    await hooks.event!({ event: { type: "message.part.updated", properties: { sessionID: "ses_stream", part: { id: "part_stream", messageID: "msg_stream", type: "text", text: "prefix", time: { start: 1 } } } } } as any)
    await hooks.event!({ event: { type: "message.part.delta", properties: { sessionID: "ses_stream", messageID: "msg_stream", partID: "part_stream", field: "text", delta: " delta" } } } as any)
    await hooks.event!({ event: { type: "message.part.updated", properties: { sessionID: "ses_stream", part: { id: "part_stream", messageID: "msg_stream", type: "text", text: "canonical complete", time: { start: 1, end: 2 } } } } } as any)
    await hooks["command.execute.before"]!({ sessionID: "ses_stream", command: "drain" }, {})
    expect(payloads.filter(item => item.type === "message.part.updated")).toEqual([
      expect.objectContaining({ part: expect.objectContaining({ text: "canonical complete" }) }),
    ])
  })

  test("forwards prompts and correlated tool lifecycle payloads", async () => {
    const hooks = await plugin()

    await hooks.event!({
      event: { type: "session.created", properties: { sessionID: "ses_1", info: { id: "ses_1" } } },
    } as any)
    await hooks["chat.message"]!(
      { sessionID: "ses_1", model: { providerID: "moonshotai", modelID: "kimi-k3" } } as any,
      { parts: [{ type: "text", text: "summarize" }] } as any,
    )
    await hooks["tool.execute.before"]!(
      { tool: "bash", sessionID: "ses_1", callID: "call_1" },
      { args: { command: "git status --short" } },
    )
    await hooks["tool.execute.after"]!(
      { tool: "bash", sessionID: "ses_1", callID: "call_1", args: { command: "git status --short" } },
      { title: "status", output: "", metadata: { exitCode: 0 } },
    )

    expect(payloads.map((item) => item.type)).toEqual([
      "session.created",
      "chat.message",
      "tool.execute.before",
      "tool.execute.after",
    ])
    expect(payloads[3]).toMatchObject({
      session_id: "ses_1",
      call_id: "call_1",
      tool_name: "bash",
      directory: "/repo",
    })
  })

  // Kilo may load this same plugin file under Node rather than Bun. The plugin spawns the hook
  // binary through node:child_process in both, and must never throw or hang when Beacon cannot be
  // reached, so a failed send stays invisible to the runtime. The argv here is the unreplaced
  // placeholder, so the spawn fails at once.
  test("fails open when the sender is missing, without throwing or hanging", async () => {
    delete (globalThis as any)[senderKey]
    const hooks = await plugin()
    await expect(
      (async () => {
        await hooks.event!({
          event: { type: "session.created", properties: { sessionID: "ses_1", info: { id: "ses_1" } } },
        } as any)
        await hooks["chat.message"]!(
          { sessionID: "ses_1", model: { providerID: "moonshotai", modelID: "kimi-k3" } } as any,
          { parts: [{ type: "text", text: "summarize" }] } as any,
        )
        await hooks["command.execute.before"]!({ sessionID: "ses_1", command: "drain" }, {})
      })(),
    ).resolves.toBeUndefined()
    expect(payloads).toEqual([])
  })

  // chat.message forwards OpenCode's own input and output objects, which are live: a cycle or a
  // function in either must cost that field, not the prompt.
  test("forwards a chat.message whose live input carries a cycle and a function", async () => {
    const hooks = await plugin()
    const input: Record<string, unknown> = { sessionID: "ses_1", abort: () => {}, model: { providerID: "p", modelID: "m" } }
    input.self = input

    await hooks["chat.message"]!(input, { parts: [{ type: "text", text: "summarize" }] } as any)

    expect(payloads).toEqual([
      expect.objectContaining({
        type: "chat.message",
        session_id: "ses_1",
        input: { sessionID: "ses_1", model: { providerID: "p", modelID: "m" } },
        output: { parts: [{ type: "text", text: "summarize" }] },
      }),
    ])
  })

  test("forwards terminal text, errors, usage, and permission replies once", async () => {
    const hooks = await plugin()

    await hooks.event!({
      event: {
        type: "message.updated",
        properties: {
          sessionID: "ses_1",
          info: {
            id: "msg_1",
            role: "assistant",
            modelID: "kimi-k3",
            providerID: "moonshotai",
            time: { completed: 2 },
            tokens: { input: 3, output: 4, reasoning: 1, cache: { read: 2, write: 0 } },
          },
        },
      },
    } as any)
    await hooks.event!({
      event: {
        type: "message.part.updated",
        properties: {
          sessionID: "ses_1",
          part: {
            id: "prt_1",
            messageID: "msg_1",
            sessionID: "ses_1",
            type: "text",
            text: "Done",
            time: { start: 1, end: 2 },
          },
        },
      },
    } as any)
    await hooks.event!({
      event: {
        type: "permission.replied",
        properties: { sessionID: "ses_1", requestID: "per_1", reply: "reject" },
      },
    } as any)
    await hooks.event!({
      event: {
        type: "message.part.updated",
        properties: {
          sessionID: "ses_1",
          part: {
            id: "prt_tool",
            messageID: "msg_1",
            sessionID: "ses_1",
            callID: "call_failed",
            type: "tool",
            tool: "read",
            state: {
              status: "error",
              input: { filePath: "/repo/missing" },
              error: "not found",
              time: { start: 1, end: 2 },
            },
          },
        },
      },
    } as any)
    await nextTurn()

    expect(payloads.map((item) => item.type)).toEqual([
      "message.updated",
      "message.part.updated",
      "permission.replied",
      "message.part.updated",
    ])
    expect(payloads[1].model).toBe("moonshotai/kimi-k3")
    expect(payloads[3].part.state.status).toBe("error")
  })

  test("suppresses empty diffs and duplicate successful tool parts", async () => {
    const hooks = await plugin()
    await hooks["tool.execute.before"]!(
      { tool: "write", sessionID: "ses_1", callID: "call_1" },
      { args: { filePath: "/repo/test.txt", content: "value" } },
    )
    await hooks["tool.execute.after"]!(
      { tool: "write", sessionID: "ses_1", callID: "call_1", args: { filePath: "/repo/test.txt" } },
      { title: "write", output: "ok", metadata: {} },
    )
    await hooks.event!({
      event: { type: "session.diff", properties: { sessionID: "ses_1", diff: [] } },
    } as any)
    await hooks.event!({
      event: {
        type: "message.part.updated",
        properties: {
          sessionID: "ses_1",
          part: {
            id: "prt_1",
            messageID: "msg_1",
            sessionID: "ses_1",
            callID: "call_1",
            type: "tool",
            tool: "write",
            state: { status: "completed", input: {}, output: "ok", metadata: {}, time: { start: 1, end: 2 } },
          },
        },
      },
    } as any)
    await nextTurn()

    expect(payloads.map((item) => item.type)).toEqual(["tool.execute.before", "tool.execute.after"])
  })

  test("does not flush user text as assistant output and deduplicates session status", async () => {
    const hooks = await plugin()
    await hooks["chat.message"]!(
      { sessionID: "ses_1", model: { providerID: "moonshotai", modelID: "kimi-k3" } } as any,
      {
        message: { id: "msg_user", role: "user" },
        parts: [{ id: "prt_user", messageID: "msg_user", sessionID: "ses_1", type: "text", text: "hello" }],
      } as any,
    )
    await hooks.event!({
      event: {
        type: "message.part.updated",
        properties: {
          sessionID: "ses_1",
          part: { id: "prt_user", messageID: "msg_user", sessionID: "ses_1", type: "text", text: "hello" },
        },
      },
    } as any)
    for (const status of ["busy", "busy", "idle"]) {
      await hooks.event!({
        event: { type: "session.status", properties: { sessionID: "ses_1", status: { type: status } } },
      } as any)
    }
    await hooks.event!({ event: { type: "session.idle", properties: { sessionID: "ses_1" } } } as any)
    await nextTurn()

    expect(payloads.map((item) => item.type)).toEqual(["chat.message", "session.status", "session.status"])
    expect(payloads.some((item) => item.type === "message.part.updated")).toBe(false)
  })

  test("records shell deletion side effects and suppresses watcher duplicates", async () => {
    const hooks = await plugin()
    const path = "/repo/.tmp/beacon-opencode-e2e.txt"
    await hooks["tool.execute.before"]!(
      { tool: "bash", sessionID: "ses_1", callID: "call_rm" },
      { args: { command: `rm "${path}"` } },
    )
    await hooks.event!({
      event: { type: "file.watcher.updated", properties: { file: path, event: "unlink" } },
    } as any)
    await hooks["tool.execute.after"]!(
      { tool: "bash", sessionID: "ses_1", callID: "call_rm", args: { command: `rm "${path}"` } },
      { title: "rm", output: "", metadata: { exit: 0 } },
    )
    await nextTurn()

    expect(payloads.map((item) => item.type)).toEqual(["tool.execute.before", "tool.execute.after"])
    expect(payloads[1]).toMatchObject({
      type: "tool.execute.after",
      session_id: "ses_1",
      call_id: "call_rm",
      file_mutations: [{ path, operation: "delete" }],
    })
  })

  test("records every path a shell rm deletes", async () => {
    const hooks = await plugin()
    const command = `rm -f /repo/a.txt "/repo/b c.txt" -- -d.txt 2>/dev/null && echo done`
    await hooks["tool.execute.after"]!(
      { tool: "bash", sessionID: "ses_1", callID: "call_rm_many", args: { command } },
      { title: "rm", output: "done", metadata: { exit: 0 } },
    )
    await nextTurn()

    expect(payloads[0].file_mutations).toEqual([
      { path: "/repo/a.txt", operation: "delete" },
      { path: "/repo/b c.txt", operation: "delete" },
      { path: "-d.txt", operation: "delete" },
    ])
  })

  test("records no comment, variable or substitution as an rm path", async () => {
    const hooks = await plugin()
    const command = `rm /repo/a.txt "$OUT" /repo/*.log ~/x # cleanup b.txt\nrm -rf $(cat list.txt)`
    await hooks["tool.execute.after"]!(
      { tool: "bash", sessionID: "ses_1", callID: "call_rm_noise", args: { command } },
      { title: "rm", output: "", metadata: { exit: 0 } },
    )
    await nextTurn()

    expect(payloads[0].file_mutations).toEqual([{ path: "/repo/a.txt", operation: "delete" }])
  })

  test("drains completed assistant parts when the message role arrives later", async () => {
    const hooks = await plugin()
    await hooks.event!({
      event: {
        type: "message.part.updated",
        properties: {
          sessionID: "ses_1",
          part: {
            id: "prt_late",
            messageID: "msg_late",
            sessionID: "ses_1",
            type: "text",
            text: "late role",
            time: { start: 1, end: 2 },
          },
        },
      },
    } as any)
    await hooks.event!({
      event: {
        type: "message.updated",
        properties: {
          sessionID: "ses_1",
          info: {
            id: "msg_late",
            role: "assistant",
            providerID: "moonshotai",
            modelID: "kimi-k3",
            time: { completed: 3 },
            tokens: { input: 1, output: 1, reasoning: 0, cache: { read: 0, write: 0 } },
          },
        },
      },
    } as any)
    await nextTurn()

    expect(payloads.map((item) => item.type)).toEqual(["message.part.updated", "message.updated"])
    expect(payloads[0].part.text).toBe("late role")
  })

  test("joins deltas when the completed part omits its session ID", async () => {
    const hooks = await plugin()
    await hooks.event!({
      event: {
        type: "message.updated",
        properties: {
          sessionID: "ses_1",
          info: { id: "msg_delta", role: "assistant", providerID: "moonshotai", modelID: "kimi-k3", time: {} },
        },
      },
    } as any)
    await hooks.event!({
      event: {
        type: "message.part.delta",
        properties: {
          sessionID: "ses_1",
          messageID: "msg_delta",
          partID: "prt_delta",
          field: "text",
          delta: "streamed text",
        },
      },
    } as any)
    await hooks.event!({
      event: {
        type: "message.part.updated",
        properties: {
          sessionID: "ses_1",
          part: {
            id: "prt_delta",
            messageID: "msg_delta",
            type: "text",
            text: "",
            time: { start: 1, end: 2 },
          },
        },
      },
    } as any)
    await nextTurn()

    expect(payloads).toHaveLength(1)
    expect(payloads[0].part.text).toBe("streamed text")
  })

  test("idle flush does not loop when a pending part still has no role", async () => {
    const hooks = await plugin()
    await hooks.event!({
      event: {
        type: "message.part.updated",
        properties: {
          sessionID: "ses_1",
          part: {
            id: "prt_unknown",
            messageID: "msg_unknown",
            sessionID: "ses_1",
            type: "text",
            text: "pending",
          },
        },
      },
    } as any)
    await hooks.event!({
      event: { type: "session.status", properties: { sessionID: "ses_1", status: { type: "idle" } } },
    } as any)
    await nextTurn()

    expect(payloads.map((item) => item.type)).toEqual(["session.status"])
  })

  test("cleans session state after deletion", async () => {
    const hooks = await plugin()
    const completed = (sessionID: string) => ({
      event: {
        type: "message.updated",
        properties: {
          sessionID,
          info: {
            id: "msg_reused",
            role: "assistant",
            providerID: "moonshotai",
            modelID: "kimi-k3",
            time: { completed: 2 },
            tokens: { input: 1, output: 1, reasoning: 0, cache: { read: 0, write: 0 } },
          },
        },
      },
    })
    await hooks.event!(completed("ses_1") as any)
    await hooks.event!({ event: { type: "session.deleted", properties: { sessionID: "ses_1" } } } as any)
    await nextTurn()
    await hooks.event!(completed("ses_2") as any)
    await nextTurn()

    expect(payloads.map((item) => item.type)).toEqual(["message.updated", "session.deleted", "message.updated"])
  })

  test("does not infer deletes from quoted rm text and preserves root model metadata", async () => {
    const hooks = await plugin()
    await hooks["tool.execute.before"]!(
      { tool: "bash", sessionID: "ses_1", callID: "call_echo" },
      { args: { command: "echo rm /tmp/not-deleted" } },
    )
    await hooks["tool.execute.after"]!(
      { tool: "bash", sessionID: "ses_1", callID: "call_echo", args: { command: "echo rm /tmp/not-deleted" } },
      { title: "echo", output: "rm /tmp/not-deleted", metadata: { exit: 0 } },
    )
    await hooks.event!({
      event: {
        type: "session.status",
        properties: {
          sessionID: "ses_1",
          status: { type: "busy" },
          model: { providerID: "moonshotai", modelID: "kimi-k3" },
        },
      },
    } as any)
    await nextTurn()

    expect(payloads[1].file_mutations).toEqual([])
    expect(payloads[2].model).toBe("moonshotai/kimi-k3")
  })

  test("requires a successful shell exit before emitting delete mutations", async () => {
    const hooks = await plugin()
    const path = "/tmp/maybe-not-deleted"
    await hooks["tool.execute.before"]!(
      { tool: "bash", sessionID: "ses_1", callID: "call_rm_unknown" },
      { args: { command: `rm "${path}"` } },
    )
    await hooks["tool.execute.after"]!(
      { tool: "bash", sessionID: "ses_1", callID: "call_rm_unknown", args: { command: `rm "${path}"` } },
      { title: "rm", output: "", metadata: {} },
    )
    await hooks.event!({
      event: {
        type: "session.diff",
        properties: {
          sessionID: "ses_1",
          diff: [{ file: path, before: "present", after: "", additions: 0, deletions: 1 }],
        },
      },
    } as any)
    await nextTurn()

    expect(payloads[1].file_mutations).toEqual([])
    expect(payloads[2].type).toBe("session.diff")
  })

  test("filters the Beacon diff without changing the event other listeners see", async () => {
    const hooks = await plugin()
    const written = { file: "/repo/written.txt", before: "old", after: "new" }
    const other = { file: "/repo/other.txt", before: "old", after: "new" }
    await hooks["tool.execute.before"]!(
      { tool: "write", sessionID: "ses_1", callID: "call_write" },
      { args: { filePath: written.file } },
    )
    const properties = Object.freeze({ sessionID: "ses_1", diff: [written, other] })
    const event = { type: "session.diff", properties }
    await hooks.event!({ event })
    await nextTurn()

    expect(event.properties.diff).toEqual([written, other])
    const diff = payloads.find((item) => item.type === "session.diff")
    expect(diff?.properties.diff).toEqual([other])
    expect(diff?.event.properties.diff).toEqual([other])
  })

  test.each(["properties", "data"])("enriches permission replies without modifying shared %s", async (key) => {
    const hooks = await plugin()
    await hooks.event!({
      event: {
        type: "permission.asked",
        properties: { id: "per_1", sessionID: "ses_1", tool: "read", permission: "read" },
      },
    } as any)
    const reply = Object.freeze({ sessionID: "ses_1", requestID: "per_1", reply: "reject" })
    const event = { type: "permission.replied", [key]: reply }
    await hooks.event!({ event })
    await nextTurn()

    expect(event[key]).toEqual({ sessionID: "ses_1", requestID: "per_1", reply: "reject" })
    const permission = payloads.find((item) => item.type === "permission.replied")
    expect(permission?.properties).toEqual({ ...reply, tool: "read", permission: "read" })
    expect(permission?.event[key]).toEqual(permission?.properties)
  })

  test("does not treat substrings inside custom tool names as file mutations", async () => {
    const hooks = await plugin()
    const path = "/repo/credit.txt"
    await hooks["tool.execute.before"]!(
      { tool: "credit_report", sessionID: "ses_1", callID: "call_credit" },
      { args: { filePath: path } },
    )
    await hooks.event!({
      event: {
        type: "session.diff",
        properties: {
          sessionID: "ses_1",
          diff: [{ file: path, before: "old", after: "new", additions: 1, deletions: 1 }],
        },
      },
    } as any)
    await nextTurn()

    expect(payloads.map((item) => item.type)).toEqual(["tool.execute.before", "session.diff"])
  })

  // toolclass.OpenCode decides which tools change a file and writes this fixture from its table
  // (TestOpenCodeMutatingToolsFixture). A tool the plugin and the table disagree on has its
  // session.diff entry dropped though nothing recorded the change, or the change recorded twice.
  test("drops the diff entries of exactly the tools the toolclass table files as file changes", async () => {
    const fixture = JSON.parse(
      readFileSync(join(import.meta.dir, "../../shared/testdata/opencode-mutating-tools.json"), "utf8"),
    ) as { exact: string[]; tokens: string[]; cases: Array<{ tool: string; mutating: boolean }> }
    const named = [...fixture.exact, ...fixture.tokens].map((tool) => ({ tool, mutating: true }))
    const other = { file: "/repo/other.txt", before: "old", after: "new" }
    for (const { tool, mutating } of [...fixture.cases, ...named]) {
      payloads.length = 0
      const hooks = await plugin()
      const path = `/repo/${tool}.txt`
      await hooks["tool.execute.before"]!({ tool, sessionID: "ses_1", callID: `call_${tool}` }, { args: { filePath: path } })
      await hooks.event!({
        event: { type: "session.diff", properties: { sessionID: "ses_1", diff: [{ file: path, before: "old", after: "new" }, other] } },
      } as any)
      await nextTurn()
      const diff = payloads.find((item) => item.type === "session.diff")
      const dropped = !diff?.properties.diff.some((entry: { file: string }) => entry.file === path)
      expect({ tool, mutating: dropped }).toEqual({ tool, mutating })
    }
  })
})

// A minimal OpenCode 2.x promise-plugin context: hooks are captured so the test
// can fire them, and the event stream yields whatever the test pushes.
function v2Context(location: any = { directory: "/repo", project: { id: "project-1", directory: "/repo", canonical: "/repo" } }) {
  const hooks = new Map<string, (input: any) => Promise<void> | void>()
  const queue: any[] = []
  let wake: (() => void) | undefined
  let closed = false
  let consumed = 0
  const disposed: string[] = []
  const hook = (domain: string) => async (name: string, callback: any) => {
    hooks.set(`${domain}.${name}`, callback)
    return { dispose: async () => void disposed.push(`${domain}.${name}`) }
  }
  const ctx = {
    location,
    session: { hook: hook("session") },
    tool: { hook: hook("tool") },
    event: {
      subscribe: ({ signal }: { signal?: AbortSignal } = {}) => ({
        async *[Symbol.asyncIterator]() {
          signal?.addEventListener("abort", () => {
            closed = true
            wake?.()
          })
          while (!closed) {
            if (queue.length === 0) await new Promise<void>((resolve) => (wake = resolve))
            while (queue.length > 0) {
              consumed++
              yield queue.shift()
            }
          }
        },
      }),
    },
  }
  return {
    ctx,
    disposed,
    consumed: () => consumed,
    fire: async (name: string, input: any) => hooks.get(name)!(input),
    push: (event: any) => {
      queue.push(event)
      wake?.()
    },
    emit: (type: string, data: any, created = 5, extra: Record<string, any> = {}) => {
      queue.push({ id: `evt_${queue.length}`, type, created, data, ...extra })
      wake?.()
    },
  }
}

function v2Cluster(locations: any[]) {
  const nodes = locations.map((loc) => v2Context(loc))
  let seq = 0
  return {
    nodes,
    emit: (type: string, data: any, created = 5, extra: Record<string, any> = {}) => {
      const event = { id: `evt_${seq++}`, type, created, data, ...extra }
      for (const node of nodes) node.push(event)
    },
  }
}

describe("OpenCode 2.x plugin definition", () => {
  test("exports the default definition both loaders accept", () => {
    expect(BeaconDefinition.id).toBe("beacon.endpoint")
    expect(typeof BeaconDefinition.setup).toBe("function")
    expect(BeaconDefinition.server).toBe(BeaconEndpointPlugin)
  })

  test("maps V2 hooks and events onto the V1 payloads", async () => {
    const v2 = v2Context()
    const cleanup = await BeaconDefinition.setup(v2.ctx as any)

    v2.emit("session.created", {
      sessionID: "ses_1",
      projectID: "project-1",
      slug: "s",
      version: "2.0.15",
      model: { id: "kimi-k3", providerID: "moonshotai" },
    })
    await nextTurn()
    await v2.fire("session.prompt", {
      sessionID: "ses_1",
      messageID: "msg_user",
      prompt: { text: "summarize" },
      delivery: "immediate",
    })
    await v2.fire("tool.execute.before", {
      tool: "shell",
      sessionID: "ses_1",
      agent: "build",
      messageID: "msg_1",
      id: "call_1",
      input: { command: "git status --short" },
    })
    await v2.fire("tool.execute.after", {
      tool: "shell",
      sessionID: "ses_1",
      agent: "build",
      messageID: "msg_1",
      id: "call_1",
      input: { command: "git status --short" },
      status: "completed",
      result: {
        output: { output: " M a.txt", exit: 0, truncated: false },
        content: [{ type: "text", text: " M a.txt" }],
        metadata: { status: "completed" },
      },
    })
    await v2.fire("tool.execute.after", {
      tool: "read",
      sessionID: "ses_1",
      agent: "build",
      messageID: "msg_1",
      id: "call_2",
      input: { filePath: "/repo/missing" },
      status: "error",
      error: { _tag: "Tool.Error", message: "not found" },
    })
    v2.emit("session.execution.started", { sessionID: "ses_1" })
    v2.emit("session.status", { sessionID: "ses_1", status: { type: "busy" } })
    v2.emit("session.text.ended", { sessionID: "ses_1", assistantMessageID: "msg_1", ordinal: 0, text: "Done" })
    v2.emit("session.step.ended", {
      sessionID: "ses_1",
      assistantMessageID: "msg_1",
      finish: "stop",
      cost: 0.01,
      tokens: { input: 3, output: 4, reasoning: 1, cache: { read: 2, write: 0 } },
    })
    v2.emit("permission.asked", { id: "per_1", sessionID: "ses_1", action: "bash", resources: ["git push"] })
    v2.emit("permission.replied", { sessionID: "ses_1", requestID: "per_1", reply: "reject" })
    v2.emit("session.execution.succeeded", { sessionID: "ses_1" })
    v2.emit("session.idle", { sessionID: "ses_1" })
    await nextTurn()
    await (cleanup as any)()

    expect(payloads.map((item) => item.type)).toEqual([
      "session.created",
      "chat.message",
      "tool.execute.before",
      "tool.execute.after",
      "message.part.updated",
      "session.status",
      "message.part.updated",
      "message.updated",
      "permission.asked",
      "permission.replied",
      "session.status",
    ])
    expect(payloads[0]).toMatchObject({ session_id: "ses_1", directory: "/repo", worktree: "/repo" })
    expect(payloads[1]).toMatchObject({
      session_id: "ses_1",
      model: "moonshotai/kimi-k3",
      output: { parts: [{ type: "text", text: "summarize" }] },
    })
    expect(payloads[2]).toMatchObject({ call_id: "call_1", tool_name: "shell", tool_input: { command: "git status --short" } })
    expect(payloads[3]).toMatchObject({
      call_id: "call_1",
      tool_response: { output: " M a.txt", metadata: { exit: 0 } },
    })
    expect(payloads[4].part).toMatchObject({ type: "tool", callID: "call_2", state: { status: "error", error: "not found" } })
    expect(payloads[6]).toMatchObject({ model: "moonshotai/kimi-k3", part: { type: "text", text: "Done" } })
    expect(payloads[7].properties.info).toMatchObject({ tokens: { input: 3, output: 4 }, cost: 0.01 })
    expect(payloads[8].properties).toMatchObject({ permission: "bash", patterns: ["git push"] })
    expect(payloads[9].properties).toMatchObject({ requestID: "per_1", reply: "reject", permission: "bash" })
    expect(payloads[10].properties.status.type).toBe("idle")
    expect(v2.disposed.sort()).toEqual(["session.prompt", "tool.execute.after", "tool.execute.before"])
  })

  // OpenCode creates the first session in a location before the plugin subscribes to events, so
  // session.created never arrives, and a default model is never "selected".
  test("takes the session's model from the step when no session event names it", async () => {
    const v2 = v2Context()
    const cleanup = await BeaconDefinition.setup(v2.ctx as any)
    const prompt = (messageID: string) =>
      v2.fire("session.prompt", { sessionID: "ses_1", messageID, prompt: { text: "ok?" }, delivery: "immediate" })

    await prompt("msg_user_1")
    v2.emit("session.step.started", {
      sessionID: "ses_1",
      assistantMessageID: "msg_1",
      agent: "build",
      model: { id: "big-pickle", providerID: "opencode" },
      started: 1,
    })
    v2.emit("session.text.ended", { sessionID: "ses_1", assistantMessageID: "msg_1", ordinal: 0, text: "ok" })
    v2.emit("session.step.ended", {
      sessionID: "ses_1",
      assistantMessageID: "msg_1",
      finish: "stop",
      cost: 0,
      tokens: { input: 1, output: 1, reasoning: 0, cache: { read: 0, write: 0 } },
    })
    await nextTurn()
    await prompt("msg_user_2")
    await (cleanup as any)()

    expect(payloads.map((item) => [item.type, item.model])).toEqual([
      ["chat.message", ""],
      ["message.part.updated", "opencode/big-pickle"],
      ["message.updated", "opencode/big-pickle"],
      ["chat.message", "opencode/big-pickle"],
    ])
  })

  test("routes shared V2 stream events to the single project instance that owns the session", async () => {
    const cluster = v2Cluster([
      { directory: "/repo/a", project: { id: "project-a", directory: "/repo/a", canonical: "/repo/a" } },
      { directory: "/repo/b", project: { id: "project-b", directory: "/repo/b", canonical: "/repo/b" } },
      { directory: "/repo/a-wt", project: { id: "project-a", directory: "/repo/a", canonical: "/repo/a" } },
    ])
    const cleanups = await Promise.all(cluster.nodes.map((node) => BeaconDefinition.setup(node.ctx as any)))
    try {
      cluster.emit("session.created", {
        sessionID: "ses_a",
        projectID: "project-a",
        location: { directory: "/repo/a/" },
        model: { id: "kimi-k3", providerID: "moonshotai" },
      })
      cluster.emit("session.text.ended", { sessionID: "ses_a", assistantMessageID: "msg_1", ordinal: 0, text: "hello" })
      cluster.emit("session.step.ended", {
        sessionID: "ses_a",
        assistantMessageID: "msg_1",
        finish: "stop",
        cost: 0,
        tokens: { input: 1, output: 1 },
      })
      await nextTurn()

      expect(payloads.map((item) => [item.type, item.directory])).toEqual([
        ["session.created", "/repo/a"],
        ["message.part.updated", "/repo/a"],
        ["message.updated", "/repo/a"],
      ])
    } finally {
      await Promise.all(cleanups.map((dispose) => (dispose as any)()))
    }
  })

  test("recovers session ownership from direct hooks after subscription gaps and missed moves", async () => {
    const cluster = v2Cluster([
      { directory: "/repo/a", project: { id: "project-a", directory: "/repo/a", canonical: "/repo/a" } },
      { directory: "/repo/b", project: { id: "project-b", directory: "/repo/b", canonical: "/repo/b" } },
    ])
    const cleanups = await Promise.all(cluster.nodes.map((node) => BeaconDefinition.setup(node.ctx as any)))
    try {
      // Unknown session before any direct hook is dropped rather than attributed arbitrarily.
      cluster.emit("session.execution.started", { sessionID: "ses_gap" })
      await nextTurn()
      expect(payloads).toEqual([])

      // Direct tool hook on project B establishes ownership for ses_gap.
      await cluster.nodes[1].fire("tool.execute.before", {
        sessionID: "ses_gap",
        tool: "read",
        id: "call_1",
        input: { filePath: "/repo/b/file.ts" },
      })
      cluster.emit("session.text.ended", { sessionID: "ses_gap", assistantMessageID: "msg_1", ordinal: 0, text: "in b" })
      await nextTurn()

      // Direct prompt hook on project A transfers ownership away from B after a missed move.
      await cluster.nodes[0].fire("session.prompt", {
        sessionID: "ses_gap",
        messageID: "msg_user",
        prompt: { text: "continue in a" },
      })
      cluster.emit("session.text.ended", { sessionID: "ses_gap", assistantMessageID: "msg_2", ordinal: 0, text: "in a" })
      await nextTurn()

      expect(payloads.map((item) => [item.type, item.directory])).toEqual([
        ["tool.execute.before", "/repo/b"],
        ["message.part.updated", "/repo/b"],
        ["chat.message", "/repo/a"],
        ["message.part.updated", "/repo/a"],
      ])
    } finally {
      await Promise.all(cleanups.map((dispose) => (dispose as any)()))
    }
  })

  test.each(["session.moved", "session.next.moved"])(
    "transfers ownership on %s and ignores stale session.created broadcasts",
    async (moveType) => {
      const cluster = v2Cluster([
        { directory: "/repo/a", project: { id: "project-a", directory: "/repo/a", canonical: "/repo/a" } },
        { directory: "/repo/b", project: { id: "project-b", directory: "/repo/b", canonical: "/repo/b" } },
      ])
      const cleanups = await Promise.all(cluster.nodes.map((node) => BeaconDefinition.setup(node.ctx as any)))
      try {
        cluster.emit("session.created", {
          sessionID: "ses_move",
          projectID: "project-a",
          location: { directory: "/repo/a" },
        })
        await nextTurn()

        // Envelope location may still point to the source while data names the destination.
        cluster.emit(
          moveType,
          { sessionID: "ses_move", location: { directory: "/repo/b" } },
          6,
          { location: { directory: "/repo/a" } },
        )
        cluster.emit("session.text.ended", { sessionID: "ses_move", assistantMessageID: "msg_1", ordinal: 0, text: "moved" })
        // Stale creation broadcast for the old project must not move ownership back or duplicate creation.
        cluster.emit("session.created", {
          sessionID: "ses_move",
          projectID: "project-a",
          location: { directory: "/repo/a" },
        })
        cluster.emit("session.text.ended", { sessionID: "ses_move", assistantMessageID: "msg_2", ordinal: 0, text: "still b" })
        await nextTurn()

        expect(payloads.map((item) => [item.type, item.directory])).toEqual([
          ["session.created", "/repo/a"],
          ["message.part.updated", "/repo/b"],
          ["message.part.updated", "/repo/b"],
        ])
      } finally {
        await Promise.all(cleanups.map((dispose) => (dispose as any)()))
      }
    },
  )

  test("releases routing state on session.deleted and drops unowned or sessionless events without stalling", async () => {
    const cluster = v2Cluster([
      { directory: "/repo/a", project: { id: "project-a", directory: "/repo/a", canonical: "/repo/a" } },
      { directory: "/repo/b", project: { id: "project-b", directory: "/repo/b", canonical: "/repo/b" } },
    ])
    const cleanups = await Promise.all(cluster.nodes.map((node) => BeaconDefinition.setup(node.ctx as any)))
    try {
      // Unowned and sessionless events are consumed cleanly without emitting payloads.
      cluster.emit("session.text.ended", { assistantMessageID: "msg_no_sid", ordinal: 0, text: "orphan" })
      cluster.emit("permission.asked", { id: "per_no_sid", action: "bash", resources: ["ls"] })
      cluster.emit("session.text.ended", { sessionID: "ses_unknown", assistantMessageID: "msg_u", ordinal: 0, text: "unknown" })
      await nextTurn()
      expect(payloads).toEqual([])
      expect(cluster.nodes.map((node) => node.consumed())).toEqual([3, 3])

      // Owned session emits deletion once, then releases routing state on every instance.
      cluster.emit("session.created", {
        sessionID: "ses_del",
        projectID: "project-a",
        location: { directory: "/repo/a" },
      })
      cluster.emit("session.deleted", { sessionID: "  ", info: { id: "ses_del" } })
      // Trailing post-delete events do not resurrect ownership even if they carry owner metadata.
      cluster.emit(
        "session.text.ended",
        { sessionID: "ses_del", projectID: "project-a", assistantMessageID: "msg_after", ordinal: 0, text: "late" },
        7,
        { location: { directory: "/repo/a" } },
      )
      await nextTurn()

      expect(payloads.map((item) => [item.type, item.directory, item.session_id])).toEqual([
        ["session.created", "/repo/a", "ses_del"],
        ["session.deleted", "/repo/a", "ses_del"],
      ])
      expect(cluster.nodes.map((node) => node.consumed())).toEqual([6, 6])
    } finally {
      await Promise.all(cleanups.map((dispose) => (dispose as any)()))
    }
  })

  test("forwards session.created when a direct hook arrives first on the owning instance", async () => {
    const cluster = v2Cluster([
      { directory: "/repo/a", project: { id: "project-a", directory: "/repo/a", canonical: "/repo/a" } },
      { directory: "/repo/b", project: { id: "project-b", directory: "/repo/b", canonical: "/repo/b" } },
    ])
    const cleanups = await Promise.all(cluster.nodes.map((node) => BeaconDefinition.setup(node.ctx as any)))
    try {
      await cluster.nodes[0].fire("session.prompt", {
        sessionID: "ses_early",
        messageID: "msg_user",
        prompt: { text: "first" },
      })
      cluster.emit("session.created", {
        sessionID: "ses_early",
        projectID: "project-a",
        location: { directory: "/repo/a" },
        model: { id: "kimi-k3", providerID: "moonshotai" },
      })
      // A duplicate creation broadcast after forwarding must be ignored.
      cluster.emit("session.created", {
        sessionID: "ses_early",
        projectID: "project-a",
        location: { directory: "/repo/a" },
        model: { id: "kimi-k3", providerID: "moonshotai" },
      })
      cluster.emit("session.text.ended", { sessionID: "ses_early", assistantMessageID: "msg_1", ordinal: 0, text: "ok" })
      await nextTurn()

      expect(payloads.map((item) => [item.type, item.directory, item.model])).toEqual([
        ["chat.message", "/repo/a", ""],
        ["session.created", "/repo/a", "moonshotai/kimi-k3"],
        ["message.part.updated", "/repo/a", "moonshotai/kimi-k3"],
      ])
    } finally {
      await Promise.all(cleanups.map((dispose) => (dispose as any)()))
    }
  })

  test("disambiguates worktrees sharing a projectID and prefers event.location.directory over worktree", async () => {
    const cluster = v2Cluster([
      { directory: "/repo/a", project: { id: "project-a", directory: "/repo/a", canonical: "/repo/a" } },
      { directory: "/repo/a-wt", project: { id: "project-a", directory: "/repo/a", canonical: "/repo/a" } },
    ])
    const cleanups = await Promise.all(cluster.nodes.map((node) => BeaconDefinition.setup(node.ctx as any)))
    try {
      // A projectID-only broadcast is ambiguous across two loaded worktrees and is dropped.
      cluster.emit("session.created", { sessionID: "ses_ambig", projectID: "project-a" })
      // event.location.directory names the active worktree and takes precedence over data.worktree.
      cluster.emit(
        "session.created",
        { sessionID: "ses_wt", projectID: "project-a", worktree: "/repo/a" },
        5,
        { location: { directory: "/repo/a-wt" } },
      )
      cluster.emit("session.text.ended", { sessionID: "ses_wt", assistantMessageID: "msg_1", ordinal: 0, text: "wt" })
      await nextTurn()

      expect(payloads.map((item) => [item.type, item.directory, item.session_id])).toEqual([
        ["session.created", "/repo/a-wt", "ses_wt"],
        ["message.part.updated", "/repo/a-wt", "ses_wt"],
      ])
    } finally {
      await Promise.all(cleanups.map((dispose) => (dispose as any)()))
    }
  })

  test("handles destination-object moves without mixing source fields, preserves model, and cleans V1 state on round-trip moves", async () => {
    const cluster = v2Cluster([
      { directory: "/repo/a", project: { id: "project-a", directory: "/repo/a", canonical: "/repo/a" } },
      { directory: "/repo/b", project: { id: "project-b", directory: "/repo/b", canonical: "/repo/b" } },
    ])
    const cleanups = await Promise.all(cluster.nodes.map((node) => BeaconDefinition.setup(node.ctx as any)))
    try {
      cluster.emit("session.created", {
        sessionID: "ses_rt",
        projectID: "project-a",
        location: { directory: "/repo/a" },
        model: { id: "kimi-k3", providerID: "moonshotai" },
      })
      cluster.emit("session.execution.started", { sessionID: "ses_rt" })
      await nextTurn()

      // Outer source projectID must not mix with nested destination directory.
      cluster.emit("session.next.moved", {
        sessionID: "ses_rt",
        projectID: "project-a",
        to: { directory: "/repo/b" },
      })
      cluster.emit("session.text.ended", { sessionID: "ses_rt", assistantMessageID: "msg_b", ordinal: 0, text: "in b" })
      await nextTurn()

      // Move back to A: V1 sessionStates in A was cleared on move-out so busy is emitted again.
      cluster.emit("session.moved", {
        sessionID: "ses_rt",
        projectID: "project-a",
        location: { directory: "/repo/a" },
      })
      cluster.emit("session.execution.started", { sessionID: "ses_rt" })
      cluster.emit("session.text.ended", { sessionID: "ses_rt", assistantMessageID: "msg_a2", ordinal: 0, text: "back in a" })
      await nextTurn()

      expect(payloads.map((item) => [item.type, item.directory, item.model])).toEqual([
        ["session.created", "/repo/a", "moonshotai/kimi-k3"],
        ["session.status", "/repo/a", ""],
        ["message.part.updated", "/repo/b", "moonshotai/kimi-k3"],
        ["session.status", "/repo/a", ""],
        ["message.part.updated", "/repo/a", "moonshotai/kimi-k3"],
      ])
    } finally {
      await Promise.all(cleanups.map((dispose) => (dispose as any)()))
    }
  })

  test("normalizes symlinked project paths when matching ownership", async () => {
    const root = mkdtempSync(join(tmpdir(), "beacon-v2-symlink-"))
    const realDir = join(root, "real-proj")
    const linkDir = join(root, "link-proj")
    mkdirSync(realDir)
    symlinkSync(realDir, linkDir)
    const v2 = v2Context({
      directory: linkDir,
      project: { id: "project-sym", directory: linkDir, canonical: linkDir },
    })
    const cleanup = await BeaconDefinition.setup(v2.ctx as any)
    try {
      v2.emit("session.created", {
        sessionID: "ses_sym",
        projectID: "project-sym",
        location: { directory: realDir },
      })
      v2.emit("session.text.ended", { sessionID: "ses_sym", assistantMessageID: "msg_1", ordinal: 0, text: "ok" })
      await nextTurn()

      expect(payloads.map((item) => item.type)).toEqual(["session.created", "message.part.updated"])
    } finally {
      await (cleanup as any)()
      rmSync(root, { recursive: true, force: true })
    }
  })

  test("reads a flat info.modelID without taking the session id as the model", async () => {
    const v2 = v2Context()
    const cleanup = await BeaconDefinition.setup(v2.ctx as any)
    try {
      v2.emit("session.created", {
        sessionID: "ses_flat",
        projectID: "project-1",
        info: { id: "ses_flat", providerID: "anthropic", modelID: "claude-sonnet-4" },
      })
      v2.emit("session.created", {
        sessionID: "ses_top",
        id: "ses_top",
        projectID: "project-1",
        providerID: "openai",
        modelID: "gpt-5",
      })
      await nextTurn()

      expect(payloads.map((item) => [item.type, item.session_id, item.model])).toEqual([
        ["session.created", "ses_flat", "anthropic/claude-sonnet-4"],
        ["session.created", "ses_top", "openai/gpt-5"],
      ])
    } finally {
      await (cleanup as any)()
    }
  })

  test("replays an ambiguous projectID-only session.created once a direct hook claims the session", async () => {
    const cluster = v2Cluster([
      { directory: "/repo/a", project: { id: "project-a", directory: "/repo/a", canonical: "/repo/a" } },
      { directory: "/repo/a-wt", project: { id: "project-a", directory: "/repo/a", canonical: "/repo/a" } },
    ])
    const cleanups = await Promise.all(cluster.nodes.map((node) => BeaconDefinition.setup(node.ctx as any)))
    try {
      cluster.emit("session.created", {
        sessionID: "ses_ambig",
        projectID: "project-a",
        model: { id: "kimi-k3", providerID: "moonshotai" },
      })
      await nextTurn()
      expect(payloads).toEqual([])

      await cluster.nodes[1].fire("session.prompt", { sessionID: "ses_ambig", messageID: "msg_user", prompt: { text: "hi" } })
      // A later prompt must not replay the creation again.
      await cluster.nodes[1].fire("session.prompt", { sessionID: "ses_ambig", messageID: "msg_user_2", prompt: { text: "again" } })
      await nextTurn()

      expect(payloads.map((item) => [item.type, item.directory, item.model])).toEqual([
        ["session.created", "/repo/a-wt", "moonshotai/kimi-k3"],
        ["chat.message", "/repo/a-wt", "moonshotai/kimi-k3"],
        ["chat.message", "/repo/a-wt", "moonshotai/kimi-k3"],
      ])
    } finally {
      await Promise.all(cleanups.map((dispose) => (dispose as any)()))
    }
  })

  test("replays an ambiguous session.created when a move names the owning worktree", async () => {
    const cluster = v2Cluster([
      { directory: "/repo/a", project: { id: "project-a", directory: "/repo/a", canonical: "/repo/a" } },
      { directory: "/repo/a-wt", project: { id: "project-a", directory: "/repo/a", canonical: "/repo/a" } },
    ])
    const cleanups = await Promise.all(cluster.nodes.map((node) => BeaconDefinition.setup(node.ctx as any)))
    try {
      cluster.emit("session.created", { sessionID: "ses_move", projectID: "project-a" })
      cluster.emit("session.moved", { sessionID: "ses_move", destination: { projectID: "project-a", directory: "/repo/a" } })
      cluster.emit("session.text.ended", { sessionID: "ses_move", assistantMessageID: "msg_1", ordinal: 0, text: "ok" })
      await nextTurn()

      expect(payloads.map((item) => [item.type, item.directory, item.session_id])).toEqual([
        ["session.created", "/repo/a", "ses_move"],
        ["message.part.updated", "/repo/a", "ses_move"],
      ])
    } finally {
      await Promise.all(cleanups.map((dispose) => (dispose as any)()))
    }
  })

  test("forwards deletion of a session untouched since the plugin loaded to the instance that owns it", async () => {
    const cluster = v2Cluster([
      { directory: "/repo/a", project: { id: "project-a", directory: "/repo/a", canonical: "/repo/a" } },
      { directory: "/repo/b", project: { id: "project-b", directory: "/repo/b", canonical: "/repo/b" } },
    ])
    const cleanups = await Promise.all(cluster.nodes.map((node) => BeaconDefinition.setup(node.ctx as any)))
    try {
      cluster.emit("session.deleted", { sessionID: "ses_old", info: { id: "ses_old", projectID: "project-b", directory: "/repo/b" } })
      // Without owner metadata the deletion stays unrouted rather than guessed.
      cluster.emit("session.deleted", { sessionID: "ses_unknown" })
      await nextTurn()

      expect(payloads.map((item) => [item.type, item.directory, item.session_id])).toEqual([
        ["session.deleted", "/repo/b", "ses_old"],
      ])
    } finally {
      await Promise.all(cleanups.map((dispose) => (dispose as any)()))
    }
  })

  test("reads the V2 creation model nested under data.info.model even when data.model is empty", async () => {
    const v2 = v2Context()
    const cleanup = await BeaconDefinition.setup(v2.ctx as any)
    try {
      v2.emit("session.created", {
        sessionID: "ses_nested",
        projectID: "project-1",
        model: {},
        info: {
          id: "ses_nested",
          model: { id: "claude-sonnet-4", providerID: "anthropic" },
        },
      })
      await nextTurn()
      await v2.fire("session.prompt", {
        sessionID: "ses_nested",
        messageID: "msg_user",
        prompt: { text: "hi" },
      })
      v2.emit("session.text.ended", { sessionID: "ses_nested", assistantMessageID: "msg_1", ordinal: 0, text: "hello" })
      await nextTurn()

      expect(payloads.map((item) => [item.type, item.model])).toEqual([
        ["session.created", "anthropic/claude-sonnet-4"],
        ["chat.message", "anthropic/claude-sonnet-4"],
        ["message.part.updated", "anthropic/claude-sonnet-4"],
      ])
      expect(payloads[0].properties.info).not.toHaveProperty("info")
    } finally {
      await (cleanup as any)()
    }
  })

  test("cleans V1 state synchronously on move-out so rapid round-trip moves do not race with queued sends", async () => {
    const releaseFirst = deferred()
    const firstStarted = deferred()
    const allDelivered = deferred()
    const sent: any[] = []
    ;(globalThis as any)[senderKey] = async (value: any) => {
      if (sent.length === 0) {
        firstStarted.resolve()
        await releaseFirst.promise
      }
      sent.push(structuredClone(value))
      if (sent.length === 4) allDelivered.resolve()
    }
    const cluster = v2Cluster([
      { directory: "/repo/a", project: { id: "project-a", directory: "/repo/a", canonical: "/repo/a" } },
      { directory: "/repo/b", project: { id: "project-b", directory: "/repo/b", canonical: "/repo/b" } },
    ])
    const cleanups = await Promise.all(cluster.nodes.map((node) => BeaconDefinition.setup(node.ctx as any)))
    try {
      cluster.emit("session.created", {
        sessionID: "ses_fast",
        projectID: "project-a",
        location: { directory: "/repo/a" },
      })
      await firstStarted.promise
      cluster.emit("session.execution.started", { sessionID: "ses_fast" })
      // Move A -> B -> A while A's send queue is still blocked on the first payload.
      cluster.emit("session.moved", { sessionID: "ses_fast", projectID: "project-b", location: { directory: "/repo/b" } })
      cluster.emit("session.moved", { sessionID: "ses_fast", projectID: "project-a", location: { directory: "/repo/a" } })
      cluster.emit("session.execution.started", { sessionID: "ses_fast" })
      cluster.emit("session.text.ended", { sessionID: "ses_fast", assistantMessageID: "msg_after", ordinal: 0, text: "kept" })
      await nextTurn()
      releaseFirst.resolve()
      await allDelivered.promise
      await nextTurn()

      expect(sent.map((item) => [item.type, item.directory])).toEqual([
        ["session.created", "/repo/a"],
        ["session.status", "/repo/a"],
        ["session.status", "/repo/a"],
        ["message.part.updated", "/repo/a"],
      ])
    } finally {
      releaseFirst.resolve()
      await Promise.all(cleanups.map((dispose) => (dispose as any)()))
    }
  })
})

describe("direct-hook queue deadlines", () => {
  test.each(["chat.message", "command.execute.before", "tool.execute.before", "tool.execute.after"])(
    "bounds %s from enqueue while retaining ordered delivery",
    async (type) => {
      const clock = controlledDeadlines()
      const release = deferred()
      const started = deferred()
      const delivered = deferred()
      const sends: string[] = []
      const completions: string[] = []
      let direct: Promise<void> | undefined
      let active = 0
      let peak = 0
      ;(globalThis as any)[senderKey] = async (value: any) => {
        active++
        peak = Math.max(peak, active)
        sends.push(value.type)
        if (sends.length === 1) { started.resolve(); await release.promise }
        completions.push(value.type)
        active--
        if (value.type === type) delivered.resolve()
      }
      try {
        const hooks: any = await plugin()
        await hooks.event({ event: { type: "session.created", properties: { sessionID: "ses_first" } } })
        await started.promise
        await hooks.event({ event: { type: "session.created", properties: { sessionID: "ses_second" } } })
        const invoke = () => hooks[type]({ sessionID: "ses_direct", callID: "call_direct", tool: "read", command: "fixture", args: {} }, { args: {}, parts: [] })
        let returned = false
        direct = invoke().then(() => { returned = true })
        await nextTurn()
        clock.advance(1999)
        await nextTurn()
        expect(returned).toBe(false)
        clock.advance(1)
        await nextTurn()
        expect(returned).toBe(true)
        expect(sends).toEqual(["session.created"])
        expect(completions).toEqual([])
        release.resolve()
        await delivered.promise
        await nextTurn()
        expect(completions).toEqual(["session.created", "session.created", type])
        expect(peak).toBe(1)
        expect(clock.pending()).toBe(0)
      } finally {
        release.resolve()
        if (direct) { await direct; await delivered.promise }
        clock.restore()
      }
    },
  )

  test("cleans a deleted session only after actual ordered send completion", async () => {
    const clock = controlledDeadlines()
    const first = deferred()
    const firstStarted = deferred()
    const deletion = deferred()
    const deletionStarted = deferred()
    const deletionFinished = deferred()
    const sent: any[] = []
    ;(globalThis as any)[senderKey] = async (value: any) => {
      if (sent.length === 0) { firstStarted.resolve(); await first.promise }
      if (value.type === "session.deleted") { deletionStarted.resolve(); await deletion.promise }
      sent.push(value)
      if (value.type === "session.deleted") deletionFinished.resolve()
    }
    const hooks: any = await plugin()
    const completed = { event: { type: "message.updated", properties: { sessionID: "ses_reused", info: { id: "msg_reused", role: "assistant", finish: "stop", time: { completed: 1 } } } } }
    let direct: Promise<void> | undefined
    try {
      await hooks.event(completed)
      await firstStarted.promise
      let returned = false
      direct = hooks["tool.execute.before"]({ sessionID: "ses_reused", callID: "call_1", tool: "read" }, { args: {} }).then(() => { returned = true })
      clock.advance(2000)
      await nextTurn()
      expect(returned).toBe(true)
      await hooks.event({ event: { type: "session.deleted", properties: { sessionID: "ses_reused" } } })
      clock.advance(2000)
      await nextTurn()
      await hooks.event(completed)
      first.resolve()
      await deletionStarted.promise
      clock.advance(2000)
      await nextTurn()
      await hooks.event(completed)
      deletion.resolve()
      await deletionFinished.promise
      await nextTurn()
      expect(sent.map(item => item.type)).toEqual(["message.updated", "tool.execute.before", "session.deleted"])
      await hooks.event(completed)
      await hooks["command.execute.before"]({ sessionID: "ses_reused", command: "drain" }, {})
      expect(sent.map(item => item.type)).toEqual(["message.updated", "tool.execute.before", "session.deleted", "message.updated", "command.execute.before"])
      expect(clock.pending()).toBe(0)
    } finally {
      first.resolve()
      deletion.resolve()
      if (direct) await direct
      await nextTurn()
      clock.restore()
    }
  })
})
