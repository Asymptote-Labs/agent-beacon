import { afterEach, describe, expect, test } from "bun:test"

import beaconPlugin, { createBeaconPlugin, description } from "./beacon"

const senderKey = Symbol.for("beacon.amp.testSender")

type Sent = Record<string, unknown>
type Handler = (event: Record<string, unknown>, ctx: unknown) => unknown

function captureSends(): Sent[] {
  const sent: Sent[] = []
  ;(globalThis as Record<symbol, unknown>)[senderKey] = (payload: Sent) => {
    sent.push(payload)
  }
  return sent
}

// A stand-in for Amp's PluginAPI that records subscriptions and lets a test fire one.
function fakeAmp(workspace: string | null = "/repo") {
  const handlers = new Map<string, Handler>()
  const root = workspace === null ? null : { toString: () => `file://${workspace}` }
  return {
    api: {
      on(event: string, handler: Handler) {
        handlers.set(event, handler)
        return { unsubscribe() {} }
      },
      system: { workspaceRoot: root },
      helpers: { filePathFromURI: (uri: { toString(): string }) => uri.toString().replace(/^file:\/\//, "") },
    },
    handlers,
    async fire(name: string, event: Record<string, unknown>) {
      const handler = handlers.get(name)
      if (!handler) throw new Error(`no handler registered for ${name}`)
      return await handler(event, {})
    },
  }
}

const thread = { id: "T-0001" }

afterEach(() => {
  delete (globalThis as Record<symbol, unknown>)[senderKey]
})

describe("beacon amp plugin", () => {
  // These strings are the contract with the amp-event mapper in the hook adapter
  // (supportedAmpEventTypes). A typo on either side records nothing rather than failing.
  test("subscribes to exactly the events the mapper handles", () => {
    const amp = fakeAmp()
    createBeaconPlugin().register(amp.api)
    expect([...amp.handlers.keys()].sort()).toEqual(["agent.end", "agent.start", "session.start", "tool.call", "tool.result"])
  })

  test("the default export registers the same handlers", () => {
    const amp = fakeAmp()
    beaconPlugin(amp.api)
    expect(amp.handlers.size).toBe(5)
  })

  // Amp reads the description only as a static string literal of at most 300 characters.
  test("description fits Amp's limit", () => {
    expect(typeof description).toBe("string")
    expect(description.length).toBeLessThanOrEqual(300)
  })

  test("lifts the thread id, workspace root and tool use id onto the envelope", async () => {
    const sent = captureSends()
    const amp = fakeAmp()
    createBeaconPlugin().register(amp.api)

    await amp.fire("tool.call", { thread, toolUseID: "toolu_1", tool: "Read", input: { path: "/repo/a.go" } })

    expect(sent[0]).toMatchObject({
      type: "tool.call",
      sessionId: "T-0001",
      cwd: "/repo",
      toolUseId: "toolu_1",
      tool: "Read",
      input: { path: "/repo/a.go" },
    })
  })

  test("a workspace-less Amp sends no cwd", async () => {
    const sent = captureSends()
    const amp = fakeAmp(null)
    createBeaconPlugin().register(amp.api)
    await amp.fire("session.start", { thread })
    expect(sent[0].cwd).toBeUndefined()
  })

  // The turn's message id is what ties a tool call to the prompt it served.
  test("tags events with the turn they belong to until the turn ends", async () => {
    const sent = captureSends()
    const amp = fakeAmp()
    createBeaconPlugin().register(amp.api)

    await amp.fire("agent.start", { thread, message: "fix it", id: 3 })
    await amp.fire("tool.call", { thread, toolUseID: "toolu_1", tool: "Bash", input: { cmd: "ls" } })
    await amp.fire("agent.end", { thread, message: "fix it", id: 3, status: "done", messages: [] })
    await amp.fire("tool.call", { thread, toolUseID: "toolu_2", tool: "Bash", input: { cmd: "ls" } })

    expect(sent[0]).toMatchObject({ type: "agent.start", promptId: "3", message: "fix it" })
    expect(sent[1].promptId).toBe("3")
    expect(sent[2].promptId).toBe("3")
    expect(sent[3].promptId).toBeUndefined()
  })

  test("turns of different threads do not mix", async () => {
    const sent = captureSends()
    const amp = fakeAmp()
    createBeaconPlugin().register(amp.api)
    await amp.fire("agent.start", { thread: { id: "T-a" }, message: "one", id: 1 })
    await amp.fire("agent.start", { thread: { id: "T-b" }, message: "two", id: 7 })
    await amp.fire("tool.call", { thread: { id: "T-a" }, toolUseID: "x", tool: "Read", input: {} })
    expect(sent[2].promptId).toBe("1")
  })

  // tool.call is a request: `error` would stop the thread. Beacon observes, so it always allows,
  // including when recording fails.
  test("tool.call always allows, even when the send throws", async () => {
    ;(globalThis as Record<symbol, unknown>)[senderKey] = () => {
      throw new Error("log unavailable")
    }
    const amp = fakeAmp()
    createBeaconPlugin().register(amp.api)
    const result = await amp.fire("tool.call", { thread, toolUseID: "toolu_1", tool: "Bash", input: { cmd: "rm -rf /" } })
    expect(result).toEqual({ action: "allow" })
  })

  test("tool.call allows when the payload cannot be cloned cleanly", async () => {
    const sent = captureSends()
    const amp = fakeAmp()
    createBeaconPlugin().register(amp.api)
    const cyclic: Record<string, unknown> = { path: "/repo/a.go" }
    cyclic.self = cyclic
    const result = await amp.fire("tool.call", { thread, toolUseID: "t", tool: "Read", input: cyclic, big: 10n })
    expect(result).toEqual({ action: "allow" })
    expect((sent[0].input as Record<string, unknown>).path).toBe("/repo/a.go")
    expect(sent[0].big).toBe("10")
  })

  test("the other handlers return the answer that changes nothing", async () => {
    captureSends()
    const amp = fakeAmp()
    createBeaconPlugin().register(amp.api)
    expect(await amp.fire("tool.result", { thread, toolUseID: "t", tool: "Read", input: {}, status: "done", output: "x" })).toBeUndefined()
    expect(await amp.fire("agent.start", { thread, message: "hi", id: 1 })).toEqual({})
    expect(await amp.fire("agent.end", { thread, message: "hi", id: 1, status: "done", messages: [] })).toBeUndefined()
    expect(await amp.fire("session.start", { thread })).toBeUndefined()
  })

  // agent.end carries every message of the turn, tool inputs and outputs included. Only what the
  // tool events did not record is forwarded.
  test("agent.end forwards each assistant message's text, reasoning and usage, and nothing else", async () => {
    const sent = captureSends()
    const amp = fakeAmp()
    createBeaconPlugin().register(amp.api)
    const usage = { model: "claude-sonnet-5-5", inputTokens: 10, outputTokens: 2, cacheCreationInputTokens: null, cacheReadInputTokens: 5 }
    await amp.fire("agent.end", {
      thread,
      message: "fix it",
      id: 3,
      status: "done",
      messages: [
        { role: "user", id: 3, content: [{ type: "text", text: "fix it" }] },
        {
          role: "assistant",
          id: 4,
          stopReason: "tool_use",
          usage,
          content: [
            { type: "thinking", thinking: "look first" },
            { type: "tool_use", id: "toolu_1", name: "Read", input: { path: "/repo/secret.env" } },
          ],
        },
        { role: "user", id: 5, content: [{ type: "tool_result", toolUseID: "toolu_1", status: "done", output: "TOKEN=abc" }] },
        { role: "assistant", id: 6, stopReason: "end_turn", usage, content: [{ type: "text", text: "Done." }] },
      ],
    })
    const payload = sent[0]
    expect(payload.messages).toBeUndefined()
    expect(payload.assistant).toEqual([
      { id: 4, stopReason: "tool_use", usage, reasoning: "look first" },
      { id: 6, stopReason: "end_turn", usage, text: "Done." },
    ])
    expect(JSON.stringify(payload)).not.toContain("TOKEN=abc")
    expect(JSON.stringify(payload)).not.toContain("secret.env")
  })

  // No test sender: the real spawn path runs against the source's placeholder argv, which names no
  // binary. A missing hook binary must cost the event, quickly, and never the tool call.
  test("a missing hook binary still allows the tool, well inside the send cap", async () => {
    const amp = fakeAmp()
    createBeaconPlugin().register(amp.api)
    const started = Date.now()
    const result = await amp.fire("tool.call", { thread, toolUseID: "t", tool: "Bash", input: { cmd: "ls" } })
    expect(result).toEqual({ action: "allow" })
    expect(Date.now() - started).toBeLessThan(2000)
  })

  test("a throwing workspace accessor costs the cwd, not the event", async () => {
    const sent = captureSends()
    const amp = fakeAmp()
    amp.api.helpers.filePathFromURI = () => {
      throw new Error("remote executor")
    }
    createBeaconPlugin().register(amp.api)
    await amp.fire("session.start", { thread })
    expect(sent[0]).toMatchObject({ type: "session.start", sessionId: "T-0001" })
    expect(sent[0].cwd).toBeUndefined()
  })
})
