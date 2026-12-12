import { afterAll, describe, expect, test } from "bun:test"
import { mkdtempSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, relative } from "node:path"

import { safeClone } from "./safe-clone.ts"
import { block, consumers, extractBlock, repoRoot } from "./sync-shared.ts"

type Log = (message: string, extra?: unknown) => unknown
interface Sender {
  sendToBeacon: (payload: Record<string, unknown>, log: Log) => Promise<boolean>
  hookRecorded: (reply: string) => boolean
}

const transpiler = new Bun.Transpiler({ loader: "ts" })
const testSenderSymbol = Symbol.for("beacon.shared.testSender")

// load evaluates the send region exactly as a file carries it, with the names a plugin declares
// outside the region passed in. TypeScript regions are transpiled first; the JavaScript copy is run
// as written.
function load(path: string, beaconArgv: string[]): Sender {
  const region = extractBlock(readFileSync(path, "utf8"), block("send-to-beacon"), path)
  const code = path.endsWith(".js") ? region : transpiler.transformSync(region)
  return new Function("beaconArgv", "testSenderSymbol", "safeClone", `${code}\nreturn { sendToBeacon, hookRecorded }`)(
    beaconArgv,
    testSenderSymbol,
    safeClone,
  ) as Sender
}

// Every distinct form of the region: the canonical file, one TypeScript plugin copy and the
// JavaScript copy. Every other copy is byte-identical to one of these.
const forms = [
  join(import.meta.dir, "send-to-beacon.ts"),
  consumers.find((c) => c.sourcePath.endsWith(".ts"))!.sourcePath,
  consumers.find((c) => c.sourcePath.endsWith(".js"))!.sourcePath,
].map((path) => [relative(repoRoot, path), path] as const)

const dir = mkdtempSync(join(tmpdir(), "send-to-beacon-"))
afterAll(() => rmSync(dir, { recursive: true, force: true }))

function logs() {
  const lines: string[] = []
  const log: Log = (message) => {
    lines.push(message)
  }
  return { lines, log }
}

describe.each(forms)("%s", (name, path) => {
  // The hook exits 0 whether or not it wrote anything, so only its reply says the event landed.
  test("reads only a reply reporting a recorded event as delivered", () => {
    const { hookRecorded } = load(path, [])
    expect(hookRecorded('{"recorded":1}\n')).toBe(true)
    expect(hookRecorded('{"recorded":2}')).toBe(true)
    for (const reply of ['{"recorded":0}', "{}", "", "not json", '{"recorded":"1"}', "null", "1"]) {
      expect(hookRecorded(reply)).toBe(false)
    }
  })

  // No shell sits between the plugin and the hook, so an argument a shell would split, expand or
  // unquote reaches the binary as written.
  test("passes the argv to the hook binary verbatim and writes the payload to its stdin", async () => {
    const out = join(dir, `${name.replace(/\W/g, "_")} 'quoted' $HOME "x".json`)
    const { sendToBeacon } = load(path, ["/bin/sh", "-c", `cat > "$0"; printf '{"recorded":1}'`, out])
    const { lines, log } = logs()
    const payload: Record<string, unknown> = { type: "tool_call", run: () => {} }
    payload.self = payload

    expect(await sendToBeacon(payload, log)).toBe(true)
    expect(JSON.parse(readFileSync(out, "utf8"))).toEqual({ type: "tool_call" })
    expect(lines).toEqual([])
  })

  test("reports an event the hook did not record, and logs a failed exit", async () => {
    const { lines, log } = logs()
    const silent = load(path, ["/bin/sh", "-c", "cat > /dev/null"])
    expect(await silent.sendToBeacon({ type: "x" }, log)).toBe(false)
    const failed = load(path, ["/bin/sh", "-c", `cat > /dev/null; printf '{"recorded":1}'; exit 3`])
    expect(await failed.sendToBeacon({ type: "x" }, log)).toBe(false)
    expect(lines).toEqual(["hook binary exited non-zero"])
  })

  test("resolves false rather than rejecting when the hook cannot be started", async () => {
    const { lines, log } = logs()
    const { sendToBeacon } = load(path, [join(dir, "no-such-hook")])
    expect(await sendToBeacon({ type: "x" }, log)).toBe(false)
    expect(lines.length).toBeGreaterThan(0)
  })

  test("hands a test sender plain data and reads its answer as whether the event was recorded", async () => {
    const { sendToBeacon } = load(path, [join(dir, "no-such-hook")])
    const seen: unknown[] = []
    Reflect.set(globalThis, testSenderSymbol, (value: unknown) => {
      seen.push(value)
      return seen.length > 1 ? false : undefined
    })
    try {
      expect(await sendToBeacon({ type: "x", big: 1n }, () => {})).toBe(true)
      expect(await sendToBeacon({ type: "y" }, () => {})).toBe(false)
      expect(seen).toEqual([{ type: "x", big: "1" }, { type: "y" }])
    } finally {
      Reflect.deleteProperty(globalThis, testSenderSymbol)
    }
  })
})
