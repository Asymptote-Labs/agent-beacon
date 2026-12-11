import { afterAll, describe, expect, test } from "bun:test"
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, relative } from "node:path"

import {
  block,
  blocks,
  type BlockName,
  canonicalBlock,
  consumers,
  expectedBlock,
  extractBlock,
  pluginsDir,
  replaceBlock,
  repoRoot,
  syncFile,
  toJavaScript,
} from "./sync-shared.ts"

const assetsDir = join(repoRoot, "cli/beacon/internal/endpoint/hooks/assets")

// What declares each block's shared rule. A plugin that declares one outside the block's markers
// carries a copy the drift check cannot see.
const signatures: Record<BlockName, RegExp> = {
  "safe-clone": /function safeClone\b|\bmaxDepth\s*=/,
  "send-to-beacon": /function (?:sendToBeacon|hookRecorded)\b|\bsendTimeoutMs\s*=/,
  "session-identity": /function sessionIdentity\b/,
  "bounded-map": /function rememberBounded\b/,
  "pending-calls": /function (?:pendingCallKey|proposeCall|finishCall|forgetSessionCalls)\b|\bmaxPendingCalls\s*=/,
}

// Every plugin source and every embedded asset, wherever a plugin lives.
function pluginFiles(): Map<string, string> {
  const roots = [
    ...readdirSync(pluginsDir).filter((dir) => dir !== "shared").map((dir) => join(pluginsDir, dir, "src")),
    assetsDir,
  ]
  return new Map(
    roots
      .filter((root) => existsSync(root))
      .flatMap((root) => readdirSync(root, { recursive: true, encoding: "utf8" }).map((name) => join(root, name)))
      .filter((path) => /\.[cm]?[jt]s$/.test(path) && !/\.test\.[jt]s$/.test(path))
      .map((path) => [relative(repoRoot, path), readFileSync(path, "utf8")] as const),
  )
}

describe.each(blocks.map((b) => [b.name, b] as const))("shared/%s", (name, b) => {
  const canonical = canonicalBlock(b)
  const carriers = consumers.filter((c) => c.blocks.includes(name))

  test.each(carriers.map((c) => [c.plugin, c] as const))("%s source and embedded copy match", (_, c) => {
    for (const path of [c.sourcePath, c.embeddedPath]) {
      expect({ path: relative(repoRoot, path), block: extractBlock(readFileSync(path, "utf8"), b, path) }).toEqual({
        path: relative(repoRoot, path),
        block: expectedBlock(canonical, b, path),
      })
    }
  })

  test("no plugin carries the block's rule of its own outside the markers", () => {
    const files = [...pluginFiles()].filter(([, source]) => signatures[name].test(source))
    const expected = carriers.flatMap((c) => [c.sourcePath, c.embeddedPath]).map((p) => relative(repoRoot, p))
    expect(files.map(([path]) => path).sort()).toEqual(expected.sort())
    for (const [path, source] of files) {
      const outside = source.replace(extractBlock(source, b, path), "")
      expect({ path, outside: signatures[name].test(outside) }).toEqual({ path, outside: false })
    }
  })

  if (carriers.some((c) => c.sourcePath.endsWith(".js"))) {
    test("the JavaScript copy differs from the TypeScript one only by the listed rewrites", () => {
      const ts = canonical.split("\n")
      const js = toJavaScript(canonical, b).split("\n")
      expect(js.length).toBe(ts.length)
      const changed = ts.flatMap((line, i) => (line === js[i] ? [] : [[line, js[i]]]))
      expect(changed).toEqual(b.jsRewrites.map(([from, to]) => [from, to]))
      expect(() => new Function(toJavaScript(canonical, b))).not.toThrow()
    })
  }
})

describe("sync-shared", () => {
  const safeClone = block("safe-clone")
  const canonical = canonicalBlock(safeClone)

  test("refuses to emit JavaScript when a rewrite no longer matches exactly one line", () => {
    const [signature] = safeClone.jsRewrites[0]
    expect(() => toJavaScript(canonical.replace(signature, `${signature} `), safeClone)).toThrow(/found 0/)
    expect(() => toJavaScript(`${canonical}\n${signature}`, safeClone)).toThrow(/found 2/)
    expect(() => new Function(canonical)).toThrow(SyntaxError)
  })

  test("extractBlock refuses missing, repeated or reversed markers", () => {
    const region = `${safeClone.beginMarker}\nx\n${safeClone.endMarker}`
    expect(extractBlock(`a\n${region}\nb`, safeClone)).toBe(region)
    expect(() => extractBlock("no markers", safeClone)).toThrow(/no "/)
    expect(() => extractBlock(`${safeClone.beginMarker}\nx`, safeClone)).toThrow(/no "/)
    expect(() => extractBlock(`${region}\n${region}`, safeClone)).toThrow(/more than once/)
    expect(() => extractBlock(`${safeClone.endMarker}\nx\n${safeClone.beginMarker}`, safeClone)).toThrow(/comes before/)
  })

  test("replaceBlock rewrites only its own region and is idempotent", () => {
    const other = block("bounded-map")
    const before =
      `head\r\n  ${safeClone.beginMarker}\nold\n${safeClone.endMarker} mid\n` +
      `${other.beginMarker}\nkept\n${other.endMarker} tail\n`
    const fresh = `${safeClone.beginMarker}\nnew\n${safeClone.endMarker}`
    const replaced = replaceBlock(before, safeClone, fresh)
    expect(replaced).toBe(before.replace("\nold\n", "\nnew\n"))
    expect(replaceBlock(replaced, safeClone, fresh)).toBe(replaced)
  })

  describe("on a plugin file", () => {
    const dir = mkdtempSync(join(tmpdir(), "shared-sync-"))
    const script = join(import.meta.dir, "sync-shared.ts")
    const run = (...args: string[]) => Bun.spawnSync(["bun", script, ...args], { stderr: "pipe", stdout: "pipe" })
    const send = block("send-to-beacon")
    // A file carrying two blocks, the serializer's tampered.
    const tampered = (name: string) => {
      const path = join(dir, name)
      const clone = expectedBlock(canonical, safeClone, path).replace("const maxDepth = 8", "const maxDepth = 9")
      writeFileSync(path, `before\n${clone}\nbetween\n${expectedBlock(canonicalBlock(send), send, path)}\nafter\n`)
      return path
    }
    const synced = (path: string) =>
      `before\n${expectedBlock(canonical, safeClone, path)}\nbetween\n${expectedBlock(canonicalBlock(send), send, path)}\nafter\n`

    test("check reports drift without writing, and sync repairs it", () => {
      for (const name of ["plugin.ts", "plugin.js"]) {
        const path = tampered(name)
        const original = readFileSync(path, "utf8")
        expect(syncFile(path, true)).toEqual([
          `${relative(repoRoot, path)}: the shared/safe-clone block differs from plugins/shared/safe-clone.ts`,
        ])
        expect(readFileSync(path, "utf8")).toBe(original)
        expect(syncFile(path, false)).toEqual([])
        expect(readFileSync(path, "utf8")).toBe(synced(path))
        expect(syncFile(path, true)).toEqual([])
      }
    })

    test("the command exits non-zero on drift and zero once synced", () => {
      const path = tampered("cli.ts")
      const failed = run("--check", path)
      expect(failed.exitCode).toBe(1)
      expect(failed.stderr.toString()).toContain("differs from plugins/shared/safe-clone.ts")
      expect(run(path).exitCode).toBe(0)
      expect(run("--check", path).exitCode).toBe(0)
    })

    test("the command fails on a file with no region rather than skipping it", () => {
      const path = join(dir, "bare.ts")
      writeFileSync(path, "function safeClone() {}\n")
      const failed = run("--check", path)
      expect(failed.exitCode).toBe(1)
      expect(failed.stderr.toString()).toContain('no "// BEGIN shared/<name>" region')
      expect(run(path).exitCode).toBe(1)
      expect(readFileSync(path, "utf8")).toBe("function safeClone() {}\n")
    })

    afterAll(() => rmSync(dir, { recursive: true, force: true }))
  })
})
