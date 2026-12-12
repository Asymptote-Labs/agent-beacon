import { afterAll, describe, expect, test } from "bun:test"
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, relative } from "node:path"

import {
  assetsDir,
  block,
  blocks,
  type BlockName,
  canonicalBlock,
  consumer,
  consumers,
  expectedBlock,
  extractBlock,
  pluginsDir,
  replaceBlock,
  repoRoot,
  syncConsumer,
  syncFile,
  toJavaScript,
} from "./sync-shared.ts"

// What declares each block's shared rule. A plugin that declares one outside the block's markers
// carries a copy the drift check cannot see. OpenCode's debugLog is its own -- it logs through the
// plugin client -- and declared async, so it is not this one.
const signatures: Record<BlockName, RegExp> = {
  "debug-log": /^function debugLog\b/m,
  "safe-clone": /function safeClone\b|\bmaxDepth\s*=/,
  "send-to-beacon": /function (?:sendToBeacon|hookRecorded)\b|\bsendTimeoutMs\s*=/,
  "session-identity": /function sessionIdentity\b/,
  "model-provider": /function joinModelProvider\b/,
  "bounded-map": /function rememberBounded\b/,
  "pending-calls":
    /function (?:pendingCallKey|proposeCall|finishCall|forgetSessionCalls|trackCall)\b|\bmaxPendingCalls\s*=/,
  "extension": /function createExtension\b|^export default function beaconExtension\b/m,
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

  describe("on a plugin", () => {
    const dir = mkdtempSync(join(tmpdir(), "shared-sync-"))
    const script = join(import.meta.dir, "sync-shared.ts")
    const run = (...args: string[]) => Bun.spawnSync(["bun", script, ...args], { stderr: "pipe", stdout: "pipe" })
    const send = block("send-to-beacon")
    const label = (path: string) => relative(repoRoot, path)
    // Writes a file carrying two blocks, the serializer's tampered.
    const tampered = (path: string) => {
      const clone = expectedBlock(canonical, safeClone, path).replace("const maxDepth = 8", "const maxDepth = 9")
      writeFileSync(path, `before\n${clone}\nbetween\n${expectedBlock(canonicalBlock(send), send, path)}\nafter\n`)
      return path
    }
    const synced = (path: string) =>
      `before\n${expectedBlock(canonical, safeClone, path)}\nbetween\n${expectedBlock(canonicalBlock(send), send, path)}\nafter\n`
    // A plugin laid out as the real ones are, in its own directory under dir.
    const plugin = (name: string, source: string, blockNames: BlockName[]) => {
      const srcDir = join(dir, name, "src")
      const assetDir = join(dir, name, "assets")
      mkdirSync(srcDir, { recursive: true })
      mkdirSync(assetDir, { recursive: true })
      return consumer(name, source, blockNames, srcDir, assetDir)
    }

    test("check reports drift without writing, and sync repairs it", () => {
      for (const name of ["plugin.ts", "plugin.js"]) {
        const path = tampered(join(dir, name))
        const original = readFileSync(path, "utf8")
        expect(syncFile(path, [safeClone, send], true)).toEqual([
          `${label(path)}: the shared/safe-clone block differs from plugins/shared/safe-clone.ts`,
        ])
        expect(readFileSync(path, "utf8")).toBe(original)
        expect(syncFile(path, [safeClone, send], false)).toEqual([])
        expect(readFileSync(path, "utf8")).toBe(synced(path))
        expect(syncFile(path, [safeClone, send], true)).toEqual([])
      }
    })

    test("every shipped file is embedded byte for byte, and a stale embedded file is reported", () => {
      const c = plugin("copies", "beacon.ts", ["safe-clone", "send-to-beacon"])
      tampered(c.sourcePath)
      const manifest = join(c.srcDir, "manifest.json")
      writeFileSync(manifest, "{}\n")
      writeFileSync(join(c.srcDir, "beacon.test.ts"), "// not shipped\n")
      writeFileSync(join(c.assetDir, "embed.go"), "package embedded\n")
      const stale = join(c.assetDir, "stale.js")
      writeFileSync(stale, "// no longer shipped\n")
      const staleProblem = `${label(stale)}: embedded, but ${label(c.srcDir)} has no stale.js`

      expect(syncConsumer(c, true)).toEqual([
        `${label(c.sourcePath)}: the shared/safe-clone block differs from plugins/shared/safe-clone.ts`,
        `${label(c.embeddedPath)}: differs from ${label(c.sourcePath)}`,
        `${label(join(c.assetDir, "manifest.json"))}: differs from ${label(manifest)}`,
        staleProblem,
      ])
      expect(readdirSync(c.assetDir).sort()).toEqual(["embed.go", "stale.js"])

      expect(syncConsumer(c, false)).toEqual([staleProblem])
      expect(readFileSync(c.embeddedPath, "utf8")).toBe(synced(c.sourcePath))
      expect(readFileSync(join(c.assetDir, "manifest.json"), "utf8")).toBe("{}\n")
      expect(existsSync(join(c.assetDir, "beacon.test.ts"))).toBe(false)

      rmSync(stale)
      expect(syncConsumer(c, true)).toEqual([])
    })

    test("check fails on a shipped file that does not parse", () => {
      const c = plugin("unparseable", "beacon.js", ["safe-clone"])
      writeFileSync(c.sourcePath, `${expectedBlock(canonical, safeClone, c.sourcePath)}\nconst x: string = ""\n`)
      expect(syncConsumer(c, false)).toEqual([])
      const problems = syncConsumer(c, true)
      expect(problems).toHaveLength(1)
      expect(problems[0]).toStartWith(`${label(c.sourcePath)}: does not parse`)
    })

    test("a source that lost a region is neither passed nor embedded", () => {
      const c = plugin("bare", "beacon.ts", ["safe-clone"])
      writeFileSync(c.sourcePath, "function safeClone() {}\n")
      for (const check of [true, false]) {
        expect(syncConsumer(c, check)).toEqual([
          `${label(c.sourcePath)}: no "${safeClone.beginMarker}" ... "${safeClone.endMarker}" region`,
        ])
      }
      expect(readFileSync(c.sourcePath, "utf8")).toBe("function safeClone() {}\n")
      expect(existsSync(c.embeddedPath)).toBe(false)
    })

    test("the command fails on a plugin it does not know rather than skipping it", () => {
      const failed = run("--check", "no-such-beacon")
      expect(failed.exitCode).toBe(1)
      expect(failed.stderr.toString()).toContain("no-such-beacon: not a plugin sync-shared.ts knows")
    })

    afterAll(() => rmSync(dir, { recursive: true, force: true }))
  })

  // The CI step runs every plugin directory's tests, and the installer's Go test walks every asset
  // directory; a plugin missing here would be tested and embedded without its copy being checked.
  test("every plugin directory and every embedded asset directory has a consumer", () => {
    const dirs = (root: string) =>
      readdirSync(root, { withFileTypes: true })
        .filter((entry) => entry.isDirectory())
        .map((entry) => join(root, entry.name))
    const plugins = dirs(pluginsDir).filter((path) => path !== import.meta.dir && existsSync(join(path, "package.json")))
    expect(consumers.map((c) => join(pluginsDir, c.plugin)).sort()).toEqual(plugins.sort())
    expect(consumers.map((c) => c.assetDir).sort()).toEqual(dirs(assetsDir).sort())
  })
})
