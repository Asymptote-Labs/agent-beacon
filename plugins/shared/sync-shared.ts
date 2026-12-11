// sync-shared writes each block of shared source in this directory into every plugin that runs it,
// and checks that each copy still matches.
//
//   bun sync-shared.ts                     write every plugin source and its embedded copy
//   bun sync-shared.ts --check             fail if any plugin source or embedded copy differs
//   bun sync-shared.ts src/beacon.ts       write one plugin source (a plugin's `bun run sync`)
//   bun sync-shared.ts --check src/beacon.ts
//
// The plugins cannot import shared code: each installs as one self-contained file its runtime loads
// directly. So each shared file here holds one region between `// BEGIN shared/<name>` and
// `// END shared/<name>` markers, which is the source, and each plugin carries a generated copy of
// every region it uses between the same markers. TypeScript plugins get a region verbatim.
// OpenClaw's plugin is JavaScript, so its copy has the region's type annotations removed by the
// exact line rewrites listed with each block below -- deliberately not a transpiler, whose output
// (comments dropped, statements reflowed) would change with the Bun version and make the check
// flaky.

import { existsSync, readFileSync, writeFileSync } from "node:fs"
import { join, relative, resolve } from "node:path"

export const pluginsDir = resolve(import.meta.dir, "..")
export const repoRoot = resolve(pluginsDir, "..")
const assetsDir = join(repoRoot, "cli/beacon/internal/endpoint/hooks/assets")

type Rewrites = ReadonlyArray<readonly [string, string]>

// Every shared region, by the name its markers carry and its file in this directory carries. A
// block's jsRewrites are the only TypeScript in its region, and what each becomes in JavaScript.
// Each must match exactly one line, so an edit that adds a type annotation anywhere else in a block
// a JavaScript plugin uses, or changes one of these lines, fails the sync instead of writing
// TypeScript into a .js file. A block no JavaScript plugin uses needs none.
const blockList = [
  {
    name: "safe-clone",
    jsRewrites: [
      [
        "function safeClone(value: unknown, depth = 0, seen = new WeakSet<object>()): unknown {",
        "function safeClone(value, depth = 0, seen = new WeakSet()) {",
      ],
      ["    const out: Record<string, unknown> = {}", "    const out = {}"],
    ],
  },
  {
    name: "send-to-beacon",
    jsRewrites: [
      ["function hookRecorded(reply: string): boolean {", "function hookRecorded(reply) {"],
      ["    const parsed: unknown = JSON.parse(reply)", "    const parsed = JSON.parse(reply)"],
      ["  payload: Record<string, unknown>,", "  payload,"],
      ["  log: (message: string, extra?: unknown) => unknown,", "  log,"],
      ["): Promise<boolean> {", ") {"],
      ["    return await new Promise<boolean>((resolve) => {", "    return await new Promise((resolve) => {"],
      ["      const done = (recorded: boolean) => {", "      const done = (recorded) => {"],
      ['      child.stdout?.on("data", (chunk: Buffer) => {', '      child.stdout?.on("data", (chunk) => {'],
      ['      child.on("close", (code: number | null) => {', '      child.on("close", (code) => {'],
    ],
  },
  {
    name: "bounded-map",
    jsRewrites: [
      [
        "function rememberBounded<K, V>(map: Map<K, V>, key: K, value: V, limit: number) {",
        "function rememberBounded(map, key, value, limit) {",
      ],
    ],
  },
  { name: "session-identity", jsRewrites: [] },
  { name: "pending-calls", jsRewrites: [] },
] as const satisfies ReadonlyArray<{ name: string; jsRewrites: Rewrites }>

export type BlockName = (typeof blockList)[number]["name"]

export interface Block {
  name: BlockName
  beginMarker: string
  endMarker: string
  canonicalPath: string
  jsRewrites: Rewrites
}

export const blocks: ReadonlyArray<Block> = blockList.map((block) => ({
  name: block.name,
  beginMarker: `// BEGIN shared/${block.name}`,
  endMarker: `// END shared/${block.name}`,
  canonicalPath: join(import.meta.dir, `${block.name}.ts`),
  jsRewrites: block.jsRewrites,
}))

export function block(name: BlockName): Block {
  return blocks.find((b) => b.name === name)!
}

// Every plugin, the shared blocks it carries, and the copy of it embedded in the beacon binary.
// The pending-calls block calls rememberBounded and the send-to-beacon block calls safeClone, so a
// plugin carrying either also carries the block it depends on.
export const consumers = [
  { plugin: "amp-beacon", source: "src/beacon.ts", embedded: "amp/beacon.ts", blocks: ["safe-clone", "send-to-beacon"] },
  { plugin: "cline-beacon", source: "src/beacon.ts", embedded: "cline/beacon.ts", blocks: ["safe-clone", "send-to-beacon"] },
  {
    plugin: "omo-beacon",
    source: "src/beacon.ts",
    embedded: "omo/beacon.ts",
    blocks: ["safe-clone", "send-to-beacon", "session-identity", "bounded-map", "pending-calls"],
  },
  {
    plugin: "omp-beacon",
    source: "src/beacon.ts",
    embedded: "omp/beacon.ts",
    blocks: ["safe-clone", "send-to-beacon", "session-identity", "bounded-map", "pending-calls"],
  },
  {
    plugin: "openclaw-beacon",
    source: "src/beacon.js",
    embedded: "openclaw/beacon.js",
    blocks: ["safe-clone", "send-to-beacon", "bounded-map"],
  },
  {
    plugin: "opencode-beacon",
    source: "src/beacon.ts",
    embedded: "opencode/beacon.ts",
    blocks: ["safe-clone", "send-to-beacon", "bounded-map"],
  },
  {
    plugin: "pi-beacon",
    source: "src/beacon.ts",
    embedded: "pi/beacon.ts",
    blocks: ["safe-clone", "send-to-beacon", "session-identity"],
  },
  {
    plugin: "prime-beacon",
    source: "src/beacon.ts",
    embedded: "prime/beacon.ts",
    blocks: ["safe-clone", "send-to-beacon", "session-identity"],
  },
].map((entry) => ({
  ...entry,
  blocks: entry.blocks as BlockName[],
  sourcePath: join(pluginsDir, entry.plugin, entry.source),
  embeddedPath: join(assetsDir, entry.embedded),
}))

// extractBlock returns the region from the block's begin marker through its end marker, or throws
// when the markers are missing, repeated, or out of order.
export function extractBlock(source: string, block: Block, label = "source"): string {
  const { start, end } = blockBounds(source, block, label)
  return source.slice(start, end)
}

function blockBounds(source: string, block: Block, label: string): { start: number; end: number } {
  const { beginMarker, endMarker } = block
  const start = source.indexOf(beginMarker)
  const endAt = source.indexOf(endMarker)
  if (start < 0 || endAt < 0) {
    throw new Error(`${label}: no "${beginMarker}" ... "${endMarker}" region`)
  }
  if (source.indexOf(beginMarker, start + 1) >= 0 || source.indexOf(endMarker, endAt + 1) >= 0) {
    throw new Error(`${label}: the shared/${block.name} markers appear more than once`)
  }
  if (endAt < start) throw new Error(`${label}: "${endMarker}" comes before "${beginMarker}"`)
  return { start, end: endAt + endMarker.length }
}

// toJavaScript applies a block's jsRewrites to its TypeScript region.
export function toJavaScript(text: string, block: Block): string {
  const lines = text.split("\n")
  for (const [ts, js] of block.jsRewrites) {
    const hits = lines.flatMap((line, index) => (line === ts ? [index] : []))
    if (hits.length !== 1) {
      throw new Error(
        `${block.name}.ts: expected exactly one line ${JSON.stringify(ts)} to strip for JavaScript, ` +
          `found ${hits.length}; update the ${block.name} jsRewrites in sync-shared.ts`,
      )
    }
    lines[hits[0]] = js
  }
  return lines.join("\n")
}

// expectedBlock is the region a plugin file must carry, given the canonical region.
export function expectedBlock(canonical: string, block: Block, targetPath: string): string {
  return targetPath.endsWith(".js") ? toJavaScript(canonical, block) : canonical
}

// replaceBlock returns source with the block's region replaced by text. Everything outside the
// markers is left byte for byte as it was.
export function replaceBlock(source: string, block: Block, text: string, label = "source"): string {
  const { start, end } = blockBounds(source, block, label)
  return source.slice(0, start) + text + source.slice(end)
}

export function canonicalBlock(block: Block): string {
  return extractBlock(readFileSync(block.canonicalPath, "utf8"), block, relative(repoRoot, block.canonicalPath))
}

// blocksFor names the blocks a file must carry: its plugin's list for a plugin source or embedded
// copy, and otherwise every block whose begin marker the file contains. A file that is neither has
// no region to sync, which is an error rather than nothing to do: a plugin source that lost its
// markers would otherwise pass the check.
export function blocksFor(path: string, source: string): Block[] {
  const consumer = consumers.find((c) => c.sourcePath === path || c.embeddedPath === path)
  if (consumer) return consumer.blocks.map(block)
  const found = blocks.filter((b) => source.includes(b.beginMarker))
  if (found.length === 0) {
    throw new Error(`${relative(repoRoot, path)}: no "// BEGIN shared/<name>" region`)
  }
  return found
}

// syncFile rewrites one plugin file's regions, or in check mode describes each that drifted.
// Returns the problems found; empty when the file already matches or has just been rewritten.
export function syncFile(path: string, check: boolean): string[] {
  const label = relative(repoRoot, path)
  const source = readFileSync(path, "utf8")
  let next = source
  const drift: string[] = []
  for (const b of blocksFor(path, source)) {
    const before = next
    next = replaceBlock(next, b, expectedBlock(canonicalBlock(b), b, path), label)
    if (next !== before) drift.push(`${label}: the shared/${b.name} block differs from plugins/shared/${b.name}.ts`)
  }
  if (check || next === source) return check ? drift : []
  writeFileSync(path, next)
  return []
}

function main(argv: string[]): number {
  const check = argv.includes("--check")
  const files = argv.filter((arg) => arg !== "--check").map((arg) => resolve(arg))
  const targets = files.length > 0
    ? files
    : consumers.flatMap(({ sourcePath, embeddedPath }) => [sourcePath, embeddedPath])

  const drift: string[] = []
  for (const path of targets) {
    if (!existsSync(path)) {
      drift.push(`${relative(repoRoot, path)}: no such file`)
      continue
    }
    try {
      drift.push(...syncFile(path, check))
    } catch (err) {
      drift.push(err instanceof Error ? err.message : String(err))
    }
  }
  if (drift.length === 0) return 0
  for (const line of drift) console.error(line)
  if (check) {
    console.error(
      `Edit shared code only in plugins/shared/<block>.ts, then run \`bun run sync\` in ` +
        `${relative(process.cwd(), import.meta.dir) || "."} to rewrite every plugin.`,
    )
  }
  return 1
}

if (import.meta.main) process.exit(main(process.argv.slice(2)))
