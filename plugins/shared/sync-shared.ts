// sync-shared writes each block of shared source in this directory into every plugin that runs it,
// copies every plugin's shipped files to the copies the beacon binary embeds, and checks that each
// copy still matches.
//
//   bun sync-shared.ts                     write every plugin and its embedded copy
//   bun sync-shared.ts --check             fail if any plugin or embedded copy differs, or any
//                                          shared or plugin source does not parse
//   bun sync-shared.ts amp-beacon          write one plugin (its `bun run sync`)
//   bun sync-shared.ts --check amp-beacon  check one plugin (its `bun run check`)
//
// The plugins cannot import shared code: each installs as one self-contained file its runtime loads
// directly. So each shared file here holds one region between `// BEGIN shared/<name>` and
// `// END shared/<name>` markers, which is the source, and each plugin carries a generated copy of
// every region it uses between the same markers. TypeScript plugins get a region verbatim.
// OpenClaw's plugin is JavaScript, so its copy has the region's type annotations removed by the
// exact line rewrites listed with each block below -- deliberately not a transpiler, whose output
// (comments dropped, statements reflowed) would change with the Bun version and make the check
// flaky.

import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs"
import { join, relative, resolve } from "node:path"

export const pluginsDir = resolve(import.meta.dir, "..")
export const repoRoot = resolve(pluginsDir, "..")
export const assetsDir = join(repoRoot, "cli/beacon/internal/endpoint/hooks/assets")

type Rewrites = ReadonlyArray<readonly [string, string]>

// Every shared region, by the name its markers carry and its file in this directory carries. A
// block's jsRewrites are the only TypeScript in its region, and what each becomes in JavaScript.
// Each must match exactly one line, so an edit that adds a type annotation anywhere else in a block
// a JavaScript plugin uses, or changes one of these lines, fails the sync instead of writing
// TypeScript into a .js file. A block no JavaScript plugin uses needs none.
const blockList = [
  {
    name: "debug-log",
    jsRewrites: [["function debugLog(message: string, extra?: unknown) {", "function debugLog(message, extra) {"]],
  },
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
  {
    name: "model-provider",
    jsRewrites: [
      [
        "function joinModelProvider(provider: string | undefined, model: string): string {",
        "function joinModelProvider(provider, model) {",
      ],
    ],
  },
  { name: "session-identity", jsRewrites: [] },
  { name: "pending-calls", jsRewrites: [] },
  { name: "extension", jsRewrites: [] },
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

// A plugin as this script syncs and checks it.
export interface Consumer {
  // The plugin's directory under plugins/, which is also the name its scripts pass this script.
  plugin: string
  // The file in srcDir that carries the shared blocks.
  sourcePath: string
  // The blocks sourcePath carries.
  blocks: BlockName[]
  // Where the plugin's shipped files live: every file here but its tests.
  srcDir: string
  // Where the beacon binary embeds a byte-identical copy of each shipped file.
  assetDir: string
  // sourcePath's embedded copy.
  embeddedPath: string
}

// consumer describes a plugin whose shipped files live in `srcDir` and whose embedded copies live in
// `assetDir`.
export function consumer(plugin: string, source: string, blockNames: BlockName[], srcDir: string, assetDir: string): Consumer {
  return {
    plugin,
    sourcePath: join(srcDir, source),
    blocks: blockNames,
    srcDir,
    assetDir,
    embeddedPath: join(assetDir, source),
  }
}

// Every plugin and the shared blocks its source carries. Plugin <name>-beacon ships plugins/<name>-
// beacon/src and the beacon binary embeds it from assets/<name>, the layout the installer's Go test
// walks too. The send-to-beacon block calls safeClone, the session-identity and extension blocks
// call debugLog, the session-identity block calls joinModelProvider, the extension block calls
// sendToBeacon, and the pending-calls block calls rememberBounded, so a plugin carrying any of them
// also carries the block it depends on.
export const consumers: ReadonlyArray<Consumer> = (
  [
    ["amp-beacon", "beacon.ts", ["debug-log", "safe-clone", "send-to-beacon"]],
    ["cline-beacon", "beacon.ts", ["debug-log", "safe-clone", "send-to-beacon"]],
    [
      "omo-beacon",
      "beacon.ts",
      [
        "debug-log",
        "safe-clone",
        "send-to-beacon",
        "model-provider",
        "session-identity",
        "bounded-map",
        "pending-calls",
        "extension",
      ],
    ],
    [
      "omp-beacon",
      "beacon.ts",
      [
        "debug-log",
        "safe-clone",
        "send-to-beacon",
        "model-provider",
        "session-identity",
        "bounded-map",
        "pending-calls",
        "extension",
      ],
    ],
    ["openclaw-beacon", "beacon.js", ["debug-log", "safe-clone", "send-to-beacon", "model-provider", "bounded-map"]],
    ["opencode-beacon", "beacon.ts", ["safe-clone", "send-to-beacon", "model-provider", "bounded-map"]],
    [
      "pi-beacon",
      "beacon.ts",
      ["debug-log", "safe-clone", "send-to-beacon", "model-provider", "session-identity", "extension"],
    ],
    [
      "prime-beacon",
      "beacon.ts",
      ["debug-log", "safe-clone", "send-to-beacon", "model-provider", "session-identity", "extension"],
    ],
  ] as const satisfies ReadonlyArray<readonly [string, string, ReadonlyArray<BlockName>]>
).map(([plugin, source, blockNames]) =>
  consumer(
    plugin,
    source,
    [...blockNames],
    join(pluginsDir, plugin, "src"),
    join(assetsDir, plugin.replace(/-beacon$/, "")),
  )
)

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

// syncFile rewrites the given blocks' regions in one plugin file, or in check mode describes each
// that drifted. Returns the problems found; empty when the file already matches or has just been
// rewritten. A file missing one of the regions throws rather than passing: a plugin source that
// lost its markers would otherwise carry a stale copy nothing checks.
export function syncFile(path: string, fileBlocks: ReadonlyArray<Block>, check: boolean): string[] {
  const label = relative(repoRoot, path)
  const source = readFileSync(path, "utf8")
  let next = source
  const drift: string[] = []
  for (const b of fileBlocks) {
    const before = next
    next = replaceBlock(next, b, expectedBlock(canonicalBlock(b), b, path), label)
    if (next !== before) drift.push(`${label}: the shared/${b.name} block differs from plugins/shared/${b.name}.ts`)
  }
  if (check || next === source) return check ? drift : []
  writeFileSync(path, next)
  return []
}

// shippedFiles names the files a plugin installs: everything in its source directory but its tests.
export function shippedFiles(c: Consumer): string[] {
  return readdirSync(c.srcDir).filter((name) => !/\.test\.[cm]?[jt]s$/.test(name)).sort()
}

// unparseable describes a JavaScript or TypeScript file Bun cannot parse, or returns "". Parsed
// here rather than with `bun build` per file, so a new shared or plugin file is covered without a
// list of file names to keep beside this script's.
function unparseable(path: string): string {
  const loader = /\.[cm]?ts$/.test(path) ? "ts" : /\.[cm]?js$/.test(path) ? "js" : undefined
  if (!loader) return ""
  try {
    new Bun.Transpiler({ loader }).transformSync(readFileSync(path, "utf8"))
    return ""
  } catch (err) {
    return `${relative(repoRoot, path)}: does not parse: ${err instanceof Error ? err.message : String(err)}`
  }
}

// syncConsumer writes the plugin's shared blocks into its source and copies every shipped file to
// its embedded copy, or in check mode describes every difference without writing. An embedded file
// with no source is reported in both modes rather than deleted: it is either a file somebody forgot
// to add to the plugin or one somebody forgot to stop embedding, and only they know which.
export function syncConsumer(c: Consumer, check: boolean): string[] {
  const problems: string[] = []
  if (!existsSync(c.sourcePath)) return [`${relative(repoRoot, c.sourcePath)}: no such file`]
  try {
    problems.push(...syncFile(c.sourcePath, c.blocks.map(block), check))
  } catch (err) {
    // A source whose regions cannot be located is not copied anywhere.
    return [err instanceof Error ? err.message : String(err)]
  }
  const shipped = shippedFiles(c)
  for (const name of shipped) {
    const source = join(c.srcDir, name)
    const embedded = join(c.assetDir, name)
    if (check) {
      const parse = unparseable(source)
      if (parse) problems.push(parse)
    }
    const content = readFileSync(source)
    if (existsSync(embedded) && content.equals(readFileSync(embedded))) continue
    if (check) {
      problems.push(`${relative(repoRoot, embedded)}: differs from ${relative(repoRoot, source)}`)
    } else {
      writeFileSync(embedded, content)
    }
  }
  for (const name of existsSync(c.assetDir) ? readdirSync(c.assetDir) : []) {
    if (name.endsWith(".go") || shipped.includes(name)) continue
    problems.push(`${relative(repoRoot, join(c.assetDir, name))}: embedded, but ${relative(repoRoot, c.srcDir)} has no ${name}`)
  }
  return problems
}

function main(argv: string[]): number {
  const check = argv.includes("--check")
  const names = argv.filter((arg) => arg !== "--check")
  const problems = names
    .filter((name) => !consumers.some((c) => c.plugin === name))
    .map((name) => `${name}: not a plugin sync-shared.ts knows; it knows ${consumers.map((c) => c.plugin).join(", ")}`)
  const targets = names.length > 0 ? consumers.filter((c) => names.includes(c.plugin)) : consumers
  if (check && names.length === 0) {
    for (const b of blocks) {
      const parse = unparseable(b.canonicalPath)
      if (parse) problems.push(parse)
    }
  }
  for (const c of targets) problems.push(...syncConsumer(c, check))
  if (problems.length === 0) return 0
  for (const line of problems) console.error(line)
  if (check) {
    console.error(
      `Edit shared code only in plugins/shared/<block>.ts, then run \`bun run sync\` in ` +
        `${relative(process.cwd(), import.meta.dir) || "."} to rewrite every plugin and embedded copy.`,
    )
  }
  return 1
}

if (import.meta.main) process.exit(main(process.argv.slice(2)))
