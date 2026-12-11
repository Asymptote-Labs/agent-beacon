// The one source of how a plugin remembers per-call and per-session state without letting it grow
// for the life of the process. Written into each plugin that uses it by `bun run sync`
// (sync-shared.ts); see safe-clone.ts for why the plugins carry copies rather than importing it.
//
// Edit the region here, never in a plugin, then run `bun run sync` in this directory.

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

export { rememberBounded }
