// The one source of how a plugin whose runtime reports the provider and the model apart joins them
// into the one model string Beacon records. Written into each plugin that does by `bun run sync`
// (sync-shared.ts); see safe-clone.ts for why the plugins carry copies rather than importing it.
//
// It is asymptoteobserve.JoinModelProvider (pkg/asymptoteobserve/model.go) in TypeScript, so a model
// a plugin sends reads back through SplitModelProvider as the same model and provider a Go mapper
// records for the same call. model-provider.test.ts holds the Go function's cases.
//
// Edit the region here, never in a plugin, then run `bun run sync` in this directory.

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

export { joinModelProvider }
