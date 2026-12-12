import { expect, test } from "bun:test"

import { joinModelProvider } from "./model-provider.ts"

// The cases of TestJoinModelProviderRoundTrips in pkg/asymptoteobserve/usage_test.go, plus the
// edges JoinModelProvider's trimming and case folding decide. A plugin that joined differently would
// record a model whose provider reads back other than the Go mappers' for the same call.
test.each([
  ["openrouter", "anthropic/claude-sonnet-4-5", "openrouter/anthropic/claude-sonnet-4-5"],
  ["anthropic", "claude-sonnet-4-5", "anthropic/claude-sonnet-4-5"],
  ["anthropic", "anthropic/claude-sonnet-4-5", "anthropic/claude-sonnet-4-5"],
  ["", "gpt-5", "gpt-5"],
  [undefined, "gpt-5", "gpt-5"],
  ["Anthropic", "anthropic/claude-sonnet-4-5", "anthropic/claude-sonnet-4-5"],
  [" /openrouter/ ", " gpt-5 ", "openrouter/gpt-5"],
  ["/", "gpt-5", "gpt-5"],
  ["anthropic", "  ", ""],
  ["anthropic", "anthropicx/claude", "anthropic/anthropicx/claude"],
  ["a" + "/".repeat(4) + "b/", "m", "a////b/m"],
] as const)("joinModelProvider(%p, %p) = %p", (provider, model, joined) => {
  expect(joinModelProvider(provider, model)).toBe(joined)
})

// A provider is what a runtime sent, so a long run of slashes inside it must cost a pass over it,
// not one per slash.
test("a long run of slashes is trimmed in linear time", () => {
  const provider = "x" + "/".repeat(200_000) + "y" + "/".repeat(200_000)
  const started = performance.now()
  expect(joinModelProvider(provider, "m")).toBe("x" + "/".repeat(200_000) + "y/m")
  expect(performance.now() - started).toBeLessThan(1000)
})
