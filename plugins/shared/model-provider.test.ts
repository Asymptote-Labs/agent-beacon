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
] as const)("joinModelProvider(%p, %p) = %p", (provider, model, joined) => {
  expect(joinModelProvider(provider, model)).toBe(joined)
})
