# Codec differential

Compares how `gateway/llm/codec` reads a model call with how the providers and the official
SDKs read it. `results.md` holds the last run.

## Requests (providers, costs a few cents)

Each variant in `variants.go` is a body built around one ambiguity (a duplicated or
case-variant member, NaN, a `stream` that is not a boolean, a BOM or UTF-16 body, escaped
member names, unusual nesting), with one unambiguous reference body per interpretation. The
provider's reading is the reference whose token count equals the variant's: Anthropic
`POST /v1/messages/count_tokens` (free), OpenAI Responses `POST /v1/responses/input_tokens`
(free), Chat Completions `usage.prompt_tokens` with `max_tokens: 1`. A few variants also go to
the call endpoints (Anthropic `/v1/messages` with `max_tokens: 1` on `claude-haiku-4-5`), and
`stream` variants check whether the reply streams. Path variants post `{}` to a path: 400 or
307 is a model route, 404 none, and `codec.Detect` must name every model route.

Provider keys come from the standard `ANTHROPIC_API_KEY` and `OPENAI_API_KEY` environment
variables. `provider_app.py` passes them to a Modal function as a secret, so the calls run there,
and returns only statuses, token counts, short reply text and redacted error messages.

    ANTHROPIC_API_KEY=... OPENAI_API_KEY=... MODAL=~/.local/bin/modal gateway/scripts/differential/run.sh

writes `out/calls.json`, `out/provider.json` and `out/report.md` (out/ is not committed). A run
is ~280 calls, almost all free: about 25 one-token Haiku calls (well under $0.01). To compare
with an older codec, copy the `.go` files into a worktree of that commit and run
`go run ./scripts/differential compare <provider.json>` there.

Chat Completions checks quota before it validates a body, so with an account without credits
every Chat variant reads `untested (no quota)`; rerun `run.sh` once the key has credits.

## Streamed replies (offline, free)

`sdk_streams.py` writes adversarial event streams to `out/streams/` and reassembles each with
the Python SDKs' stream helpers through a mock transport; `sdk_streams.mjs` adds the TypeScript
SDKs' readings; `streams` compares them with `codec.DecodeResponse`:

    python3 -m venv /tmp/sdkvenv && /tmp/sdkvenv/bin/pip install anthropic openai
    mkdir -p /tmp/sdkts && (cd /tmp/sdkts && npm install openai @anthropic-ai/sdk)
    cd gateway
    /tmp/sdkvenv/bin/python scripts/differential/sdk_streams.py scripts/differential/out
    NODE_PATH=/tmp/sdkts/node_modules node scripts/differential/sdk_streams.mjs scripts/differential/out
    go run ./scripts/differential streams scripts/differential/out/sdk.json

The streams the codec tests pin are copied into `gateway/llm/codec/testdata/sdkstreams/`.
