# perplexity.ai fixtures

Answer streams recorded from www.perplexity.ai on 2026-12-09 with `tools/record-fixtures.ts`,
signed in to a free account, in Auto mode (`model_preference` `turbo`, `mode` `copilot`).

| Stream | Request | What it is |
|---|---|---|
| `auto.sse` | `auto.request.json` | A question asked from the home page: a new thread. |
| `followup-1.sse`, `followup-2.sse` | `followup-1.request.json`, `followup-2.request.json` | A question and a follow-up typed in the same thread, recorded in one window with `--nth 2`. The follow-up's `last_backend_uuid` is the first answer's `backend_uuid`, and both answers carry the same `context_uuid`. |
| `followup-link.sse` | `followup-link.request.json` | A follow-up sent by clicking one of Perplexity's suggested questions (`followup_source` `link`). The answer it follows was not recorded. |

Each `.sse` is the response body as the page received it. The recorder collects it while it
streams, because the page cancels its own request once the answer is in. Each `.request.json`
holds the request's `query_str` and only these `params`: `model_preference`, `mode`,
`search_focus`, `sources`, `query_source`, `followup_source`, `version`, `frontend_uuid` and
`last_backend_uuid`.

## Sanitizing

The raw recordings (`real-*.sse`, `*.meta.json`, `*.page.html`) are git-ignored and never
committed. Before a stream was committed:

- Every value of `backend_uuid`, `context_uuid`, `uuid`, `frontend_uuid`,
  `frontend_context_uuid`, `thread_url_slug`, `cursor`, `rum_session_id` and
  `last_backend_uuid` was replaced by a fake id of the form
  `00000000-0000-4000-8000-<counter>`, everywhere it appears in the stream or the request.
  One mapping covered all the recordings, so an id that matched in the recording still matches.
- `read_write_token`, a capability for the thread, is `FIXTURE-READ-WRITE-TOKEN` in both the
  stream and the follow-up requests. The unit tests check that this value never reaches a turn.
- `telemetry_data`, and the `country`, `region` and `subdomain` fields, were removed.
- Each frame was re-serialized as compact JSON. Frame order, event names and every other field
  are as recorded.

The search results are public web pages: their names, URLs and snippets are left as recorded.

## Re-recording

Perplexity's web protocol is private and has changed before; the ask stream moved from an
`ask_text` answer block to the `workflow_root` workflow (see the header of
`src/adapters/perplexity.ts`). Re-record when the adapter's tests or the live smoke stop
matching the site:

```sh
npm run record:fixtures -- --site perplexity --name real-auto
npm run record:fixtures -- --site perplexity --name real-thread --nth 2   # ask a question, then a follow-up
```

`--executable <path>` drives a Chromium build other than installed Google Chrome. Then sanitize
the recordings as above under the names in the table.
