# Threat Rules — Event field reference

Generated from the Beacon `Event` schema. These are the fields a rule's CEL
expression can reference, bound to the variable `e` (e.g. `e.event.action`).
Field selection is null-safe: an absent sub-object yields the zero value.

Regenerate with `beacon rules fields --markdown > spec/threat-rules/FIELDS.md`.

| Field | Type |
|---|---|
| `e.action.id` | string |
| `e.action.kind` | string |
| `e.action.replay_of` | string |
| `e.approval.decision` | string |
| `e.approval.reason` | string |
| `e.approval.required` | bool |
| `e.branch` | string |
| `e.chat.space_id` | string |
| `e.client.address` | string |
| `e.command.command` | string |
| `e.command.duration_ms` | int |
| `e.command.exit_code` | int |
| `e.command.output` | string |
| `e.command.parsed_commands` | list(asymptoteobserve.ParsedCommand) |
| `e.command.parsed_incomplete` | bool |
| `e.content.bytes` | int |
| `e.content.excerpt_scan.candidates` | int |
| `e.content.excerpt_scan.complete` | bool |
| `e.content.excerpt_scan.plan` | string |
| `e.content.excerpt_scan.scanned` | int |
| `e.content.excerpts` | list(asymptoteobserve.ContentExcerpt) |
| `e.content.hash` | string |
| `e.content.included` | bool |
| `e.content.redacted` | bool |
| `e.content.retention` | string |
| `e.content.truncated` | bool |
| `e.destination.mode` | string |
| `e.destination.status` | string |
| `e.destination.type` | string |
| `e.endpoint.agent_version` | string |
| `e.endpoint.hostname` | string |
| `e.endpoint.os` | string |
| `e.error.type` | string |
| `e.event.action` | string |
| `e.event.category` | string |
| `e.event.fidelity` | string |
| `e.event.id` | string |
| `e.event.kind` | string |
| `e.event.repeat` | bool |
| `e.field_truncated` | bool |
| `e.file.diff` | string |
| `e.file.diff_bytes` | int |
| `e.file.diff_hash` | string |
| `e.file.language` | string |
| `e.file.operation` | string |
| `e.file.path` | string |
| `e.gen_ai.agent.description` | string |
| `e.gen_ai.agent.id` | string |
| `e.gen_ai.agent.name` | string |
| `e.gen_ai.agent.version` | string |
| `e.gen_ai.context.limit_tokens` | int |
| `e.gen_ai.context.used_tokens` | int |
| `e.gen_ai.conversation.id` | string |
| `e.gen_ai.data_source.id` | string |
| `e.gen_ai.embeddings.dimension_count` | int |
| `e.gen_ai.evaluation.explanation` | string |
| `e.gen_ai.evaluation.name` | string |
| `e.gen_ai.evaluation.score.label` | string |
| `e.gen_ai.evaluation.score.value` | double |
| `e.gen_ai.operation.name` | string |
| `e.gen_ai.output.type` | string |
| `e.gen_ai.prompt.name` | string |
| `e.gen_ai.provider.name` | string |
| `e.gen_ai.request.choice_count` | int |
| `e.gen_ai.request.encoding_formats` | list(string) |
| `e.gen_ai.request.frequency_penalty` | double |
| `e.gen_ai.request.max_tokens` | int |
| `e.gen_ai.request.model` | string |
| `e.gen_ai.request.presence_penalty` | double |
| `e.gen_ai.request.seed` | int |
| `e.gen_ai.request.stop_sequences` | list(string) |
| `e.gen_ai.request.stream` | bool |
| `e.gen_ai.request.temperature` | double |
| `e.gen_ai.request.top_k` | double |
| `e.gen_ai.request.top_p` | double |
| `e.gen_ai.response.finish_reasons` | list(string) |
| `e.gen_ai.response.id` | string |
| `e.gen_ai.response.model` | string |
| `e.gen_ai.response.time_to_first_chunk` | double |
| `e.gen_ai.retrieval.query_text` | string |
| `e.gen_ai.system_instructions_text` | string |
| `e.gen_ai.token.type` | string |
| `e.gen_ai.tool.call.arguments_text` | string |
| `e.gen_ai.tool.call.id` | string |
| `e.gen_ai.tool.call.result_text` | string |
| `e.gen_ai.tool.description` | string |
| `e.gen_ai.tool.name` | string |
| `e.gen_ai.tool.type` | string |
| `e.gen_ai.usage.cache_creation.ephemeral_1h_input_tokens` | int |
| `e.gen_ai.usage.cache_creation.input_tokens` | int |
| `e.gen_ai.usage.cache_read.input_tokens` | int |
| `e.gen_ai.usage.cost_usd` | double |
| `e.gen_ai.usage.input_tokens` | int |
| `e.gen_ai.usage.output_tokens` | int |
| `e.gen_ai.usage.reasoning.output_tokens` | int |
| `e.gen_ai.workflow.name` | string |
| `e.handoff.source_harness` | string |
| `e.handoff.source_session_id` | string |
| `e.harness.collection_method` | string |
| `e.harness.compat_source` | string |
| `e.harness.config_path` | string |
| `e.harness.executable_path` | string |
| `e.harness.launch_surface` | string |
| `e.harness.name` | string |
| `e.harness.profile` | string |
| `e.harness.version` | string |
| `e.health.component` | string |
| `e.health.reason` | string |
| `e.health.status` | string |
| `e.jsonrpc.protocol.version` | string |
| `e.jsonrpc.request.id` | string |
| `e.mcp.method.name` | string |
| `e.mcp.protocol.version` | string |
| `e.mcp.resource.uri` | string |
| `e.mcp.server` | string |
| `e.mcp.session.id` | string |
| `e.mcp.tool` | string |
| `e.meeting.id` | string |
| `e.meeting.participants` | list(string) |
| `e.meeting.start` | string |
| `e.meeting.title` | string |
| `e.message` | string |
| `e.model` | string |
| `e.network.actor` | string |
| `e.network.attribution` | string |
| `e.network.decision` | string |
| `e.network.host` | string |
| `e.network.inspection` | string |
| `e.network.method` | string |
| `e.network.path` | string |
| `e.network.port` | int |
| `e.network.protocol.name` | string |
| `e.network.protocol.version` | string |
| `e.network.server_name` | string |
| `e.network.transport` | string |
| `e.origin` | string |
| `e.policy.decision` | string |
| `e.policy.enforcement` | string |
| `e.policy.id` | string |
| `e.policy.name` | string |
| `e.policy.reason` | string |
| `e.product` | string |
| `e.prompt.id` | string |
| `e.prompt.message_id` | string |
| `e.prompt.text` | string |
| `e.repository` | string |
| `e.rpc.response.status_code` | string |
| `e.run.actor` | string |
| `e.run.branch` | string |
| `e.run.commit` | string |
| `e.run.ephemeral` | bool |
| `e.run.event_name` | string |
| `e.run.job` | string |
| `e.run.pr` | string |
| `e.run.pr_number` | string |
| `e.run.provider` | string |
| `e.run.repository` | string |
| `e.run.run_attempt` | string |
| `e.run.run_id` | string |
| `e.run.workflow` | string |
| `e.schema_version` | string |
| `e.sequence` | uint |
| `e.server.address` | string |
| `e.server.port` | int |
| `e.session.id` | string |
| `e.session.working_directory` | string |
| `e.severity` | string |
| `e.share.visibility` | string |
| `e.skill.name` | string |
| `e.system_context.kind` | string |
| `e.system_context.skills` | list(asymptoteobserve.SkillRefInfo) |
| `e.system_context.source` | string |
| `e.timestamp` | string |
| `e.tool.command` | string |
| `e.tool.name` | string |
| `e.tool.path` | string |
| `e.trace.id` | string |
| `e.trace.parent_span_id` | string |
| `e.trace.span_id` | string |
| `e.turn.status` | string |
| `e.user.name` | string |
| `e.user.uid` | string |
| `e.user_agent.name` | string |
| `e.user_agent.version` | string |
| `e.vcs.attribution.changed_files` | int |
| `e.vcs.attribution.matched_files` | int |
| `e.vcs.attribution.method` | string |
| `e.vcs.hook.budget_ms` | int |
| `e.vcs.hook.cut_short` | bool |
| `e.vcs.hook.elapsed_ms` | int |
| `e.vcs.hook.git_spawns` | int |
| `e.vcs.hook.name` | string |
| `e.vcs.hook.phase` | string |
| `e.vcs.hook.phase_elapsed_ms` | int |
| `e.vcs.ref.head.name` | string |
| `e.vcs.ref.head.revision` | string |
| `e.vcs.ref.head.type` | string |
| `e.vcs.repository.url.full` | string |
| `e.vendor` | string |

## Derived fields

These are computed by the engine from the event just before evaluation. They are
never written to or read from the log, so a fixture sets the source field, not these.
A field marked with a spec version needs a rule that declares that version or later.

- `e.command.parsed_commands` (spec v1.2): `command.command` read as a bash command line:
  one entry per command it runs, with the fields in the table below. Other here-document
  bodies and strings are not commands. A declaration is one (spec v2.0):
  `export HISTFILE=/dev/null` has the name `export` and the word `HISTFILE=/dev/null`.
  The first 4096 bytes are read; a cut capture yields the commands before the cut, and
  one that does not parse yields an empty list.
- `e.command.parsed_incomplete` (spec v2.0): true when `command.command` was not read to its end:
  it does not parse, it ends inside a quote, a here-document, a substitution or a compound
  command (as a cut capture does), it is longer than the engine reads, or it names more
  than the engine reads (more than 256 commands, or a brace expansion of thousands of
  words; SPEC gives the bounds).
  `e.command.parsed_commands` then lists the commands before that point only, so a rule
  that concludes something from a command's absence asks this first.
- `e.gen_ai.system_instructions_text`: `gen_ai.system_instructions` as text: the `content` of each
  `text` part, one per line (a bare string as is), when content was retained. These are
  runtime-provided instructions such as a skill index, never operator prompt text.
  Each part is capped at 4096 bytes and secret-redacted like other retained text; empty otherwise.
- `e.gen_ai.tool.call.arguments_text` (spec v2.2): `gen_ai.tool.call.arguments` as text, only on an event that names
  the MCP tool it calls (`mcp.server` or `mcp.tool`) and whose content was retained: the
  events a rule on `mcp.server` and `mcp.tool` reads, so a rule on both fires as often.
  The JSON text a runtime wrote and the object a hook kept read alike: decoded and encoded
  again compactly, keys sorted, without HTML escaping; text that is not JSON as is.
  Each string value is capped at 4096 bytes and secret-redacted, so padding hides no member;
  the whole is capped at 65536 bytes. Empty otherwise, and on an event too large to write
  whole, which holds its arguments back and sets `field_truncated`: a rule that must not
  miss a call's arguments also matches an MCP call with `field_truncated` set.
- `e.gen_ai.tool.call.result_text`: `gen_ai.tool.call.result` as text, only on read-type tool
  results (`file.read`, `mcp.tool_invoked`, MCP-named tools, web fetch/search tools, MCP
  resource tools (`read_mcp_resource`, `list_mcp_resources`, `list_mcp_resource_templates`,
  `ReadMcpResourceTool`, `ListMcpResourcesTool`),
  the language-server tool `LSP`, skill loaders (`skill`, `read_skill`), a `tool.path` that is an http(s) URL) whose content was
  retained. String leaves of an
  object or list result are joined one per line;
  content blocks in a list contribute their text without metadata or encoded bytes.
  Capped at 4096 bytes and secret-redacted like other retained text; empty otherwise.

### Fields of a parsed command

Each entry of `e.command.parsed_commands`.

| Field | Type | Spec | Meaning |
|---|---|---|---|
| `name` | string | v1.2 | The base name of the command after its wrappers (`sudo`, `env`, `exec`, `timeout`, `uv run` and the like); "" when it is unknown. |
| `argv` | list(string) | v1.2 | Every word, wrappers included, as the shell passes it on; "" for a word whose value depends on an expansion, a glob or `~`. |
| `argv_raw` | list(string) | v1.2 | Every word, wrappers included, as written. |
| `args` | string | v2.0 | The words after the name, one per line, so `c.args.matches("(?m)^auth\ntoken$")` asks for two whole words that follow each other. |
| `env` | map(string, string) | v1.2 | The `NAME=value` assignments before the command; "" for an unknown value. |
| `file_effects` | list({path, op}) | v1.2 | The files it evidently writes, and how (`op`), where the path's value is known. |
| `file_writes` | list({path, op}) | v2.0 | The files it writes, and how, each path as written, so a write to `~/.bashrc` or `$HOME/.netrc`, which `file_effects` leaves out, is listed. A download's output file and the destination of `scp` and `rsync` are writes, and so is the directory an archive or a clone lands in, written with a trailing slash. |
| `cwd` | string | v2.0 | The directory the command runs in when the line changed into it before the command, as a literal path with a trailing slash (`/tmp/probe/`), in line order and in the shell the command runs in, so a `cd` inside `( .. )`, `$( .. )` or a pipeline stage does not reach past it; "" when the line has not changed directory or where to is unknown. |
| `file_reads` | list({path, via}) | v2.0 | The files whose content it takes in, each path as written without its quotes (`~/.aws/credentials`, `$HOME/.netrc`). `via` is `direct` for a file it opens, `stdin` for one that reaches its standard input by a redirection or a pipe, `argument` for one a substitution or a variable writes into its words. |
| `script_sends` | list(string) | v2.0 | The paths an inline python, node, bun, deno, ruby or php script sends over the network: opened inside a call that sends, or held by a variable used there. Headers, credentials and URL parameters are not data. Each is also one of `file_reads`. |
| `socket_redirects` | list({path, op}) | v2.0 | Its redirections to or from bash's `/dev/tcp/host/port` and `/dev/udp/host/port`, also through a descriptor an earlier `exec` opened; `op` is `write`, `read` or `readwrite`. |
| `package_installs` | list({ecosystem, spec, name, version, source, registry}) | v2.3 | The packages it asks a package manager to install by name, each `{ecosystem, spec, name, version, source, registry}`: npm, pnpm, yarn and bun adding a package, pip, uv, poetry and pipx installing one, `cargo add`/`install`, `go get`/`install`. `ecosystem` is `npm`, `pypi`, `cargo` or `golang`; `source` is `registry`, `git`, `url` or `path`; `registry` is the registry or index the command names. An install from a manifest or lockfile names none. |
| `pipeline` | int | v1.2 | Identifies the command's pipeline: the stages of one pipeline share it. |
| `stage` | int | v1.2 | The command's 0-based position in its pipeline. |
| `earlier_stages` | list(int) | v2.0 | The indexes, in this list, of the commands at earlier stages of its pipeline. A rule about two stages of a pipeline asks these and `later_stages`, not every command of the line. |
| `later_stages` | list(int) | v2.0 | The indexes, in this list, of the commands at later stages of its pipeline: `c.later_stages.exists(i, e.command.parsed_commands[i].name == "sh")`. |
| `nested` | bool | v1.2 | Inside `$(...)`, `<(...)`, a shell's script, or what a carrier or an inline script runs. |
| `runs_read` | bool | v2.0 | True when the command hands a command line to another program and that command line was read to its end, so its commands follow it in the list: a shell's `-c` text, the here-document it reads or the literal script a pipe sends it, the command of `xargs`, `find -exec`, `ssh host`, `docker exec`, `kubectl exec --`, `su -c`, `eval`, `watch` and `trap`, and the command behind `sudo -i` or `env -C`. Never for an interpreter, though the commands its inline script runs through `os.system("..")` and the like are listed. |
| `span` | string | v2.0 | The part of the line that can decide what the command runs, for a rule that must match text because the command is a program it cannot see into: its own words, redirections and here-documents, with the earlier stages of its pipeline and the commands before it that wrote a file, the line from its start when a variable the line may have set reaches it, and the loop or the line when it is in a loop or a function. |
