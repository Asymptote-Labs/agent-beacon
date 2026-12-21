# beacon-netd

`netproxy/` is a Go module for `beacon-netd`, a small proxy that runs on the laptop and reads the
conversations desktop AI apps (Claude desktop, Granola, and AI chat sites in any browser) have
with their servers, for apps that offer Beacon no hooks, plugin or session store to read.

It reads Claude chats, from the Claude desktop app and from claude.ai in a browser, ChatGPT
chats, from the ChatGPT desktop app and from chatgpt.com in a browser, Granola's questions about a
meeting, and Perplexity and Gemini in a browser, and writes Beacon events. Installed, it runs as a root launchd daemon from a settings file and appends to
Beacon's runtime log; run by hand, it is a development build that writes events to a file or
stdout.

## How it works

- **The PAC file.** macOS and browsers ask a proxy auto-config script, for every connection, whether
  to use a proxy. The proxy serves one at `/proxy.pac` that sends HTTPS for the listed hosts to
  `127.0.0.1:<port>` and everything else direct. Its answer for a listed host is
  `PROXY 127.0.0.1:<port>; DIRECT`, so when nothing listens on the port, apps connect directly. The
  PAC file is itself fetched from the port, so whatever listens there decides where every site
  goes: on macOS and Linux the service manager holds the socket across restarts, and on Windows
  `enable` creates a persistent TCP port reservation (`CreatePersistentTcpPortReservation`) so
  unprivileged processes cannot claim the port while `BeaconNetd` is stopped or upgrading (doctor
  also reports a port held by anything but `BeaconNetd`).
- **CONNECT.** An app asks the proxy to connect it to `host:443`. Hosts that are not on the list,
  and any other port, are refused, so the proxy cannot be used to reach anything else, including
  services on this machine.
- **Decryption.** For a listed host the proxy completes the app's TLS handshake itself, with a
  certificate signed on the spot by a certificate authority created on this machine (`ca/`), and
  opens its own TLS connection to the real host. The app accepts that certificate only because
  the system has been told to trust the local CA. The CA key stays in a directory only its owner can
  read (on Windows: a protected access list naming only SYSTEM, Administrators and the account
  beacon-netd runs as, owned by one of them; links and junctions are refused). The CA signs TLS server certificates only, only for the listed hosts and never for an IP
  address (name constraints macOS enforces), so its key cannot be used to impersonate any other
  site.
- **Relay.** Requests and replies are passed through unchanged, over HTTP/1.1 or HTTP/2. Streamed
  replies (server-sent events) are forwarded piece by piece as they arrive, and WebSocket
  connections are relayed byte for byte. A request on a listed host's connection must be for that
  host.
- **Which app.** For each connection the proxy asks the kernel which account owns the app's end
  and, on macOS and Windows, which process uses it, then reads that process's program path (and on
  Windows its MSIX package family) (`attribution/`). None of it is the app's own claim. A program
  inside `Claude.app`, in the `Claude_pzs8sxrjxfjjc` package, or in Claude's older
  `AnthropicClaude\app-<version>` install is the desktop app, never the Claude Code agent Claude
  keeps under a `claude-code` directory; anything else is the site in a browser.
- **Tap.** A copy of each request body, reply body and WebSocket message (reassembled and
  decompressed) goes to a `proxy.Tap`. A tap that fails or panics stops observing; the relay
  carries on.
- **Holding a prompt.** A tap can ask to see a request's whole body before it is forwarded (a
  `proxy.Gate`). The Claude adapter does this for the request that sends a prompt, so it has the
  prompt before any of the reply arrives. This is also where a policy could refuse a prompt; this
  build allows every one (`policy.AllowAll`) and makes no network request of its own.
- **Reading the chat.** On claude.ai, `adapter/claude` reads the JSON prompt and server-sent
  reply on a single `completion` or `retry_completion` POST. The URL names the conversation.
  An empty prompt on either route records just the reply. On clients using
  Connect, the prompt comes from `PerformAction` and the reply from `StreamTimeline`. Both
  paths record reasoning summaries and tool calls, and only follow sends from this machine.
  chatgpt.com sends a prompt as JSON and the reply as a gzip-compressed event stream in OpenAI's
  delta encoding (v1); `adapter/chatgpt` follows the same handoff (a resumed stream) and cut-off
  (a stream a background tab cancels, finished by the conversation's JSON) cases as the browser
  extension. www.perplexity.ai streams an answer as server-sent events whose blocks are JSON
  Patch operations against documents; `adapter/perplexity` applies them as the browser extension
  does. gemini.google.com streams answers over a WebChannel on `geminiweb-pa.clients6.google.com`
  whose messages are base64 protobuf, paired with the prompt from a separate uplink request by the
  channel's session and the account; `adapter/gemini` reads them, and the older StreamGenerate
  call, in Google's length-prefixed frames. grok.com sends a prompt as JSON (`message`) and the
  answer as concatenated or newline-delimited JSON objects under `/rest/app-chat/...`;
  `adapter/grok` reads them. Grok Bot.app's agent traffic uses Cursor hosts and is not decrypted.
  `adapter/stream` decodes a compressed body (gzip, deflate, brotli, zstd) on a goroutine of its
  own, behind a bounded queue, so the relay never waits for it.
- **Events.** `emit/` writes `prompt.submitted`, `agent.reasoning`, `tool.invoked` (or
  `mcp.tool_invoked` with its `mcp` server and tool) and `agent.message`, shaped as the browser
  extension's chats are, with
  `harness.collection_method` `proxy`, the account that owns the connection as `user`, and the
  conversation as the session. Never headers, cookies or whole bodies. Writing happens apart from
  the relay, so a slow disk drops events rather than slowing apps down.
- **What one account can make it hold.** Any account can connect, and the daemon runs as root,
  so a request body held for a Gate counts against a budget per account and in all (room for
  four of the largest checked bodies per account, about 16 MiB, and four accounts' in all; a
  hold reserves its whole size before reading any of it, so requests never wait on one another
  while each keeps part of the budget; past it an HTTP/1 request waits for room up to the hold's
  idle timeout, and an HTTP/2 one, whose unread body would use up the receive window its
  connection's other requests share, is answered at once; either is otherwise answered 503, never forwarded unchecked, so one account cannot push
  others' prompts past a policy), a held body
  that stalls for 30 seconds ends its request, and an account may have at most 128 connections
  open through the proxy (`proxy/limits.go`).
- **Its port.** Installed, launchd binds the port as root and holds it for as long as the job is
  loaded; beacon-netd takes the socket over when it starts (`launchd/`). The proxy settings of
  every account point at that port, so it is never free for another account to take, not even
  while beacon-netd restarts or is upgraded. On Windows `enable` creates a persistent TCP port
  reservation (`CreatePersistentTcpPortReservation`) that stays in place across stops, crashes,
  and MSI upgrades, and beacon-netd binds the port with `SIO_ASSOCIATE_PORT_RESERVATION` and
  `SO_EXCLUSIVEADDRUSE` under the `BeaconNetd` Windows service: stopping the service closes the
  proxy as SIGTERM does elsewhere.
- **Unread traffic is recorded too.** An app refusing the certificate is a `proxy.bypassed` event,
  and chat traffic an adapter cannot read is a `proxy.chat_unrecorded` event (at most one an hour
  per app and reason), so a gap in what is recorded shows in the log.
- **Bypass.** When an app refuses the proxy's certificate (it pins the vendor's own, or has not
  picked up the local CA yet), that host is tunneled without decryption for that app, run by that
  account, for 24 hours. Other apps, and the same app run by other accounts, are still read. Both
  the account and the program must be identified to record a bypass; clients whose attribution
  failed are never merged into a shared bypass. Only the TLS alerts that reject a certificate count;
  a client that hangs up or fails for another reason does not.

## Layout

| Path | What it is |
|---|---|
| `ca/` | The local CA: create, load, and sign short-lived certificates per host |
| `proxy/` | Listener, PAC file, host list, tunnel, decryption, relay, tap, gate and WebSocket frame reader |
| `attribution/` | The account, process and program behind each connection |
| `wire/` | Protobuf messages read field by field, and Connect streams in both framings |
| `adapter/` | Prompts and replies, independent of any app |
| `adapter/claude/` | Claude chats from claude.ai traffic |
| `adapter/chatgpt/` | ChatGPT chats from chatgpt.com traffic |
| `adapter/granola/` | Granola's questions about a meeting, from stream.api.granola.ai traffic |
| `adapter/perplexity/` | Perplexity questions and answers from www.perplexity.ai traffic |
| `adapter/gemini/` | Gemini chats from gemini.google.com and its WebChannel's traffic |
| `adapter/grok/` | Grok chats from grok.com traffic |
| `adapter/stream/` | Content-Encoding decoding and server-sent events, off the relay |
| `policy/` | Where a build could refuse a prompt; `AllowAll` here |
| `emit/` | Beacon events for each turn, written as JSON lines |
| `launchd/` | Takes over the socket launchd holds for the job |
| `cmd/beacon-netd/` | The daemon: installed (`--config`, `init`) or for development (flags) |
| `internal/` | Made-up traffic of each app and fake servers, for tests |
| `e2e/` | The real proxy between real TLS clients and fake upstream servers on loopback |

## Installed

`beacon endpoint proxy` writes a settings file and runs `beacon-netd init --config <file>`, which
creates the CA for the listed hosts and prints its certificate's path and fingerprints for the
CLI to trust. The launchd job then runs `beacon-netd --config <file>`:

```json
{
  "hosts": ["claude.ai", "chatgpt.com"],
  "ca_dir": "/Library/Application Support/Beacon/Endpoint/netd/ca",
  "log_path": "/var/log/beacon-agent/runtime.jsonl",
  "excerpt_plan": "/Library/Application Support/Beacon/Endpoint/rules/.excerpt-plan-2.json",
  "launchd_socket": "Listener"
}
```

`rotate_bytes` and `listen` (an address to bind when there is no launchd socket) are optional.
Unknown fields are refused, so a file from a newer CLI fails rather than running with parts
ignored.

## Trying it on a Mac

```sh
cd netproxy
go run ./cmd/beacon-netd -events /tmp/beacon-netd.jsonl
```

It decrypts `claude.ai` and `chatgpt.com` (`-hosts` changes that). A CA left by an earlier run that
cannot sign for those hosts is set aside as `~/.beacon/netd-dev.replaced-<time>` and replaced; remove
the old one from your trusted certificates. `-trace` also prints one line per request to stderr, which helps check that an app's traffic reaches the proxy at all.

The CA is created in `~/.beacon/netd-dev`, which must belong to you and be closed to other
accounts; the daemon refuses a directory or key file that is not. The CA can sign only for the
hosts it was created with, so adding a host outside them means deleting the CA and trusting a
new one. In another terminal, trust the
CA for TLS only and point the Wi-Fi service at the PAC file:

```sh
sudo security add-trusted-cert -d -r trustRoot -p ssl -k /Library/Keychains/System.keychain ~/.beacon/netd-dev/ca.pem
sudo networksetup -setautoproxyurl Wi-Fi http://127.0.0.1:8899/proxy.pac
```

Then quit Claude completely and open it again, so it picks up the proxy, and send a message. The
events appear in the file as the reply finishes.

While the CA is trusted, anyone who can read its key can impersonate sites to this Mac, so undo
both when you are done and delete the CA:

```sh
sudo networksetup -setautoproxystate Wi-Fi off
sudo security delete-certificate -c "Beacon Local CA (development)" /Library/Keychains/System.keychain
rm -rf ~/.beacon/netd-dev
```

## Tests

```sh
cd netproxy
go vet ./... && go test -race ./...
go test -run XXX -fuzz FuzzFrameReader ./proxy/
go test -run XXX -fuzz FuzzTimeline ./adapter/claude/
go test -run XXX -fuzz FuzzStream ./adapter/chatgpt/
go test -run XXX -fuzz FuzzAsk ./adapter/perplexity/
go test -run XXX -fuzz FuzzChannel ./adapter/gemini/
go test -run XXX -fuzz FuzzStreamGenerate ./adapter/gemini/
```
