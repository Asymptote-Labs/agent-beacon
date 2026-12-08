# beacon-netd

`netproxy/` is a Go module for `beacon-netd`, a small proxy that runs on the laptop and reads the
conversations desktop AI apps (Claude desktop, Granola, and AI chat sites in any browser) have
with their servers, for apps that offer Beacon no hooks, plugin or session store to read.

It is in development and not shipped in any Beacon package. This build relays and observes
traffic and prints what it sees; it does not write Beacon events or install anything yet.

## How it works

- **The PAC file.** macOS and browsers ask a proxy auto-config script, for every connection, whether
  to use a proxy. The proxy serves one at `/proxy.pac` that sends HTTPS for the listed hosts to
  `127.0.0.1:<port>` and everything else direct. Its answer for a listed host is
  `PROXY 127.0.0.1:<port>; DIRECT`, so when the proxy is not running, apps connect directly.
- **CONNECT.** An app asks the proxy to connect it to `host:443`. Hosts that are not on the list,
  and any other port, are refused, so the proxy cannot be used to reach anything else, including
  services on this machine.
- **Decryption.** For a listed host the proxy completes the app's TLS handshake itself, with a
  certificate signed on the spot by a certificate authority created on this machine (`ca/`), and
  opens its own TLS connection to the real host. The app accepts that certificate only because
  macOS has been told to trust the local CA. The CA key stays in a directory only its owner can
  read.
- **Relay.** Requests and replies are passed through unchanged, over HTTP/1.1 or HTTP/2. Streamed
  replies (server-sent events) are forwarded piece by piece as they arrive, and WebSocket
  connections are relayed byte for byte. A request on a listed host's connection must be for that
  host.
- **Tap.** A copy of each request body, reply body and WebSocket message (reassembled and
  decompressed) goes to a `proxy.Tap`. A tap that fails or panics stops observing; the relay
  carries on.
- **Bypass.** When an app refuses the proxy's certificate (it pins the vendor's own, or has not
  picked up the local CA yet), that host is tunneled without decryption for 24 hours.

## Layout

| Path | What it is |
|---|---|
| `ca/` | The local CA: create, load, and sign short-lived certificates per host |
| `proxy/` | Listener, PAC file, host list, tunnel, decryption, relay, tap and WebSocket frame reader |
| `cmd/beacon-netd/` | Development daemon that prints one JSON line per request, WebSocket message and bypass |
| `e2e/` | The real proxy between real TLS clients and fake upstream servers on loopback |

## Trying it on a Mac

```sh
cd netproxy
go run ./cmd/beacon-netd -hosts claude.ai -ca-dir /tmp/beacon-netd-ca
```

In another terminal, trust the CA and point the Wi-Fi service at the PAC file:

```sh
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain /tmp/beacon-netd-ca/ca.pem
sudo networksetup -setautoproxyurl Wi-Fi http://127.0.0.1:8899/proxy.pac
```

Restart the app, use it, and watch the JSON lines. Undo both afterwards, and delete the CA:

```sh
sudo networksetup -setautoproxystate Wi-Fi off
sudo security delete-certificate -c "Beacon Local CA (development)" /Library/Keychains/System.keychain
rm -rf /tmp/beacon-netd-ca
```

## Tests

```sh
cd netproxy
go vet ./... && go test -race ./...
go test -run XXX -fuzz FuzzFrameReader ./proxy/
```
