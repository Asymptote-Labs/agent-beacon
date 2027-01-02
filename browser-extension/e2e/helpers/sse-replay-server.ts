// HTTPS server that impersonates the chat sites (claude.ai, chatgpt.com, www.perplexity.ai,
// gemini.google.com, geminiweb-pa.clients6.google.com, aistudio.google.com and
// alkalimakersuite-pa.clients6.google.com) for tests. It serves a
// minimal chat page (whose DOM mirrors the real message list) that fires the
// same completion fetch the real site would, and it streams a recorded .sse
// fixture back with realistic chunking. Combined with --host-resolver-rules,
// this lets the real extension content scripts (matched on the real hostnames)
// run against deterministic recorded data — no login, no cost.
//
// Multiple cases can be registered (keyed by conversationId) so tests can drive
// two concurrent tabs; a page selects its case via ?conv=<id> (defaulting to the
// first-registered case for single-case tests).

import https from 'node:https';
import type { AddressInfo } from 'node:net';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { getTestCert } from './cert.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixturesDir = path.join(__dirname, '..', '..', 'fixtures');

const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-headers': 'content-type' };

export interface ReplayCase {
  /** e.g. 'claude' */
  site: string;
  /** e.g. 'simple-turn' */
  name: string;
  /** conversation id embedded in the completion URL */
  conversationId: string;
  /** prompt the page will submit */
  prompt: string;
  /** completion path (must match the adapter's request matcher) */
  completionPath: string;
  /** origin of the completion request, when the page calls another one (AI Studio) */
  completionOrigin?: string;
  /** optional CSP header to prove injection survives it */
  csp?: string;
  /** how the page issues the completion request: 'init' (default fetch), a Request
   *  object, 'gzip' (init.body a gzip-compressed Uint8Array with Content-Encoding: gzip,
   *  as claude.ai sends it), or 'xhr' (XMLHttpRequest, as Gemini's StreamGenerate may be). */
  requestStyle?: 'init' | 'request' | 'gzip' | 'xhr';
  /** a ChatGPT stream handoff: once the completion stream ends, the page POSTs
   *  {conversation_id, offset} to `path` and streams fixture `name` from there */
  resume?: { path: string; name: string; offset?: number };
  /** a ChatGPT background tab: the completion stream stays open after the fixture, the
   *  page fetches GET /backend-api/conversations/{conv} (fixture `name`.json, its messages
   *  stamped with the current time) and then cancels the stream */
  snapshot?: { name: string };
  /** a Gemini processSession turn: the page sends these prompts on separate uplink POSTs,
   *  then reads one long-lived downlink GET whose fixture carries the replies */
  processSession?: { name: string; prompts: string[] };
  /** bytes per piece the stream is written in (default 24). A recorded perplexity.ai
   *  answer is ~200 KB, which 24-byte pieces on 1 ms ticks take tens of seconds to send */
  chunkSize?: number;
}

export interface ReplayServer {
  port: number;
  /** Register (or replace) a case, keyed by its conversationId. */
  setCase(c: ReplayCase): void;
  close(): Promise<void>;
}

export async function startReplayServer(): Promise<ReplayServer> {
  const { key, cert } = getTestCert();
  const cases = new Map<string, ReplayCase>();
  let defaultConv: string | undefined;

  const server = https.createServer({ key, cert }, (req, res) => {
    const url = new URL(req.url ?? '/', 'https://claude.ai');

    // Gemini's cross-origin WebChannel: uplinks are plain 200s, the GET streams replies.
    if (url.pathname === '/v1/processSession') {
      const channel = [...cases.values()].find((c) => c.processSession != null);
      if (!channel) {
        res.writeHead(503, { 'access-control-allow-origin': '*' }).end('no channel case');
        return;
      }
      if (req.method === 'GET') {
        streamFixture(res, channel.site, channel.processSession!.name, false, 24, {
          'access-control-allow-origin': '*',
        });
      } else {
        req.resume();
        res.writeHead(200, { 'access-control-allow-origin': '*' }).end();
      }
      return;
    }

    if (req.method === 'OPTIONS') {
      res.writeHead(204, CORS).end();
      return;
    }

    // The completion endpoint: match the POST path against a registered case's
    // completion path (site-agnostic — Claude embeds the conv id in the path;
    // ChatGPT posts to a fixed /backend-api/f/conversation).
    if (req.method === 'POST') {
      for (const c of cases.values()) {
        if (url.pathname === c.completionPath.replace('{conv}', c.conversationId)) {
          streamFixture(res, c.site, c.name, c.snapshot != null, c.chunkSize, c.completionOrigin ? CORS : {});
          return;
        }
        if (c.resume && url.pathname === c.resume.path) {
          streamFixture(res, c.site, c.resume.name);
          return;
        }
      }
    }
    if (req.method === 'GET') {
      for (const c of cases.values()) {
        if (c.snapshot && url.pathname === `/backend-api/conversations/${c.conversationId}`) {
          const conv = JSON.parse(readFileSync(path.join(fixturesDir, c.site, `${c.snapshot.name}.json`), 'utf8'));
          const now = Date.now() / 1000;
          for (const m of conv.messages ?? []) m.create_time = m.update_time = now;
          res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(conv));
          return;
        }
      }
    }

    // Anything else → the chat page for the requested (or default) conversation.
    const convId = url.searchParams.get('conv') ?? defaultConv;
    const c = convId ? cases.get(convId) : undefined;
    if (!c) {
      res.writeHead(503).end('no case set');
      return;
    }
    const headers: Record<string, string> = { 'content-type': 'text/html; charset=utf-8' };
    if (c.csp) headers['content-security-policy'] = c.csp;
    res.writeHead(200, headers).end(pageHtml(c));
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;

  return {
    port,
    setCase: (c) => {
      cases.set(c.conversationId, c);
      defaultConv ??= c.conversationId;
    },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

function readFixture(site: string, name: string): string {
  return readFileSync(path.join(fixturesDir, site, `${name}.sse`), 'utf8');
}

function streamFixture(
  res: import('node:http').ServerResponse,
  site: string,
  name: string,
  hold = false,
  chunkSize = 24,
  extraHeaders: Record<string, string> = {},
): void {
  res.writeHead(200, {
    'content-type': 'text/event-stream',
    'cache-control': 'no-cache',
    connection: 'keep-alive',
    ...extraHeaders,
  });
  const body = readFixture(site, name);
  // Chunk on a coarse boundary that does NOT respect SSE frame boundaries, to
  // exercise the parser's buffering; write each piece on its own timer tick so
  // they arrive as separate network reads.
  const pieces = chunkify(body, chunkSize);
  let i = 0;
  const tick = () => {
    if (i >= pieces.length) {
      // A held stream stays open, as ChatGPT's does until the page cancels it.
      if (!hold) res.end();
      return;
    }
    res.write(pieces[i++]);
    setTimeout(tick, 1);
  };
  tick();
}

/** Split into byte-ish pieces that don't respect SSE frame boundaries. */
function chunkify(body: string, size: number): string[] {
  const out: string[] = [];
  for (let i = 0; i < body.length; i += size) out.push(body.slice(i, i + size));
  return out;
}

/** Minimal page that mirrors a chat message list and fires the completion fetch. */
function pageHtml(c: ReplayCase): string {
  const completionUrl = (c.completionOrigin ?? '') + c.completionPath.replace('{conv}', c.conversationId);
  // Per-site request body: ChatGPT posts messages[].content.parts (conv id comes
  // back in the stream); Perplexity posts the recorded, sanitized {query_str, params}
  // of the fixture (<name>.request.json); Claude posts {prompt, conversation_id}.
  const bodyStr =
    c.site === 'perplexity'
      ? readFileSync(path.join(fixturesDir, c.site, `${c.name}.request.json`), 'utf8')
      : c.site === 'chatgpt'
      ? JSON.stringify({
          action: 'next',
          conversation_id: null,
          model: 'gpt-5-6-thinking',
          messages: [
            { author: { role: 'user' }, content: { content_type: 'text', parts: [c.prompt] } },
          ],
        })
      : c.site === 'gemini'
      ? new URLSearchParams({
          'f.req': JSON.stringify([null, JSON.stringify([[c.prompt], null, ['', '', '']])]),
          at: 'SNlM0e-test-token',
        }).toString()
      : c.site === 'aistudio'
      ? JSON.stringify(['models/gemini-3.8-flash', [[[[null, c.prompt]], 'user']], null, null, '!FIXTURE-WAA-PROOF'])
      : JSON.stringify({ prompt: c.prompt, conversation_id: c.conversationId });
  if (c.processSession) return channelPageHtml(c);
  return `<!doctype html>
<html>
  <head><meta charset="utf-8" /><title>${c.site} (replay)</title></head>
  <body>
    <main>
      <div class="message-list" data-testid="message-list">
        <div class="user-message">${escapeHtml(c.prompt)}</div>
        <div class="assistant-message" data-testid="assistant-message"></div>
      </div>
    </main>
    <script>
      (async () => {
        const url = ${JSON.stringify(completionUrl)};
        const el = document.querySelector('[data-testid="assistant-message"]');
        ${
          c.requestStyle === 'xhr'
            ? `const xhr = new XMLHttpRequest();
        xhr.open('POST', url);
        xhr.setRequestHeader('content-type', ${JSON.stringify(c.site === 'aistudio' ? 'application/json+protobuf' : 'application/x-www-form-urlencoded')});
        const show = () => { el.textContent = xhr.responseText; };
        xhr.onprogress = show;
        xhr.onload = () => { show(); el.setAttribute('data-complete', '1'); };
        xhr.onerror = () => { el.setAttribute('data-complete', '1'); };
        xhr.send(${JSON.stringify(bodyStr)});`
            : `const init = {
          method: 'POST',
          headers: { 'content-type': ${JSON.stringify(c.site === 'gemini' ? 'application/x-www-form-urlencoded' : 'application/json')} },
          body: ${JSON.stringify(bodyStr)},
        };
        ${
          c.requestStyle === 'gzip'
            ? `init.body = new Uint8Array(await new Response(
            new Blob([init.body]).stream().pipeThrough(new CompressionStream('gzip')),
          ).arrayBuffer());
        init.headers['content-encoding'] = 'gzip';`
            : ''
        }
        // Consume a stream like the real site does.
        const drain = async (res) => {
          const reader = res.body.getReader();
          const dec = new TextDecoder();
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            el.textContent += dec.decode(value, { stream: true });
          }
        };
        ${
          c.snapshot
            ? `const ctl = new AbortController();
        init.signal = ctl.signal;
        const sent = drain(await fetch(url, init)).catch(() => {});
        await new Promise((r) => setTimeout(r, 500));
        await (await fetch('/backend-api/conversations/' + ${JSON.stringify(c.conversationId)})).json();
        ctl.abort();
        await sent;`
            : `await drain(await ${c.requestStyle === 'request' ? 'fetch(new Request(url, init))' : 'fetch(url, init)'});`
        }
        ${
          c.resume
            ? `await drain(await fetch(${JSON.stringify(c.resume.path)}, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: ${JSON.stringify(JSON.stringify({ conversation_id: c.conversationId, offset: c.resume.offset ?? 0 }))},
        }));`
            : ''
        }
        el.setAttribute('data-complete', '1');`
        }
      })();
    </script>
  </body>
</html>`;
}

/** Gemini page that speaks the processSession WebChannel over XHR. */
function channelPageHtml(c: ReplayCase): string {
  const session = 'gsession-replay';
  const base = 'https://geminiweb-pa.clients6.google.com/v1/processSession';
  const upstream = `${base}?VER=8&gsessionid=${session}&SID=sid-replay&RID=3`;
  const downlink = `${base}?gsessionid=${session}&VER=8&RID=rpc&SID=sid-replay&AID=0&CI=0&TYPE=xmlhttp`;
  return `<!doctype html>
<html>
  <head><meta charset="utf-8" /><title>gemini (processSession replay)</title></head>
  <body>
    <main>
      <div class="message-list" data-testid="message-list">
        <div class="user-message">processSession replay</div>
        <div class="assistant-message" data-testid="assistant-message"></div>
      </div>
    </main>
    <script>
      (async () => {
        const el = document.querySelector('[data-testid="assistant-message"]');
        const post = (url, body) => new Promise((resolve, reject) => {
          const xhr = new XMLHttpRequest();
          xhr.open('POST', url);
          xhr.setRequestHeader('content-type', ${JSON.stringify(c.site === 'aistudio' ? 'application/json+protobuf' : 'application/x-www-form-urlencoded')});
          xhr.onload = resolve;
          xhr.onerror = reject;
          xhr.send(body);
        });
        for (const prompt of ${JSON.stringify(c.processSession!.prompts)}) {
          const data = JSON.stringify([null, [1, null, null, null, null, null, null, null, [prompt]]]);
          await post(${JSON.stringify(upstream)}, new URLSearchParams({ count: '1', ofs: '0', req0___data__: data }).toString());
        }
        const xhr = new XMLHttpRequest();
        xhr.open('GET', ${JSON.stringify(downlink)});
        xhr.onprogress = () => { el.textContent = xhr.responseText; };
        xhr.onload = () => { el.textContent = xhr.responseText; el.setAttribute('data-complete', '1'); };
        xhr.onerror = () => { el.setAttribute('data-complete', '1'); };
        xhr.send();
      })();
    </script>
  </body>
</html>`;
}

function escapeHtml(s: string): string {
  return s.replace(/[&<>"]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[ch]!));
}
