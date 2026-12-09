// Fixture recorder. Opens a HEADED browser with a PERSISTENT profile you log
// into once (the session is saved locally under .auth-profiles/, git-ignored —
// no credentials are ever seen by the tooling). It watches for the chat
// completion request via the Chrome DevTools Protocol, captures the raw SSE
// response body + the request (prompt) + a DOM snapshot, and writes them to
// fixtures/<site>/<name>.{sse,meta.json,page.html}.
//
// Usage:
//   npm run record:fixtures -- --site claude --name simple-turn
//
// Then: log in if prompted, send ONE message, and wait for the full reply.
// The first captured completion is saved and the tool exits.
//
// ChatGPT turns that leave their send stream (a /resume handoff, or a background tab
// that fetches the finished answer as JSON) are recorded with --handoff; see
// recordHandoff below. --executable drives another Chromium browser, such as Brave:
//   npm run record:fixtures -- --site chatgpt --name handoff-turn --handoff \
//     --executable /usr/bin/brave-browser

import { chromium } from '@playwright/test';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(__dirname, '..');

interface SiteConfig {
  startUrl: string;
  /** matches the completion request URL */
  isCompletion: (url: string) => boolean;
}

const SITES: Record<string, SiteConfig> = {
  claude: {
    startUrl: 'https://claude.ai/',
    isCompletion: (u) => /chat_conversations\/.+\/(completion|retry_completion)/.test(u),
  },
  chatgpt: {
    startUrl: 'https://chatgpt.com/',
    // The message-send endpoint is a POST to /backend-api/conversation (or the
    // /f/conversation variant), NOT sub-resources like /conversation/init,
    // /conversation/{id}, or /conversation/gen_title — hence the end/query anchor.
    isCompletion: (u) => /\/backend-(api|anon)\/(f\/)?conversation(?:\?|$)/.test(u),
  },
  perplexity: {
    startUrl: 'https://www.perplexity.ai/',
    // The ask stream only; anchored so /rest/sse/perplexity_ask/reconnect/<id> is not taken.
    isCompletion: (u) => /\/rest\/sse\/perplexity_ask(?:\?|$)/.test(u),
  },
};

function arg(name: string, fallback?: string): string {
  const i = process.argv.indexOf(`--${name}`);
  const v = i >= 0 ? process.argv[i + 1] : undefined;
  if (v == null && fallback == null) throw new Error(`missing --${name}`);
  return v ?? fallback!;
}

async function main() {
  const site = arg('site', 'claude');
  const name = arg('name', 'live-capture');
  const cfg = SITES[site];
  if (!cfg) throw new Error(`unknown site: ${site} (known: ${Object.keys(SITES).join(', ')})`);

  const profileDir = path.join(ROOT, '.auth-profiles', site);
  mkdirSync(profileDir, { recursive: true });
  const outDir = path.join(ROOT, 'fixtures', site);
  mkdirSync(outDir, { recursive: true });

  // --handoff: record a ChatGPT turn that leaves its send stream (see recordHandoff).
  const handoff = process.argv.includes('--handoff');
  // --executable: a Chromium-based browser to drive instead of installed Chrome (e.g. Brave).
  const executable = process.argv.includes('--executable') ? arg('executable') : undefined;

  console.log(`\n▶ Opening ${cfg.startUrl} with profile ${profileDir}`);
  console.log(
    handoff
      ? '  Handoff mode: log in, then send messages until a turn leaves its send stream.\n'
      : '  Log in if needed, then send ONE message and wait for the full reply.\n',
  );

  // Use the real installed Chrome and strip the automation fingerprint so
  // bot-detection (Cloudflare et al.) treats it like a normal browser:
  //  - channel:'chrome' → genuine Chrome branding/UA, not "Chrome for Testing"
  //  - drop --enable-automation and the automation extension
  //  - --disable-blink-features=AutomationControlled → navigator.webdriver=false
  const context = await chromium.launchPersistentContext(profileDir, {
    ...(executable ? { executablePath: executable } : { channel: 'chrome' }),
    headless: false,
    viewport: null,
    ignoreDefaultArgs: ['--enable-automation'],
    args: ['--disable-blink-features=AutomationControlled', '--start-maximized'],
  });
  const page = context.pages()[0] ?? (await context.newPage());
  const client = await context.newCDPSession(page);
  await client.send('Network.enable');

  const pending = new Map<string, { url: string; postData?: string }>();

  client.on('Network.requestWillBeSent', (e: any) => {
    if ((e.request.method || '').toUpperCase() === 'POST' && cfg.isCompletion(e.request.url)) {
      pending.set(e.requestId, { url: e.request.url, postData: e.request.postData });
    }
  });

  if (handoff) {
    await recordHandoff(client, page, context, pending, outDir, name);
    await page.goto(cfg.startUrl);
    return;
  }

  let done = false;
  client.on('Network.loadingFinished', async (e: any) => {
    if (done) return;
    const meta = pending.get(e.requestId);
    if (!meta) return;
    done = true;
    try {
      const { body, base64Encoded } = await client.send('Network.getResponseBody', {
        requestId: e.requestId,
      });
      const sse = base64Encoded ? Buffer.from(body, 'base64').toString('utf8') : body;
      const html = await page.content();

      writeFileSync(path.join(outDir, `${name}.sse`), sse);
      writeFileSync(path.join(outDir, `${name}.page.html`), html);
      writeFileSync(
        path.join(outDir, `${name}.meta.json`),
        JSON.stringify({ url: meta.url, requestBody: safeJson(meta.postData) }, null, 2),
      );

      console.log(`\n✅ Captured ${site}/${name}:`);
      console.log(`   • ${name}.sse        (${sse.length} bytes of SSE)`);
      console.log(`   • ${name}.meta.json  (request URL + prompt body)`);
      console.log(`   • ${name}.page.html  (DOM snapshot)`);
      console.log('\n⚠ Review these for personal content before committing.\n');
    } catch (err) {
      console.error('capture failed:', err);
    } finally {
      await context.close();
      process.exit(0);
    }
  });

  await page.goto(cfg.startUrl);
  // Stay open until a completion is captured (loadingFinished handler exits).
}

// --handoff (ChatGPT): records a turn that leaves its send stream, in either of the two
// ways ChatGPT does it.
//  - Resume handoff: the send stream stops (a `stream_handoff` event) and the turn
//    continues on POST /backend-api/f/conversation/resume. Saved: <name>.sse and
//    <name>.meta.json for the send stream, <name>.resume.sse and <name>.resume.meta.json
//    for the resume stream.
//  - Background tab: a tab that was hidden while the reply was written comes back, fetches
//    the conversation as JSON (GET /backend-api/conversations/{id}) and cancels its send
//    stream. Saved: <name>.meta.json for the send request and <name>.conversation.json.
// Every backend call is logged as method, path and status (never bodies or headers), so a
// turn that takes some other route still shows where it went. Request headers are never
// saved: they carry the session's auth.
async function recordHandoff(
  client: any,
  page: any,
  context: any,
  pending: Map<string, { url: string; postData?: string }>,
  outDir: string,
  name: string,
) {
  const requests = new Map<string, { url: string; method: string; postData?: string }>();
  const streams = new Set<string>();
  let lastSend: { url: string; postData?: string; sse?: string; at: number } | undefined;
  let handedOff = false;

  const t0 = Date.now();
  const stamp = () => `[${((Date.now() - t0) / 1000).toFixed(1).padStart(7)}s]`;
  const pathOf = (u: string) => {
    try {
      return new URL(u).pathname;
    } catch {
      return u;
    }
  };
  const write = (file: string, data: string) => writeFileSync(path.join(outDir, `${name}${file}`), data);
  const writeJson = (file: string, data: unknown) => write(file, JSON.stringify(data, null, 2) + '\n');
  const saveSend = () => {
    if (!lastSend) return;
    if (lastSend.sse != null) write('.sse', lastSend.sse);
    writeJson('.meta.json', { url: lastSend.url, requestBody: safeJson(lastSend.postData) });
  };
  const finish = async (files: string) => {
    console.log(`   Files: fixtures/chatgpt/${name}${files}`);
    console.log('\n⚠ Review these for personal content before committing.\n');
    await context.close();
    process.exit(0);
  };
  const body = async (requestId: string): Promise<string> => {
    const r = await client.send('Network.getResponseBody', { requestId });
    return r.base64Encoded ? Buffer.from(r.body, 'base64').toString('utf8') : r.body;
  };

  client.on('Network.requestWillBeSent', (e: any) => {
    if (!/\/backend-(api|anon)\//.test(e.request.url)) return;
    requests.set(e.requestId, { url: e.request.url, method: e.request.method, postData: e.request.postData });
    if (pending.has(e.requestId)) lastSend = { url: e.request.url, postData: e.request.postData, at: Date.now() };
    console.log(`${stamp()} → ${e.request.method} ${pathOf(e.request.url)}`);
  });

  client.on('Network.responseReceived', (e: any) => {
    const r = requests.get(e.requestId);
    if (!r) return;
    console.log(`${stamp()} ← ${e.response.status} ${e.response.mimeType || '?'} ${r.method} ${pathOf(r.url)}`);
    if (/text\/event-stream/i.test(e.response.mimeType || '')) streams.add(e.requestId);
    if (!pending.has(e.requestId) && /\/conversation\/resume(?:\?|$)/.test(r.url) && streams.has(e.requestId)) {
      handedOff = true;
      console.log(`\n✅ Resume handoff: ${r.method} ${pathOf(r.url)}`);
    }
  });

  client.on('Network.loadingFailed', (e: any) => {
    const r = requests.get(e.requestId);
    if (!r) return;
    const why = e.canceled ? 'cancelled by the page' : e.errorText;
    console.log(`${stamp()} ✗ ${r.method} ${pathOf(r.url)}: ${why}${pending.has(e.requestId) ? '  (the send stream)' : ''}`);
  });

  client.on('Network.loadingFinished', async (e: any) => {
    const r = requests.get(e.requestId);
    if (!r) return;
    try {
      if (pending.has(e.requestId)) {
        const sse = await body(e.requestId);
        lastSend = { url: r.url, postData: r.postData, sse, at: lastSend?.at ?? Date.now() };
        if (/"type":\s*"stream_handoff"/.test(sse)) {
          handedOff = true;
          console.log(`\n✅ The send stream ended with a stream_handoff event (${sse.length} bytes).`);
        } else if (!handedOff) {
          console.log(`${stamp()} • the send stream finished inline (${sse.length} bytes). Send another message.`);
        }
        return;
      }
      if (handedOff && streams.has(e.requestId)) {
        saveSend();
        write('.resume.sse', await body(e.requestId));
        writeJson('.resume.meta.json', { url: r.url, method: r.method, requestBody: safeJson(r.postData) });
        console.log(`✅ Saved the resume stream from ${r.method} ${pathOf(r.url)}`);
        await finish('.{sse,meta.json,resume.sse,resume.meta.json}');
      }
      // Only a fetch of the send's own conversation while its stream is unfinished (the
      // adapter's rule): opening or reloading a chat after an inline turn is not one.
      const convId = pathOf(r.url).match(/\/conversations?\/([0-9a-f-]{36})$/)?.[1];
      const sentTo = (safeJson(lastSend?.postData) as { conversation_id?: string } | null)?.conversation_id;
      if (lastSend && lastSend.sse == null && r.method === 'GET' && convId && (!sentTo || sentTo === convId)) {
        const conv = JSON.parse(await body(e.requestId));
        const newest = newestMessage(conv);
        const text = (newest?.content?.parts ?? []).filter((p: unknown) => typeof p === 'string').join('');
        console.log(
          `${stamp()}   ↳ conversation JSON: newest message ${newest?.author?.role ?? '?'} ` +
            `${newest?.content?.content_type ?? '?'} status=${newest?.status ?? '?'} end_turn=${newest?.end_turn ?? '?'} chars=${text.length}`,
        );
        const afterSend = typeof newest?.create_time === 'number' && newest.create_time * 1000 >= lastSend.at - 2 * 60_000;
        if (afterSend && newest?.author?.role === 'assistant' && newest?.status === 'finished_successfully' && newest?.end_turn === true) {
          saveSend();
          writeJson('.conversation.json', conv);
          console.log('✅ Background-tab turn: the conversation JSON carries the finished answer.');
          await finish('.{meta.json,conversation.json}');
        }
      }
    } catch (err) {
      console.error('capture failed:', err);
    }
  });
}

/** A conversation's newest message: `current_node` in its `messages` list or `mapping`. */
function newestMessage(conv: any): any {
  const list: any[] = Array.isArray(conv?.messages)
    ? conv.messages
    : Object.values(conv?.mapping ?? {}).map((n: any) => n?.message);
  return list.find((m) => m?.id === conv?.current_node) ?? list[list.length - 1];
}

function safeJson(s?: string): unknown {
  if (!s) return null;
  try {
    return JSON.parse(s);
  } catch {
    return s;
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
