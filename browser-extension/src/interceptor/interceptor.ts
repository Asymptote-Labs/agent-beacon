// MAIN-world interceptor. Runs in the page's own JS context (injected as a file
// via a world:"MAIN" content script, which satisfies ChatGPT's CSP since it is
// not inline). It monkeypatches window.fetch and XMLHttpRequest, clones matched
// fetch responses so the page is completely unaffected, and reads XHR
// responseText growth without replacing it. Raw chunks go to the ISOLATED
// content script over a private MessagePort handed over at document_start
// (src/shared/channel.ts), never over window.postMessage.
//
// This layer is deliberately site-agnostic: it does NOT understand SSE
// semantics. It only decides "is this a chat request worth teeing?" and relays
// bytes. All parsing happens in the service worker via the site adapter.
//
// Everything the send path calls is captured here, at document_start, before
// any page script runs, so a page script that later replaces JSON.stringify or
// MessagePort.prototype.postMessage cannot read or rewrite what is sent.

import type { InterceptEvent } from '../shared/types.js';
import { looksLikeChatRequest } from '../adapters/adapter.js';
import { offerChannel } from '../shared/channel.js';
import { captureRequestBody, captureXhrRequestBody } from './request-body.js';

declare global {
  interface Window {
    __beaconInterceptorInstalled?: boolean;
  }
}

(function install() {
  if (window.__beaconInterceptorInstalled) return;
  window.__beaconInterceptorInstalled = true;

  const apply = Reflect.apply;
  const stringify = JSON.stringify;
  const portPostMessage = MessagePort.prototype.postMessage;
  const randomId = makeRandomId();
  const originalFetch = window.fetch.bind(window);
  const xhr = XMLHttpRequest.prototype;
  const originalOpen = xhr.open;
  const originalSend = xhr.send;
  const originalAddEventListener = xhr.addEventListener;
  const originalRemoveEventListener = xhr.removeEventListener;
  const responseTextGetter = Object.getOwnPropertyDescriptor(xhr, 'responseText')?.get;
  const xhrState = new WeakMap<XMLHttpRequest, XhrState>();
  const port = offerChannel(window);

  function post(event: InterceptEvent): void {
    // A JSON string, so the receiving world parses it itself instead of
    // reading an object created in this one.
    apply(portPostMessage, port, [stringify(event)]);
  }

  function resolveUrl(url: string): string {
    try {
      return new URL(url, location.href).href;
    } catch {
      return url;
    }
  }

  /** Read responseText through the prototype getter captured at document_start. */
  function currentResponseText(request: XMLHttpRequest): string {
    try {
      if (request.readyState < 3 || !responseTextGetter) return '';
      return apply(responseTextGetter, request, []) as string;
    } catch {
      return '';
    }
  }

  function deliverXhr(state: XhrState, event: InterceptEvent): void {
    if (!state.requestSent) {
      state.queue.push(event);
      return;
    }
    post(event);
  }

  function detachXhr(request: XMLHttpRequest, state: XhrState): void {
    for (const [type, listener] of state.listeners)
      apply(originalRemoveEventListener, request, [type, listener]);
  }

  window.fetch = async function beaconFetch(
    input: RequestInfo | URL,
    init?: RequestInit,
  ): Promise<Response> {
    const url =
      typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const method = (init?.method ?? (input instanceof Request ? input.method : 'GET')).toUpperCase();

    const matched = looksLikeChatRequest(url);

    // Snapshot the request body before fetch consumes it, and decode it while
    // the request is in flight. claude.ai sends it gzip-compressed, so it is
    // not always a string (see request-body.ts).
    const body = matched ? captureRequestBody(input, init) : null;

    const response = await originalFetch(input as RequestInfo, init);

    if (body && response.body) {
      const reqId = randomId();
      // Clone now, before the page starts reading, so its own reader is
      // untouched; the clone buffers until the body is decoded.
      const clone = response.clone();
      void body
        .then((text) => {
          post({ kind: 'request', reqId, url, method, body: text });
          return teeStream(clone, reqId, post).catch((err) =>
            post({ kind: 'error', reqId, message: String(err).slice(0, 1024) }),
          );
        })
        .catch(() => {
          /* the channel is gone; nothing to report to */
        });
    }

    return response;
  } as typeof window.fetch;

  // ---- XMLHttpRequest tee ----
  //
  // Gemini's StreamGenerate is issued over XHR as well as fetch. The page's
  // xhr.responseText is only read, never replaced, and listeners are registered
  // through the prototype functions captured here so a page script that later
  // wraps addEventListener cannot see or remove them.

  xhr.open = function beaconXhrOpen(
    this: XMLHttpRequest,
    method: string,
    url: string | URL,
    ...rest: unknown[]
  ): void {
    const previous = xhrState.get(this);
    if (previous) detachXhr(this, previous);
    const href = resolveUrl(String(url));
    xhrState.set(this, {
      url: href,
      method: String(method).toUpperCase(),
      reqId: '',
      responseLength: 0,
      requestSent: false,
      done: false,
      queue: [],
      listeners: [],
    });
    apply(originalOpen, this, [method, url, ...rest]);
  } as typeof xhr.open;

  xhr.send = function beaconXhrSend(
    this: XMLHttpRequest,
    body?: Document | XMLHttpRequestBodyInit | null,
  ): void {
    const state = xhrState.get(this);
    if (!state || !looksLikeChatRequest(state.url)) {
      apply(originalSend, this, [body]);
      return;
    }

    state.reqId = randomId();
    const requestBody = captureXhrRequestBody(body ?? null);
    const flush = (): void => {
      const text = currentResponseText(this);
      if (text.length <= state.responseLength) return;
      const chunk = text.slice(state.responseLength);
      state.responseLength = text.length;
      if (chunk) deliverXhr(state, { kind: 'chunk', reqId: state.reqId, chunk });
    };
    const finish = (): void => {
      if (state.done) return;
      flush();
      state.done = true;
      deliverXhr(state, { kind: 'done', reqId: state.reqId });
    };
    const listen = (type: string, listener: EventListener): void => {
      apply(originalAddEventListener, this, [type, listener]);
      state.listeners.push([type, listener]);
    };
    listen('readystatechange', () => {
      if (this.readyState >= 3) flush();
      if (this.readyState === 4) finish();
    });
    listen('progress', flush);
    listen('load', finish);
    listen('error', finish);
    listen('abort', finish);
    listen('timeout', finish);

    void requestBody.then((text) => {
      // The response may already have arrived while a blob body was read; hold
      // its events until the request event is posted so the SW sees request first.
      state.requestSent = true;
      post({ kind: 'request', reqId: state.reqId, url: state.url, method: state.method, body: text });
      for (const event of state.queue.splice(0)) post(event);
    });
    apply(originalSend, this, [body]);
  } as typeof xhr.send;
})();

interface XhrState {
  url: string;
  method: string;
  reqId: string;
  /** UTF-16 length of responseText already relayed. */
  responseLength: number;
  requestSent: boolean;
  done: boolean;
  queue: InterceptEvent[];
  listeners: [string, EventListener][];
}

/** Unguessable request ids, so nothing can address another request's stream. */
function makeRandomId(): () => string {
  const c = globalThis.crypto;
  if (typeof c?.randomUUID === 'function') return c.randomUUID.bind(c);
  const getRandomValues = c.getRandomValues.bind(c);
  return () => {
    const b = getRandomValues(new Uint8Array(16));
    return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  };
}

async function teeStream(
  response: Response,
  reqId: string,
  post: (e: InterceptEvent) => void,
): Promise<void> {
  const reader = response.body!.getReader();
  const decoder = new TextDecoder();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = decoder.decode(value, { stream: true });
      if (chunk) post({ kind: 'chunk', reqId, chunk });
    }
    const tail = decoder.decode();
    if (tail) post({ kind: 'chunk', reqId, chunk: tail });
    post({ kind: 'done', reqId });
  } finally {
    reader.releaseLock();
  }
}
