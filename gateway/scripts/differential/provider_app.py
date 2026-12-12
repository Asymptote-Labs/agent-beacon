"""Modal app that sends the differential harness's request bodies to the providers.

Provider keys come from the standard ANTHROPIC_API_KEY and OPENAI_API_KEY environment variables
of whoever runs it, passed to the Modal container as a secret, and are read only there; the calls
of a provider whose key is not set come back with status 0 and that error. The function returns
only what a provider said back about each body: status, content type, token counts, a short reply
text and a truncated error message. It never returns request headers.

    modal run gateway/scripts/differential/provider_app.py::run \
        --calls gateway/scripts/differential/out/calls.json \
        --out gateway/scripts/differential/out/provider.json

calls.json is written by `go run ./scripts/differential calls` (see README.md).
"""

import json
import os
import pathlib

import modal

app = modal.App("beacon-gateway-differential")
image = modal.Image.debian_slim(python_version="3.12")
secrets = [
    modal.Secret.from_local_environ([k for k in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY") if os.environ.get(k)]),
]

BASES = {"anthropic": "https://api.anthropic.com", "openai": "https://api.openai.com"}


def _headers(provider: str) -> dict:
    if provider == "anthropic":
        return {
            "x-api-key": os.environ["ANTHROPIC_API_KEY"],
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
    return {
        "authorization": "Bearer " + os.environ["OPENAI_API_KEY"],
        "content-type": "application/json",
    }


def _redact(s: str) -> str:
    """Drops anything shaped like an API key from provider text before it leaves the container."""
    import re

    for v in (os.environ.get("ANTHROPIC_API_KEY"), os.environ.get("OPENAI_API_KEY")):
        if v:
            s = s.replace(v, "<key>")
    return re.sub(r"sk-[A-Za-z0-9_*\-]{6,}", "<key>", s)


def _summary(provider: str, status: int, ctype: str, raw: bytes) -> dict:
    """What the caller may see of a reply: never headers, never more than short text."""
    out = {"status": status, "content_type": ctype.split(";")[0]}
    text = raw.decode("utf-8", "replace")
    if "text/event-stream" in ctype:
        out["sse"] = True
        events = [l[len("data:"):].strip() for l in text.splitlines() if l.startswith("data:")]
        out["events"] = len(events)
        chunks = []
        for e in events:
            try:
                j = json.loads(e)
            except ValueError:
                continue
            d = j.get("delta") or {}
            if isinstance(d, dict) and isinstance(d.get("text"), str):
                chunks.append(d["text"])
            for c in j.get("choices") or []:
                t = (c.get("delta") or {}).get("content")
                if isinstance(t, str):
                    chunks.append(t)
            if j.get("type") == "response.output_text.delta" and isinstance(j.get("delta"), str):
                chunks.append(j["delta"])
        out["text"] = "".join(chunks)[:200]
        return out
    try:
        j = json.loads(text)
    except ValueError:
        out["raw_head"] = _redact(text[:300])
        return out
    if not isinstance(j, dict):
        out["raw_head"] = _redact(text[:300])
        return out
    err = j.get("error")
    if isinstance(err, dict):
        out["error_type"] = err.get("type") or err.get("code")
        out["error"] = _redact(str(err.get("message", "")))[:400]
        out["error_param"] = err.get("param")
    if "input_tokens" in j:
        out["input_tokens"] = j["input_tokens"]
    usage = j.get("usage")
    if isinstance(usage, dict):
        for k in ("input_tokens", "prompt_tokens", "output_tokens", "completion_tokens"):
            if k in usage:
                out[k] = usage[k]
    texts = []
    for b in j.get("content") or []:  # Anthropic message
        if isinstance(b, dict) and isinstance(b.get("text"), str):
            texts.append(b["text"])
    for c in j.get("choices") or []:  # Chat completion
        t = (c.get("message") or {}).get("content")
        if isinstance(t, str):
            texts.append(t)
    for it in j.get("output") or []:  # Responses
        for c in it.get("content") or []:
            if isinstance(c, dict) and isinstance(c.get("text"), str):
                texts.append(c["text"])
    if texts:
        out["text"] = " | ".join(texts)[:200]
    if "data" in j and isinstance(j["data"], list):  # model listing
        out["models"] = sorted(m.get("id", "") for m in j["data"] if isinstance(m, dict))
    return out


def _send(call: dict) -> dict:
    import urllib.error
    import urllib.request

    provider = call["provider"]
    key = "ANTHROPIC_API_KEY" if provider == "anthropic" else "OPENAI_API_KEY"
    if not os.environ.get(key):
        return {"id": call["id"], "status": 0, "error": key + " is not set"}
    body = call["body"].encode(call.get("encoding") or "utf-8") if call.get("body") is not None else None
    req = urllib.request.Request(
        BASES[provider] + call["path"], data=body, method=call.get("method", "POST"), headers=_headers(provider)
    )
    try:
        with urllib.request.urlopen(req, timeout=90) as r:
            res = _summary(provider, r.status, r.headers.get("content-type", ""), r.read())
    except urllib.error.HTTPError as e:
        res = _summary(provider, e.code, e.headers.get("content-type", "") if e.headers else "", e.read())
    except Exception as e:  # network trouble: name it, never the request
        res = {"status": 0, "error": type(e).__name__ + ": " + str(e)[:200]}
    res["id"] = call["id"]
    return res


@app.function(image=image, secrets=secrets, timeout=1800)
def send(calls: list[dict]) -> list[dict]:
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=6) as pool:
        return list(pool.map(_send, calls))


@app.local_entrypoint()
def run(calls: str, out: str):
    batch = json.loads(pathlib.Path(calls).read_text())
    results = send.remote(batch)
    pathlib.Path(out).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(out).write_text(json.dumps(results, indent=1, ensure_ascii=False) + "\n")
    print(f"{len(results)} results -> {out}")
