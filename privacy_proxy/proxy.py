"""The privacy proxy.

An AI coding client (Claude Code via ANTHROPIC_BASE_URL, Codex/other
OpenAI-compatible tools via their base-URL override) points at this process. It
terminates the local connection, rewrites outbound text (block secrets,
tokenize/surrogate entities and custom terms), forwards upstream, and
detokenizes the response. Streaming and non-streaming are both handled. Any
failure in the privacy pipeline drops the request rather than forwarding raw
text (fail closed).

Two wire adapters share one privacy core:
  POST /v1/messages           Anthropic schema  -> Anthropic upstream
  POST /v1/chat/completions   OpenAI schema     -> OpenAI upstream
plus POST /v1/messages/count_tokens (Anthropic). GET /healthz is liveness;
GET /privacy/mask-table is the local mask table; POST /privacy/denylist toggles
the denylist bypass; every other path is relayed verbatim to whichever upstream
the client's auth style indicates.

Upstream calls are injectable (app.state.*_source) so the full path can be
tested offline without touching the network.
"""
from __future__ import annotations

import json
import os
import time
from typing import AsyncIterator, Dict, List, Tuple

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse, StreamingResponse

from . import audit
from .policy import Policy, RewriteResult
from .vault import Vault

UPSTREAM = os.environ.get("PRIVACY_UPSTREAM", "https://api.anthropic.com")
OPENAI_UPSTREAM = os.environ.get("PRIVACY_UPSTREAM_OPENAI", "https://api.openai.com")
_HOP_BY_HOP = {
    "host", "content-length", "connection", "keep-alive", "transfer-encoding",
    "upgrade", "proxy-authorization", "te", "trailers",
}


def _pick_upstream(request: Request) -> str:
    """Choose the upstream for a passthrough call by auth style: Anthropic
    clients send `x-api-key`, OpenAI clients send `Authorization: Bearer …`."""
    if request.headers.get("x-api-key"):
        return UPSTREAM
    if request.headers.get("authorization"):
        return OPENAI_UPSTREAM
    return UPSTREAM


def _session_id(request: Request, body: dict) -> str:
    sid = request.headers.get("x-privacy-session")
    if sid:
        return sid
    meta = body.get("metadata") or {}
    return meta.get("user_id") or "default"


def _rewrite_body(policy: Policy, sid: str, body: dict,
                  skip_custom: bool = False) -> Tuple[dict, List[RewriteResult]]:
    """Rewrite every human-authored text surface in the request body.
    Returns the new body and the per-surface rewrite results. skip_custom
    temporarily bypasses the denylist (secrets/entities still masked)."""
    results: List[RewriteResult] = []

    def rw(text: str) -> str:
        r = policy.rewrite_text(sid, text, skip_custom=skip_custom)
        results.append(r)
        return r.text

    # system: string or list of text blocks
    sysv = body.get("system")
    if isinstance(sysv, str):
        body["system"] = rw(sysv)
    elif isinstance(sysv, list):
        for blk in sysv:
            if isinstance(blk, dict) and blk.get("type") == "text" and isinstance(blk.get("text"), str):
                blk["text"] = rw(blk["text"])

    for msg in body.get("messages", []):
        content = msg.get("content")
        if isinstance(content, str):
            msg["content"] = rw(content)
        elif isinstance(content, list):
            for blk in content:
                if not isinstance(blk, dict):
                    continue
                t = blk.get("type")
                if t == "text" and isinstance(blk.get("text"), str):
                    blk["text"] = rw(blk["text"])
                elif t == "tool_result":
                    tc = blk.get("content")
                    if isinstance(tc, str):
                        blk["content"] = rw(tc)
                    elif isinstance(tc, list):
                        for sub in tc:
                            if isinstance(sub, dict) and sub.get("type") == "text" \
                                    and isinstance(sub.get("text"), str):
                                sub["text"] = rw(sub["text"])
    return body, results


def _rewrite_body_openai(policy: Policy, sid: str, body: dict,
                         skip_custom: bool = False) -> Tuple[dict, List[RewriteResult]]:
    """Rewrite human-authored text in an OpenAI chat/completions request: every
    message's `content` (a string, or a list of `{type:text, text:…}` parts).
    Covers system / user / assistant / tool messages uniformly."""
    results: List[RewriteResult] = []

    def rw(text: str) -> str:
        r = policy.rewrite_text(sid, text, skip_custom=skip_custom)
        results.append(r)
        return r.text

    for msg in body.get("messages", []):
        if not isinstance(msg, dict):
            continue
        c = msg.get("content")
        if isinstance(c, str):
            msg["content"] = rw(c)
        elif isinstance(c, list):
            for part in c:
                if isinstance(part, dict) and part.get("type") == "text" \
                        and isinstance(part.get("text"), str):
                    part["text"] = rw(part["text"])
    return body, results


def _fwd_headers(request: Request) -> Dict[str, str]:
    return {k: v for k, v in request.headers.items() if k.lower() not in _HOP_BY_HOP}


async def _real_json_source(headers, body_bytes) -> Tuple[int, dict, bytes]:
    async with httpx.AsyncClient(timeout=600) as client:
        r = await client.post(f"{UPSTREAM}/v1/messages", headers=headers, content=body_bytes)
        return r.status_code, dict(r.headers), r.content


async def _real_sse_source(headers, body_bytes) -> AsyncIterator[str]:
    async with httpx.AsyncClient(timeout=600) as client:
        async with client.stream("POST", f"{UPSTREAM}/v1/messages",
                                 headers=headers, content=body_bytes) as r:
            async for line in r.aiter_lines():
                yield line


async def _real_count_source(headers, body_bytes) -> Tuple[int, dict, bytes]:
    async with httpx.AsyncClient(timeout=600) as client:
        r = await client.post(f"{UPSTREAM}/v1/messages/count_tokens",
                              headers=headers, content=body_bytes)
        return r.status_code, dict(r.headers), r.content


async def _real_openai_json_source(headers, body_bytes) -> Tuple[int, dict, bytes]:
    async with httpx.AsyncClient(timeout=600) as client:
        r = await client.post(f"{OPENAI_UPSTREAM}/v1/chat/completions",
                              headers=headers, content=body_bytes)
        return r.status_code, dict(r.headers), r.content


async def _real_openai_sse_source(headers, body_bytes) -> AsyncIterator[str]:
    async with httpx.AsyncClient(timeout=600) as client:
        async with client.stream("POST", f"{OPENAI_UPSTREAM}/v1/chat/completions",
                                 headers=headers, content=body_bytes) as r:
            async for line in r.aiter_lines():
                yield line


async def _real_passthrough(method, path, query, headers, body,
                            upstream=UPSTREAM) -> Tuple[int, dict, bytes]:
    """Forward any other endpoint to the chosen upstream untouched. The privacy
    pipeline runs only on the masked endpoints; everything else (e.g. model
    lists) is relayed verbatim so the real client keeps working."""
    url = f"{upstream}/{path}" + (f"?{query}" if query else "")
    async with httpx.AsyncClient(timeout=600) as client:
        r = await client.request(method, url, headers=headers, content=body or None)
        return r.status_code, dict(r.headers), r.content


def _detok_openai_response(obj: dict, text_map, json_map) -> dict:
    """Reverse surrogates/placeholders in a non-streaming OpenAI response:
    each choice's message content and any tool-call argument JSON."""
    from .detok import detokenize_text
    for choice in obj.get("choices", []):
        if not isinstance(choice, dict):
            continue
        msg = choice.get("message")
        if isinstance(msg, dict):
            if isinstance(msg.get("content"), str):
                msg["content"] = detokenize_text(text_map, msg["content"])
            for tc in msg.get("tool_calls") or []:
                fn = tc.get("function") if isinstance(tc, dict) else None
                if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                    fn["arguments"] = detokenize_text(json_map, fn["arguments"])
    return obj


def _openai_synth_delta(ci: int, channel: str, tail: str) -> str:
    """A synthetic trailing OpenAI delta carrying a held-back detok tail."""
    if channel == "text":
        delta = {"content": tail}
    else:  # "tool<N>"
        delta = {"tool_calls": [{"index": int(channel[4:]),
                                 "function": {"arguments": tail}}]}
    obj = {"choices": [{"index": ci, "delta": delta}]}
    return "data: " + json.dumps(obj) + "\n\n"


def _detok_event(data_obj: dict, detoks: dict, policy_mapping, json_mapping) -> dict:
    """Mutate a single parsed SSE data object in place, detokenizing text and
    tool-input JSON deltas. Per-content-block detokenizer state is held in
    `detoks` keyed by (index, channel)."""
    from .detok import StreamingDetokenizer

    typ = data_obj.get("type")
    if typ == "content_block_delta":
        idx = data_obj.get("index", 0)
        delta = data_obj.get("delta", {})
        dtype = delta.get("type")
        if dtype == "text_delta" and isinstance(delta.get("text"), str):
            key = (idx, "text")
            d = detoks.get(key)
            if d is None:
                d = detoks[key] = StreamingDetokenizer(policy_mapping)
            delta["text"] = d.feed(delta["text"])
        elif dtype == "input_json_delta" and isinstance(delta.get("partial_json"), str):
            key = (idx, "json")
            d = detoks.get(key)
            if d is None:
                d = detoks[key] = StreamingDetokenizer(json_mapping)
            delta["partial_json"] = d.feed(delta["partial_json"])
    return data_obj


def _flush_block(idx: int, detoks: dict) -> List[Tuple[str, str]]:
    """At a content_block_stop, drain any held-back literal tails. Returns a
    list of (channel, tail) to be emitted as synthetic deltas before the stop."""
    tails: List[Tuple[str, str]] = []
    for ch in ("text", "json"):
        d = detoks.pop((idx, ch), None)
        if d is not None:
            tail = d.flush()
            if tail:
                tails.append((ch, tail))
    return tails


def _synthetic_delta(idx: int, channel: str, tail: str) -> str:
    if channel == "text":
        delta = {"type": "text_delta", "text": tail}
    else:
        delta = {"type": "input_json_delta", "partial_json": tail}
    obj = {"type": "content_block_delta", "index": idx, "delta": delta}
    return "event: content_block_delta\ndata: " + json.dumps(obj) + "\n\n"


def create_app(config: dict) -> FastAPI:
    app = FastAPI()
    vault = Vault(placeholder_format=config.get("placeholder_format", "\u27e6{cls}_{n}\u27e7"))
    policy = Policy(config, vault)
    app.state.policy = policy
    app.state.vault = vault
    app.state.json_source = _real_json_source
    app.state.sse_source = _real_sse_source
    app.state.count_source = _real_count_source
    app.state.openai_json_source = _real_openai_json_source
    app.state.openai_sse_source = _real_openai_sse_source
    app.state.passthrough = _real_passthrough
    # Denylist bypass: epoch until which custom-term masking is OFF (0 = on).
    app.state.bypass_until = 0.0

    def _denylist_bypassed() -> bool:
        return time.time() < app.state.bypass_until

    def _screen(request: Request, raw: bytes, rewrite_fn=_rewrite_body):
        """Run the outbound privacy pipeline with the given wire adapter's
        rewrite function. Returns either (rewritten_body, sid, None) to forward,
        or (None, None, response) — the fail-closed (400) or blocked (403) reply."""
        try:
            body = json.loads(raw)
            sid = _session_id(request, body)
            body, results = rewrite_fn(policy, sid, body, skip_custom=_denylist_bypassed())
            blocked = [b for r in results for b in r.blocked]
        except Exception as exc:  # noqa: BLE001
            audit.log_fail_closed("unknown", f"pipeline_error:{type(exc).__name__}")
            return None, None, JSONResponse(
                status_code=400,
                content={"type": "error", "error": {
                    "type": "privacy_proxy_fail_closed",
                    "message": "request dropped before forwarding"}},
            )
        if blocked:
            audit.log_request(sid, results, dropped=True)
            classes = sorted({b.cls for b in blocked})
            return None, None, JSONResponse(
                status_code=403,
                content={"type": "error", "error": {
                    "type": "privacy_proxy_blocked",
                    "message": f"request blocked: secret material detected ({', '.join(classes)})"}},
            )
        audit.log_request(sid, results, dropped=False)
        return body, sid, None

    @app.get("/healthz")
    async def healthz():
        """Liveness only; does not touch the upstream. Also reports whether the
        denylist is currently bypassed so a bypass can never silently linger."""
        remaining = max(0, int(app.state.bypass_until - time.time()))
        return JSONResponse({
            "status": "ok",
            "upstream": UPSTREAM,
            "openai_upstream": OPENAI_UPSTREAM,
            "denylist": "bypassed" if remaining else "active",
            "bypass_remaining_seconds": remaining,
        })

    @app.post("/privacy/denylist")
    async def denylist_toggle(request: Request):
        """Local-only switch for the custom denylist. `enabled=false` bypasses it
        (target names pass through) for `minutes` (default 30, capped at 240),
        after which it auto-re-enables; `enabled=true` turns masking back on now.
        Secrets are always blocked and entities always masked, bypass or not."""
        q = request.query_params
        enabled = q.get("enabled", "true").lower() not in ("false", "0", "no", "off")
        if enabled:
            app.state.bypass_until = 0.0
        else:
            try:
                minutes = float(q.get("minutes", "30"))
            except ValueError:
                minutes = 30.0
            minutes = max(1.0, min(minutes, 240.0))
            app.state.bypass_until = time.time() + minutes * 60
        remaining = max(0, int(app.state.bypass_until - time.time()))
        audit.log_bypass(remaining)
        return JSONResponse({
            "denylist": "bypassed" if remaining else "active",
            "bypass_remaining_seconds": remaining,
            "note": "secrets still blocked, entities still masked while bypassed",
        })

    @app.get("/privacy/mask-table")
    async def mask_table(request: Request):
        """Local-only view of the per-session mask table (MaskID | original |
        surrogate). Holds clear values, so the proxy must stay bound to
        localhost (the same constraint the vault already imposes)."""
        sid = request.query_params.get("session") or _session_id(request, {})
        return JSONResponse(content={"session": sid, "table": vault.mask_table(sid)})

    @app.post("/v1/messages/count_tokens")
    async def count_tokens(request: Request):
        """Same masking/blocking as /v1/messages so the token count reflects the
        text that will actually be sent. The reply is just a count, so there is
        nothing to detokenize."""
        body, sid, err = _screen(request, await request.body())
        if err is not None:
            return err
        new_bytes = json.dumps(body).encode()
        headers = _fwd_headers(request)
        headers["content-length"] = str(len(new_bytes))
        status, up_headers, content = await app.state.count_source(headers, new_bytes)
        resp_headers = {k: v for k, v in up_headers.items()
                        if k.lower() not in _HOP_BY_HOP | {"content-length", "content-encoding"}}
        return Response(content=content, status_code=status,
                        media_type="application/json", headers=resp_headers)

    @app.post("/v1/messages")
    async def messages(request: Request):
        body, sid, err = _screen(request, await request.body())
        if err is not None:
            return err
        new_bytes = json.dumps(body).encode()
        headers = _fwd_headers(request)
        headers["content-length"] = str(len(new_bytes))
        stream = bool(body.get("stream"))
        text_map = vault.mapping(sid, json_context=False)
        json_map = vault.mapping(sid, json_context=True)

        if not stream:
            status, up_headers, content = await app.state.json_source(headers, new_bytes)
            try:
                obj = json.loads(content)
                for blk in obj.get("content", []):
                    if isinstance(blk, dict):
                        if blk.get("type") == "text" and isinstance(blk.get("text"), str):
                            from .detok import detokenize_text
                            blk["text"] = detokenize_text(text_map, blk["text"])
                        elif blk.get("type") == "tool_use" and isinstance(blk.get("input"), dict):
                            blk["input"] = _detok_json_obj(blk["input"], json_map)
                out = json.dumps(obj).encode()
            except Exception:  # noqa: BLE001
                out = content  # if upstream was not JSON, pass through untouched
            resp_headers = {k: v for k, v in up_headers.items()
                            if k.lower() not in _HOP_BY_HOP | {"content-length", "content-encoding"}}
            return Response(content=out, status_code=status,
                            media_type="application/json", headers=resp_headers)

        async def gen() -> AsyncIterator[bytes]:
            detoks: dict = {}
            event_name = None
            data_lines: List[str] = []
            other_lines: List[str] = []

            async def flush_event() -> AsyncIterator[bytes]:
                nonlocal event_name, data_lines, other_lines
                if event_name is None and not data_lines and not other_lines:
                    return
                payload = "\n".join(data_lines) if data_lines else None
                obj = None
                if payload is not None:
                    try:
                        obj = json.loads(payload)
                    except Exception:  # noqa: BLE001
                        obj = None
                if obj is not None and obj.get("type") == "content_block_stop":
                    idx = obj.get("index", 0)
                    for ch, tail in _flush_block(idx, detoks):
                        yield _synthetic_delta(idx, ch, tail).encode()
                if obj is not None:
                    obj = _detok_event(obj, detoks, text_map, json_map)
                    line = ""
                    if event_name is not None:
                        line += f"event: {event_name}\n"
                    line += "data: " + json.dumps(obj) + "\n\n"
                    yield line.encode()
                else:
                    # not JSON data; re-emit verbatim
                    buf = ""
                    if event_name is not None:
                        buf += f"event: {event_name}\n"
                    for dl in data_lines:
                        buf += f"data: {dl}\n"
                    for ol in other_lines:
                        buf += ol + "\n"
                    buf += "\n"
                    yield buf.encode()
                event_name, data_lines, other_lines = None, [], []

            async for line in app.state.sse_source(headers, new_bytes):
                if line == "":
                    async for chunk in flush_event():
                        yield chunk
                elif line.startswith("event:"):
                    event_name = line.split(":", 1)[1].strip()
                elif line.startswith("data:"):
                    data_lines.append(line[len("data:"):].lstrip())
                else:
                    other_lines.append(line)
            async for chunk in flush_event():
                yield chunk

        return StreamingResponse(gen(), media_type="text/event-stream")

    @app.post("/v1/chat/completions")
    async def chat_completions(request: Request):
        """OpenAI-format endpoint (Codex and other OpenAI-compatible clients).
        Same privacy pipeline as /v1/messages, but parses/rebuilds the OpenAI
        chat schema and forwards to the OpenAI upstream."""
        body, sid, err = _screen(request, await request.body(),
                                 rewrite_fn=_rewrite_body_openai)
        if err is not None:
            return err
        new_bytes = json.dumps(body).encode()
        headers = _fwd_headers(request)
        headers["content-length"] = str(len(new_bytes))
        stream = bool(body.get("stream"))
        text_map = vault.mapping(sid, json_context=False)
        json_map = vault.mapping(sid, json_context=True)

        if not stream:
            status, up_headers, content = await app.state.openai_json_source(headers, new_bytes)
            try:
                out = json.dumps(_detok_openai_response(json.loads(content),
                                                        text_map, json_map)).encode()
            except Exception:  # noqa: BLE001
                out = content
            resp_headers = {k: v for k, v in up_headers.items()
                            if k.lower() not in _HOP_BY_HOP | {"content-length", "content-encoding"}}
            return Response(content=out, status_code=status,
                            media_type="application/json", headers=resp_headers)

        async def gen() -> AsyncIterator[bytes]:
            from .detok import StreamingDetokenizer
            detoks: dict = {}

            def _drain() -> List[bytes]:
                outs = []
                for (ci, ch), d in list(detoks.items()):
                    tail = d.flush()
                    if tail:
                        outs.append(_openai_synth_delta(ci, ch, tail).encode())
                return outs

            async for line in app.state.openai_sse_source(headers, new_bytes):
                s = line.strip()
                if s == "":
                    continue
                if not s.startswith("data:"):
                    yield (line + "\n").encode()
                    continue
                data = s[len("data:"):].strip()
                if data == "[DONE]":
                    for chunk in _drain():
                        yield chunk
                    yield b"data: [DONE]\n\n"
                    continue
                try:
                    obj = json.loads(data)
                except Exception:  # noqa: BLE001
                    yield ("data: " + data + "\n\n").encode()
                    continue
                for choice in obj.get("choices", []):
                    if not isinstance(choice, dict):
                        continue
                    ci = choice.get("index", 0)
                    delta = choice.get("delta") or {}
                    if isinstance(delta.get("content"), str):
                        key = (ci, "text")
                        d = detoks.get(key) or detoks.setdefault(key, StreamingDetokenizer(text_map))
                        delta["content"] = d.feed(delta["content"])
                    for tc in delta.get("tool_calls") or []:
                        fn = tc.get("function") if isinstance(tc, dict) else None
                        if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                            key = (ci, f"tool{tc.get('index', 0)}")
                            d = detoks.get(key) or detoks.setdefault(key, StreamingDetokenizer(json_map))
                            fn["arguments"] = d.feed(fn["arguments"])
                yield ("data: " + json.dumps(obj) + "\n\n").encode()
            for chunk in _drain():        # stream ended without [DONE]
                yield chunk

        return StreamingResponse(gen(), media_type="text/event-stream")

    # Catch-all: relay every other endpoint to the right upstream untouched.
    # Declared last so the explicit routes above always win. The privacy
    # pipeline runs only on the masked endpoints; other calls (model lists, etc.)
    # carry no estate data and are forwarded verbatim, to whichever provider the
    # client's auth style indicates.
    @app.api_route("/{full_path:path}",
                   methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
    async def passthrough(request: Request, full_path: str):
        raw = await request.body()
        headers = _fwd_headers(request)
        status, up_headers, content = await app.state.passthrough(
            request.method, full_path, str(request.url.query), headers, raw,
            _pick_upstream(request))
        resp_headers = {k: v for k, v in up_headers.items()
                        if k.lower() not in _HOP_BY_HOP | {"content-length", "content-encoding"}}
        return Response(content=content, status_code=status, headers=resp_headers)

    return app


def _detok_json_obj(obj, mapping):
    from .detok import detokenize_text
    if isinstance(obj, str):
        return detokenize_text(mapping, obj)
    if isinstance(obj, list):
        return [_detok_json_obj(x, mapping) for x in obj]
    if isinstance(obj, dict):
        return {k: _detok_json_obj(v, mapping) for k, v in obj.items()}
    return obj
