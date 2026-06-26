"""Tests for the OpenAI / Codex wire adapter (POST /v1/chat/completions).

Same privacy guarantees as the Anthropic path, but over the OpenAI chat schema:
request masking across messages, response restoration in message content and
tool-call arguments, streaming restoration across deltas, and secret blocking.
Offline — app.state.openai_*_source are injected.
"""
import json

import httpx
import pytest
import yaml

from privacy_proxy.proxy import create_app


CONFIG = yaml.safe_load("""
placeholder_format: "⟦{cls}_{n}⟧"
policy:
  secret_default: block
  entity_default: surrogate
  custom_default: surrogate
entities:
  match_email: true
  internal_domains: [corp.example]
custom_terms:
  terms: [Bluebird]
""")


def build():
    return create_app(CONFIG)


async def chat(app, body, stream=False):
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        headers = {"authorization": "Bearer sk-test", "content-type": "application/json",
                   "x-privacy-session": "o1"}
        if stream:
            async with c.stream("POST", "/v1/chat/completions", json=body, headers=headers) as r:
                chunks = [ch async for ch in r.aiter_bytes()]
                return r.status_code, b"".join(chunks)
        r = await c.post("/v1/chat/completions", json=body, headers=headers)
        return r.status_code, r.content


@pytest.mark.asyncio
async def test_request_masked_and_response_restored():
    app = build()
    seen = {}

    async def src(headers, body_bytes):
        sent = json.loads(body_bytes)
        seen["fwd"] = sent
        echo = sent["messages"][-1]["content"].lower()   # echo masked user text, lowercased
        resp = {"choices": [{"index": 0, "message": {"role": "assistant", "content": echo}}]}
        return 200, {}, json.dumps(resp).encode()
    app.state.openai_json_source = src

    body = {"model": "gpt-x", "messages": [
        {"role": "system", "content": "You manage Bluebird."},
        {"role": "user", "content": "mail jo@corp.example about Bluebird"}]}
    status, content = await chat(app, body)
    assert status == 200
    fwd = json.dumps(seen["fwd"]["messages"])
    assert "Bluebird" not in fwd and "jo@corp.example" not in fwd      # system + user masked
    out = json.loads(content)["choices"][0]["message"]["content"]
    assert "jo@corp.example" in out and "Bluebird" in out             # restored (even re-cased)


@pytest.mark.asyncio
async def test_tool_call_arguments_restored():
    app = build()

    async def src(headers, body_bytes):
        sent = json.loads(body_bytes)
        token = sent["messages"][-1]["content"].split("about ")[1]    # the surrogate
        resp = {"choices": [{"index": 0, "message": {"role": "assistant", "content": None,
                "tool_calls": [{"id": "c1", "type": "function",
                                "function": {"name": "lookup",
                                             "arguments": json.dumps({"q": token})}}]}}]}
        return 200, {}, json.dumps(resp).encode()
    app.state.openai_json_source = src

    status, content = await chat(app, {"model": "gpt-x", "messages": [
        {"role": "user", "content": "search about Bluebird"}]})
    args = json.loads(content)["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
    assert "Bluebird" in args                                         # surrogate reversed inside JSON args


@pytest.mark.asyncio
async def test_streaming_restored_across_deltas():
    app = build()

    async def sse(headers, body_bytes):
        token = json.loads(body_bytes)["messages"][-1]["content"].split("about ")[1]
        pieces = ["see ", token[:2], token[2:], " done"]
        yield 'data: {"choices":[{"index":0,"delta":{"role":"assistant","content":""}}]}'
        for p in pieces:
            yield "data: " + json.dumps({"choices": [{"index": 0, "delta": {"content": p}}]})
        yield "data: [DONE]"
    app.state.openai_sse_source = sse

    status, content = await chat(app, {"model": "gpt-x", "stream": True, "messages": [
        {"role": "user", "content": "talk about Bluebird"}]}, stream=True)
    text = ""
    for line in content.decode().splitlines():
        if line.startswith("data:"):
            d = line[5:].strip()
            if d == "[DONE]":
                continue
            try:
                o = json.loads(d)
            except Exception:
                continue
            for ch in o.get("choices", []):
                c = ch.get("delta", {}).get("content")
                if c:
                    text += c
    assert text == "see Bluebird done"


@pytest.mark.asyncio
async def test_secret_blocks_on_chat_completions():
    app = build()
    called = {}

    async def src(headers, body_bytes):
        called["yes"] = True
        return 200, {}, b"{}"
    app.state.openai_json_source = src

    status, content = await chat(app, {"model": "gpt-x", "messages": [
        {"role": "user", "content": "key AKIAIOSFODNN7EXAMPLE"}]})
    assert status == 403 and "called" not in called and "yes" not in called
