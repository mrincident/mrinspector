"""End-to-end tests against the real handler with a mocked upstream.

No network. We inject app.state.sse_source / json_source to return canned
Anthropic responses, and drive the app with httpx ASGITransport.
"""
import json

import httpx
import pytest
import yaml

from privacy_proxy.proxy import create_app


CONFIG = yaml.safe_load("""
placeholder_format: "\u27e6{cls}_{n}\u27e7"
policy:
  secret_default: block
  entity_default: tokenize
entities:
  match_email: true
  internal_domains: [corp.example]
  hostname_patterns: ["\\\\b(?:DC|SRV)[0-9]{2,4}\\\\b"]
  netbios_domains: [CORP]
""")


def build():
    app = create_app(CONFIG)
    return app


async def call(app, body, stream=False):
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        headers = {"x-api-key": "k", "anthropic-version": "2023-06-01",
                   "content-type": "application/json", "x-privacy-session": "s1"}
        if stream:
            async with c.stream("POST", "/v1/messages", json=body, headers=headers) as r:
                chunks = [chunk async for chunk in r.aiter_bytes()]
                return r.status_code, b"".join(chunks)
        r = await c.post("/v1/messages", json=body, headers=headers)
        return r.status_code, r.content


@pytest.mark.asyncio
async def test_secret_blocks_fail_closed():
    app = build()
    captured = {}

    async def src(headers, body_bytes):
        captured["forwarded"] = True
        return 200, {}, b"{}"
    app.state.json_source = src

    body = {"model": "claude-x", "messages": [
        {"role": "user", "content": "deploy with AKIAIOSFODNN7EXAMPLE please"}]}
    status, content = await call(app, body)
    assert status == 403
    assert b"blocked" in content
    assert "forwarded" not in captured  # upstream was never called


@pytest.mark.asyncio
async def test_entity_tokenized_outbound_and_restored_inbound():
    app = build()
    seen = {}

    async def src(headers, body_bytes):
        forwarded = json.loads(body_bytes)
        seen["body"] = forwarded
        # upstream echoes the (tokenized) hostname back in its answer
        sent_text = forwarded["messages"][0]["content"]
        token = sent_text.split("host ")[1].split(" ")[0]
        resp = {"type": "message", "role": "assistant",
                "content": [{"type": "text", "text": f"I checked {token} and it is up."}]}
        return 200, {}, json.dumps(resp).encode()
    app.state.json_source = src

    body = {"model": "claude-x", "messages": [
        {"role": "user", "content": "look at host DC01 on net"}]}
    status, content = await call(app, body)
    assert status == 200
    # outbound: real hostname must be gone, replaced by a placeholder
    fwd_text = seen["body"]["messages"][0]["content"]
    assert "DC01" not in fwd_text
    assert "\u27e6HOST_1\u27e7" in fwd_text
    # inbound: placeholder restored to the real hostname for the user
    obj = json.loads(content)
    assert obj["content"][0]["text"] == "I checked DC01 and it is up."


@pytest.mark.asyncio
async def test_streaming_detok_with_boundary_splits():
    app = build()

    async def sse(headers, body_bytes):
        forwarded = json.loads(body_bytes)
        sent = forwarded["messages"][0]["content"]
        token = sent.split("host ")[1].split(" ")[0]  # the HOST placeholder
        # stream the placeholder back split across several text deltas
        pieces = ["I see ", token[:2], token[2:5], token[5:], " now."]
        yield "event: message_start"
        yield 'data: {"type":"message_start","message":{}}'
        yield ""
        yield "event: content_block_start"
        yield 'data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}'
        yield ""
        for p in pieces:
            yield "event: content_block_delta"
            yield "data: " + json.dumps(
                {"type": "content_block_delta", "index": 0,
                 "delta": {"type": "text_delta", "text": p}})
            yield ""
        yield "event: content_block_stop"
        yield 'data: {"type":"content_block_stop","index":0}'
        yield ""
        yield "event: message_stop"
        yield 'data: {"type":"message_stop"}'
        yield ""
    app.state.sse_source = sse

    body = {"model": "claude-x", "stream": True, "messages": [
        {"role": "user", "content": "look at host DC01 there"}]}
    status, content = await call(app, body, stream=True)
    assert status == 200
    text = content.decode()
    # reassemble all text_delta payloads the client would render
    rendered = ""
    for line in text.splitlines():
        if line.startswith("data:"):
            try:
                o = json.loads(line[5:].strip())
            except Exception:
                continue
            if o.get("type") == "content_block_delta" and o["delta"].get("type") == "text_delta":
                rendered += o["delta"]["text"]
    assert rendered == "I see DC01 now.", rendered


@pytest.mark.asyncio
async def test_fail_closed_on_malformed_body():
    app = build()

    async def src(headers, body_bytes):
        return 200, {}, b"{}"
    app.state.json_source = src

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        r = await c.post("/v1/messages", content=b"not json",
                         headers={"content-type": "application/json"})
    assert r.status_code == 400
    assert b"fail_closed" in r.content


@pytest.mark.asyncio
async def test_system_prompt_is_masked():
    """The system prompt is a human-authored surface — both string and
    list-of-text-block forms must be masked before forwarding."""
    app = build()
    seen = {}

    async def src(headers, body_bytes):
        seen["body"] = json.loads(body_bytes)
        return 200, {}, b'{"type":"message","content":[]}'
    app.state.json_source = src

    await call(app, {"model": "claude-x", "system": "manage host DC01",
                     "messages": [{"role": "user", "content": "hi"}]})
    assert "DC01" not in seen["body"]["system"]
    assert "⟦HOST_1⟧" in seen["body"]["system"]

    await call(app, {"model": "claude-x",
                     "system": [{"type": "text", "text": "host DC01 again"}],
                     "messages": [{"role": "user", "content": "hi"}]})
    assert "DC01" not in json.dumps(seen["body"]["system"])      # same session -> same placeholder


@pytest.mark.asyncio
async def test_tool_result_content_is_masked():
    """tool_result content (string or list of text blocks) is a leak-relevant
    surface and must be masked."""
    app = build()
    seen = {}

    async def src(headers, body_bytes):
        seen["body"] = json.loads(body_bytes)
        return 200, {}, b'{"type":"message","content":[]}'
    app.state.json_source = src

    await call(app, {"model": "claude-x", "messages": [{"role": "user", "content": [
        {"type": "tool_result", "content": "server DC01 at 10.0.0.5"}]}]})
    fwd = json.dumps(seen["body"])
    assert "DC01" not in fwd and "10.0.0.5" not in fwd

    await call(app, {"model": "claude-x", "messages": [{"role": "user", "content": [
        {"type": "tool_result", "content": [{"type": "text", "text": "again DC01"}]}]}]})
    assert "DC01" not in json.dumps(seen["body"])
