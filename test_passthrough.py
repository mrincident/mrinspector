"""Tests for the routes that make the proxy work with the live Claude Code
client: /healthz, /v1/messages/count_tokens (masked + blocked), and the
catch-all passthrough for every other endpoint. Offline: upstream sources are
injected.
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


async def request(app, method, path, **kw):
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        r = await c.request(method, path, **kw)
        return r


@pytest.mark.asyncio
async def test_healthz_no_upstream():
    r = await request(build(), "GET", "/healthz")
    assert r.status_code == 200 and r.json()["status"] == "ok"


@pytest.mark.asyncio
async def test_count_tokens_masks_before_forwarding():
    app = build()
    seen = {}

    async def count_src(headers, body_bytes):
        seen["fwd"] = json.loads(body_bytes)["messages"][0]["content"]
        return 200, {}, b'{"input_tokens": 42}'
    app.state.count_source = count_src

    body = {"model": "m", "messages": [{"role": "user",
            "content": "mail jdoe@corp.example about Bluebird"}]}
    r = await request(app, "POST", "/v1/messages/count_tokens", json=body)
    assert r.status_code == 200 and r.json()["input_tokens"] == 42
    assert "jdoe@corp.example" not in seen["fwd"]      # entity masked
    assert "Bluebird" not in seen["fwd"]               # custom term masked


@pytest.mark.asyncio
async def test_count_tokens_blocks_secret():
    app = build()
    called = {}

    async def count_src(headers, body_bytes):
        called["yes"] = True
        return 200, {}, b'{"input_tokens": 0}'
    app.state.count_source = count_src

    body = {"model": "m", "messages": [{"role": "user", "content": "k AKIAIOSFODNN7EXAMPLE"}]}
    r = await request(app, "POST", "/v1/messages/count_tokens", json=body)
    assert r.status_code == 403 and "called" not in called


@pytest.mark.asyncio
async def test_passthrough_relays_other_endpoints_verbatim():
    app = build()
    seen = {}

    async def passthrough(method, path, query, headers, body, upstream=None):
        seen.update(method=method, path=path, query=query, upstream=upstream)
        return 200, {"content-type": "application/json"}, b'{"data":[{"id":"claude-x"}]}'
    app.state.passthrough = passthrough

    r = await request(app, "GET", "/v1/models?limit=5")
    assert r.status_code == 200 and r.json()["data"][0]["id"] == "claude-x"
    assert seen == {"method": "GET", "path": "v1/models", "query": "limit=5",
                    "upstream": "https://api.anthropic.com"}


@pytest.mark.asyncio
async def test_denylist_toggle_bypasses_only_custom_terms():
    app = build()
    seen = {}

    async def src(headers, body_bytes):
        seen["fwd"] = json.loads(body_bytes)["messages"][0]["content"]
        return 200, {}, b'{"type":"message","content":[]}'
    app.state.json_source = src

    msg = {"model": "m", "messages": [{"role": "user",
           "content": "scan Bluebird at jdoe@corp.example"}]}

    # default: denylist on -> custom term masked
    await request(app, "POST", "/v1/messages", json=msg)
    assert "Bluebird" not in seen["fwd"]
    assert "jdoe@corp.example" not in seen["fwd"]      # entity masked

    # bypass on -> custom term passes through, entity STILL masked
    r = await request(app, "POST", "/privacy/denylist?enabled=false&minutes=5")
    assert r.json()["denylist"] == "bypassed"
    await request(app, "POST", "/v1/messages", json=msg)
    assert "Bluebird" in seen["fwd"]                   # denylist bypassed
    assert "jdoe@corp.example" not in seen["fwd"]      # entity still masked

    # health reflects the bypass
    h = await request(app, "GET", "/healthz")
    assert h.json()["denylist"] == "bypassed" and h.json()["bypass_remaining_seconds"] > 0

    # turn it back on
    r = await request(app, "POST", "/privacy/denylist?enabled=true")
    assert r.json()["denylist"] == "active"
    await request(app, "POST", "/v1/messages", json=msg)
    assert "Bluebird" not in seen["fwd"]               # masked again


@pytest.mark.asyncio
async def test_secret_still_blocks_during_bypass():
    app = build()
    await request(app, "POST", "/privacy/denylist?enabled=false")
    r = await request(app, "POST", "/v1/messages",
                      json={"model": "m", "messages": [{"role": "user",
                            "content": "Bluebird key AKIAIOSFODNN7EXAMPLE"}]})
    assert r.status_code == 403          # secrets block even with denylist bypassed


@pytest.mark.asyncio
async def test_messages_route_still_wins_over_passthrough():
    app = build()

    async def passthrough(*a, **k):
        raise AssertionError("passthrough must not handle /v1/messages")
    app.state.passthrough = passthrough

    async def src(headers, body_bytes):
        return 200, {}, b'{"type":"message","content":[]}'
    app.state.json_source = src

    r = await request(app, "POST", "/v1/messages",
                      json={"model": "m", "messages": [{"role": "user", "content": "hi"}]})
    assert r.status_code == 200
