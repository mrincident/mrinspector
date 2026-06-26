"""Tests for the custom denylist + reversible surrogate masking.

Offline: upstream is mocked via app.state.json_source / sse_source, same as
test_proxy.py. Covers detection (case-insensitive, whole-word), outbound
surrogate replacement, reversal including re-casing and streaming boundary
splits, word-boundary safety on reversal, secret precedence, stability, and the
mask-table endpoint.
"""
import json

import httpx
import pytest
import yaml

from privacy_proxy.proxy import create_app
from privacy_proxy.detect import Detector
from privacy_proxy.vault import Vault
from privacy_proxy.config import parse_denylist
from privacy_proxy.surrogate import make_surrogate


CONFIG = yaml.safe_load("""
placeholder_format: "⟦{cls}_{n}⟧"
policy:
  secret_default: block
  entity_default: tokenize
  custom_default: surrogate
custom_terms:
  terms:
    - Bluebird
    - Acme Corp
""")


def build():
    return create_app(CONFIG)


async def post(app, body, stream=False):
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        headers = {"x-api-key": "k", "content-type": "application/json",
                   "x-privacy-session": "s1"}
        if stream:
            async with c.stream("POST", "/v1/messages", json=body, headers=headers) as r:
                chunks = [chunk async for chunk in r.aiter_bytes()]
                return r.status_code, b"".join(chunks)
        r = await c.post("/v1/messages", json=body, headers=headers)
        return r.status_code, r.content


async def get(app, path):
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://t") as c:
        r = await c.get(path, headers={"x-privacy-session": "s1"})
        return r.status_code, r.content


def _rendered_text(sse_bytes):
    out = ""
    for line in sse_bytes.decode().splitlines():
        if line.startswith("data:"):
            try:
                o = json.loads(line[5:].strip())
            except Exception:
                continue
            if o.get("type") == "content_block_delta" and o["delta"].get("type") == "text_delta":
                out += o["delta"]["text"]
    return out


# --- detection ---------------------------------------------------------------

def test_detect_case_insensitive_whole_word():
    d = Detector({"custom_terms": {"terms": ["Bluebird"]}})
    ms = d.detect("ship bluebird and BLUEBIRD but not Bluebirds today")
    vals = [m.value for m in ms if m.kind == "custom"]
    assert vals == ["bluebird", "BLUEBIRD"]   # the substring in "Bluebirds" is excluded


def test_parse_denylist_ignores_comments_and_blanks():
    terms = parse_denylist("# header\n\nBluebird\n  Acme Corp  \n# c\n")
    assert terms == ["Bluebird", "Acme Corp"]


# --- outbound replacement ----------------------------------------------------

@pytest.mark.asyncio
async def test_term_replaced_outbound_and_surrogate_is_not_a_denylisted_term():
    app = build()
    seen = {}

    async def src(headers, body_bytes):
        seen["fwd"] = json.loads(body_bytes)["messages"][0]["content"]
        return 200, {}, b'{"type":"message","content":[]}'
    app.state.json_source = src

    body = {"model": "m", "messages": [{"role": "user", "content": "deploy Bluebird now"}]}
    status, _ = await post(app, body)
    assert status == 200
    assert "Bluebird" not in seen["fwd"]                      # real term gone
    table = app.state.vault.mask_table("s1")
    assert len(table) == 1 and table[0]["original"] == "Bluebird"
    sur = table[0]["surrogate"]
    assert sur in seen["fwd"]                                 # surrogate forwarded instead
    assert sur.lower() != "bluebird" and sur.lower() not in {"bluebird", "acme corp"}


@pytest.mark.asyncio
async def test_whole_word_no_substring_outbound():
    app = build()
    seen = {}

    async def src(headers, body_bytes):
        seen["fwd"] = json.loads(body_bytes)["messages"][0]["content"]
        return 200, {}, b'{"type":"message","content":[]}'
    app.state.json_source = src

    body = {"model": "m", "messages": [{"role": "user", "content": "the Bluebirds migrated"}]}
    await post(app, body)
    assert "Bluebirds" in seen["fwd"]                         # not masked: not a whole word


# --- reversal ----------------------------------------------------------------

@pytest.mark.asyncio
async def test_reversal_restores_term_even_when_recased():
    app = build()

    async def src(headers, body_bytes):
        sent = json.loads(body_bytes)["messages"][0]["content"]
        token = sent.split("at ")[1].split(" ")[0]           # the surrogate
        resp = {"type": "message", "content": [
            {"type": "text", "text": f"I checked {token.lower()} and it is up."}]}
        return 200, {}, json.dumps(resp).encode()
    app.state.json_source = src

    body = {"model": "m", "messages": [{"role": "user", "content": "look at Bluebird here"}]}
    status, content = await post(app, body)
    assert status == 200
    assert json.loads(content)["content"][0]["text"] == "I checked Bluebird and it is up."


@pytest.mark.asyncio
async def test_reversal_respects_word_boundary():
    app = build()

    async def src(headers, body_bytes):
        sent = json.loads(body_bytes)["messages"][0]["content"]
        token = sent.split("at ")[1].split(" ")[0]
        # surrogate glued inside a larger word must NOT be reversed
        resp = {"type": "message", "content": [
            {"type": "text", "text": f"prefix {token}ish suffix"}]}
        return 200, {}, json.dumps(resp).encode()
    app.state.json_source = src

    body = {"model": "m", "messages": [{"role": "user", "content": "look at Bluebird here"}]}
    status, content = await post(app, body)
    out = json.loads(content)["content"][0]["text"]
    assert "Bluebird" not in out
    assert "ish suffix" in out


@pytest.mark.asyncio
async def test_streaming_surrogate_split_across_chunks():
    app = build()

    async def sse(headers, body_bytes):
        sent = json.loads(body_bytes)["messages"][0]["content"]
        token = sent.split("at ")[1].split(" ")[0]
        pieces = ["I see ", token[:1], token[1:3], token[3:], " online."]
        yield "event: content_block_start"
        yield 'data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}'
        yield ""
        for p in pieces:
            yield "event: content_block_delta"
            yield "data: " + json.dumps({"type": "content_block_delta", "index": 0,
                                         "delta": {"type": "text_delta", "text": p}})
            yield ""
        yield "event: content_block_stop"
        yield 'data: {"type":"content_block_stop","index":0}'
        yield ""
    app.state.sse_source = sse

    body = {"model": "m", "stream": True,
            "messages": [{"role": "user", "content": "look at Bluebird here"}]}
    status, content = await post(app, body, stream=True)
    assert status == 200
    assert _rendered_text(content) == "I see Bluebird online."


# --- precedence & stability --------------------------------------------------

@pytest.mark.asyncio
async def test_secret_still_blocks_with_custom_terms_present():
    app = build()
    captured = {}

    async def src(headers, body_bytes):
        captured["forwarded"] = True
        return 200, {}, b"{}"
    app.state.json_source = src

    body = {"model": "m", "messages": [
        {"role": "user", "content": "Bluebird key AKIAIOSFODNN7EXAMPLE"}]}
    status, content = await post(app, body)
    assert status == 403 and b"blocked" in content
    assert "forwarded" not in captured


def test_surrogate_is_stable_per_session():
    v = Vault()
    a = v.surrogate("s", "CUSTOM", "Bluebird", None, set())
    b = v.surrogate("s", "CUSTOM", "Bluebird", None, set())
    assert a == b


def test_surrogate_avoids_denylisted_value():
    v = Vault()
    # forbid every default-pool word lowercased; generator must fall back, never
    # returning a forbidden value
    from privacy_proxy.surrogate import DEFAULT_POOL
    avoid = {w.lower() for w in DEFAULT_POOL}
    sur = v.surrogate("s", "CUSTOM", "Bluebird", None, avoid)
    assert sur.lower() not in avoid


# --- type-aware entity surrogates --------------------------------------------

def test_make_surrogate_shapes_by_type():
    email = make_surrogate("EMAIL", "jdoe@corp.example")
    assert "@example.com" in email and email.count("@") == 1 and "." in email.split("@")[0]
    ip = make_surrogate("IP", "10.1.2.3")
    assert ip.rsplit(".", 1)[0] in ("192.0.2", "198.51.100", "203.0.113")
    assert make_surrogate("HOST", "dc01.corp.example").endswith(".example.com")
    assert "." not in make_surrogate("HOST", "SRV200")          # short host -> short fake
    assert make_surrogate("USER", "CORP\\jdoe").startswith("EXAMPLE\\")
    assert "\\" not in make_surrogate("USER", "alice")          # literal user -> bare name


ENTITY_SURROGATE_CONFIG = yaml.safe_load("""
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


@pytest.mark.asyncio
async def test_entities_become_realistic_fakes_and_restore():
    app = create_app(ENTITY_SURROGATE_CONFIG)
    seen = {}

    async def src(headers, body_bytes):
        sent = json.loads(body_bytes)["messages"][0]["content"]
        seen["fwd"] = sent
        # upstream echoes its (masked) input back, lowercased
        resp = {"type": "message", "content": [{"type": "text", "text": sent.lower()}]}
        return 200, {}, json.dumps(resp).encode()
    app.state.json_source = src

    body = {"model": "m", "messages": [{"role": "user",
            "content": "mail jdoe@corp.example at 10.9.8.7"}]}
    status, content = await post(app, body)
    assert status == 200
    fwd = seen["fwd"]
    assert "jdoe@corp.example" not in fwd and "10.9.8.7" not in fwd   # no real values
    assert "@example.com" in fwd                                      # fake email shape
    assert "⟦" not in fwd                                            # not a placeholder
    # restored on the way back despite the upstream lowercasing everything
    assert json.loads(content)["content"][0]["text"] == "mail jdoe@corp.example at 10.9.8.7"


# --- mask table endpoint -----------------------------------------------------

@pytest.mark.asyncio
async def test_mask_table_endpoint_lists_maskids():
    app = build()

    async def src(headers, body_bytes):
        return 200, {}, b'{"type":"message","content":[]}'
    app.state.json_source = src

    await post(app, {"model": "m", "messages": [
        {"role": "user", "content": "Bluebird and Acme Corp"}]})
    status, content = await get(app, "/privacy/mask-table?session=s1")
    assert status == 200
    table = json.loads(content)["table"]
    originals = {r["original"]: r["mask_id"] for r in table}
    assert originals == {"Bluebird": "MASK1", "Acme Corp": "MASK2"}
