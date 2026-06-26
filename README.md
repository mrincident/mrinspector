# MrInspector — privacy proxy for AI coding agents

A local interception proxy that sits between an AI coding client and the LLM
API. It blocks high-confidence secrets, replaces sensitive entities and custom
denylist terms with stable, reversible surrogates before forwarding, and
reverses them on the way back — including across streamed Server-Sent-Event
chunk boundaries.

One privacy core, two wire adapters, so the same masking works for both
ecosystems:

```
Claude Code  --ANTHROPIC_BASE_URL-->  ┐
                                       ├─> MrInspector (127.0.0.1) --TLS--> api.anthropic.com
Codex / OpenAI-compatible --base_url->┘                                  └-> api.openai.com
```

| Endpoint | Schema | Upstream |
|----------|--------|----------|
| `POST /v1/messages` (+ `…/count_tokens`) | Anthropic | `PRIVACY_UPSTREAM` (default Anthropic API) |
| `POST /v1/chat/completions` | OpenAI | `PRIVACY_UPSTREAM_OPENAI` (default OpenAI API) |

## Run

```bash
pip install -r requirements.txt
export PRIVACY_UPSTREAM=https://api.anthropic.com        # or a Bedrock/Vertex gateway
export PRIVACY_UPSTREAM_OPENAI=https://api.openai.com    # for Codex / OpenAI clients
./start.sh                          # binds 127.0.0.1:8080 (or: python run.py)
```

**Claude Code** — in another shell:
```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8080
claude
```

**Codex / OpenAI-compatible clients** — point the client's base URL at the proxy
(e.g. `OPENAI_BASE_URL=http://127.0.0.1:8080/v1`, or the equivalent `base_url`
in the client's config).

The privacy pipeline runs on `/v1/messages`, `/v1/messages/count_tokens`, and
`/v1/chat/completions`; every other endpoint is relayed untouched to whichever
upstream the client's auth style indicates. Check `GET /healthz` for liveness
and `GET /privacy/mask-table` to see what's masked.

Edit `config.yaml` to match your estate: internal DNS zones, hostname naming
patterns, NetBIOS domains, literal usernames, and the block/tokenize policy.
Set up your denylist by copying the example and editing it:

```bash
cp denylist.example.txt denylist.txt   # then add your real terms, one per line
```

`denylist.txt` is **gitignored** so your real terms are never committed; only
`denylist.example.txt` (placeholders) lives in the repo. The loader fails closed
at startup if `custom_terms.file` is configured but the file is missing.

## What it does

* Walks the system prompt, message text, and tool-result text of every
  `/v1/messages` request.
* `SECRET` matches (AWS keys, PEM private keys, JWTs, bearer tokens, Slack and
  GitHub tokens, connection strings, generic high-entropy keys) default to
  BLOCK. A live secret never leaves the host, not even masked.
* `ENTITY` matches (RFC1918 addresses, internal hostnames, DOMAIN\\user
  accounts, UNC paths, emails) default to SURROGATE: each is swapped for a
  realistic, **type-aware** fake (email -> fake email, IP -> RFC5737
  documentation IP, hostname -> fake host) drawn from reserved/non-internal
  ranges, stable per session, and restored on the way back. Set
  `entity_default: tokenize` (or a per-class override) to use `⟦EMAIL_1⟧`
  placeholders instead.
* `CUSTOM` matches (a user-maintained denylist of codenames, client names,
  internal product names in `denylist.txt`, matched case-insensitively and
  whole-word) default to SURROGATE: each term is swapped for a stable, readable
  fake codename. The model sees only the codename; the real term is restored in
  the response. Every masked term is recorded in a per-session **mask table**
  (`MaskID | original | surrogate`) viewable at `GET /privacy/mask-table` on
  localhost.
* Responses are detokenized, restoring real values for the user. The streaming
  detokenizer is a maximal-munch state machine that handles placeholders split
  across chunks and the prefix-ambiguity case where one token is a prefix of
  another.
* Fails closed: any pipeline error or detection failure drops the request
  rather than forwarding raw text.
* The audit log records decisions and offsets, never values.

## Run the tests

```bash
python -m pytest -q
```

The suite proves the hard parts offline: single-character chunking, boundary
splits at every cut point, adjacent placeholders, prefix ambiguity, false-start
prefixes flushed as literal, bounded hold-back, plus end-to-end tokenize
round-trip, fail-closed blocking, and streaming detokenization with a mocked
upstream.

## Threat model, stated honestly

This reduces exfiltration of specific named entities and credentials. It does
not, and cannot, hide the logic and structure of the code you ask Claude to
work on. If the algorithm itself is the sensitive asset, a field-level proxy is
the wrong control; route Claude through Amazon Bedrock or Google Vertex inside
your own tenant, or use a Zero Data Retention agreement.

## Known limitations (no software is flawless)

* Detection coverage is finite. Blocking is high-confidence by design, so a
  novel secret format can slip through as un-tokenized text. Treat the
  recognizer set as something you extend, not a finished boundary.
* Custom-term reversal is case-insensitive and whole-word so re-cased
  surrogates ("cobalt" -> "Cobalt") still restore, but it can still mis-reverse
  if a generated codename happens to coincide with a word the model writes on
  its own. Mitigated, not eliminated, by drawing distinctive codenames; keep the
  surrogate pool disjoint from common prose and from the denylist. The mask
  table holds clear values in memory, so it (like the vault) must stay on
  localhost only.
* Tokenizing inside streamed tool-call JSON is skipped for any original value
  that would break JSON structure (quotes, backslashes, control characters), to
  avoid corrupting the stream. Those values still reach the model tokenized in
  the request; they just are not reversed inside JSON deltas.
* Session keying is simple: an `x-privacy-session` header, else request
  metadata, else a process-global session. Multi-tenant use needs a real keying
  scheme.
* Performance is correctness-first. For very large contexts, replace the
  per-character scan with Aho-Corasick.
* Bind the proxy to localhost only. The vault holds clear values in memory and
  must never be network-reachable.
* This is a reference implementation. Review it, extend the recognizers for
  your environment, and pin dependency versions before any real rollout.
* Verify your gateway and any future proxy components for per-chunk streaming
  support against the Claude Code version you run.

## License

MIT — see [LICENSE](LICENSE).
