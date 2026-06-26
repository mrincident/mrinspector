# MrInspector — Architecture & Data Flow

A local interception proxy between an AI coding client and the LLM API. It masks
secrets, internal entities, and custom denylist terms **before** any request
leaves your machine, then restores the real values in the response — so the
model only ever works on believable decoys while you see the truth. One privacy
core serves two wire adapters: **Anthropic** (`/v1/messages`, for Claude Code)
and **OpenAI** (`/v1/chat/completions`, for Codex / OpenAI-compatible clients).

> All examples below use **neutral placeholder values** (Globex, 10.0.0.5,
> jo@corp.local). No real or sensitive data appears in this document.

## Topology & request lifecycle

```
╔════════════════════════════════ YOUR MACHINE (localhost) ════════════════════════════════╗
║                                                                                           ║
║   ┌───────────────┐         ┌──────────────────────────────────────────┐                 ║
║   │  Claude Code  │         │            MRINSPECTOR  :8080            │                  ║
║   │   (claude)    │         │                                          │                  ║
║   └──────┬────────┘         │   detect → policy → vault → detok        │                  ║
║          │                  └──────────────────────────────────────────┘                 ║
║          │ ANTHROPIC_BASE_URL=127.0.0.1:8080                                               ║
║          │                                                                                 ║
║   (1) OUTBOUND request                                                                     ║
║   "check Globex on 10.0.0.5,                                                               ║
║    mail jo@corp.local"                                                                     ║
║          │                                                                                 ║
║          ▼                                                                                 ║
║   ┌──────────────┐   detect    ┌──────────────┐   policy decides per match                ║
║   │  DETECT      │────────────▶│  classify    │                                            ║
║   │  scan text   │             │  secret?     │── secret ─▶ BLOCK (drop request) ✗         ║
║   └──────────────┘             │  entity?     │── entity ─▶ surrogate (reversible)         ║
║                                │  denylist?   │── custom ─▶ surrogate (reversible)         ║
║                                └──────┬───────┘                                            ║
║                                       │ mint stable replacements                           ║
║                                       ▼                                                     ║
║                            ┌─────────────────────┐      ┌──────────────────────────────┐  ║
║                            │   VAULT (in-RAM)    │◀────▶│  MASK TABLE                   │  ║
║                            │ original ⇄ surrogate│      │ MASK1 Globex     → Cobalt     │  ║
║                            │ (never leaves host) │      │ MASK2 10.0.0.5   → 198.51.100.7│ ║
║                            └─────────────────────┘      │ MASK3 jo@corp..  → li@examp.. │  ║
║                                       │                 └──────────────────────────────┘  ║
║   (2) MASKED request                  │  /privacy/mask-table  (local view only)            ║
║   "check Cobalt on 198.51.100.7,      ▼                                                    ║
║    mail li@example.com"  ────────────────────────────────────────────────┐                ║
║                                                                           │                ║
╚═══════════════════════════════════════════════════════════════════════════╪══════════════╝
                                                                            │  TLS
                          only masked text crosses the boundary  ──────────▶│
                                                                            ▼
                                                          ┌─────────────────────────────┐
                                                          │   api.anthropic.com         │
                                                          │   model sees ONLY surrogates │
                                                          │   ("Cobalt", 198.51.100.7…) │
                                                          └──────────────┬──────────────┘
                                                                         │ (3) response
                          ◀──────────────────────────────────────────────┘  about "Cobalt"
╔═══════════════════════════════════════════════════════════╪══════════════════════════════╗
║                                                            ▼                               ║
║   ┌──────────────┐   detok (reverse, streaming-safe)  ┌──────────────────┐                ║
║   │  DETOK       │◀───────────────────────────────────│  surrogate→orig  │                ║
║   │  restore     │   case-insensitive + word-boundary │  via vault map   │                ║
║   └──────┬───────┘                                     └──────────────────┘                ║
║          │  (4) RESTORED response                                                          ║
║          ▼  "Cobalt is up" ──▶ "Globex is up"                                              ║
║   ┌───────────────┐                                                                        ║
║   │  Claude Code  │   you see the REAL names; the API never did                            ║
║   └───────────────┘                                                                        ║
╚═══════════════════════════════════════════════════════════════════════════════════════════╝
```

1. **Outbound** — Claude Code sends a request to the proxy (not the API directly).
2. **Masked** — MrInspector detects, classifies, and replaces; only decoys cross the boundary.
3. **Response** — the model answers about the decoys it saw.
4. **Restored** — MrInspector reverses decoys back to real values for you.

## Decision logic (what happens to each match)

```
 MATCH TYPE          EXAMPLE (neutral)         ACTION            CROSSES TO API?
 ───────────────────────────────────────────────────────────────────────────────
 SECRET   (fixed)    AKIA…, ghp_…, pwd=…       BLOCK whole req   ✗ never (403)
 ENTITY              10.0.0.5, jo@corp.local   surrogate         only the fake
 CUSTOM (denylist)   Globex, your codenames    surrogate         only the fake
 (bypass ON)         Globex                    pass-through      real name (opt-in)
 everything else     ordinary text             untouched         as-is
```

- **SECRET** — high-confidence, fixed-format credentials (AWS keys, private keys,
  JWTs, tokens, `password=value`). Detected by shape; **block the whole request**
  (fail closed) because confirming a secret's presence/length is itself leakage.
- **ENTITY** — internal IPs, hostnames, `DOMAIN\user`, UNC paths, emails. Replaced
  with a **type-aware** realistic fake (email→fake email, IP→RFC5737 doc IP).
- **CUSTOM** — the user-maintained denylist (`denylist.txt`): codenames, client
  names, product names, domains. Replaced with a distinctive codename surrogate.

## Denylist bypass (for OSINT / recon on your own targets)

Masking the very thing you want to investigate is counterproductive, so the
denylist can be **temporarily** bypassed without editing files or restarting.

```
   curl POST /privacy/denylist?enabled=false   ──▶  denylist OFF (time-boxed, auto-expires)
        │
        ▼
   custom terms pass through  ──BUT──  secrets STILL block,  entities STILL masked
        │
   curl POST /privacy/denylist?enabled=true    ──▶  denylist back ON
   GET /healthz  shows: "denylist": "active" | "bypassed"
```

- Bypass is **denylist-only**: secrets are always blocked, entities always masked.
- It **auto-expires** (default 30 min, max 240) so it can never silently linger.
- Its state is shown in `/healthz` and a `denylist_bypass` event is audited.
- A service restart resets it to **active** (fail-safe default).

## Routes

```
 POST /v1/messages                 Anthropic schema: privacy pipeline + restore (stream + non-stream)
 POST /v1/messages/count_tokens    Anthropic: masks/blocks so the count matches what will be sent
 POST /v1/chat/completions         OpenAI schema (Codex): privacy pipeline + restore (stream + non-stream)
 GET  /healthz                     liveness + denylist state (active | bypassed)
 GET  /privacy/mask-table          local view of MaskID | original | surrogate
 POST /privacy/denylist            toggle the denylist bypass on/off (time-boxed)
 ANY  /{everything else}           relayed untouched to the upstream the client's auth implies
```

## The three invariants

```
  1. FAIL CLOSED   — any pipeline error drops the request, never forwards raw text.
  2. VALUES STAY LOCAL — vault + mask table live in RAM on your machine; the audit
     log records counts/classes/offsets ONLY, never the secret values themselves.
  3. STABILITY     — same original → same surrogate for the session, so the model
     reasons over one consistent fake the whole time.
```

## Components

| Module | Role |
|--------|------|
| `proxy.py`     | FastAPI app; routes; outbound screening; streaming response detok |
| `detect.py`    | recognizers — `SECRET` (entropy-gated), `ENTITY`, `CUSTOM` denylist |
| `policy.py`    | maps each match to an action (BLOCK / SURROGATE / TOKENIZE / MASK / PASS) |
| `surrogate.py` | deterministic, type-aware fake generator (emails, IPs, hosts, codenames) |
| `vault.py`     | per-session reversible original⇄surrogate store + mask table (in-RAM) |
| `detok.py`     | streaming, case-insensitive, word-boundary-safe reverse substitution |
| `audit.py`     | decision-only logging (never values) |
| `config.py`    | loads `denylist.txt` at startup, fail-closed if unreadable |

## Limitations (honest)

- Detection coverage is finite; novel **secret formats** can slip through as
  untokenized text. Arbitrary natural-language passwords ("password is …") are
  **not** reliably caught — value-based detection of free-form secrets is unsolved
  by regex alone.
- Custom-term reversal is case-insensitive and whole-word; a generated codename
  could rarely coincide with a word the model writes on its own.
- MrInspector protects the **`claude` CLI / API path** (anything honoring
  `ANTHROPIC_BASE_URL`). It does **not** touch the claude.ai desktop app.
- Bind to **localhost only** — the vault and mask table hold clear values in memory.

**In one line:** real values never cross the localhost boundary — the model works
on believable fakes, and MrInspector swaps the real ones back into the answer so *you*
see the truth while the API only ever saw decoys.
