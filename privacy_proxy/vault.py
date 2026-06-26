"""Per-session token vault.

Holds the bidirectional mapping between original sensitive values and their
placeholders. Stability is the whole point: the same original value must map to
the same placeholder for the life of a session, otherwise the model sees three
different tokens for one machine and its reasoning degrades.

The vault is in-memory and never network-reachable. It is the one component
that must never be exposed. Values live in RAM for the session and are dropped
on reset(). JSON-safety of original values is tracked so the proxy can refuse
to detokenize inside streamed tool-call JSON when a value would break the JSON.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Dict


_JSON_UNSAFE = set('"\\') | {chr(c) for c in range(0x20)}


def _json_safe(value: str) -> bool:
    return not any(ch in _JSON_UNSAFE for ch in value)


@dataclass
class _Session:
    fmt: str
    counters: Dict[str, int] = field(default_factory=dict)
    fwd: Dict[str, str] = field(default_factory=dict)   # (cls, original) key -> placeholder
    placeholder_to_original: Dict[str, str] = field(default_factory=dict)
    json_unsafe: set = field(default_factory=set)        # placeholders unsafe for JSON context
    mask_rows: list = field(default_factory=list)        # [{mask_id, cls, original, surrogate}]
    mask_n: int = 0                                       # running MaskID counter


class Vault:
    def __init__(self, placeholder_format: str = "\u27e6{cls}_{n}\u27e7"):
        # default uses mathematical white brackets, low collision with code/prose
        self._fmt = placeholder_format
        self._lock = threading.Lock()
        self._sessions: Dict[str, _Session] = {}

    def _session(self, sid: str) -> _Session:
        s = self._sessions.get(sid)
        if s is None:
            s = _Session(fmt=self._fmt)
            self._sessions[sid] = s
        return s

    def tokenize(self, sid: str, cls: str, original: str) -> str:
        with self._lock:
            s = self._session(sid)
            key = (cls, original)
            existing = s.fwd.get(key)
            if existing is not None:
                return existing
            n = s.counters.get(cls, 0) + 1
            s.counters[cls] = n
            placeholder = self._fmt.format(cls=cls, n=n)
            s.fwd[key] = placeholder
            s.placeholder_to_original[placeholder] = original
            if not _json_safe(original):
                s.json_unsafe.add(placeholder)
            return placeholder

    def surrogate(self, sid: str, cls: str, original: str,
                  pool=None, avoid=None) -> str:
        """Reversible surrogate for a custom-denylist term. Returns a stable,
        readable codename (the model sees this, not the real term) and records a
        row in the per-session mask table keyed by a MaskID. The surrogate is
        chosen so it never equals the original, never collides with a value
        already in use, and is never itself one of the denylisted terms
        (``avoid``), so masking a term can't leak another."""
        from .surrogate import make_surrogate
        avoid = avoid or set()
        with self._lock:
            s = self._session(sid)
            key = (cls, original)
            existing = s.fwd.get(key)
            if existing is not None:
                return existing
            sur = None
            for salt in range(8):
                cand = make_surrogate(cls, original, pool, salt=salt)
                low = cand.lower()
                if low == original.lower() or low in avoid or cand in s.placeholder_to_original:
                    continue
                sur = cand
                break
            if sur is None:  # last resort: force uniqueness with a numeric tail
                sur = f"{make_surrogate(cls, original, pool, salt=0)} {len(s.placeholder_to_original) + 1}"
            s.fwd[key] = sur
            s.placeholder_to_original[sur] = original
            if not _json_safe(original):
                s.json_unsafe.add(sur)
            s.mask_n += 1
            s.mask_rows.append({
                "mask_id": f"MASK{s.mask_n}", "cls": cls,
                "original": original, "surrogate": sur,
            })
            return sur

    def mask_table(self, sid: str) -> list:
        """The per-session mask table: rows of {mask_id, cls, original,
        surrogate}. Holds clear values, so it is exposed only on localhost."""
        with self._lock:
            s = self._sessions.get(sid)
            return [dict(r) for r in s.mask_rows] if s else []

    def mapping(self, sid: str, json_context: bool = False) -> Dict[str, str]:
        """Snapshot of placeholder -> original for the detokenizer. In a JSON
        streaming context, placeholders whose original would break JSON are
        omitted so structure is never corrupted."""
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return {}
            if json_context:
                return {
                    p: o for p, o in s.placeholder_to_original.items()
                    if p not in s.json_unsafe
                }
            return dict(s.placeholder_to_original)

    def reset(self, sid: str) -> None:
        with self._lock:
            self._sessions.pop(sid, None)
