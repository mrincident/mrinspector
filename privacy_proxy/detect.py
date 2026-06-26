"""Detection engine.

Two families of matches:

  SECRET  high-confidence credential material. Default action is BLOCK (fail
          closed): a live secret should never leave the host, not even masked,
          because masking still confirms its presence and length.

  ENTITY  values the model needs to reason over but that should not leave in
          clear: internal hostnames, RFC1918 addresses, AD-style accounts,
          UNC paths, email addresses. Default action is TOKENIZE.

Secret patterns are gated by a Shannon-entropy floor to cut false positives on
structured-but-public strings. Everything is config-driven so the recognizers
match a specific environment rather than generic defaults.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import List, Pattern


@dataclass(frozen=True)
class Match:
    start: int
    end: int
    value: str
    cls: str          # entity class, used for placeholder naming and policy
    kind: str         # "secret" or "entity"


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


# Secret recognizers. Each is (cls, compiled pattern, entropy floor).
_SECRET_SPECS = [
    ("AWS_AKID",   r"\bAKIA[0-9A-Z]{16}\b", 0.0),
    ("PRIVATE_KEY", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----", 0.0),
    ("JWT",        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", 0.0),
    ("BEARER",     r"(?i)\bbearer\s+[A-Za-z0-9._\-]{20,}\b", 3.2),
    ("SLACK_TOKEN", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", 0.0),
    ("GH_TOKEN",   r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", 0.0),
    ("CONN_STRING", r"(?i)\b(?:password|pwd|secret)\s*=\s*[^\s;'\"]{6,}", 2.5),
    ("GENERIC_KEY", r"(?i)\b(?:api[_-]?key|secret|token)\b['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9_\-]{20,})", 3.0),
]


class Detector:
    def __init__(self, config: dict):
        c = config or {}
        self._secret: List[tuple] = [
            (cls, re.compile(pat), floor) for cls, pat, floor in _SECRET_SPECS
        ]
        ent = c.get("entities", {})

        self._entity: List[tuple] = []
        # internal IPv4 (RFC1918 + loopback + link-local)
        self._entity.append((
            "IP",
            re.compile(
                r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
                r"|192\.168\.\d{1,3}\.\d{1,3}"
                r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
                r"|169\.254\.\d{1,3}\.\d{1,3})\b"
            ),
        ))
        # internal DNS / hostnames whose suffix matches a configured domain
        for dom in ent.get("internal_domains", []):
            d = re.escape(dom)
            self._entity.append((
                "HOST",
                re.compile(rf"\b[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.{d}\b"),
            ))
        # hostnames matching a naming convention regex (no domain suffix needed)
        for pat in ent.get("hostname_patterns", []):
            self._entity.append(("HOST", re.compile(pat)))
        # AD-style account: DOMAIN\\user
        for nb in ent.get("netbios_domains", []):
            self._entity.append((
                "USER",
                re.compile(rf"\b{re.escape(nb)}\\[A-Za-z0-9._-]+\b"),
            ))
        # UNC paths
        self._entity.append(("UNC", re.compile(r"\\\\[A-Za-z0-9_.$-]+\\[^\s'\"]+")))
        # email addresses
        if ent.get("match_email", True):
            self._entity.append((
                "EMAIL",
                re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
            ))
        # explicit literal usernames from config
        for u in ent.get("usernames", []):
            self._entity.append(("USER", re.compile(rf"\b{re.escape(u)}\b")))

        # custom denylist: user-maintained terms that must never leave in clear.
        # One case-insensitive, whole-word alternation, longest term first so a
        # term that is a prefix of another never shadows the longer match.
        self._custom: List[tuple] = []
        terms = [t for t in (c.get("custom_terms", {}) or {}).get("terms", []) if t]
        if terms:
            alt = "|".join(re.escape(t) for t in sorted(set(terms), key=len, reverse=True))
            self._custom.append((
                "CUSTOM",
                re.compile(rf"(?<!\w)(?:{alt})(?!\w)", re.IGNORECASE),
            ))

    def _scan(self, text: str) -> List[Match]:
        found: List[Match] = []
        for cls, pat, floor in self._secret:
            for m in pat.finditer(text):
                val = m.group(0)
                if floor and shannon_entropy(val) < floor:
                    continue
                found.append(Match(m.start(), m.end(), val, cls, "secret"))
        for cls, pat in self._entity:
            for m in pat.finditer(text):
                found.append(Match(m.start(), m.end(), m.group(0), cls, "entity"))
        for cls, pat in self._custom:
            for m in pat.finditer(text):
                found.append(Match(m.start(), m.end(), m.group(0), cls, "custom"))
        return found

    def detect(self, text: str) -> List[Match]:
        """Non-overlapping matches. Precedence on a tie: secret > custom >
        entity, then longer wins, then left-most. Returns matches sorted by
        start position."""
        prio = {"secret": 0, "custom": 1, "entity": 2}
        candidates = self._scan(text)
        candidates.sort(key=lambda mt: (mt.start, prio.get(mt.kind, 3), -(mt.end - mt.start)))
        chosen: List[Match] = []
        last_end = -1
        for mt in candidates:
            if mt.start >= last_end:
                chosen.append(mt)
                last_end = mt.end
        return chosen
