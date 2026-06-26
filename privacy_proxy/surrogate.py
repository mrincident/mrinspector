"""Deterministic surrogate generator.

Ported in spirit from pii-mask-demo: replace a real value with a believable
fake, deterministically, so the same original always maps to the same surrogate.
The vault caches surrogates per session; this determinism is a backstop and
keeps generation pure/testable.

Surrogates are **type-aware** (keyed by the match class): an email becomes a
fake email, an IP a documentation-range IP, a hostname a fake host, and so on,
so the model reads natural-looking data. Custom-denylist terms (and any unknown
class) get a distinctive multi-syllable codename instead. Two disciplines keep
reversal safe:

  * Fakes are drawn from reserved / non-internal ranges (RFC 2606 ``example.com``,
    RFC 5737 documentation IPs, an ``EXAMPLE`` NetBIOS domain) so a surrogate is
    never itself one of the things the detectors look for.
  * Codenames are distinctive words kept disjoint from common prose, so the
    case-insensitive reversal in the streaming detokenizer rarely mis-fires.
"""
from __future__ import annotations

import re
from typing import Callable, List, Optional, Sequence

# Distinctive codenames for custom terms / unknown classes. Not ordinary English
# words, to minimise false reversals. Override via custom_terms.surrogate_pool.
DEFAULT_POOL: List[str] = [
    "Bluefin", "Redwood", "Meridian", "Cobalt", "Ironwood", "Sandpiper",
    "Lodestar", "Falconry", "Marigold", "Driftwood", "Nightjar", "Quartzite",
    "Saffron", "Thornbury", "Vellum", "Wolfsbane", "Zephyrine", "Galleon",
    "Halcyon", "Juniper", "Kestrel", "Larkspur", "Mistral", "Obsidian",
    "Periwinkle", "Riptide", "Sable", "Tamarind", "Umbra", "Verdigris",
]

# Name parts for fake emails / usernames.
_FIRST = ["mara", "liam", "nadia", "omar", "ivy", "theo", "priya", "kenji",
          "rosa", "dane", "lena", "sven", "ada", "noor", "kai", "tess"]
_LAST = ["lowe", "vance", "reyes", "okafor", "stein", "nash", "abel", "frost",
         "cardoso", "mehta", "ito", "blum", "park", "reed", "sole", "yang"]
# RFC 5737 documentation IP blocks — guaranteed never to be real internal hosts.
_IP_BLOCKS = ["192.0.2", "198.51.100", "203.0.113"]
_SHARES = ["share", "public", "deploy", "backups", "team", "docs"]

_WORD_SPLIT = re.compile(r"\s+")


def _seed(text: str) -> int:
    """FNV-1a 32-bit. Stable across processes, unlike the salted builtin hash."""
    h = 0x811C9DC5
    for ch in text:
        h ^= ord(ch) & 0xFF
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def _rng(seed: int) -> Callable[[], float]:
    """Tiny deterministic LCG (Numerical Recipes constants) in [0, 1)."""
    state = [seed & 0xFFFFFFFF]

    def next_float() -> float:
        state[0] = (1664525 * state[0] + 1013904223) & 0xFFFFFFFF
        return state[0] / 0x100000000

    return next_float


def _pick(seq: Sequence[str], r: Callable[[], float]) -> str:
    return seq[int(r() * len(seq)) % len(seq)]


def _digits(n: int, r: Callable[[], float]) -> str:
    return "".join(str(int(r() * 10)) for _ in range(n))


def _codename(original: str, pool: Optional[Sequence[str]], r: Callable[[], float]) -> str:
    """Distinctive codename, token-count preserving (a two-word term -> a
    two-word surrogate) so it reads naturally."""
    words = list(pool) if pool else DEFAULT_POOL
    n = max(1, len([t for t in _WORD_SPLIT.split(original.strip()) if t]))
    picks: List[str] = []
    used = set()
    for _ in range(n):
        w = words[0]
        for _attempt in range(8):
            w = _pick(words, r)
            if w not in used or len(used) >= len(words):
                break
        used.add(w)
        picks.append(w)
    return " ".join(picks)


def make_surrogate(
    cls: str,
    original: str,
    pool: Optional[Sequence[str]] = None,
    salt: int = 0,
) -> str:
    """A deterministic, type-aware, shape-preserving surrogate for ``original``.

    ``salt`` varies the output so the vault can retry on collision while staying
    deterministic for a given (cls, original, salt).
    """
    r = _rng(_seed(f"{cls}\x00{salt}\x00{original}"))
    if cls == "EMAIL":
        return f"{_pick(_FIRST, r)}.{_pick(_LAST, r)}@example.com"
    if cls == "IP":
        return f"{_pick(_IP_BLOCKS, r)}.{1 + int(r() * 254)}"
    if cls == "HOST":
        nn = _digits(2, r)
        if "." in original:                       # dotted FQDN -> dotted fake
            return f"{_pick(DEFAULT_POOL, r).lower()}{nn}.example.com"
        return f"{_pick(DEFAULT_POOL, r).upper()}{nn}"   # short host -> short fake
    if cls == "USER":
        name = f"{_pick(_FIRST, r)}.{_pick(_LAST, r)}"
        return f"EXAMPLE\\{name}" if "\\" in original else name
    if cls == "UNC":
        return f"\\\\{_pick(DEFAULT_POOL, r).lower()}\\{_pick(_SHARES, r)}"
    # CUSTOM and any unknown class: distinctive codename.
    return _codename(original, pool, r)
