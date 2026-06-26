"""Streaming placeholder -> original substitution.

This is the most correctness-critical component. The model streams tokenized
placeholders (for example HOST_1) back inside Server-Sent-Event chunks, and a
single placeholder may be split across an arbitrary number of chunks. Worse,
when one placeholder is a textual prefix of another (HOST_1 and HOST_12), a
complete match at the buffer boundary is *ambiguous*: the next chunk might
extend it into the longer token. A naive per-chunk replace corrupts both cases.

The algorithm below is a maximal-munch scanner with a bounded hold-back:

  * It never emits a partial placeholder.
  * It never commits a complete match that could still grow into a longer
    placeholder given more input.
  * Held-back text is bounded by the longest placeholder length, so the buffer
    cannot grow without bound, and flush() drains any final remainder.

Operates on decoded Python strings (the proxy parses the SSE JSON first), so
multi-byte unicode is already whole and never split mid-codepoint here.
"""
from __future__ import annotations

from typing import Dict, Optional, Tuple


def _is_word_char(c: str) -> bool:
    return c.isalnum() or c == "_"


class StreamingDetokenizer:
    """Reverse placeholders and surrogates back to originals, stream-safe.

    Matching is case-insensitive: bracketed placeholders (``⟦CLS_n⟧``) come back
    verbatim, but surrogate codenames are natural words the model re-cases
    ("cobalt" -> "Cobalt"), so the comparison is lowercased while the stored
    original is emitted. Word-like keys (surrogates) additionally require a
    whole-word boundary on both sides, so a surrogate is never reversed inside a
    larger word; bracketed placeholders skip that check.
    """

    def __init__(self, mapping: Dict[str, str]):
        # mapping: placeholder/surrogate -> original value
        self.mapping = dict(mapping)
        # lowercased key -> (original_value, requires_word_boundary)
        self._lc: Dict[str, Tuple[str, bool]] = {}
        for k, v in self.mapping.items():
            req = bool(k) and _is_word_char(k[0]) and _is_word_char(k[-1])
            self._lc[k.lower()] = (v, req)
        self.placeholders = sorted(self._lc, key=len, reverse=True)  # lowercased keys
        self.max_len = max((len(p) for p in self.placeholders), default=0)
        # first-character (lowercased) index to skip most literal characters cheaply
        self._by_first: Dict[str, list] = {}
        for p in self.placeholders:
            self._by_first.setdefault(p[0], []).append(p)
        self._buf = ""
        self._last_char = ""  # last raw stream char before the current buffer

    def _longest_match_at(self, rest_l: str) -> Optional[str]:
        """Longest key (lowercased) that is a prefix of rest_l, or None."""
        if not rest_l:
            return None
        for p in self._by_first.get(rest_l[0], ()):  # already longest-first
            if rest_l.startswith(p):
                return p
        return None

    def _needs_more(self, rest_l: str) -> bool:
        """True if some key starts with rest_l but is strictly longer, so future
        input could complete or extend it (prefix-ambiguity hold-back)."""
        if not rest_l or len(rest_l) > self.max_len:
            return False
        for p in self._by_first.get(rest_l[0], ()):
            if len(p) > len(rest_l) and p.startswith(rest_l):
                return True
        return False

    def feed(self, text: str) -> str:
        self._buf += text
        out = []
        buf = self._buf
        i = 0
        n = len(buf)
        while i < n:
            rest_l = buf[i:].lower()
            # Prefix ambiguity: hold back if more input could form a longer token.
            if self._needs_more(rest_l):
                break
            ph = self._longest_match_at(rest_l)
            if ph is None:
                out.append(buf[i])
                self._last_char = buf[i]
                i += 1
                continue
            value, req = self._lc[ph]
            mlen = len(ph)
            if not req:
                out.append(value)
                self._last_char = buf[i + mlen - 1]
                i += mlen
                continue
            # Surrogate: require a whole-word boundary on both sides.
            left = buf[i - 1] if i > 0 else self._last_char
            if left and _is_word_char(left):
                out.append(buf[i])           # not a word start; emit literally
                self._last_char = buf[i]
                i += 1
                continue
            if i + mlen >= n:
                break                        # need the next char to judge the right edge
            if _is_word_char(buf[i + mlen]):
                out.append(buf[i])           # not a word end; emit literally
                self._last_char = buf[i]
                i += 1
                continue
            out.append(value)
            self._last_char = buf[i + mlen - 1]
            i += mlen
        self._buf = buf[i:]
        return "".join(out)

    def flush(self) -> str:
        """Drain the held-back remainder at end of a content block or stream.
        End-of-stream counts as a word boundary, so a surrogate that ends the
        text still reverses; an incomplete placeholder prefix is emitted as the
        literal text it turned out to be."""
        buf = self._buf
        self._buf = ""
        out = []
        i = 0
        n = len(buf)
        while i < n:
            ph = self._longest_match_at(buf[i:].lower())
            if ph is not None:
                value, req = self._lc[ph]
                mlen = len(ph)
                ok = True
                if req:
                    left = buf[i - 1] if i > 0 else self._last_char
                    right = buf[i + mlen] if i + mlen < n else ""
                    ok = not (left and _is_word_char(left)) and not (right and _is_word_char(right))
                if ok:
                    out.append(value)
                    self._last_char = buf[i + mlen - 1]
                    i += mlen
                    continue
            out.append(buf[i])
            self._last_char = buf[i]
            i += 1
        return "".join(out)


def detokenize_text(mapping: Dict[str, str], text: str) -> str:
    """Whole-string convenience for non-streaming bodies."""
    d = StreamingDetokenizer(mapping)
    return d.feed(text) + d.flush()
