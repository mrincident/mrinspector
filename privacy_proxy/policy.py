"""Policy + request rewriting.

Policy maps a detected class/kind to one of:
  BLOCK     refuse the whole request (fail closed). Default for secrets.
  TOKENIZE  replace with a stable placeholder via the vault. Default for entities.
  MASK      replace with a fixed redaction string, no reversal.
  PASS      leave untouched.

rewrite_text walks one text run, applies the policy to each match, and returns
the rewritten text plus a BlockSignal if anything tripped a BLOCK rule.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

from .detect import Detector, Match
from .vault import Vault

BLOCK = "block"
TOKENIZE = "tokenize"
MASK = "mask"
SURROGATE = "surrogate"
PASS = "pass"


@dataclass
class BlockSignal:
    cls: str
    kind: str
    position: int     # offset only, never the value


@dataclass
class RewriteResult:
    text: str
    blocked: List[BlockSignal]
    tokenized: int
    masked: int
    surrogated: int = 0


class Policy:
    def __init__(self, config: dict, vault: Vault):
        c = config or {}
        self.detector = Detector(c)
        self.vault = vault
        # default: secrets block, entities tokenize, custom terms get a surrogate
        self.default_secret = c.get("policy", {}).get("secret_default", BLOCK)
        self.default_entity = c.get("policy", {}).get("entity_default", TOKENIZE)
        self.default_custom = c.get("policy", {}).get("custom_default", SURROGATE)
        self.overrides: Dict[str, str] = c.get("policy", {}).get("overrides") or {}
        self.mask_string = c.get("policy", {}).get("mask_string", "[REDACTED]")
        # custom-term surrogate config: optional pool, plus the denylist itself
        # so a generated surrogate is never one of the terms we must hide.
        ct = c.get("custom_terms", {}) or {}
        self.surrogate_pool = ct.get("surrogate_pool") or None
        self.denylist_lower = {t.lower() for t in (ct.get("terms", []) or []) if t}

    def _action_for(self, m: Match) -> str:
        if m.cls in self.overrides:
            return self.overrides[m.cls]
        if m.kind == "secret":
            return self.default_secret
        if m.kind == "custom":
            return self.default_custom
        return self.default_entity

    def rewrite_text(self, sid: str, text: str, skip_custom: bool = False) -> RewriteResult:
        """Rewrite one text run. When skip_custom is set, custom-denylist matches
        are left in clear (temporary bypass) while secrets still BLOCK and
        entities are still masked."""
        matches = self.detector.detect(text)
        blocked: List[BlockSignal] = []
        tokenized = 0
        masked = 0
        surrogated = 0
        out: List[str] = []
        cursor = 0
        for m in matches:
            out.append(text[cursor:m.start])
            seg = text[m.start:m.end]
            cursor = m.end
            if skip_custom and m.kind == "custom":
                out.append(seg)            # bypass: term passes through unmasked
                continue
            action = self._action_for(m)
            if action == BLOCK:
                blocked.append(BlockSignal(m.cls, m.kind, m.start))
                out.append(seg)            # kept only for local return; request is dropped
            elif action == TOKENIZE:
                out.append(self.vault.tokenize(sid, m.cls, m.value))
                tokenized += 1
            elif action == SURROGATE:
                out.append(self.vault.surrogate(sid, m.cls, m.value,
                                                self.surrogate_pool, self.denylist_lower))
                surrogated += 1
            elif action == MASK:
                out.append(self.mask_string)
                masked += 1
            else:  # PASS
                out.append(seg)
        out.append(text[cursor:])
        return RewriteResult("".join(out), blocked, tokenized, masked, surrogated)
