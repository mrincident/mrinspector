"""Audit logging.

Records *decisions*, never the sensitive values themselves. Logging the value
you just protected recreates the exposure on local disk, which is the exact
failure mode a privacy layer exists to prevent. Each record carries the class,
the action, a count, and a position offset only.
"""
from __future__ import annotations

import json
import logging
import sys
import time
from typing import List

from .policy import BlockSignal, RewriteResult

_logger = logging.getLogger("privacy_proxy.audit")
if not _logger.handlers:
    h = logging.StreamHandler(sys.stderr)
    h.setFormatter(logging.Formatter("%(message)s"))
    _logger.addHandler(h)
    _logger.setLevel(logging.INFO)


def _emit(record: dict) -> None:
    record["ts"] = time.time()
    _logger.info(json.dumps(record, sort_keys=True))


def log_request(sid: str, results: List[RewriteResult], dropped: bool) -> None:
    blocked = []
    tok = 0
    mask = 0
    surr = 0
    for r in results:
        tok += r.tokenized
        mask += r.masked
        surr += r.surrogated
        for b in r.blocked:
            blocked.append({"cls": b.cls, "kind": b.kind, "pos": b.position})
    _emit({
        "event": "request",
        "session": sid,
        "tokenized": tok,
        "masked": mask,
        "surrogated": surr,
        "blocked": blocked,
        "dropped": dropped,
    })


def log_fail_closed(sid: str, reason: str) -> None:
    _emit({"event": "fail_closed", "session": sid, "reason": reason})


def log_bypass(remaining_seconds: int) -> None:
    """Record a denylist bypass state change (no values)."""
    _emit({"event": "denylist_bypass",
           "state": "bypassed" if remaining_seconds else "active",
           "remaining_seconds": remaining_seconds})
