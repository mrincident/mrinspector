"""Config helpers kept out of the request path so create_app stays pure and
testable (no file IO). run.py calls load_custom_terms at startup."""
from __future__ import annotations

import os
from typing import List


def parse_denylist(text: str) -> List[str]:
    """One term per line; blank lines and '#' comments ignored."""
    terms: List[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        terms.append(line)
    return terms


def load_custom_terms(config: dict, base_dir: str = ".") -> dict:
    """Resolve custom_terms.file into custom_terms.terms, in place.

    Fail closed: if a file is configured but cannot be read, raise instead of
    proceeding with an empty denylist (which would forward those terms in
    clear). Terms listed inline under custom_terms.terms are preserved and
    merged with the file's.
    """
    ct = config.get("custom_terms") or {}
    inline = list(ct.get("terms", []) or [])
    path = ct.get("file")
    from_file: List[str] = []
    if path:
        full = path if os.path.isabs(path) else os.path.join(base_dir, path)
        with open(full, encoding="utf-8") as f:   # raises -> fail closed at startup
            from_file = parse_denylist(f.read())
    # de-dup, preserve order (inline first)
    seen = set()
    terms = []
    for t in inline + from_file:
        if t not in seen:
            seen.add(t)
            terms.append(t)
    ct["terms"] = terms
    config["custom_terms"] = ct
    return config
