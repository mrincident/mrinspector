"""Privacy proxy package: local interception proxy for Claude Code.

See proxy.create_app for the FastAPI entry point. Modules:
  detect    recognizers (secrets, entities, custom denylist)
  policy    class/kind -> action mapping and request rewriting
  surrogate deterministic realistic-fake generator for custom terms
  vault     per-session reversible value<->placeholder/surrogate store
  detok     streaming, boundary-safe reverse substitution
  audit     decision-only logging
"""
