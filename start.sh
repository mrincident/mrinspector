#!/usr/bin/env bash
# Start the privacy proxy. Override any of these via the environment:
#   PRIVACY_UPSTREAM  where masked requests are forwarded (default: Anthropic API)
#   PRIVACY_CONFIG    config file (default: config.yaml)
#   PORT              listen port (default: 8080)
set -euo pipefail
cd "$(dirname "$0")"

export PRIVACY_UPSTREAM="${PRIVACY_UPSTREAM:-https://api.anthropic.com}"
export PRIVACY_CONFIG="${PRIVACY_CONFIG:-config.yaml}"
export PORT="${PORT:-8080}"

PY=".venv/bin/python"
[ -x "$PY" ] || PY="python3"

echo "MrInspector (privacy proxy) -> ${PRIVACY_UPSTREAM}  (listening on http://127.0.0.1:${PORT})"
echo "point Claude Code at it with:  export ANTHROPIC_BASE_URL=http://127.0.0.1:${PORT}"
echo "health check:                  curl -s http://127.0.0.1:${PORT}/healthz"
exec "$PY" run.py
