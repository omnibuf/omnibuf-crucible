#!/usr/bin/env bash
# Container entrypoint for adapters-scripting: prepares Python venv and launches
# crucible-agent hosting Node/TS, Python, PHP, Ruby, Elixir, and Luau adapters.
set -euo pipefail

REPOS="${OMNIBUF_REPOS_DIR:-/repos}"

if [ -d "$REPOS/omnibuf-py" ] && [ ! -x /opt/crucible/venv/bin/conformance-py ]; then
  echo "[scripting] Setting up omnibuf-py virtualenv..."
  python3 -m venv /opt/crucible/venv && \
    /opt/crucible/venv/bin/pip install --quiet --no-cache-dir "$REPOS/omnibuf-py" || \
    echo "[scripting] WARN: omnibuf-py setup failed"
fi

exec /usr/local/bin/crucible-agent --config=/config/runtimes.container-local.toml --cohort=scripting --listen=:9003
