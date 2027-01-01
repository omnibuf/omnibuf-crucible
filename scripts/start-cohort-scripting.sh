#!/usr/bin/env bash
# Container entrypoint for adapters-scripting: copies repos into writable workdir,
# builds Node/TS, Python, PHP, and Ruby adapters, then launches crucible-agent.
set -euo pipefail

WORK="/opt/crucible/work"
REPOS="${OMNIBUF_REPOS_DIR:-/repos}"
mkdir -p "$WORK"

if [ -d "$REPOS/omnibuf-es" ]; then
  echo "[scripting] Building omnibuf-es..."
  rm -rf "$WORK/omnibuf-es" && cp -a "$REPOS/omnibuf-es" "$WORK/omnibuf-es"
  (cd "$WORK/omnibuf-es" && pnpm install --frozen-lockfile --silent && pnpm run build) || \
    echo "[scripting] WARN: omnibuf-es build failed"
fi

if [ -d "$REPOS/omnibuf-py" ] && [ ! -x /opt/crucible/venv/bin/conformance-py ]; then
  echo "[scripting] Setting up omnibuf-py virtualenv..."
  rm -rf "$WORK/omnibuf-py" && cp -a "$REPOS/omnibuf-py" "$WORK/omnibuf-py"
  python3 -m venv /opt/crucible/venv && \
    /opt/crucible/venv/bin/pip install --quiet --no-cache-dir "$WORK/omnibuf-py" || \
    echo "[scripting] WARN: omnibuf-py setup failed"
fi

if [ -d "$REPOS/omnibuf-php" ]; then
  echo "[scripting] Installing omnibuf-php dependencies..."
  rm -rf "$WORK/omnibuf-php" && cp -a "$REPOS/omnibuf-php" "$WORK/omnibuf-php"
  (cd "$WORK/omnibuf-php" && COMPOSER_ALLOW_SUPERUSER=1 composer install --no-interaction --quiet) || \
    echo "[scripting] WARN: omnibuf-php composer install failed"
fi

if [ -d "$REPOS/omnibuf-rb" ]; then
  rm -rf "$WORK/omnibuf-rb" && cp -a "$REPOS/omnibuf-rb" "$WORK/omnibuf-rb"
fi

exec /usr/local/bin/crucible-agent --config=/config/runtimes.container-local.toml --cohort=scripting --listen=:9003
