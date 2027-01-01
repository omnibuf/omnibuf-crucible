#!/usr/bin/env bash
# Deploys omnibuf-crucible to ditto:/home/kevin/stacks/omnibuf-crucible,
# syncs omnibuf-* repositories into ./repos, and brings up the Compose stack.
set -euo pipefail

HOST="${CRUCIBLE_DEPLOY_HOST:-ditto}"
REMOTE_DIR="${CRUCIBLE_REMOTE_DIR:-/home/kevin/stacks/omnibuf-crucible}"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

echo "[deploy-ditto] Syncing $ROOT_DIR -> $HOST:$REMOTE_DIR"
ssh "$HOST" "mkdir -p '$REMOTE_DIR'"
rsync -az --delete \
  --exclude '.git' \
  --exclude 'bin/' \
  --exclude 'state/' \
  --exclude 'repos/' \
  --exclude '.env' \
  "$ROOT_DIR/" "$HOST:$REMOTE_DIR/"

echo "[deploy-ditto] Initializing .env (if missing), syncing omnibuf-* repos, and launching stack"
ssh "$HOST" "cd '$REMOTE_DIR' && \
  [ -f .env ] || cp .env.example .env && \
  ./scripts/sync-repos.sh && \
  docker compose up -d --build && \
  docker compose ps"

echo "[deploy-ditto] Dashboard ready at http://$HOST:8787"
