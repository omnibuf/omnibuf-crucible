#!/usr/bin/env bash
# Container entrypoint for adapters-scripting: copies repos into versioned
# release dirs, builds Node/TS, Python, PHP, Ruby, Elixir, and Luau adapters
# with atomic symlink swaps, watches /repos for git HEAD changes to hot-rebuild
# and hot-reload, then launches crucible-agent.
set -euo pipefail

PORT="${CRUCIBLE_AGENT_PORT:-9003}"
WORK="/opt/crucible/work"
RELEASES="/opt/crucible/releases"
SHA_DIR="/opt/crucible/sha"
REPOS="${OMNIBUF_REPOS_DIR:-/repos}"
REBUILD_CHECK_SECONDS="${REBUILD_CHECK_SECONDS:-300}"
mkdir -p "$WORK" "$RELEASES" "$SHA_DIR"

repo_head() {
  local repo="$1"
  if [ -d "$REPOS/$repo/.git" ]; then
    git -C "$REPOS/$repo" rev-parse HEAD 2>/dev/null || true
  fi
}

record_sha() {
  local name="$1"
  local repo="$2"
  local sha
  sha="$(repo_head "$repo")"
  if [ -n "$sha" ]; then
    printf '%s\n' "$sha" > "$SHA_DIR/.${name}.tmp" && mv -f "$SHA_DIR/.${name}.tmp" "$SHA_DIR/$name"
  fi
}

swap_symlink() {
  local target="$1"
  local link_path="$2"
  local tmp_link="${link_path}.tmp.$$"
  if [ -d "$link_path" ] && [ ! -L "$link_path" ]; then
    rm -rf "$link_path"
  fi
  ln -sfn "$target" "$tmp_link"
  mv -Tf "$tmp_link" "$link_path"
}

prune_releases() {
  local prefix="$1"
  local keep=2
  local count=0
  local d
  for d in $(ls -1dt "$RELEASES/${prefix}-"* 2>/dev/null || true); do
    count=$((count + 1))
    if [ "$count" -gt "$keep" ]; then
      rm -rf "$d"
    fi
  done
}

notify_reload() {
  local name="$1"
  local url="http://127.0.0.1:${PORT}/reload/${name}"
  if command -v curl >/dev/null 2>&1; then
    if curl -fsS -X POST "$url" >/dev/null 2>&1; then
      echo "[scripting] Hot-reloaded $name"
    else
      echo "[scripting] WARN: reload POST failed for $name"
    fi
  elif command -v wget >/dev/null 2>&1; then
    if wget --post-data="" -qO- "$url" >/dev/null 2>&1; then
      echo "[scripting] Hot-reloaded $name"
    else
      echo "[scripting] WARN: reload POST failed for $name"
    fi
  fi
}

build_es() {
  [ -d "$REPOS/omnibuf-es" ] || return 1
  echo "[scripting] Building omnibuf-es..."
  local tag rel_dir
  tag="$(date +%s)-$$"
  rel_dir="$RELEASES/omnibuf-es-$tag"
  cp -a "$REPOS/omnibuf-es" "$rel_dir"
  if ! (cd "$rel_dir" && pnpm install --frozen-lockfile --silent && pnpm run build); then
    rm -rf "$rel_dir"
    return 1
  fi
  swap_symlink "$rel_dir" "$WORK/omnibuf-es"
  prune_releases omnibuf-es
  record_sha es omnibuf-es
}

build_py() {
  [ -d "$REPOS/omnibuf-py" ] || return 1
  echo "[scripting] Building omnibuf-py virtualenv..."
  local tag rel_dir venv_dir
  tag="$(date +%s)-$$"
  rel_dir="$RELEASES/omnibuf-py-$tag"
  venv_dir="$RELEASES/venv-$tag"
  cp -a "$REPOS/omnibuf-py" "$rel_dir"
  if ! (python3 -m venv "$venv_dir" && "$venv_dir/bin/pip" install --quiet --no-cache-dir "$rel_dir"); then
    rm -rf "$rel_dir" "$venv_dir"
    return 1
  fi
  swap_symlink "$rel_dir" "$WORK/omnibuf-py"
  swap_symlink "$venv_dir" "/opt/crucible/venv"
  prune_releases omnibuf-py
  prune_releases venv
  record_sha py omnibuf-py
}

build_php() {
  [ -d "$REPOS/omnibuf-php" ] || return 1
  echo "[scripting] Building omnibuf-php (composer + ext-omnibuf)..."
  local tag rel_dir
  tag="$(date +%s)-$$"
  rel_dir="$RELEASES/omnibuf-php-$tag"
  cp -a "$REPOS/omnibuf-php" "$rel_dir"
  if ! (cd "$rel_dir" && COMPOSER_ALLOW_SUPERUSER=1 composer install --no-interaction --quiet); then
    rm -rf "$rel_dir"
    return 1
  fi
  if [ -d "$rel_dir/ext/rust" ]; then
    (
      cd "$rel_dir/ext/rust"
      cargo build --release --target-dir /tmp/php-ext-target
      mkdir -p "$rel_dir/ext/modules"
      cp /tmp/php-ext-target/release/libomnibuf.so "$rel_dir/ext/modules/omnibuf.so"
    ) || echo "[scripting] WARN: ext-omnibuf build failed (php-pure still available)"
  fi
  swap_symlink "$rel_dir" "$WORK/omnibuf-php"
  prune_releases omnibuf-php
  record_sha php-ext omnibuf-php
  record_sha php-pure omnibuf-php
}

build_rb() {
  [ -d "$REPOS/omnibuf-rb" ] || return 1
  echo "[scripting] Staging omnibuf-rb..."
  local tag rel_dir
  tag="$(date +%s)-$$"
  rel_dir="$RELEASES/omnibuf-rb-$tag"
  cp -a "$REPOS/omnibuf-rb" "$rel_dir"
  swap_symlink "$rel_dir" "$WORK/omnibuf-rb"
  prune_releases omnibuf-rb
  record_sha rb omnibuf-rb
}

build_elixir() {
  [ -f "$REPOS/omnibuf-elixir/mix.exs" ] || return 1
  echo "[scripting] Building conformance-elixir (Elixir + Rustler NIF)..."
  local tag rel_dir
  tag="$(date +%s)-$$"
  rel_dir="$RELEASES/omnibuf-elixir-$tag"
  cp -a "$REPOS/omnibuf-elixir" "$rel_dir"
  if ! (
    cd "$rel_dir"
    MIX_ENV=prod mix deps.get >/dev/null
    OMNIBUF_ESCRIPT=conformance MIX_ENV=prod mix escript.build
  ); then
    rm -rf "$rel_dir"
    return 1
  fi
  swap_symlink "$rel_dir" "$WORK/omnibuf-elixir"
  prune_releases omnibuf-elixir
  record_sha elixir omnibuf-elixir
}

build_luau() {
  [ -f "$REPOS/omnibuf-luau/conformance/run_adapter.py" ] || return 1
  record_sha luau omnibuf-luau
}

check_and_rebuild() {
  local name="$1"
  local repo="$2"
  local fn="$3"
  shift 3
  local cur_sha prev_sha target
  cur_sha="$(repo_head "$repo")"
  [ -n "$cur_sha" ] || return 0
  prev_sha=""
  if [ -f "$SHA_DIR/$name" ]; then
    prev_sha="$(cat "$SHA_DIR/$name" 2>/dev/null || true)"
  fi
  if [ "$cur_sha" != "$prev_sha" ]; then
    echo "[scripting] Detected update for $name ($repo: ${prev_sha:0:12} -> ${cur_sha:0:12})"
    if "$fn"; then
      if [ "$#" -gt 0 ]; then
        for target in "$@"; do
          notify_reload "$target"
        done
      else
        notify_reload "$name"
      fi
    else
      echo "[scripting] WARN: rebuild for $name failed; keeping existing adapter"
    fi
  fi
}

watch_and_rebuild() {
  echo "[scripting] SHA watcher started (interval=${REBUILD_CHECK_SECONDS}s)"
  while true; do
    sleep "$REBUILD_CHECK_SECONDS"
    [ -d "$REPOS/omnibuf-es" ] && check_and_rebuild es omnibuf-es build_es || true
    [ -d "$REPOS/omnibuf-py" ] && check_and_rebuild py omnibuf-py build_py || true
    [ -d "$REPOS/omnibuf-php" ] && check_and_rebuild php-ext omnibuf-php build_php php-ext php-pure || true
    [ -d "$REPOS/omnibuf-rb" ] && check_and_rebuild rb omnibuf-rb build_rb || true
    [ -f "$REPOS/omnibuf-elixir/mix.exs" ] && check_and_rebuild elixir omnibuf-elixir build_elixir || true
    [ -f "$REPOS/omnibuf-luau/conformance/run_adapter.py" ] && check_and_rebuild luau omnibuf-luau build_luau || true
  done
}

# Initial build pass
[ -d "$REPOS/omnibuf-es" ] && { build_es || echo "[scripting] WARN: omnibuf-es build failed"; }
[ -d "$REPOS/omnibuf-py" ] && { build_py || echo "[scripting] WARN: omnibuf-py setup failed"; }
[ -d "$REPOS/omnibuf-php" ] && { build_php || echo "[scripting] WARN: omnibuf-php build failed"; }
[ -d "$REPOS/omnibuf-rb" ] && { build_rb || echo "[scripting] WARN: omnibuf-rb staging failed"; }
[ -f "$REPOS/omnibuf-elixir/mix.exs" ] && { build_elixir || echo "[scripting] WARN: omnibuf-elixir build failed"; }
[ -f "$REPOS/omnibuf-luau/conformance/run_adapter.py" ] && { build_luau || true; }

watch_and_rebuild &

exec /usr/local/bin/crucible-agent --config=/config/runtimes.container-local.toml --cohort=scripting --listen=":${PORT}"
