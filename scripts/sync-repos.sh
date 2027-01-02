#!/usr/bin/env bash
# Syncs all OmniBuf repositories into OMNIBUF_REPOS_DIR (defaults to ./repos).
# Supports both fresh cloning from github.com/omnibuf/* and fast-forward pulling
# of existing local checkouts.
set -euo pipefail

# Containerized sync runs as root over host-owned bind mounts.
git config --global --add safe.directory '*' >/dev/null 2>&1 || true

REPOS_DIR="${OMNIBUF_REPOS_DIR:-./repos}"
GITHUB_ORG="${OMNIBUF_GITHUB_ORG:-omnibuf}"
GIT_PROTOCOL="${OMNIBUF_GIT_PROTOCOL:-https}" # "https" or "ssh"

REPOS=(
  omnibuf-go
  omnibuf-rs
  omnibuf-cpp
  omnibuf-nano
  omnibuf-gamemaker
  omnibuf-unreal
  omnibuf-zig
  omnibuf-blood
  omnibuf-java
  omnibuf-kt
  omnibuf-cs
  omnibuf-unity
  omnibuf-dart
  omnibuf-es
  omnibuf-py
  omnibuf-php
  omnibuf-rb
  omnibuf-elixir
  omnibuf-luau
  omnibuf-sqlite
  omnibuf-duckdb
  omnibuf-postgres
)

mkdir -p "$REPOS_DIR"

repo_url() {
  local name="$1"
  if [ "$GIT_PROTOCOL" = "ssh" ]; then
    printf "git@github.com:%s/%s.git" "$GITHUB_ORG" "$name"
  else
    printf "https://github.com/%s/%s.git" "$GITHUB_ORG" "$name"
  fi
}

echo "[sync-repos] Target directory: $REPOS_DIR (org=$GITHUB_ORG, protocol=$GIT_PROTOCOL)"

updated=0
cloned=0
failed=0

for repo in "${REPOS[@]}"; do
  target="$REPOS_DIR/$repo"
  if [ -d "$target/.git" ]; then
    if git -C "$target" fetch --quiet origin 2>/dev/null; then
      branch="$(git -C "$target" rev-parse --abbrev-ref HEAD 2>/dev/null || echo main)"
      if git -C "$target" pull --ff-only --quiet origin "$branch" 2>/dev/null; then
        updated=$((updated + 1))
      else
        echo "[sync-repos] WARN: $repo could not fast-forward (local changes or detached HEAD); leaving as-is"
      fi
    else
      echo "[sync-repos] WARN: failed to fetch $repo (offline or private)"
      failed=$((failed + 1))
    fi
  elif [ -d "$target" ]; then
    echo "[sync-repos] SKIP: $target exists without .git (bind-mounted snapshot)"
  else
    url="$(repo_url "$repo")"
    if git clone --depth 1 --quiet "$url" "$target" 2>/dev/null; then
      echo "[sync-repos] CLONED: $repo"
      cloned=$((cloned + 1))
    else
      echo "[sync-repos] WARN: could not clone $url (skipping)"
      failed=$((failed + 1))
    fi
  fi
done

echo "[sync-repos] Done: cloned=$cloned updated=$updated skipped_or_failed=$failed"
