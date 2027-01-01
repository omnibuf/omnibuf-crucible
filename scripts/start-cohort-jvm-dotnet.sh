#!/usr/bin/env bash
# Container entrypoint for adapters-jvm-dotnet: copies repos into versioned
# release dirs, builds Java, Kotlin, C#, Unity, and Dart adapters with atomic
# symlink/binary swaps, watches /repos for git HEAD changes to hot-rebuild and
# hot-reload, then execs crucible-agent.
set -euo pipefail

PORT="${CRUCIBLE_AGENT_PORT:-9002}"
OUT="/opt/crucible/adapters"
WORK="/opt/crucible/work"
RELEASES="/opt/crucible/releases"
SHA_DIR="/opt/crucible/sha"
REPOS="${OMNIBUF_REPOS_DIR:-/repos}"
REBUILD_CHECK_SECONDS="${REBUILD_CHECK_SECONDS:-300}"
mkdir -p "$OUT" "$WORK" "$RELEASES" "$SHA_DIR"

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
      echo "[jvm-dotnet] Hot-reloaded $name"
    else
      echo "[jvm-dotnet] WARN: reload POST failed for $name"
    fi
  elif command -v wget >/dev/null 2>&1; then
    if wget --post-data="" -qO- "$url" >/dev/null 2>&1; then
      echo "[jvm-dotnet] Hot-reloaded $name"
    else
      echo "[jvm-dotnet] WARN: reload POST failed for $name"
    fi
  fi
}

build_cs() {
  [ -f "$REPOS/omnibuf-cs/src/OmniBuf.Conformance/OmniBuf.Conformance.csproj" ] || return 1
  echo "[jvm-dotnet] Building OmniBuf.Conformance (C#)..."
  local tag src_dir out_dir
  tag="$(date +%s)-$$"
  src_dir="$RELEASES/cs-src-$tag"
  out_dir="$RELEASES/cs-out-$tag"
  cp -a "$REPOS/omnibuf-cs" "$src_dir"
  if ! dotnet publish "$src_dir/src/OmniBuf.Conformance/OmniBuf.Conformance.csproj" \
      -c Release -o "$out_dir" >/dev/null 2>&1; then
    rm -rf "$src_dir" "$out_dir"
    return 1
  fi
  rm -rf "$src_dir"
  swap_symlink "$out_dir/OmniBuf.Conformance" "$OUT/OmniBuf.Conformance"
  prune_releases cs-out
  record_sha cs omnibuf-cs
}

build_unity() {
  [ -f "$REPOS/omnibuf-unity/src/OmniBuf.Unity.Conformance/OmniBuf.Unity.Conformance.csproj" ] || return 1
  echo "[jvm-dotnet] Building OmniBuf.Unity.Conformance..."
  local tag src_dir out_dir
  tag="$(date +%s)-$$"
  src_dir="$RELEASES/unity-src-$tag"
  out_dir="$RELEASES/unity-out-$tag"
  cp -a "$REPOS/omnibuf-unity" "$src_dir"
  if ! dotnet publish "$src_dir/src/OmniBuf.Unity.Conformance/OmniBuf.Unity.Conformance.csproj" \
      -c Release -o "$out_dir" >/dev/null 2>&1; then
    rm -rf "$src_dir" "$out_dir"
    return 1
  fi
  rm -rf "$src_dir"
  swap_symlink "$out_dir/OmniBuf.Unity.Conformance" "$OUT/OmniBuf.Unity.Conformance"
  prune_releases unity-out
  record_sha unity omnibuf-unity
}

build_java() {
  [ -f "$REPOS/omnibuf-java/pom.xml" ] || return 1
  echo "[jvm-dotnet] Building conformance-java..."
  local tag rel_dir
  tag="$(date +%s)-$$"
  rel_dir="$RELEASES/omnibuf-java-$tag"
  cp -a "$REPOS/omnibuf-java" "$rel_dir"
  if ! (cd "$rel_dir" && mvn -q package process-test-classes -DskipTests); then
    rm -rf "$rel_dir"
    return 1
  fi
  swap_symlink "$rel_dir" "$WORK/omnibuf-java"
  prune_releases omnibuf-java
  record_sha java omnibuf-java
}

build_kt() {
  [ -f "$REPOS/omnibuf-kt/gradlew" ] || return 1
  echo "[jvm-dotnet] Building conformance-kt..."
  local tag rel_dir
  tag="$(date +%s)-$$"
  rel_dir="$RELEASES/omnibuf-kt-$tag"
  cp -a "$REPOS/omnibuf-kt" "$rel_dir"
  if ! (cd "$rel_dir" && ./gradlew --no-daemon -q :conformance-kt:installDist); then
    rm -rf "$rel_dir"
    return 1
  fi
  swap_symlink "$rel_dir" "$WORK/omnibuf-kt"
  prune_releases omnibuf-kt
  record_sha kt omnibuf-kt
}

build_dart() {
  [ -f "$REPOS/omnibuf-dart/pubspec.yaml" ] || return 1
  echo "[jvm-dotnet] Building conformance_dart..."
  (
    rm -rf /tmp/work-dart
    cp -a "$REPOS/omnibuf-dart" /tmp/work-dart
    cd /tmp/work-dart
    dart pub get --no-precompile >/dev/null
    dart compile exe bin/conformance_dart.dart -o "$OUT/.conformance_dart.tmp"
    mv -f "$OUT/.conformance_dart.tmp" "$OUT/conformance_dart"
  ) || { rm -f "$OUT/.conformance_dart.tmp"; return 1; }
  record_sha dart omnibuf-dart
}

check_and_rebuild() {
  local name="$1"
  local repo="$2"
  local fn="$3"
  local cur_sha prev_sha
  cur_sha="$(repo_head "$repo")"
  [ -n "$cur_sha" ] || return 0
  prev_sha=""
  if [ -f "$SHA_DIR/$name" ]; then
    prev_sha="$(cat "$SHA_DIR/$name" 2>/dev/null || true)"
  fi
  if [ "$cur_sha" != "$prev_sha" ]; then
    echo "[jvm-dotnet] Detected update for $name ($repo: ${prev_sha:0:12} -> ${cur_sha:0:12})"
    if "$fn"; then
      notify_reload "$name"
    else
      echo "[jvm-dotnet] WARN: rebuild for $name failed; keeping existing adapter"
    fi
  fi
}

watch_and_rebuild() {
  echo "[jvm-dotnet] SHA watcher started (interval=${REBUILD_CHECK_SECONDS}s)"
  while true; do
    sleep "$REBUILD_CHECK_SECONDS"
    [ -f "$REPOS/omnibuf-cs/src/OmniBuf.Conformance/OmniBuf.Conformance.csproj" ] && check_and_rebuild cs omnibuf-cs build_cs || true
    [ -f "$REPOS/omnibuf-unity/src/OmniBuf.Unity.Conformance/OmniBuf.Unity.Conformance.csproj" ] && check_and_rebuild unity omnibuf-unity build_unity || true
    [ -f "$REPOS/omnibuf-java/pom.xml" ] && check_and_rebuild java omnibuf-java build_java || true
    [ -f "$REPOS/omnibuf-kt/gradlew" ] && check_and_rebuild kt omnibuf-kt build_kt || true
    [ -f "$REPOS/omnibuf-dart/pubspec.yaml" ] && check_and_rebuild dart omnibuf-dart build_dart || true
  done
}

# Initial build pass
[ -f "$REPOS/omnibuf-cs/src/OmniBuf.Conformance/OmniBuf.Conformance.csproj" ] && { build_cs || echo "[jvm-dotnet] WARN: C# build failed"; }
[ -f "$REPOS/omnibuf-unity/src/OmniBuf.Unity.Conformance/OmniBuf.Unity.Conformance.csproj" ] && { build_unity || echo "[jvm-dotnet] WARN: Unity build failed"; }
[ -f "$REPOS/omnibuf-java/pom.xml" ] && { build_java || echo "[jvm-dotnet] WARN: Java build failed"; }
[ -f "$REPOS/omnibuf-kt/gradlew" ] && { build_kt || echo "[jvm-dotnet] WARN: Kotlin build failed"; }
[ -f "$REPOS/omnibuf-dart/pubspec.yaml" ] && { build_dart || echo "[jvm-dotnet] WARN: Dart build failed"; }

watch_and_rebuild &

exec /usr/local/bin/crucible-agent --config=/config/runtimes.container-local.toml --cohort=jvm-dotnet --listen=":${PORT}"
