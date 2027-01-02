#!/usr/bin/env bash
# Container entrypoint for adapters-native: builds available native conformance
# binaries into /opt/crucible/adapters (including ASan/UBSan builds), watches
# /repos for git HEAD changes to incrementally rebuild and hot-reload adapters,
# and launches crucible-agent.
set -euo pipefail

PORT="${CRUCIBLE_AGENT_PORT:-9001}"
OUT="/opt/crucible/adapters"
SHA_DIR="/opt/crucible/sha"
REPOS="${OMNIBUF_REPOS_DIR:-/repos}"
REBUILD_CHECK_SECONDS="${REBUILD_CHECK_SECONDS:-300}"
mkdir -p "$OUT" "$SHA_DIR"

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

notify_reload() {
  local name="$1"
  local url="http://127.0.0.1:${PORT}/reload/${name}"
  if command -v curl >/dev/null 2>&1; then
    if curl -fsS -X POST "$url" >/dev/null 2>&1; then
      echo "[native] Hot-reloaded $name"
    else
      echo "[native] WARN: reload POST failed for $name"
    fi
  elif command -v wget >/dev/null 2>&1; then
    if wget --post-data="" -qO- "$url" >/dev/null 2>&1; then
      echo "[native] Hot-reloaded $name"
    else
      echo "[native] WARN: reload POST failed for $name"
    fi
  fi
}

build_go() {
  [ -d "$REPOS/omnibuf-go/omnibufproto/cmd/conformance-go" ] || return 1
  echo "[native] Building conformance-go..."
  (
    cd "$REPOS/omnibuf-go/omnibufproto"
    go build -buildvcs=false -o "$OUT/.conformance-go.tmp" ./cmd/conformance-go
    mv -f "$OUT/.conformance-go.tmp" "$OUT/conformance-go"
  ) || { rm -f "$OUT/.conformance-go.tmp"; return 1; }
  record_sha go omnibuf-go
}

COV_LIB="/usr/local/lib/libcrucible_cov.a"

build_rs() {
  [ -d "$REPOS/omnibuf-rs/crates/conformance-rs" ] || return 1
  echo "[native] Building conformance-rs..."
  (
    rm -rf /tmp/work-rs
    cp -a "$REPOS/omnibuf-rs" /tmp/work-rs
    cd /tmp/work-rs
    if [ -f "$COV_LIB" ]; then
      if ! RUSTFLAGS="-C passes=sancov-module -C llvm-args=-sanitizer-coverage-level=3 -C llvm-args=-sanitizer-coverage-trace-pc-guard -C link-arg=${COV_LIB}" \
        cargo build --release --bin conformance-rs --target-dir /tmp/rs-target; then
        echo "[native] WARN: conformance-rs trace-pc-guard build failed; falling back to uninstrumented build"
        rm -rf /tmp/rs-target
        cargo build --release --bin conformance-rs --target-dir /tmp/rs-target
      fi
    else
      cargo build --release --bin conformance-rs --target-dir /tmp/rs-target
    fi
    cp /tmp/rs-target/release/conformance-rs "$OUT/.conformance-rs.tmp"
    mv -f "$OUT/.conformance-rs.tmp" "$OUT/conformance-rs"
  ) || { rm -f "$OUT/.conformance-rs.tmp"; return 1; }
  record_sha rs omnibuf-rs
}

build_cpp() {
  [ -d "$REPOS/omnibuf-cpp" ] || return 1
  echo "[native] Building conformance-cpp (release)..."
  (
    if [ -f "$COV_LIB" ]; then
      if ! (cmake -S "$REPOS/omnibuf-cpp" -B /tmp/cpp-build -G Ninja -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=Release \
          -DCMAKE_CXX_FLAGS="-fsanitize-coverage=trace-pc-guard" \
          -DCMAKE_EXE_LINKER_FLAGS="${COV_LIB}" && \
          cmake --build /tmp/cpp-build --target conformance-cpp); then
        echo "[native] WARN: conformance-cpp trace-pc-guard build failed; falling back to uninstrumented build"
        rm -rf /tmp/cpp-build
        cmake -S "$REPOS/omnibuf-cpp" -B /tmp/cpp-build -G Ninja -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=Release
        cmake --build /tmp/cpp-build --target conformance-cpp
      fi
    else
      cmake -S "$REPOS/omnibuf-cpp" -B /tmp/cpp-build -G Ninja -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=Release
      cmake --build /tmp/cpp-build --target conformance-cpp
    fi
    cp /tmp/cpp-build/conformance-cpp "$OUT/.conformance-cpp.tmp"
    mv -f "$OUT/.conformance-cpp.tmp" "$OUT/conformance-cpp"
  ) || { rm -f "$OUT/.conformance-cpp.tmp"; return 1; }
  record_sha cpp omnibuf-cpp
}

build_cpp_asan() {
  [ -d "$REPOS/omnibuf-cpp" ] || return 1
  echo "[native] Building conformance-cpp (ASan/UBSan)..."
  (
    cmake -S "$REPOS/omnibuf-cpp" -B /tmp/cpp-san -G Ninja -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
      -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"
    cmake --build /tmp/cpp-san --target conformance-cpp
    cp /tmp/cpp-san/conformance-cpp "$OUT/.conformance-cpp-asan.tmp"
    mv -f "$OUT/.conformance-cpp-asan.tmp" "$OUT/conformance-cpp-asan"
  ) || { rm -f "$OUT/.conformance-cpp-asan.tmp"; return 1; }
  record_sha cpp-asan omnibuf-cpp
}

build_gamemaker() {
  [ -d "$REPOS/omnibuf-gamemaker" ] || return 1
  echo "[native] Building conformance-gm (release)..."
  (
    if [ -f "$COV_LIB" ]; then
      if ! (cmake -S "$REPOS/omnibuf-gamemaker" -B /tmp/gm-build -G Ninja -DCMAKE_C_COMPILER=clang -DCMAKE_BUILD_TYPE=Release \
          -DCMAKE_C_FLAGS="-fsanitize-coverage=trace-pc-guard" \
          -DCMAKE_EXE_LINKER_FLAGS="${COV_LIB}" && \
          cmake --build /tmp/gm-build --target conformance-gm); then
        echo "[native] WARN: conformance-gm trace-pc-guard build failed; falling back to uninstrumented build"
        rm -rf /tmp/gm-build
        cmake -S "$REPOS/omnibuf-gamemaker" -B /tmp/gm-build -G Ninja -DCMAKE_BUILD_TYPE=Release
        cmake --build /tmp/gm-build --target conformance-gm
      fi
    else
      cmake -S "$REPOS/omnibuf-gamemaker" -B /tmp/gm-build -G Ninja -DCMAKE_BUILD_TYPE=Release
      cmake --build /tmp/gm-build --target conformance-gm
    fi
    cp /tmp/gm-build/conformance-gm "$OUT/.conformance-gm.tmp"
    mv -f "$OUT/.conformance-gm.tmp" "$OUT/conformance-gm"
  ) || { rm -f "$OUT/.conformance-gm.tmp"; return 1; }
  record_sha gamemaker omnibuf-gamemaker
}

build_gamemaker_asan() {
  [ -d "$REPOS/omnibuf-gamemaker" ] || return 1
  echo "[native] Building conformance-gm (ASan/UBSan)..."
  (
    cmake -S "$REPOS/omnibuf-gamemaker" -B /tmp/gm-san -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
      -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"
    cmake --build /tmp/gm-san --target conformance-gm
    cp /tmp/gm-san/conformance-gm "$OUT/.conformance-gm-asan.tmp"
    mv -f "$OUT/.conformance-gm-asan.tmp" "$OUT/conformance-gm-asan"
  ) || { rm -f "$OUT/.conformance-gm-asan.tmp"; return 1; }
  record_sha gamemaker-asan omnibuf-gamemaker
}

build_unreal() {
  [ -d "$REPOS/omnibuf-unreal" ] || return 1
  echo "[native] Building conformance-unreal..."
  (
    if [ -f "$COV_LIB" ]; then
      if ! (cmake -S "$REPOS/omnibuf-unreal" -B /tmp/unreal-build -G Ninja -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_BUILD_TYPE=Release \
          -DCMAKE_CXX_FLAGS="-fsanitize-coverage=trace-pc-guard" \
          -DCMAKE_EXE_LINKER_FLAGS="${COV_LIB}" && \
          cmake --build /tmp/unreal-build --target conformance_unreal); then
        echo "[native] WARN: conformance-unreal trace-pc-guard build failed; falling back to uninstrumented build"
        rm -rf /tmp/unreal-build
        cmake -S "$REPOS/omnibuf-unreal" -B /tmp/unreal-build -G Ninja -DCMAKE_BUILD_TYPE=Release
        cmake --build /tmp/unreal-build --target conformance_unreal
      fi
    else
      cmake -S "$REPOS/omnibuf-unreal" -B /tmp/unreal-build -G Ninja -DCMAKE_BUILD_TYPE=Release
      cmake --build /tmp/unreal-build --target conformance_unreal
    fi
    cp /tmp/unreal-build/conformance_unreal "$OUT/.conformance-unreal.tmp"
    mv -f "$OUT/.conformance-unreal.tmp" "$OUT/conformance-unreal"
  ) || { rm -f "$OUT/.conformance-unreal.tmp"; return 1; }
  record_sha unreal omnibuf-unreal
}

build_zig() {
  [ -f "$REPOS/omnibuf-zig/build.zig" ] || return 1
  echo "[native] Building conformance-zig..."
  (
    rm -rf /tmp/work-zig
    cp -a "$REPOS/omnibuf-zig" /tmp/work-zig
    cd /tmp/work-zig
    zig build -Doptimize=ReleaseFast
    cp zig-out/bin/conformance-zig "$OUT/.conformance-zig.tmp"
    mv -f "$OUT/.conformance-zig.tmp" "$OUT/conformance-zig"
  ) || { rm -f "$OUT/.conformance-zig.tmp"; return 1; }
  record_sha zig omnibuf-zig
}

build_blood() {
  [ -d "$REPOS/omnibuf-blood/conformance" ] || return 1
  echo "[native] Building conformance-blood..."
  (
    rm -rf /tmp/work-blood
    cp -a "$REPOS/omnibuf-blood" /tmp/work-blood
    cd /tmp/work-blood/conformance
    blood build omnibuf_conformance.main --opt 3 -o "$OUT/.conformance-blood.tmp"
    mv -f "$OUT/.conformance-blood.tmp" "$OUT/conformance-blood"
  ) || { rm -f "$OUT/.conformance-blood.tmp"; return 1; }
  record_sha blood omnibuf-blood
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
    echo "[native] Detected update for $name ($repo: ${prev_sha:0:12} -> ${cur_sha:0:12})"
    if "$fn"; then
      notify_reload "$name"
    else
      echo "[native] WARN: rebuild for $name failed; keeping existing adapter"
    fi
  fi
}

watch_and_rebuild() {
  echo "[native] SHA watcher started (interval=${REBUILD_CHECK_SECONDS}s)"
  while true; do
    sleep "$REBUILD_CHECK_SECONDS"
    [ -d "$REPOS/omnibuf-go/omnibufproto/cmd/conformance-go" ] && check_and_rebuild go omnibuf-go build_go || true
    [ -d "$REPOS/omnibuf-rs/crates/conformance-rs" ] && check_and_rebuild rs omnibuf-rs build_rs || true
    if [ -d "$REPOS/omnibuf-cpp" ]; then
      check_and_rebuild cpp omnibuf-cpp build_cpp || true
      check_and_rebuild cpp-asan omnibuf-cpp build_cpp_asan || true
    fi
    if [ -d "$REPOS/omnibuf-gamemaker" ]; then
      check_and_rebuild gamemaker omnibuf-gamemaker build_gamemaker || true
      check_and_rebuild gamemaker-asan omnibuf-gamemaker build_gamemaker_asan || true
    fi
    [ -d "$REPOS/omnibuf-unreal" ] && check_and_rebuild unreal omnibuf-unreal build_unreal || true
    [ -f "$REPOS/omnibuf-zig/build.zig" ] && check_and_rebuild zig omnibuf-zig build_zig || true
    [ -d "$REPOS/omnibuf-blood/conformance" ] && check_and_rebuild blood omnibuf-blood build_blood || true
  done
}

# Initial build pass
[ -d "$REPOS/omnibuf-go/omnibufproto/cmd/conformance-go" ] && { build_go || echo "[native] WARN: conformance-go build failed"; }
[ -d "$REPOS/omnibuf-rs/crates/conformance-rs" ] && { build_rs || echo "[native] WARN: conformance-rs build failed"; }
if [ -d "$REPOS/omnibuf-cpp" ]; then
  build_cpp || echo "[native] WARN: conformance-cpp release build failed"
  build_cpp_asan || echo "[native] WARN: conformance-cpp ASan build failed"
fi
if [ -d "$REPOS/omnibuf-gamemaker" ]; then
  build_gamemaker || echo "[native] WARN: conformance-gm build failed"
  build_gamemaker_asan || echo "[native] WARN: conformance-gm ASan build failed"
fi
[ -d "$REPOS/omnibuf-unreal" ] && { build_unreal || echo "[native] WARN: conformance-unreal build failed"; }
[ -f "$REPOS/omnibuf-zig/build.zig" ] && { build_zig || echo "[native] WARN: conformance-zig build failed"; }
[ -d "$REPOS/omnibuf-blood/conformance" ] && { build_blood || echo "[native] WARN: conformance-blood build failed"; }

watch_and_rebuild &

exec /usr/local/bin/crucible-agent --config=/config/runtimes.container-local.toml --cohort=native --listen=":${PORT}"
