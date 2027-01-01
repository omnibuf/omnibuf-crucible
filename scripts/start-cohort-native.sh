#!/usr/bin/env bash
# Container entrypoint for adapters-native: builds available native conformance
# binaries into /opt/crucible/adapters (including ASan/UBSan builds) and launches crucible-agent.
set -euo pipefail

OUT="/opt/crucible/adapters"
REPOS="${OMNIBUF_REPOS_DIR:-/repos}"
mkdir -p "$OUT"

if [ -d "$REPOS/omnibuf-go/omnibufproto/cmd/conformance-go" ]; then
  echo "[native] Building conformance-go..."
  (cd "$REPOS/omnibuf-go/omnibufproto" && go build -buildvcs=false -o "$OUT/conformance-go" ./cmd/conformance-go) || echo "[native] WARN: conformance-go build failed"
fi

if [ -d "$REPOS/omnibuf-rs/crates/conformance-rs" ]; then
  echo "[native] Building conformance-rs..."
  (rm -rf /tmp/work-rs && cp -a "$REPOS/omnibuf-rs" /tmp/work-rs && cd /tmp/work-rs && cargo build --release --bin conformance-rs --target-dir /tmp/rs-target && cp /tmp/rs-target/release/conformance-rs "$OUT/conformance-rs") || echo "[native] WARN: conformance-rs build failed"
fi

if [ -d "$REPOS/omnibuf-cpp" ]; then
  echo "[native] Building conformance-cpp (release + ASan/UBSan)..."
  (cmake -S "$REPOS/omnibuf-cpp" -B /tmp/cpp-build -G Ninja -DCMAKE_BUILD_TYPE=Release && cmake --build /tmp/cpp-build --target conformance-cpp && cp /tmp/cpp-build/conformance-cpp "$OUT/conformance-cpp") || echo "[native] WARN: conformance-cpp release build failed"
  (cmake -S "$REPOS/omnibuf-cpp" -B /tmp/cpp-san -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined" && cmake --build /tmp/cpp-san --target conformance-cpp && cp /tmp/cpp-san/conformance-cpp "$OUT/conformance-cpp-asan") || echo "[native] WARN: conformance-cpp ASan build failed"
fi

if [ -d "$REPOS/omnibuf-gamemaker" ]; then
  echo "[native] Building conformance-gm (release + ASan/UBSan)..."
  (cmake -S "$REPOS/omnibuf-gamemaker" -B /tmp/gm-build -G Ninja -DCMAKE_BUILD_TYPE=Release && cmake --build /tmp/gm-build --target conformance-gm && cp /tmp/gm-build/conformance-gm "$OUT/conformance-gm") || echo "[native] WARN: conformance-gm build failed"
  (cmake -S "$REPOS/omnibuf-gamemaker" -B /tmp/gm-san -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined" && cmake --build /tmp/gm-san --target conformance-gm && cp /tmp/gm-san/conformance-gm "$OUT/conformance-gm-asan") || echo "[native] WARN: conformance-gm ASan build failed"
fi

if [ -d "$REPOS/omnibuf-unreal" ]; then
  echo "[native] Building conformance-unreal..."
  (cmake -S "$REPOS/omnibuf-unreal" -B /tmp/unreal-build -G Ninja -DCMAKE_BUILD_TYPE=Release && cmake --build /tmp/unreal-build --target conformance_unreal && cp /tmp/unreal-build/conformance_unreal "$OUT/conformance-unreal") || echo "[native] WARN: conformance-unreal build failed"
fi

if [ -x "$REPOS/omnibuf-zig/zig-out/bin/conformance-zig" ]; then
  cp "$REPOS/omnibuf-zig/zig-out/bin/conformance-zig" "$OUT/conformance-zig" || true
fi

exec /usr/local/bin/crucible-agent --config=/config/runtimes.container-local.toml --cohort=native --listen=:9001
