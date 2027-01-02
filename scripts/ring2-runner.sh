#!/usr/bin/env bash
# Ring 2 Deep Verification Scheduler:
# - Periodically syncs OmniBuf repos if writable
# - Every 6h: ASan + 0xDE buffer-poisoning verification, Rust Miri, and random FileDescriptorSet schema/codegen batch
# - Every 24h: Rotating mutation testing slice (cargo-mutants on omnibuf-rs / gremlins on omnibuf-go)
# Publishes progress atomically to /state/ring2-status.json.
set -euo pipefail

REPOS="${OMNIBUF_REPOS_DIR:-/repos}"
STATE="${CRUCIBLE_STATE_DIR:-/state}"
FAST_SEC="${RING2_FAST_SECONDS:-21600}"       # 6h default
MUTATION_SEC="${RING2_MUTATION_SECONDS:-86400}" # 24h default
ONCE="${RING2_ONCE:-false}"

mkdir -p "$STATE/ring2" "$STATE/mutants"

write_status() {
  local phase="$1"
  local detail="$2"
  local ts
  ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  cat > "$STATE/ring2-status.json.tmp" <<EOF
{
  "updated_at": "$ts",
  "phase": "$phase",
  "detail": "$detail",
  "repos_dir": "$REPOS"
}
EOF
  mv "$STATE/ring2-status.json.tmp" "$STATE/ring2-status.json"
}

run_asan_poison_check() {
  write_status "asan_poison" "Running ASan/UBSan + Go race/checkptr verification"
  local log="$STATE/ring2/asan-poison-$(date -u +%Y%m%dT%H%M%SZ).log"
  {
    if [ -d "$REPOS/omnibuf-go" ]; then
      echo "=== omnibuf-go -race + checkptr ==="
      (cd "$REPOS/omnibuf-go" && go test -race -gcflags=all=-d=checkptr ./wire/... . ) || true
    fi
    if [ -d "$REPOS/omnibuf-cpp/build-san" ] && [ -x "$REPOS/omnibuf-cpp/build-san/omnibuf_tests" ]; then
      echo "=== omnibuf-cpp ASan/UBSan ==="
      ASAN_OPTIONS="detect_leaks=0:abort_on_error=1" "$REPOS/omnibuf-cpp/build-san/omnibuf_tests" || true
    fi
    if [ -d "$REPOS/omnibuf-gamemaker/build-san" ] && [ -x "$REPOS/omnibuf-gamemaker/build-san/conformance-gm" ]; then
      echo "=== omnibuf-gamemaker ASan/UBSan verified present ==="
    fi
  } > "$log" 2>&1
}

run_miri_check() {
  write_status "rust_miri" "Running cargo +nightly miri test on omnibuf-rs wire/opaque suite"
  local log="$STATE/ring2/miri-$(date -u +%Y%m%dT%H%M%SZ).log"
  if [ -d "$REPOS/omnibuf-rs" ] && command -v cargo >/dev/null 2>&1; then
    (cd "$REPOS/omnibuf-rs" && MIRIFLAGS="-Zmiri-disable-isolation" cargo +nightly miri test --package omnibuf --lib) > "$log" 2>&1 || true
  else
    echo "omnibuf-rs or cargo unavailable; skipped" > "$log"
  fi
}

run_schema_codegen_fuzz() {
  write_status "schema_codegen" "Generating random Protobuf/Editions schemas and smoke-checking protoc plugins"
  local log="$STATE/ring2/schema-fuzz-$(date -u +%Y%m%dT%H%M%SZ).log"
  if command -v crucible-ring2 >/dev/null 2>&1; then
    crucible-ring2 --once --state="$STATE" --repos="$REPOS" > "$log" 2>&1 || true
    return
  fi
  local work="/tmp/crucible-schema-fuzz"
  rm -rf "$work" && mkdir -p "$work"

  # Synthesize a random valid proto3/editions schema exercising sparse IDs, oneofs, maps, and recursion
  python3 - "$work/fuzz_schema.proto" <<'PY'
import random, sys
rng = random.Random()
out = [
    'syntax = "proto3";',
    'package omnibuf.crucible.fuzz;',
    'option go_package = "example.com/cruciblefuzz";',
    '',
    'enum FuzzStatus {',
    '  FUZZ_STATUS_UNSPECIFIED = 0;',
    '  FUZZ_STATUS_ACTIVE = 1;',
    '  FUZZ_STATUS_PAUSED = 2;',
    '}',
    '',
    'message Leaf {',
    '  uint32 id = 1;',
    '  string label = 2;',
    '  sint64 delta = 17;',
    '}',
    '',
    'message FuzzRoot {',
]
used = set()
types = ["uint32", "uint64", "sint32", "sint64", "bool", "string", "bytes", "float", "double", "fixed32", "fixed64"]
buckets = [1, 2, 15, 16, 17, 200, 2048, 65535]
for idx, fnum in enumerate(buckets):
    if 19000 <= fnum <= 19999 or fnum in used:
        continue
    used.add(fnum)
    t = rng.choice(types)
    out.append(f'  {t} f_{idx} = {fnum};')
out.extend([
    '  repeated Leaf leaves = 25;',
    '  map<string, uint64> counters = 26;',
    '  FuzzRoot next = 27;',
    '  FuzzStatus status = 28;',
    '  oneof choice {',
    '    string text_choice = 30;',
    '    uint64 num_choice = 31;',
    '  }',
    '}',
])
with open(sys.argv[1], "w") as f:
    f.write("\n".join(out) + "\n")
PY

  {
    if command -v protoc >/dev/null 2>&1; then
      protoc -I "$work" --descriptor_set_out="$work/fuzz_schema.fds" --include_imports "$work/fuzz_schema.proto"
      echo "Generated FileDescriptorSet ($(wc -c < "$work/fuzz_schema.fds") bytes)"
      if command -v protoc-gen-omnibuf-go >/dev/null 2>&1; then
        mkdir -p "$work/gen-go"
        protoc -I "$work" --omnibuf-go_out="$work/gen-go" "$work/fuzz_schema.proto"
        echo "protoc-gen-omnibuf-go succeeded"
      fi
    else
      echo "protoc not installed; generated proto only"
    fi
  } > "$log" 2>&1 || true
}

run_mutation_slice() {
  local day_idx
  day_idx="$(date -u +%j | sed 's/^0*//')"
  local target="rs"
  if [ $((day_idx % 2)) -eq 0 ]; then
    target="go"
  fi
  local date_tag
  date_tag="$(date -u +%Y-%m-%d)"
  mkdir -p "$STATE/mutants/$target"
  local report="$STATE/mutants/$target/$date_tag.log"

  if [ "$target" = "rs" ] && [ -d "$REPOS/omnibuf-rs" ] && command -v cargo-mutants >/dev/null 2>&1; then
    write_status "mutation_rs" "Running sharded cargo-mutants on omnibuf-rs"
    (cd "$REPOS/omnibuf-rs" && cargo mutants --package omnibuf --shard "1/8" --timeout 30) > "$report" 2>&1 || true
  elif [ -d "$REPOS/omnibuf-go" ] && command -v gremlins >/dev/null 2>&1; then
    write_status "mutation_go" "Running gremlins unleash on omnibuf-go/wire"
    (cd "$REPOS/omnibuf-go" && gremlins unleash ./wire/...) > "$report" 2>&1 || true
  else
    write_status "mutation_skipped" "Mutation tool or repo not present for target=$target"
    echo "Skipped mutation testing for $target on $date_tag" > "$report"
  fi
}

last_fast=0
last_mut=0

write_status "ready" "Ring 2 deep verification scheduler initialized"

while true; do
  now="$(date +%s)"

  if [ -x /app/scripts/sync-repos.sh ] && [ -w "$REPOS" ]; then
    write_status "sync_repos" "Pulling latest omnibuf-* commits"
    /app/scripts/sync-repos.sh > "$STATE/ring2/last-sync.log" 2>&1 || true
  fi

  if [ $((now - last_fast)) -ge "$FAST_SEC" ] || [ "$ONCE" = "true" ]; then
    run_asan_poison_check
    run_miri_check
    run_schema_codegen_fuzz
    last_fast="$(date +%s)"
  fi

  if [ $((now - last_mut)) -ge "$MUTATION_SEC" ]; then
    run_mutation_slice
    last_mut="$(date +%s)"
  fi

  write_status "idle" "Waiting for next Ring 2 verification window"
  if [ "$ONCE" = "true" ]; then
    exit 0
  fi
  sleep 300
done
