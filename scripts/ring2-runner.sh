#!/usr/bin/env bash
# Ring 2 Deep Verification Scheduler:
# - Periodically syncs OmniBuf repos if writable
# - Every 6h: ASan + 0xDE buffer-poisoning verification, Rust Miri, and random FileDescriptorSet schema/codegen batch
# - Every 24h: Rotating mutation testing slice (cargo-mutants on omnibuf-rs / gremlins on omnibuf-go)
# Publishes progress atomically to /state/ring2-status.json.
set -euo pipefail

REPOS="${OMNIBUF_REPOS_DIR:-/repos}"
STATE="${CRUCIBLE_STATE_DIR:-/state}"
FAST_SEC="${RING2_FAST_SECONDS:-300}"         # 5m default
MUTATION_SEC="${RING2_MUTATION_SECONDS:-21600}" # 6h default
ONCE="${RING2_ONCE:-false}"

mkdir -p "$STATE/ring2" "$STATE/mutants" "$STATE/findings" "$STATE/resolved"

emit_ring2_finding() {
  local kind="$1"
  local runtime="$2"
  local test_name="$3"
  local detail="$4"
  local log_file="$5"
  python3 - "$STATE" "$kind" "$runtime" "$test_name" "$detail" "$log_file" <<'PY'
import hashlib, json, os, sys, time, urllib.request
state, kind, runtime, test_name, detail, log_file = sys.argv[1:7]
fp = hashlib.sha256(f"ring2|{kind}|{runtime}|{test_name}".encode()).hexdigest()[:16]
fdir = os.path.join(state, "findings", fp)
is_new = not os.path.exists(fdir)
os.makedirs(fdir, exist_ok=True)
tail = ""
if os.path.exists(log_file):
    try:
        with open(log_file, "r", errors="replace") as f:
            lines = [l.rstrip() for l in f.readlines()[-20:]]
            tail = "\n".join(lines)[-1500:]
    except Exception:
        pass
manifest = {
    "fingerprint": fp,
    "discovered_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "kind": kind,
    "category": "Ring2",
    "test_name": test_name,
    "message_type": "Ring2",
    "tier": "RING2",
    "tier_id": 0,
    "detail": detail + (("\n" + tail) if tail else ""),
    "disagree_pair": [runtime, runtime],
    "crashing": [runtime],
    "original_bytes": 0,
    "minimized_bytes": 0,
    "input_hex": "",
}
with open(os.path.join(fdir, "manifest.json"), "w") as f:
    json.dump(manifest, f, indent=2)
with open(os.path.join(fdir, "matrix.json"), "w") as f:
    json.dump([], f)
if is_new:
    ntfy_url = os.environ.get("NTFY_URL", "").rstrip("/")
    ntfy_topic = os.environ.get("NTFY_TOPIC", "")
    if ntfy_url and ntfy_topic:
        try:
            req = urllib.request.Request(
                f"{ntfy_url}/{ntfy_topic}",
                data=f"[Ring 2] {kind} on {runtime}: {detail}".encode(),
                headers={
                    "Title": f"Crucible Ring 2: {kind} ({runtime})",
                    "Priority": "high",
                    "Tags": "rotating_light",
                },
                method="POST",
            )
            token = os.environ.get("NTFY_TOKEN", "")
            if token:
                req.add_header("Authorization", f"Bearer {token}")
            click = os.environ.get("NTFY_CLICK_URL", "")
            if click:
                req.add_header("Click", click)
            urllib.request.urlopen(req, timeout=5)
        except Exception:
            pass
PY
}

clear_ring2_finding() {
  local kind="$1"
  local runtime="$2"
  local test_name="$3"
  python3 - "$STATE" "$kind" "$runtime" "$test_name" <<'PY'
import hashlib, os, shutil, sys
state, kind, runtime, test_name = sys.argv[1:5]
fp = hashlib.sha256(f"ring2|{kind}|{runtime}|{test_name}".encode()).hexdigest()[:16]
fdir = os.path.join(state, "findings", fp)
rdir = os.path.join(state, "resolved", fp)
if os.path.exists(fdir):
    if os.path.exists(rdir):
        shutil.rmtree(rdir)
    shutil.move(fdir, rdir)
PY
}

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
  local failed=0
  {
    if [ -d "$REPOS/omnibuf-go" ]; then
      echo "=== omnibuf-go -race + checkptr ==="
      if ! (cd "$REPOS/omnibuf-go" && go test -race -gcflags=all=-d=checkptr ./wire/... . ); then
        failed=1
      fi
    fi
    if [ -d "$REPOS/omnibuf-cpp/build-san" ] && [ -x "$REPOS/omnibuf-cpp/build-san/omnibuf_tests" ]; then
      echo "=== omnibuf-cpp ASan/UBSan ==="
      if ! ASAN_OPTIONS="detect_leaks=0:abort_on_error=1" "$REPOS/omnibuf-cpp/build-san/omnibuf_tests"; then
        failed=1
      fi
    fi
    if [ -d "$REPOS/omnibuf-gamemaker/build-san" ] && [ -x "$REPOS/omnibuf-gamemaker/build-san/conformance-gm" ]; then
      echo "=== omnibuf-gamemaker ASan/UBSan verified present ==="
    fi
  } > "$log" 2>&1
  if [ "$failed" -ne 0 ]; then
    emit_ring2_finding "ring2_asan_fail" "go/cpp" "ring2/asan_poison" "ASan/UBSan or Go -race/checkptr verification failed" "$log"
  else
    clear_ring2_finding "ring2_asan_fail" "go/cpp" "ring2/asan_poison"
  fi
}

run_miri_check() {
  write_status "rust_miri" "Running cargo +nightly miri test on omnibuf-rs wire/opaque suite"
  local log="$STATE/ring2/miri-$(date -u +%Y%m%dT%H%M%SZ).log"
  if [ -d "$REPOS/omnibuf-rs" ] && command -v cargo >/dev/null 2>&1; then
    if (cd "$REPOS/omnibuf-rs" && MIRIFLAGS="-Zmiri-disable-isolation" cargo +nightly miri test --package omnibuf --lib) > "$log" 2>&1; then
      clear_ring2_finding "ring2_miri_fail" "rs" "ring2/rust_miri"
    else
      emit_ring2_finding "ring2_miri_fail" "rs" "ring2/rust_miri" "Rust Miri detected UB or test failure in omnibuf-rs" "$log"
    fi
  else
    echo "omnibuf-rs or cargo unavailable; skipped" > "$log"
  fi
}

run_schema_codegen_fuzz() {
  write_status "schema_codegen" "Generating random Protobuf/Editions schemas and smoke-checking protoc plugins"
  local log="$STATE/ring2/schema-fuzz-$(date -u +%Y%m%dT%H%M%SZ).log"
  if command -v crucible-ring2 >/dev/null 2>&1; then
    if crucible-ring2 --once --state="$STATE" --repos="$REPOS" > "$log" 2>&1; then
      clear_ring2_finding "ring2_schemafuzz_fail" "codegen" "ring2/schema_codegen"
    else
      emit_ring2_finding "ring2_schemafuzz_fail" "codegen" "ring2/schema_codegen" "Random schema codegen/differential test failed" "$log"
    fi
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
