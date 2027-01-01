# OmniBuf Crucible

OmniBuf Crucible is the continuous 24/7 fuzzing, differential testing, and cross-encoder verification platform for the OmniBuf ecosystem. It tests all 21+ OmniBuf implementations using the shared 4-byte little-endian framing protocol (`ConformanceRequest` / `ConformanceResponse`).

## Architecture

Crucible runs a stratified 3-ring loop across isolated Docker Compose services:

```text
+----------------------------------------------------------------------+
|  adapters-native       (Go, Rust, C++20/ASan, GameMaker/ASan,        |
|                         Unreal, Zig, Blood)              :9001       |
|  adapters-jvm-dotnet   (Java, Kotlin, C#, Unity, Dart)   :9002       |
|  adapters-scripting    (Node/TS, Python, PHP, Ruby,                  |
|                         Elixir, Luau)                    :9003       |
+----------------------------------------------------------------------+
          ^                                          ^
          | internal crucible-net (no egress)        |
+---------+--------------------+    +----------------+-----------------+
|  Ring 0: crucible-ring0      |    |  Ring 1: crucible-fleet          |
|  Raw-byte + Wire AST +       | -> |  Frontier broadcast, 15m sweeps, |
|  Opaque Splice fuzzer        |    |  hourly N x N matrix, ddmin,     |
|  writes /state/frontier/     |    |  fingerprinting, webhooks        |
+------------------------------+    +----------------+-----------------+
                                                     |
+------------------------------+    +----------------+-----------------+
|  Ring 2: ring2-deep          |    |  Dashboard: crucible-dashboard   |
|  6h ASan/0xDE/Miri/Codegen   |    |  Live telemetry, matrix heatmap, |
|  24h cargo-mutants/gremlins  |    |  findings inspector (:8787)      |
+------------------------------+    +----------------------------------+
```

- **Ring 0 (`crucible-ring0`)** runs high-speed raw-byte, dictionary, Wire AST, and Opaque Splice mutations against fast native targets, exporting coverage-expanding inputs into `./state/frontier/pending/`.
- **Ring 1 (`crucible-fleet`)** replays every frontier payload across all active runtimes, executes rotating 15-minute Wycheproof/VM-trap adversarial sweeps, and runs an hourly deduplicated `N x N` cross-encoder interop matrix.
- **Ring 2 (`ring2-deep`)** runs scheduled mutation testing (`cargo-mutants` / `gremlins`), ASan/UBSan + `0xDE` buffer poisoning, Rust Miri, and random `FileDescriptorSet` schema/codegen smoke cycles.
- **Dashboard (`crucible-dashboard`)** serves live stats, runtime health, the `N x N` heatmap, and minimized findings at `:8787`.

## Quickstart (Docker Compose)

1. Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

2. Sync all OmniBuf repositories into `./repos` (or point `OMNIBUF_REPOS_DIR` at an existing workspace checkout):

```bash
./scripts/sync-repos.sh
```

3. Build and start the 24/7 stack:

```bash
docker compose up -d --build
```

4. Check service health and open the dashboard:

```bash
docker compose ps
curl -s http://localhost:8787/api/status | jq .
```

## Deploying to `/home/kevin/stacks/omnibuf-crucible` on `ditto`

The Compose layout is designed to live directly under `/home/kevin/stacks/omnibuf-crucible` on `ditto`:

- `OMNIBUF_REPOS_DIR` defaults to `./repos`, so `scripts/sync-repos.sh` clones and fast-forward pulls all `omnibuf-*` repos into `/home/kevin/stacks/omnibuf-crucible/repos` automatically.
- All persistent data stays relative inside `./state` and `./config`.
- The dashboard binds `${DASHBOARD_BIND:-0.0.0.0}:${DASHBOARD_PORT:-8787}:8787`, making it reachable immediately at `http://ditto:8787` on the local LAN. Set `DASHBOARD_BIND` in `.env` to a Tailscale IP or `127.0.0.1` to restrict access further.

Deploy from a workstation with SSH access to `ditto`:

```bash
just deploy-ditto
```

Or initialize directly on `ditto`:

```bash
cd /home/kevin/stacks/omnibuf-crucible
cp -n .env.example .env
./scripts/sync-repos.sh
docker compose up -d --build
```

## Local Workstation Mode

Run a self-contained differential fuzzing, adversarial sweep, and `N x N` cross-encoder smoke cycle against whichever sibling `../omnibuf-*` conformance binaries exist locally:

```bash
just build
just smoke-local 15s
```

Inspect live local results in the dashboard:

```bash
./bin/crucible-dashboard --state ./state/local-smoke --listen 127.0.0.1:8787
```

Override `OMNIBUF_REPOS_DIR=/Users/kevin/Projects/omnibuf` in `.env` to run Docker Compose locally against existing sibling checkouts.

## Finding Triage & Corpus Promotion

Every unique crash, timeout, consensus split, JSON mismatch, or cross-encoder failure is fingerprinted by SHA-256, minimized via `ddmin` delta debugging against the disagreeing runtime pair, and written once to `./state/findings/<fingerprint>/`:

- `input.bin` and `input.hex`: minimized wire reproducer
- `manifest.json`: kind, tier, detail, JSON diffs, `ConformanceRequest`, and git SHAs of all synced repos
- `matrix.json`: per-runtime status, latency, exit code, signal, parse errors, and output payloads
- `repro.sh`: local reproduction helper

Webhook alerts (`WEBHOOK_URL` and `NTFY_URL`) fire strictly once per new fingerprint.

Promote a verified finding into `conformance_corpus.json` so every OmniBuf repository inherits it in CI:

```bash
# Preview the generated JSON entry
./bin/crucible-promote --state ./state --fingerprint <fp> --kind invalid --dry-run

# Append directly into omnibuf-go's canonical corpus
just promote <fp> ../omnibuf-go/internal/conformance/conformance_corpus.json invalid
```

## Development Tasks

```bash
just build      # Compile all 5 Go binaries into ./bin/
just test       # Run all unit, integration, and loopback tests with -race
just lint       # Run go vet ./...
just fmt-check  # Verify gofmt formatting
go test -fuzz=FuzzWireValidateAndAST -fuzztime=10s ./internal/fuzz
```
