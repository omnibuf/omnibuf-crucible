# OmniBuf Crucible task runner

default:
    @just --list

# Build all Crucible binaries into ./bin/
build:
    @mkdir -p bin
    go build -o bin/crucible-agent ./cmd/crucible-agent
    go build -o bin/crucible-ring0 ./cmd/crucible-ring0
    go build -o bin/crucible-fleet ./cmd/crucible-fleet
    go build -o bin/crucible-dashboard ./cmd/crucible-dashboard
    go build -o bin/crucible-promote ./cmd/crucible-promote

# Run all unit and integration tests
test:
    go test -race -v ./...

# Run go vet and static checks
lint:
    go vet ./...

# Verify all Go source files are properly gofmt-formatted
fmt-check:
    @unformatted=$(gofmt -l .); \
    if [ -n "$unformatted" ]; then \
        echo "Unformatted files:"; \
        echo "$unformatted"; \
        exit 1; \
    fi

# Format all Go source files
fmt:
    gofmt -w .

# Run a fast local differential fuzzing + adversarial + N x N matrix smoke cycle
smoke-local duration="15s": build
    ./bin/crucible-fleet --config config/runtimes.local.toml --state ./state/local-smoke --duration "{{duration}}" --once

# Start the full 24/7 Docker Compose stack
up:
    docker compose up -d --build

# Stop the Docker Compose stack
down:
    docker compose down

# Follow logs across all Crucible services
logs service="":
    docker compose logs -f {{service}}

# Inspect live status JSON from local or Docker state directory
status state="./state":
    @if [ -f "{{state}}/status.json" ]; then \
        cat "{{state}}/status.json"; \
    else \
        echo "No status.json found at {{state}}/status.json"; \
        exit 1; \
    fi

# Sync or clone all sibling omnibuf-* repos into OMNIBUF_REPOS_DIR (defaults to ./repos)
sync-repos:
    ./scripts/sync-repos.sh

# Deploy and start the 24/7 stack at /home/kevin/stacks/omnibuf-crucible on ditto
deploy-ditto:
    ./scripts/deploy-ditto.sh

# Promote a minimized finding into a conformance_corpus.json file
promote fingerprint corpus="../omnibuf-go/internal/conformance/conformance_corpus.json" kind="invalid": build
    ./bin/crucible-promote --state ./state --fingerprint "{{fingerprint}}" --corpus "{{corpus}}" --kind "{{kind}}"
