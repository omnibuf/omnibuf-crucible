#!/usr/bin/env bash
# Container entrypoint for adapters-jvm-dotnet: builds C# and Unity adapters into
# /opt/crucible/adapters (and uses prebuilt Java/Kotlin/Dart wrappers) then execs crucible-agent.
set -euo pipefail

OUT="/opt/crucible/adapters"
REPOS="${OMNIBUF_REPOS_DIR:-/repos}"
mkdir -p "$OUT"

if [ -f "$REPOS/omnibuf-cs/src/OmniBuf.Conformance/OmniBuf.Conformance.csproj" ]; then
  echo "[jvm-dotnet] Building OmniBuf.Conformance (C#)..."
  dotnet publish "$REPOS/omnibuf-cs/src/OmniBuf.Conformance/OmniBuf.Conformance.csproj" \
    -c Release -o /tmp/cs-out >/dev/null 2>&1 && \
    ln -sf /tmp/cs-out/OmniBuf.Conformance "$OUT/OmniBuf.Conformance" || \
    echo "[jvm-dotnet] WARN: C# build failed"
fi

if [ -f "$REPOS/omnibuf-unity/src/OmniBuf.Unity.Conformance/OmniBuf.Unity.Conformance.csproj" ]; then
  echo "[jvm-dotnet] Building OmniBuf.Unity.Conformance..."
  dotnet publish "$REPOS/omnibuf-unity/src/OmniBuf.Unity.Conformance/OmniBuf.Unity.Conformance.csproj" \
    -c Release -o /tmp/unity-out >/dev/null 2>&1 && \
    ln -sf /tmp/unity-out/OmniBuf.Unity.Conformance "$OUT/OmniBuf.Unity.Conformance" || \
    echo "[jvm-dotnet] WARN: Unity build failed"
fi

if [ -x "$REPOS/omnibuf-dart/bin/conformance_dart" ]; then
  cp "$REPOS/omnibuf-dart/bin/conformance_dart" "$OUT/conformance_dart" || true
fi

exec /usr/local/bin/crucible-agent --config=/config/runtimes.container-local.toml --cohort=jvm-dotnet --listen=:9002
