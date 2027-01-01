#!/usr/bin/env bash
# Container entrypoint for adapters-jvm-dotnet: copies repos into writable workdir,
# builds Java, Kotlin, C#, and Unity adapters, then execs crucible-agent.
set -euo pipefail

OUT="/opt/crucible/adapters"
WORK="/opt/crucible/work"
REPOS="${OMNIBUF_REPOS_DIR:-/repos}"
mkdir -p "$OUT" "$WORK"

if [ -f "$REPOS/omnibuf-cs/src/OmniBuf.Conformance/OmniBuf.Conformance.csproj" ]; then
  echo "[jvm-dotnet] Building OmniBuf.Conformance (C#)..."
  rm -rf "$WORK/omnibuf-cs" && cp -a "$REPOS/omnibuf-cs" "$WORK/omnibuf-cs"
  dotnet publish "$WORK/omnibuf-cs/src/OmniBuf.Conformance/OmniBuf.Conformance.csproj" \
    -c Release -o /tmp/cs-out >/dev/null 2>&1 && \
    ln -sf /tmp/cs-out/OmniBuf.Conformance "$OUT/OmniBuf.Conformance" || \
    echo "[jvm-dotnet] WARN: C# build failed"
fi

if [ -f "$REPOS/omnibuf-unity/src/OmniBuf.Unity.Conformance/OmniBuf.Unity.Conformance.csproj" ]; then
  echo "[jvm-dotnet] Building OmniBuf.Unity.Conformance..."
  rm -rf "$WORK/omnibuf-unity" && cp -a "$REPOS/omnibuf-unity" "$WORK/omnibuf-unity"
  dotnet publish "$WORK/omnibuf-unity/src/OmniBuf.Unity.Conformance/OmniBuf.Unity.Conformance.csproj" \
    -c Release -o /tmp/unity-out >/dev/null 2>&1 && \
    ln -sf /tmp/unity-out/OmniBuf.Unity.Conformance "$OUT/OmniBuf.Unity.Conformance" || \
    echo "[jvm-dotnet] WARN: Unity build failed"
fi

if [ -f "$REPOS/omnibuf-java/pom.xml" ]; then
  echo "[jvm-dotnet] Building conformance-java..."
  rm -rf "$WORK/omnibuf-java" && cp -a "$REPOS/omnibuf-java" "$WORK/omnibuf-java"
  (cd "$WORK/omnibuf-java" && mvn -q package process-test-classes -DskipTests) || \
    echo "[jvm-dotnet] WARN: Java build failed"
fi

if [ -f "$REPOS/omnibuf-kt/gradlew" ]; then
  echo "[jvm-dotnet] Building conformance-kt..."
  rm -rf "$WORK/omnibuf-kt" && cp -a "$REPOS/omnibuf-kt" "$WORK/omnibuf-kt"
  (cd "$WORK/omnibuf-kt" && ./gradlew --no-daemon -q :conformance-kt:installDist) || \
    echo "[jvm-dotnet] WARN: Kotlin build failed"
fi

if [ -x "$REPOS/omnibuf-dart/bin/conformance_dart" ]; then
  cp "$REPOS/omnibuf-dart/bin/conformance_dart" "$OUT/conformance_dart" || true
fi

exec /usr/local/bin/crucible-agent --config=/config/runtimes.container-local.toml --cohort=jvm-dotnet --listen=:9002
