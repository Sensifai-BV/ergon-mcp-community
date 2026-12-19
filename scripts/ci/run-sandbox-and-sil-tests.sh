#!/usr/bin/env bash
# Tier-2 and tier-3 tests that `cargo test --workspace` deliberately does NOT run.
#
#   tier 2 (default):      real bwrap + Landlock + seccomp + delegated cgroup v2 sandbox tests
#                          (adversarial matrix, sandboxed MQTT/Sparkplug consumer)
#   tier 3 (--with-docker): live Docker SIL lab (Modbus, Go OPC UA, Stage 03 fault injection,
#                           Ergon MCP gateway with live connectors)
#
# Every selected test FAILS on a missing prerequisite; nothing is reported green by skipping.
set -euo pipefail

WITH_DOCKER=0
for arg in "$@"; do
  case "$arg" in
    --with-docker) WITH_DOCKER=1 ;;
    *) echo "usage: $0 [--with-docker]" >&2; exit 2 ;;
  esac
done

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SENSIFAI_REQUIRE="cargo protoc go bwrap"
[[ "$WITH_DOCKER" -eq 1 ]] && SENSIFAI_REQUIRE="$SENSIFAI_REQUIRE docker curl"
# shellcheck source=toolchain-env.sh
source "$ROOT/scripts/ci/toolchain-env.sh"
cd "$ROOT"

echo "=== Build workspace connector workers + sandbox trampoline ==="
cargo build --locked --bin sensifai-sandbox-exec --bin sensifai-connector-modbus --bin sensifai-connector-mqtt

echo "=== Build external fixtures (sil/fixtures, sil/go-connector, connectors/opcua-go) ==="
# Fixtures are a separate workspace; tests resolve them under sil/fixtures/target regardless of CARGO_TARGET_DIR.
cargo build --release --locked --manifest-path sil/fixtures/Cargo.toml --target-dir sil/fixtures/target
(cd sil/go-connector && CGO_ENABLED=0 go build -o target/sil-go-connector .)
(cd connectors/opcua-go && CGO_ENABLED=0 go build -o target/sensifai-opcua-go .)

echo "=== Tier 2: sandbox tests (ignored by default) ==="
cargo test --locked -p sensifai-connector-runtime --test adversarial_sandbox_matrix -- --ignored --nocapture
cargo test --locked -p sensifai-connector-runtime --test stage04_opcua_and_mqtt_sil \
  stage04_sandboxed_mqtt_sparkplug -- --ignored --nocapture

if [[ "$WITH_DOCKER" -eq 1 ]]; then
  echo "=== Tier 3: live Docker SIL lab ==="
  trap 'docker compose -f "$ROOT/sil/docker-compose.yml" down -v >/dev/null 2>&1 || true' EXIT
  docker compose -f "$ROOT/sil/docker-compose.yml" up -d
  for _ in $(seq 1 50); do
    curl -sf --noproxy '*' http://127.0.0.1:19100/audit >/dev/null 2>&1 && break
    sleep 0.2
  done
  SENSIFAI_RUN_SIL_DOCKER=1 cargo test --locked -p sensifai-connector-runtime \
    --test stage04_modbus_sil --test stage04_opcua_and_mqtt_sil --test sil_e2e_and_benchmarks \
    -- --ignored --nocapture --skip bench_stage03 --skip stage04_sandboxed_mqtt_sparkplug  # Ergon MCP gateway with a signed, sandboxed Modbus connector (incl. crash recovery).
  SENSIFAI_RUN_SIL_DOCKER=1 cargo test --locked -p sensifai-gateway \
    --test live_connectors_sil -- --ignored --nocapture
fi
echo "OK: all selected sandbox/SIL tests passed"
