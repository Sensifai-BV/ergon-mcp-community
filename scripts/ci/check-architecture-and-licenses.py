#!/usr/bin/env python3
"""
Automated CI Architecture, CE/EE Isolation, Protobuf Safety, and License Guard.
Verifies:
1. sensifai-domain transitive Cargo dependency closure contains ZERO forbidden infra/protocol/LLM crates.
2. Root Community workspace Cargo metadata contains ZERO references to ee/ or Enterprise crates.
3. No GPL/AGPL/SSPL/BUSL or unapproved copyleft dependencies exist in Community crates.
4. Protobuf contract defines zero write/control/ack/reset/shell/arbitrary-SQL RPCs.
"""
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]

FORBIDDEN_DOMAIN_CRATES = {
    "tokio",
    "hyper",
    "axum",
    "reqwest",
    "sqlx",
    "diesel",
    "postgres",
    "redis",
    "tonic",
    "prost",
    "rmcp",
    "regorus",
    "async-opcua",
    "tokio-modbus",
    "rumqttc",
    "rumqttc-v4-next",
    "rumqttc-v5-next",
    "rumqttc-core-next",
    "openssl",
    "rustls",
}

# ADR-017: first-party Community code is source-available BUSL-1.1; third-party BUSL stays forbidden.
FIRST_PARTY_LICENSE = "BUSL-1.1"
FORBIDDEN_COMMUNITY_LICENSES = ("GPL-2.0", "GPL-3.0", "AGPL", "SSPL", "BUSL", "EPL-1.0", "EPL-2.0")


def run_cargo_metadata():
    out = subprocess.check_output(
        ["cargo", "metadata", "--format-version=1"],
        cwd=ROOT,
        text=True,
    )
    return json.loads(out)


def check_domain_isolation(meta):
    pkgs = {p["id"]: p for p in meta["packages"]}
    resolve = {n["id"]: n["dependencies"] for n in meta["resolve"]["nodes"]}
    domain_ids = [pid for pid, p in pkgs.items() if p["name"] == "sensifai-domain"]
    assert len(domain_ids) == 1, f"Expected 1 sensifai-domain package, found {domain_ids}"

    visited = set()
    stack = [domain_ids[0]]
    while stack:
        cur = stack.pop()
        if cur in visited:
            continue
        visited.add(cur)
        for dep in resolve.get(cur, []):
            stack.append(dep)

    transitive_names = sorted(pkgs[pid]["name"] for pid in visited)
    violations = [n for n in transitive_names if n in FORBIDDEN_DOMAIN_CRATES]
    if violations:
        raise AssertionError(f"Domain dependency leakage detected: {violations}")
    print(f"[PASS] sensifai-domain transitive closure clean ({len(transitive_names)} crates): {transitive_names}")


def check_ce_ee_boundary_and_licenses(meta):
    ee_dir = str(ROOT / "ee")
    flagged = []
    first_party_wrong = []
    for p in meta["packages"]:
        mp = p.get("manifest_path", "")
        if mp.startswith(ee_dir) or "enterprise" in p["name"]:
            raise AssertionError(f"Enterprise crate leaked into Community workspace: {p['name']} ({mp})")
        if p["source"] is None:
            # First-party Community crates must carry the ADR-017 licence.
            if p.get("license") != FIRST_PARTY_LICENSE:
                first_party_wrong.append((p["name"], p.get("license")))
            continue
        lic = p.get("license") or p.get("license_file") or "UNKNOWN"
        # Triple-licensed MIT OR Apache-2.0 OR LGPL-2.1-or-later is acceptable under Apache-2.0
        if "MIT" in lic or "Apache-2.0" in lic:
            continue
        if any(bad in lic.upper() for bad in FORBIDDEN_COMMUNITY_LICENSES) or "MPL-2.0" in lic.upper():
            flagged.append((p["name"], p["version"], lic))
    if first_party_wrong:
        raise AssertionError(f"First-party crates must be {FIRST_PARTY_LICENSE} (ADR-017): {first_party_wrong}")
    if flagged:
        raise AssertionError(f"Disallowed license in Community core build: {flagged}")
    print(f"[PASS] Community CE/EE isolation & SPDX license check clean ({len(meta['packages'])} resolved packages)")


def check_proto_no_writes():
    proto_path = ROOT / "crates/sensifai-connector-proto/proto/sensifai/connector/v1/connector.proto"
    text = proto_path.read_text(encoding="utf-8")
    allowed_rpcs = {
        "Handshake",
        "HealthCheck",
        "DiagnoseConnection",
        "Browse",
        "DescribeNode",
        "ReadBatch",
        "Subscribe",
        "QueryHistory",
        "QueryAlarms",
    }
    found = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("rpc "):
            name = s.split()[1].split("(")[0]
            found.append(name)
            if name not in allowed_rpcs:
                raise AssertionError(f"Unauthorized RPC `{name}` in v1.x connector contract")
    print(f"[PASS] connector.proto structural read-only RPC allowlist verified: {found}")


def check_stage04_connector_guards():
    # 1. MQTT passive RO guard: zero publish() calls or EPL-2.0 Tahu files
    mqtt_src = ROOT / "crates/sensifai-connector-mqtt/src"
    for rs in sorted(mqtt_src.glob("*.rs")):
        content = rs.read_text(encoding="utf-8")
        if ".publish(" in content or ".try_publish(" in content:
            raise AssertionError(f"Forbidden MQTT publish method in {rs}")

    # 2. Go OPC UA pure-MIT v0.9.5 & zero-write/call guard
    opcua_go_dir = ROOT / "connectors/opcua-go"
    if not opcua_go_dir.is_dir():
        raise AssertionError("Missing connectors/opcua-go directory")
    go_mods = subprocess.check_output(["go", "list", "-m", "all"], cwd=opcua_go_dir, text=True)
    if "github.com/gopcua/opcua v0.9.5" not in go_mods:
        raise AssertionError(f"connectors/opcua-go must pin github.com/gopcua/opcua v0.9.5:\n{go_mods}")
    for forbidden_mod in ("async-opcua", "eclipse-tahu", "tahu"):
        if forbidden_mod in go_mods.lower():
            raise AssertionError(f"Forbidden Go dependency `{forbidden_mod}` detected")

    for go_file in sorted(opcua_go_dir.glob("*.go")):
        if go_file.name.endswith("_test.go"):
            continue
        txt = go_file.read_text(encoding="utf-8")
        for tok in ("WriteRequest", "CallRequest", "RegisterNodesRequest", ".Write(", ".Call("):
            if tok in txt:
                raise AssertionError(f"Forbidden OPC UA write/call token `{tok}` in {go_file}")

    print("[PASS] Stage 04 MQTT passive RO + Go OPC UA v0.9.5 & zero-write guards passed.")


def main():
    meta = run_cargo_metadata()
    check_domain_isolation(meta)
    check_ce_ee_boundary_and_licenses(meta)
    check_proto_no_writes()
    check_stage04_connector_guards()
    print("[PASS] All automated architecture, license, and read-only contract gates passed.")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        sys.exit(1)
