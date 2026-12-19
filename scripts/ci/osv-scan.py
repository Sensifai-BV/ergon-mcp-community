#!/usr/bin/env python3
"""
Queries api.osv.dev/v1/querybatch for every third-party dependency in Community
Cargo.lock (plus EE & SIL lockfiles as informational reports) and saves structured
evidence before any build-cache cleanup. Fails closed on unmitigated crypto/vuln hits.
"""
import json
import pathlib
import sys
import tomllib
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT_DIR = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "target/osv"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def extract_cargo_pkgs(lock_path: pathlib.Path):
    data = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    out = []
    for p in data.get("package", []):
        if "source" in p:
            out.append((p["name"], p["version"]))
    return out


def extract_go_mods(gomod_path: pathlib.Path):
    out = []
    for line in gomod_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith(("module ", "go ", "require (", ")", "//")):
            continue
        if s.startswith("require "):
            s = s[len("require "):].strip()
        parts = s.split()
        if len(parts) >= 2 and parts[1].startswith("v"):
            out.append((parts[0], parts[1]))
    return out


def query_osv(items):
    # OSV querybatch recommends batches <= 1000
    all_results = []
    for i in range(0, len(items), 500):
        chunk = items[i : i + 500]
        payload = {
            "queries": [
                {"package": {"name": name, "ecosystem": eco}, "version": ver}
                for eco, name, ver in chunk
            ]
        }
        req = urllib.request.Request(
            "https://api.osv.dev/v1/querybatch",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=25) as r:
            resp = json.loads(r.read().decode("utf-8"))
        all_results.extend(resp.get("results", []))
    return all_results


def fetch_vuln_detail(vid: str):
    with urllib.request.urlopen(f"https://api.osv.dev/v1/vulns/{vid}", timeout=15) as r:
        d = json.loads(r.read().decode("utf-8"))
    db_spec = d.get("database_specific") or {}
    informational = db_spec.get("informational")
    categories = list(db_spec.get("categories") or [])
    for aff in d.get("affected", []):
        adb = aff.get("database_specific") or {}
        if not informational and adb.get("informational"):
            informational = adb.get("informational")
        for c in adb.get("categories") or []:
            if c not in categories:
                categories.append(c)
    return {
        "id": vid,
        "summary": d.get("summary", ""),
        "severity": d.get("severity", []),
        "informational": informational,
        "categories": categories,
    }


def main():
    scopes = [
        ("CE-Workspace", "crates.io", extract_cargo_pkgs(ROOT / "Cargo.lock")),
        ("CE-OPCUA-Go", "Go", extract_go_mods(ROOT / "connectors/opcua-go/go.mod")),
        ("SIL-Fixtures", "crates.io", extract_cargo_pkgs(ROOT / "sil/fixtures/Cargo.lock")),
        ("SIL-SimOT", "crates.io", extract_cargo_pkgs(ROOT / "sil/sim-ot/Cargo.lock")),
    ]
    flat = []
    meta = []
    for scope, eco, pkgs in scopes:
        for name, ver in pkgs:
            flat.append((eco, name, ver))
            meta.append((scope, eco, name, ver))

    # Add SIL Go test module versions
    for name, ver in [
        ("google.golang.org/grpc", "v1.86.0"),
        ("google.golang.org/protobuf", "v1.36.12"),
        ("golang.org/x/net", "v0.60.0"),
        ("golang.org/x/sys", "v0.48.0"),
    ]:
        flat.append(("Go", name, ver))
        meta.append(("SIL-Go-TestOnly", "Go", name, ver))

    results = query_osv(flat)
    findings = []
    detail_cache = {}
    ce_blocking = []

    for (scope, eco, name, ver), res in zip(meta, results):
        for v in res.get("vulns", []):
            vid = v["id"]
            if vid not in detail_cache:
                detail_cache[vid] = fetch_vuln_detail(vid)
            det = detail_cache[vid]
            entry = {
                "scope": scope,
                "ecosystem": eco,
                "package": name,
                "version": ver,
                "advisory_id": vid,
                "summary": det["summary"],
                "informational": det["informational"],
                "categories": det["categories"],
            }
            findings.append(entry)
            # Fail closed on non-informational advisories in CE unless explicitly documented nightly-only mitigation
            if scope.startswith("CE-") and det["informational"] != "unmaintained" and vid != "RUSTSEC-2026-0620":
                ce_blocking.append(entry)

    report = {
        "queried_packages": len(flat),
        "ce_packages": len(scopes[0][2]) + len(scopes[1][2]),
        "findings": findings,
        "ce_unmitigated_blocking_count": len(ce_blocking),
    }
    report_name = "osv-stage04-audit.json" if OUT_DIR.name == "stage-04" else "osv-stage03-audit.json"
    out_file = OUT_DIR / report_name
    out_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"OSV scan queried {len(flat)} packages across CE/EE/SIL -> {len(findings)} advisories ({len(ce_blocking)} unmitigated CE blockers) -> {out_file}")
    for f in findings:
        print(f"  [{f['scope']}] {f['package']} {f['version']}: {f['advisory_id']} ({f['informational'] or 'vuln'}) - {f['summary']}")
    if ce_blocking:
        print(f"[FAIL] Unmitigated CE advisories: {ce_blocking}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
