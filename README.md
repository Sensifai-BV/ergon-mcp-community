# Ergon MCP: the industrial agent platform by Sensifai

> **Web:** [ergon.sensifai.com](https://ergon.sensifai.com). **Working name:** "Ergon MCP" is provisional until trademark clearance completes (ADR-019).

Ergon MCP is an industrial AI agent platform. It connects to plant equipment over OPC UA, Modbus and MQTT/Sparkplug B, and gives AI agents an MCP interface to do engineering work: read and analyse data, investigate incidents, draft reports and work orders, and, **only where the customer grants it**, change setpoints, operate equipment and apply updates.

- **Customer-controlled permissions:** each capability tier (observe, analyse, draft, bounded write, operate, engineer) is granted per site, asset and time window from an access-management dashboard. Write tiers are off by default. Safety instrumented systems are never accessible. See ADR-016.
- **Enforcement outside the model:** signed policy bundles are enforced by a deterministic policy engine and protocol-aware network guards at the edge. The AI can only request actions.
- **On-site execution:** the edge runs in the plant, makes outbound connections only, and keeps working offline. The control plane is self-hosted or hosted by Sensifai. See ADR-018.
- **Isolated connectors:** every protocol driver runs in its own Linux sandbox (namespaces, Landlock, seccomp, cgroups).

## Editions

| Edition | Licence | Deployment |
|---|---|---|
| **Community** | Source-available, [Business Source License 1.1](LICENSE): free for non-production and non-commercial use; commercial production use requires a licence | Single site, self-hosted |
| **Enterprise** | Commercial, from Sensifai | Self-hosted or hosted by Sensifai; multi-site fleet, SSO, HA, certified connectors |

Details are in [LICENSING.md](LICENSING.md).

## Status

This is early-stage and not production-ready. Live connectors are read-only today; write actions run against the simulator until the write path is certified.

## Build

```bash
cargo test --workspace
```

The Rust toolchain is pinned in `rust-toolchain.toml`. Sandbox and SIL tests are `#[ignore]`d in the default run; `scripts/ci/run-sandbox-and-sil-tests.sh` runs them on Linux.
