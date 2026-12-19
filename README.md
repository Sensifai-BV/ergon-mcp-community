<p align="center">
  <img src="docs/media/hero-poster.jpg" alt="Ergon MCP: AI agents connected to a SCADA control room through the Ergon gateway" width="100%">
</p>

<h1 align="center">Ergon MCP</h1>

<p align="center">
  <strong>AI on the plant floor. People in charge.</strong><br>
  The governed gateway between AI agents and industrial equipment, by <a href="https://sensifai.com">Sensifai</a>.
</p>

<p align="center">
  <a href="docs/how-it-works.md"><strong>Documentation</strong></a> ·
  <a href="https://sensifai-bv.github.io/ergon-mcp-community/">Films</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="https://ergon.sensifai.com">ergon.sensifai.com</a> ·
  <a href="LICENSING.md">Licensing</a>
</p>

---

Ergon MCP lets AI agents do real engineering work on industrial sites (read and analyse plant
data, investigate alarms, draft work orders and, only where you allow it, change setpoints and
operate equipment) while people keep control of every action that matters.

Agents connect over the **Model Context Protocol (MCP)**. Ergon connects to **PLCs (Modbus TCP),
OPC UA servers and MQTT / Sparkplug B brokers** through signed, sandboxed connectors. Every
request is checked against permissions you grant, waits for people when the risk requires it,
and is written to a tamper-evident audit log before anything runs.

## Films

Click a picture to watch. The videos play in the browser; no account is needed.

| Explainer (1:32) | Teaser (0:31) |
| --- | --- |
| [![Watch the Ergon MCP explainer](docs/media/explainer-poster.jpg)](https://sensifai-bv.github.io/ergon-mcp-community/media/ergon-explainer.mp4) | [![Watch the Ergon MCP teaser](docs/media/teaser-poster.jpg)](https://sensifai-bv.github.io/ergon-mcp-community/media/ergon-teaser.mp4) |
| How an agent reads the plant, asks to act, waits for a person, and leaves evidence. Narrated. | The idea in thirty seconds. |

All three films, including the 9-second intro, play together on the
**[films page](https://sensifai-bv.github.io/ergon-mcp-community/)**. To download them, use the
[media release](https://github.com/Sensifai-BV/ergon-mcp-community/releases/tag/media-v1).

## Why Ergon

| | |
| --- | --- |
| **Deny by default** | An agent can do nothing until a permission names the capability, the assets and tags, the agent and the time window. |
| **People approve, agents never do** | Write actions wait for one or two approvers depending on risk. Whoever asked can never approve their own request. |
| **Safety systems are off-limits** | Safety-instrumented systems are never reachable, whatever is granted. The refusal itself is recorded. |
| **Checked again at the last moment** | An approved action is re-checked against permissions, the kill switch and current values just before it runs. |
| **One switch stops every write** | The kill switch blocks every write at once, approved ones included. Reads keep working. |
| **Evidence before action** | Every step goes to a hash-chained log first. If the log cannot be written, nothing executes. |

### Six capability tiers

Access is a dial, not a switch. Each tier is granted per asset, per tag and per agent.

| Tier | Lets the agent | Approval |
| --- | --- | --- |
| `Observe` | Read tags, alarms and the asset model | Runs at once |
| `Analyse` | Run deterministic analytics such as OEE | Runs at once |
| `Draft` | Draft work orders and setpoint proposals | Runs at once |
| `BoundedWrite` | Write setpoints within min, max and step limits | At once, or one approver |
| `Operate` | Start, stop, reset, change modes, acknowledge alarms | One or two approvers |
| `Engineer` | Change PLC logic, firmware or configuration | Always two approvers |

### The site dashboard

Approvers see the exact action and the agent's reasoning, then approve or reject it.

<p align="center">
  <img src="docs/media/site-approvals-dark.png" alt="Ergon site dashboard: an approval with the agent's rationale" width="49%">
  <img src="docs/media/site-overview-light.png" alt="Ergon site dashboard: overview with the kill switch and pending approvals" width="49%">
</p>

## Quickstart

Run the complete gateway against the built-in plant simulator. Nothing here touches real
equipment. You need the Rust toolchain pinned in [`rust-toolchain.toml`](rust-toolchain.toml).

```bash
cargo build -p sensifai-gateway
cp crates/sensifai-gateway/demo/permissions.json /tmp/ergon-permissions.json

ERGON_MCP_TOKEN=demo-agent-token-not-a-secret target/debug/ergon-mcp \
  --site crates/sensifai-gateway/demo/site.json \
  --permissions /tmp/ergon-permissions.json \
  --principals crates/sensifai-gateway/demo/principals.json \
  --audit-log /tmp/ergon-audit.jsonl --simulate \
  --dashboard 127.0.0.1:8765
```

Then open `http://127.0.0.1:8765` and sign in with an approver or admin token from
[the demo README](crates/sensifai-gateway/demo/README.md) (documented test values). To connect
an agent, register `ergon-mcp` as a stdio MCP server; see
[Connect an agent](docs/how-it-works.md#connect-an-agent).

## Documentation

| Start here | |
| --- | --- |
| [How Ergon MCP works](docs/how-it-works.md) | The full guide: architecture, quickstart, permissions, agent tools, approvals, audit, Enterprise, security model and current limits. |
| [Agent tools (MCP surface)](docs/architecture/mcp-surface.md) | The ten tools agents see and how each is checked. |
| [Security and authorization](docs/architecture/security-and-authorization.md) | Identities, grants, approvals and the policy engine. |
| [Deployment and trust zones](docs/architecture/deployment-and-trust-zones.md) | Where each part runs and what it may reach. |
| [Connector runtime](docs/architecture/connector-runtime.md) | Signed, sandboxed protocol workers and the egress guard. |
| [Connector threat model](docs/security/connector-threat-model.md) | What the connector design defends against. |
| [Security test matrix](docs/testing/connector-security-test-matrix.md) | How the sandbox and protocol guards are tested. |

The same guide is published at [ergon.sensifai.com/how-it-works](https://ergon.sensifai.com/how-it-works).

## Repository layout

| Path | Contents |
| --- | --- |
| `crates/sensifai-gateway` | The `ergon-mcp` binary: MCP server, permission engine, approvals, kill switch, audit, site dashboard |
| `crates/sensifai-domain`, `crates/sensifai-application` | Domain model and use cases (hexagonal core, no I/O) |
| `crates/sensifai-policy-regorus` | Policy engine adapter |
| `crates/sensifai-connector-*` | Connector protocol, runtime, sandbox and supervisor |
| `connectors/` | Protocol connectors (Go OPC UA, Modbus register maps) |
| `sil/` | Software-in-the-loop lab and plant simulator |
| `docs/` | Architecture, operations, security and testing documentation |

## Editions

| Edition | What it is | Licence |
| --- | --- | --- |
| **Community** (this repository) | The complete gateway and site dashboard for one site, self-hosted. | [BUSL-1.1](LICENSE), source-available |
| **Enterprise, self-hosted** (from Sensifai) | Sensifai sign-in, organizations, one-time team invitations and every site in one console. Works air-gapped with an offline licence. | Commercial |
| **Enterprise, hosted** | The same console operated by Sensifai, billed per site through the Sensifai Marketplace. | Commercial, monthly |

Community is free for evaluation, development, research and non-commercial production use;
commercial production use needs a licence from Sensifai. Each version becomes Apache-2.0 four
years after its release. Details: [LICENSING.md](LICENSING.md).

## Status

Early stage and not production-ready. Live connectors are **read-only** today; write tiers run
end to end against the plant simulator until the hazard analysis and safety case are complete.

## Testing

```bash
cargo test --workspace                        # hermetic tests
scripts/ci/run-sandbox-and-sil-tests.sh       # Linux sandbox and SIL tiers (#[ignore]d by default)
```

## Security

Please report vulnerabilities privately to Sensifai rather than in a public issue.

---

<p align="center">© 2026 Sensifai · <a href="https://ergon.sensifai.com">ergon.sensifai.com</a></p>
