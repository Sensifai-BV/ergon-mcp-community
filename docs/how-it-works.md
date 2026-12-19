# How Ergon MCP works

How AI agents reach your plant through Ergon, what decides whether they may act, and how people
stay in charge, from the first connection on site to a whole team across plants.

**Contents**

- Getting started: [Introduction](#introduction) · [Architecture](#architecture) · [Quickstart](#quickstart)
- Running a site: [Connect the site](#connect-the-site) · [Grant capabilities](#grant-capabilities) · [Agent tools](#agent-tools) · [Approvals and kill switch](#approvals-and-kill-switch) · [Audit evidence](#audit-evidence)
- Enterprise: [Team and invitations](#team-and-invitations) · [Sites and plans](#sites-and-plans)
- Reference: [Security model](#security-model) · [Current limits](#current-limits) · [Further reading](#further-reading)

---

## Introduction

Ergon MCP is a gateway between AI agents and industrial equipment. Agents connect over the
Model Context Protocol (MCP); Ergon connects to PLCs, OPC UA servers and MQTT brokers through
sandboxed connectors. Every request is checked against permissions you grant, waits for people
when the risk requires it, and is recorded before anything runs.

- **Deny by default.** Without a permission an agent can do nothing.
- **People decide.** Write actions wait for one or two approvers, and an agent can never approve.
- **Safety systems are off-limits.** Safety-instrumented systems (SIS) are never reachable.
- **Evidence first.** Every step lands in a hash-chained audit log before it executes.

### Editions

| Edition | What it is | Licence |
| --- | --- | --- |
| **Community** | The complete gateway and site dashboard for one site. | BUSL-1.1, source-available |
| **Enterprise, self-hosted** | Adds Sensifai sign-in, organizations, team invitations and every site in one console, on your servers. Works air-gapped. | Commercial, offline licence |
| **Enterprise, hosted** | The same console, operated by Sensifai and billed per site through the Sensifai Marketplace. | Commercial, monthly |

## Architecture

Ergon runs on a machine at your site, next to the equipment, and only makes outbound connections.

```mermaid
flowchart LR
  subgraph Z1["1 · Plant floor"]
    PLC["PLCs (Modbus TCP)"]
    OPC["OPC UA servers"]
    MQ["MQTT / Sparkplug B"]
    SIS["Safety systems (never reachable)"]
  end
  subgraph Z2["2 · OT boundary"]
    W["Signed connector workers<br/>(sandboxed, one per protocol)"]
    E["Egress broker + protocol guard"]
  end
  subgraph Z3["3 · Ergon gateway"]
    G["ergon-mcp<br/>permissions · approvals · kill switch · audit"]
    D["Site dashboard"]
  end
  A["AI agents (MCP)"] --> G
  P["People (approvers, admins)"] --> D --> G
  G --> W --> E --> PLC & OPC & MQ
```

### Three zones

| Zone | Runs | Responsibility |
| --- | --- | --- |
| 1 · Plant floor | PLCs, OPC UA servers, MQTT brokers, safety systems | Your existing equipment. Ergon needs no changes to it. |
| 2 · OT boundary | Signed connector workers in sandboxes, egress broker | Speak each protocol; drop anything the protocol guard forbids. |
| 3 · Ergon gateway | `ergon-mcp` | Permissions, approvals, kill switch, audit, the MCP server and the site dashboard. |

> **The cloud never reaches your plant.** The Enterprise console manages people, sites and
> billing. It has no path to your equipment: every action is executed by the gateway on site.

## Quickstart

Try the full gateway against the built-in plant simulator. Nothing here touches real equipment.

### Run the gateway

```bash
# Community edition, from source (simulated plant, no real equipment)
cargo build -p sensifai-gateway
cp crates/sensifai-gateway/demo/permissions.json /tmp/ergon-permissions.json

ERGON_MCP_TOKEN=demo-agent-token-not-a-secret target/debug/ergon-mcp \
  --site crates/sensifai-gateway/demo/site.json \
  --permissions /tmp/ergon-permissions.json \
  --principals crates/sensifai-gateway/demo/principals.json \
  --audit-log /tmp/ergon-audit.jsonl --simulate \
  --dashboard 127.0.0.1:8765
```

Open the site dashboard at `http://127.0.0.1:8765` and sign in with an approver or admin token
from `principals.json` (the demo tokens are documented test values, see
[the demo README](../crates/sensifai-gateway/demo/README.md)). The agent's own token cannot sign
in to the dashboard.

### Connect an agent

Register Ergon as a stdio MCP server in any MCP-capable client. Each agent gets its own token, so
its permissions and audit records are its own.

```json
{
  "mcpServers": {
    "ergon": {
      "command": "/opt/ergon/bin/ergon-mcp",
      "args": [
        "--site", "/etc/ergon/site.json",
        "--permissions", "/etc/ergon/permissions.json",
        "--principals", "/etc/ergon/principals.json",
        "--audit-log", "/var/lib/ergon/audit.jsonl",
        "--dashboard", "127.0.0.1:8765"
      ],
      "env": { "ERGON_MCP_TOKEN": "<this agent's token>" }
    }
  }
}
```

## Connect the site

Describe the site once: its assets, their tags, and which systems are safety-instrumented. Ergon
reads through connector workers, one per protocol.

1. **Model the site.** List assets and tags in `site.json`, and mark safety systems. Anything
   marked as a safety system is refused, whatever is granted.
2. **Configure connectors.** Point the Modbus TCP, OPC UA and MQTT / Sparkplug B connectors at
   your equipment and map registers or nodes to tags (example:
   [`connectors.example.json`](../crates/sensifai-gateway/demo/connectors.example.json)).
3. **Start read-only.** Start the gateway and grant `Observe` on the assets the agent needs.
   Widen access tier by tier as trust grows.

### Signed connectors

- A connector only starts if its signature, binary hash and policy check out against a key you trust.
- Each protocol runs in its own sandbox: separate namespaces, Landlock file rules, a seccomp
  filter and cgroup limits.
- Traffic leaves through an egress broker with a protocol guard; on Modbus it drops every write
  function code before it reaches the PLC.
- A crashed worker is detected by the health monitor and restarted; lifecycle events go to their
  own log.

Details: [connector runtime](architecture/connector-runtime.md),
[process isolation](architecture/process-isolation.md),
[network containment](architecture/network-containment.md),
[signing and key rotation](operations/connector-signing-and-key-rotation.md).

## Grant capabilities

A permission (a grant) names a capability tier, a scope of assets and tags, optionally the agents
it applies to, a time window, and how many people must approve.

### Capability tiers

| Tier | Lets the agent | Approval |
| --- | --- | --- |
| `Observe` | Read tags, alarms and the asset model | Runs at once |
| `Analyse` | Run deterministic analytics such as OEE | Runs at once |
| `Draft` | Draft work orders and setpoint proposals | Runs at once |
| `BoundedWrite` | Write setpoints within min, max and step limits | At once, or one approver |
| `Operate` | Start, stop, reset, change modes, acknowledge alarms | One or two approvers |
| `Engineer` | Change PLC logic, firmware or configuration | Always two approvers |

### Grant format

Approval is one of `Autonomous`, `HumanApproval` or `TwoPersonApproval`. This grant lets one
agent set the oven temperature between 150 and 220 °C without waiting for anyone:

```json
{
  "grant_id": "oven-setpoint",
  "tier": "BoundedWrite",
  "approval": "Autonomous",
  "limits": { "min": 150.0, "max": 220.0, "max_step": 200.0 },
  "scope": {
    "subjects": ["demo-agent"],
    "tenant": "demo-tenant",
    "site": "demo-site",
    "asset_prefix": "plant/line1/oven1",
    "tags": ["oven1_temp_sp"],
    "valid_from_ns": null,
    "valid_until_ns": null
  }
}
```

> **Write permissions need a second admin.** Adding or widening a write permission from the
> dashboard is held until a different admin confirms it. Both steps are audited.

## Agent tools

Agents see ten MCP tools. Each call is checked against the agent's grants, and the agent only
sees assets it may use.

| Tool | Tier | What it does |
| --- | --- | --- |
| `list_assets` | Observe | Lists the assets and tags the agent may see |
| `read_tags` | Observe | Reads current tag values |
| `calculate_oee` | Analyse | Computes OEE with its inputs attached |
| `draft_work_order` | Draft | Drafts a work order for people to act on |
| `propose_setpoint_change` | Draft | Proposes a setpoint change without applying it |
| `write_setpoint` | BoundedWrite | Writes a setpoint within the grant's limits |
| `operate_equipment` | Operate | Start, stop, reset, mode change, alarm acknowledge |
| `apply_engineering_change` | Engineer | Requests a logic, firmware or configuration change |
| `get_action_status` | Any | Whether a request is waiting, approved, done or rejected |
| `my_permissions` | Any | Shows the agent its own grants |

Write requests carry the agent's rationale. Approvers see it, labelled as written by the AI.
More: [MCP surface](architecture/mcp-surface.md).

## Approvals and kill switch

1. **The agent asks.** A write outside autonomous limits becomes a pending action with the exact
   change and the agent's rationale.
2. **People decide.** Approvers approve or reject in the site dashboard. A rejection needs a
   reason. Whoever asked can never approve.
3. **Checked again, then run.** When enough people have approved, Ergon re-checks permissions,
   the kill switch and current values just before it executes.

![An approval in the site dashboard, with the agent's rationale](media/site-approvals-dark.png)

### Kill switch

One switch blocks every write immediately, including actions already approved. Reads and
analytics keep working. Approvers can engage it; only an admin can release it.

> **Not a safety function.** The kill switch stops Ergon from writing. It does not replace your
> emergency stops or safety-instrumented systems, which Ergon never touches.

## Audit evidence

- Every request, decision and result is appended to a hash-chained log before anything executes.
- If the log cannot be written, the action does not run.
- The chain is verified at start-up; a tampered record stops the gateway.

## Team and invitations

*Enterprise edition.* In the Enterprise console, the owner signs in with Sensifai, creates the
organization and lists the team.

1. **List the people.** Name, email and role for each person, one by one or as a pasted list of
   up to 50.
2. **Send each link.** Each person gets a one-time link, shown once. Ergon stores only a hash of
   it, and it expires after seven days.
3. **They join.** Opening the link identifies the organization, signs the person in with their
   own Sensifai account and adds them with the chosen role.

### Roles

| Role | Can |
| --- | --- |
| **Owner** | Everything, including billing and appointing admins. One per organization. |
| **Admin** | Manage sites, approvers and viewers; see billing. |
| **Approver** | Approve or reject what agents ask to do on sites. |
| **Viewer** | See sites, the team and the audit trail. Change nothing. |

## Sites and plans

*Enterprise edition.* Register each plant site in the console. The number of sites follows your
plan or licence; one more than it allows is refused with a link to upgrade.

- **Hosted by Sensifai:** the plan comes from your Sensifai Marketplace subscription, kept
  current by signed webhooks.
- **Self-hosted:** an offline licence signed by Sensifai sets the number of sites, so air-gapped
  installations work.

## Security model

| Area | Control |
| --- | --- |
| Sign-in | Sensifai (Logto) OpenID Connect with PKCE; single-use state and nonce; signed ID tokens verified |
| Sessions | HttpOnly, SameSite cookies; two-hour idle and twelve-hour maximum in the console |
| Requests | State-changing calls need a custom header and a matching origin |
| Invitations | Random one-time tokens, stored only as SHA-256 hashes, seven-day expiry |
| Billing events | Signed webhooks (HMAC-SHA256), five-minute window, idempotent |
| Network | The site gateway only makes outbound connections; its dashboard binds to loopback by default |

More: [security and authorization](architecture/security-and-authorization.md),
[connector threat model](security/connector-threat-model.md),
[connector hardening](security/connector-hardening.md).

## Current limits

> **Live writes are not enabled yet.** Write tiers run end to end against the built-in plant
> simulator. Writes to live equipment ship after the hazard analysis and safety case; today live
> connectors are read-only.

- Pairing a site's gateway with the Enterprise console, so its approvals and audit appear there,
  is on the roadmap.
- Signed policy bundles pushed to every site, customer-held approval keys and SIEM export are
  planned.

## Further reading

| Topic | Document |
| --- | --- |
| System context | [architecture/system-context.md](architecture/system-context.md) |
| Deployment and trust zones | [architecture/deployment-and-trust-zones.md](architecture/deployment-and-trust-zones.md) |
| Industrial data model | [architecture/industrial-data-model.md](architecture/industrial-data-model.md) |
| Connector manifest | [architecture/connector-manifest.md](architecture/connector-manifest.md) |
| Connector supervisor | [architecture/connector-supervisor.md](architecture/connector-supervisor.md) |
| Connector lifecycle | [operations/connector-lifecycle.md](operations/connector-lifecycle.md) |
| Build cache management | [operations/build-cache-management.md](operations/build-cache-management.md) |
| Security test matrix | [testing/connector-security-test-matrix.md](testing/connector-security-test-matrix.md) |
| Software-in-the-loop lab | [testing/sil-lab.md](testing/sil-lab.md) |
