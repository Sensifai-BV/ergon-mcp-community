# Ergon MCP demo (simulated plant)

Demo configuration only. Nothing here touches real equipment.

```bash
cargo build -p sensifai-gateway
# The dashboard saves permission changes to the --permissions file, so work on a copy.
cp crates/sensifai-gateway/demo/permissions.json /tmp/ergon-demo-permissions.json
ERGON_MCP_TOKEN=demo-agent-token-not-a-secret target/debug/ergon-mcp \
  --site crates/sensifai-gateway/demo/site.json \
  --permissions /tmp/ergon-demo-permissions.json \
  --principals crates/sensifai-gateway/demo/principals.json \
  --audit-log /tmp/ergon-demo-audit.jsonl --simulate \
  --dashboard 127.0.0.1:8765
```

To use it from an MCP client (Claude Desktop, Claude Code), register that command as a stdio
server with `ERGON_MCP_TOKEN` in its environment.

What the demo agent may do:

| Grant | Effect |
|---|---|
| Observe, Analyse, Draft on `plant` | read, analyse and draft everywhere except the SIS |
| BoundedWrite on `oven1_temp_sp`, 150 to 220 degC | runs at once |
| Operate on `plant/line1`, human approval | waits in the dashboard's approval queue |

`plant/line1/sis` is a safety system: every request touching it is refused.
The simulated plant starts every tag at 50.0, so the first oven setpoint write must be inside 150 to 220.

## Dashboard

Open <http://127.0.0.1:8765/> while `ergon-mcp` runs. Demo sign-in tokens (test values only):

| Token | Who | Can |
|---|---|---|
| `demo-approver-token-not-a-secret` | `demo-approver` | approve or reject actions, engage the kill switch |
| `demo-admin-token-not-a-secret` | `demo-admin` | all of that, plus release the kill switch and change permissions |
| `demo-admin2-token-not-a-secret` | `demo-admin-2` | admin; use it to confirm another admin's write-permission change |

The agent's token cannot sign in. Pages: Overview (kill switch), Approvals, Permissions (grant,
revoke, confirm), Activity, Audit log, Assets.

How it is protected: binds to loopback (a non-loopback address prints a warning, as it is plain
HTTP: put TLS in front); `HttpOnly; SameSite=Strict` session cookie, 30 min idle and 8 h maximum;
state-changing requests need the `X-Ergon-Request: 1` header; failed sign-ins are limited to
five a minute; strict CSP with no external resources; every decision lands in the audit log.

Current limits: the dashboard lives inside the agent's `ergon-mcp` process, so it runs only while
an agent session is open and covers that session's actions. A standalone daemon (with the HTTP
MCP transport) is the next step. There is no MFA yet.

## Live connectors

Replace `--simulate` with `--connectors connectors.json` to read from real equipment through
the signed, sandboxed connector workers. `connectors.example.json` shows the format.

1. Create a signing key once (keep it off the plant network):
   `head -c 32 /dev/urandom | xxd -p -c 64 > key.hex && chmod 600 key.hex`
2. Print its public key for `trusted_keys`: `ergon-mcp public-key --key key.hex`
3. Sign each connector package (the manifest's `binary_sha256` is filled in for you):
   `ergon-mcp sign-manifest --key key.hex --binary sensifai-modbus-tcp.bin --manifest unsigned.json --out sensifai-modbus-tcp.manifest.json`
4. Put binary and manifest in a `package_dir` that only the gateway's user can write (mode 700).

At start-up every connector is verified (trusted key, signature, binary hash, capability and
resource policy) and launched in the Linux sandbox; it can reach only its listed `endpoints`,
through the egress broker and its protocol guard. If any connector fails verification, the
gateway does not start. A crashed connector is restarted with back-off and quarantined after
repeated crashes; reads meanwhile report `BadComm`. Connector lifecycle events are audited in
`<audit-log>.connectors.jsonl`. Connectors are read-only: writes stay disabled (ADR-016).
