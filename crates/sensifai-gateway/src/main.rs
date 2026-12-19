//! `ergon-mcp`: the Ergon MCP gateway as a stdio MCP server.
//!
//! ```text
//! ergon-mcp --site site.json --permissions permissions.json --principals principals.json \
//!           --audit-log audit.jsonl [--connectors connectors.json | --simulate]
//!           [--dashboard 127.0.0.1:8765]
//! ergon-mcp hash-token            # reads a token on stdin, prints its SHA-256 for principals.json
//! ergon-mcp public-key --key <seed.hex>
//! ergon-mcp sign-manifest --key <seed.hex> --binary <file> --manifest <in.json> --out <out.json>
//! ```
//! With `--connectors`, the signed connector workers are launched in the sandbox; their own
//! lifecycle events go to `<audit-log>.connectors.jsonl`.
//! The agent's token is read from the `ERGON_MCP_TOKEN` environment variable. Stdout carries
//! the MCP protocol; all diagnostics go to stderr.

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::sync::Arc;

use async_trait::async_trait;
use rmcp::ServiceExt;

use sensifai_application::{
    ActuationReceipt, ActuationRequest, ActuatorPort, AppError, ConnectorPort,
    IdentityProviderPort, WritePathDisabled,
};
use sensifai_domain::{PermissionSet, SourceId, TagId};
use sensifai_gateway::live::{self, LiveConnectorsConfig};
use sensifai_gateway::simulation::SimulatedPlant;
use sensifai_gateway::{
    ErgonMcpServer, Gateway, GatewayDeps, GatewayOptions, HashedTokenIdentityProvider,
    JsonlAuditLedger, PrincipalEntry, SiteModel, SiteModelConfig, SystemClock,
};

struct Args {
    site: String,
    permissions: String,
    principals: String,
    audit_log: String,
    connectors: Option<String>,
    dashboard: Option<std::net::SocketAddr>,
    simulate: bool,
}

fn usage() -> String {
    "usage: ergon-mcp --site <file> --permissions <file> --principals <file> --audit-log <file> [--connectors <file> | --simulate] [--dashboard <ip:port>]\n       ergon-mcp hash-token   (token on stdin)\n       ergon-mcp public-key --key <seed.hex>\n       ergon-mcp sign-manifest --key <seed.hex> --binary <file> --manifest <in.json> --out <out.json>".into()
}

fn parse_args() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let (mut site, mut permissions, mut principals, mut audit_log, mut connectors, mut simulate) =
        (None, None, None, None, None, false);
    let mut dashboard = None;
    while let Some(a) = it.next() {
        match a.as_str() {
            "--site" => site = it.next(),
            "--permissions" => permissions = it.next(),
            "--principals" => principals = it.next(),
            "--audit-log" => audit_log = it.next(),
            "--connectors" => connectors = it.next(),
            "--dashboard" => {
                let v = it.next().ok_or_else(usage)?;
                dashboard = Some(v.parse().map_err(|e| format!("--dashboard {v}: {e}"))?);
            }
            "--simulate" => simulate = true,
            _ => return Err(format!("unknown argument `{a}`\n{}", usage())),
        }
    }
    Ok(Args {
        site: site.ok_or_else(usage)?,
        permissions: permissions.ok_or_else(usage)?,
        principals: principals.ok_or_else(usage)?,
        audit_log: audit_log.ok_or_else(usage)?,
        connectors,
        dashboard,
        simulate,
    })
}

fn load<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))
}

/// Routes simulated writes to the simulated plant that owns the source.
struct SimulatedActuators(BTreeMap<SourceId, Arc<SimulatedPlant>>);

#[async_trait]
impl ActuatorPort for SimulatedActuators {
    async fn execute(&self, request: &ActuationRequest) -> Result<ActuationReceipt, AppError> {
        match self.0.get(&request.source_id) {
            Some(plant) => plant.execute(request).await,
            None => Err(AppError::ConnectorUnavailable("no simulated source".into())),
        }
    }
}

async fn run() -> Result<(), String> {
    if std::env::args().nth(1).as_deref() == Some("hash-token") {
        let mut token = String::new();
        std::io::stdin()
            .read_line(&mut token)
            .map_err(|e| e.to_string())?;
        println!(
            "{}",
            HashedTokenIdentityProvider::hash_token(token.trim_end_matches(['\r', '\n']))
        );
        return Ok(());
    }
    match std::env::args().nth(1).as_deref() {
        Some("public-key") => return public_key(),
        Some("sign-manifest") => return sign_manifest(),
        _ => {}
    }
    let args = parse_args()?;
    if args.simulate && args.connectors.is_some() {
        return Err("--simulate and --connectors are mutually exclusive".into());
    }
    let model = SiteModel::new(load::<SiteModelConfig>(&args.site)?).map_err(|e| e.to_string())?;
    let permissions: PermissionSet = load(&args.permissions)?;
    let principals: Vec<PrincipalEntry> = load(&args.principals)?;
    let identity: Arc<dyn IdentityProviderPort> =
        Arc::new(HashedTokenIdentityProvider::new(principals).map_err(|e| e.to_string())?);
    let token =
        std::env::var("ERGON_MCP_TOKEN").map_err(|_| "ERGON_MCP_TOKEN is not set".to_string())?;
    // Check the credential before starting any connector process.
    identity
        .authenticate(&token)
        .await
        .map_err(|e| e.to_string())?;
    let audit = JsonlAuditLedger::open(&args.audit_log).map_err(|e| e.to_string())?;

    let mut live_connectors = Vec::new();
    let (connectors, actuator): (Vec<Arc<dyn ConnectorPort>>, Arc<dyn ActuatorPort>) = if let Some(
        path,
    ) =
        &args.connectors
    {
        let cfg: LiveConnectorsConfig = load(path)?;
        let connector_audit =
            JsonlAuditLedger::open(format!("{}.connectors.jsonl", args.audit_log))
                .map_err(|e| e.to_string())?;
        live_connectors = live::launch_all(
            &cfg,
            &model.sources(),
            model.tenant.clone(),
            Arc::new(connector_audit),
        )
        .await
        .map_err(|e| e.to_string())?;
        for c in &live_connectors {
            eprintln!(
                "ergon-mcp: connector `{}` running in the sandbox",
                c.instance_id()
            );
        }
        let unserved: Vec<_> = model
            .sources()
            .into_iter()
            .filter(|s| !live_connectors.iter().any(|c| c.source_id() == s))
            .collect();
        if !unserved.is_empty() {
            eprintln!(
                "ergon-mcp: no connector for sources {unserved:?}; their reads report CONNECTOR_UNAVAILABLE"
            );
        }
        let ports = live_connectors
            .iter()
            .map(|c| c.clone() as Arc<dyn ConnectorPort>)
            .collect();
        // Connectors are read-only until the write path of ADR-016 exists.
        (ports, Arc::new(WritePathDisabled))
    } else if args.simulate {
        eprintln!("ergon-mcp: SIMULATION MODE. Nothing real is read or written.");
        let mut plants = BTreeMap::new();
        for source in model.sources() {
            let tags: Vec<(TagId, f64)> = model
                .assets()
                .filter(|a| a.source_id == source)
                .flat_map(|a| a.tags.iter().map(|t| (t.id.clone(), 50.0)))
                .collect();
            plants.insert(source.clone(), Arc::new(SimulatedPlant::new(source, tags)));
        }
        let connectors = plants
            .values()
            .map(|p| p.clone() as Arc<dyn ConnectorPort>)
            .collect();
        (connectors, Arc::new(SimulatedActuators(plants)))
    } else {
        eprintln!(
            "ergon-mcp: no --connectors file given and not simulating: reads will report \
                 CONNECTOR_UNAVAILABLE; the write path is disabled (ADR-016)."
        );
        (Vec::new(), Arc::new(WritePathDisabled))
    };

    let permission_store = Arc::new(sensifai_gateway::FilePermissionStore {
        path: args.permissions.clone().into(),
    });
    let gateway = Arc::new(
        Gateway::new(
            model,
            permissions,
            GatewayDeps {
                identity,
                audit: Arc::new(audit),
                actuator,
                clock: Arc::new(SystemClock),
                connectors,
            },
            GatewayOptions::default(),
        )
        .with_permission_store(permission_store),
    );
    let auth = gateway
        .authenticate(&token)
        .await
        .map_err(|e| e.to_string())?;
    eprintln!(
        "ergon-mcp: serving `{}` at site `{}` over stdio",
        auth.caller_sub,
        gateway.model().site
    );

    let dashboard = match args.dashboard {
        Some(addr) => {
            let handle = sensifai_gateway::dashboard::serve(gateway.clone(), addr)
                .await
                .map_err(|e| format!("dashboard on {addr}: {e}"))?;
            eprintln!("ergon-mcp: dashboard at http://{addr}/");
            Some(handle)
        }
        None => None,
    };
    let monitor = (!live_connectors.is_empty()).then(|| {
        let interval = args
            .connectors
            .as_deref()
            .and_then(|p| load::<LiveConnectorsConfig>(p).ok())
            .map_or(10, |c| c.health_interval_secs);
        live::spawn_health_monitor(live_connectors.clone(), interval)
    });
    let served = async {
        let service = ErgonMcpServer::new(gateway, auth)
            .serve(rmcp::transport::stdio())
            .await
            .map_err(|e| e.to_string())?;
        service.waiting().await.map_err(|e| e.to_string())?;
        Ok::<(), String>(())
    };
    let result = tokio::select! {
        r = served => r,
        _ = tokio::signal::ctrl_c() => Ok(()),
    };
    if let Some(m) = monitor {
        m.abort();
    }
    if let Some(d) = dashboard {
        d.abort();
    }
    for c in &live_connectors {
        c.stop().await;
    }
    result
}

fn flag(name: &str) -> Result<String, String> {
    let mut it = std::env::args().skip(2);
    while let Some(a) = it.next() {
        if a == name {
            return it.next().ok_or_else(|| format!("{name} needs a value"));
        }
    }
    Err(format!("missing {name}\n{}", usage()))
}

fn public_key() -> Result<(), String> {
    let key =
        live::load_signing_key(std::path::Path::new(&flag("--key")?)).map_err(|e| e.to_string())?;
    println!("{}", hex::encode(key.verifying_key().to_bytes()));
    Ok(())
}

fn sign_manifest() -> Result<(), String> {
    let key =
        live::load_signing_key(std::path::Path::new(&flag("--key")?)).map_err(|e| e.to_string())?;
    let mut manifest: sensifai_connector_proto::SignedConnectorPackageManifest =
        load(&flag("--manifest")?)?;
    live::sign_manifest(
        &mut manifest,
        std::path::Path::new(&flag("--binary")?),
        &key,
    )
    .map_err(|e| e.to_string())?;
    let out = flag("--out")?;
    let text = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
    std::fs::write(&out, text + "\n").map_err(|e| format!("{out}: {e}"))?;
    eprintln!(
        "ergon-mcp: signed manifest for `{}` written to {out}",
        manifest.connector_id
    );
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ergon-mcp: {e}");
            ExitCode::FAILURE
        }
    }
}
