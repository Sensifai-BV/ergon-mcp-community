#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use sensifai_application::{
    AuthMechanism, AuthenticationContext, InMemoryAuditLedger, LocalOfflineIdentityProvider,
};
use sensifai_domain::{PermissionSet, SourceId, TagId, TenantId};
use sensifai_gateway::simulation::SimulatedPlant;
use sensifai_gateway::{
    Clock, Gateway, GatewayDeps, GatewayOptions, SiteModel, SiteModelConfig, roles,
};

pub const AGENT_TOKEN: &str = "agent-token-0123456789";
pub const APPROVER_A: &str = "approver-a-token-0123456789";
pub const APPROVER_B: &str = "approver-b-token-0123456789";
pub const ADMIN: &str = "admin-token-0123456789";
pub const ADMIN_2: &str = "admin2-token-0123456789";

pub struct ManualClock(pub AtomicI64);

impl Clock for ManualClock {
    fn now_ns(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

impl ManualClock {
    pub fn advance_secs(&self, s: i64) {
        self.0.fetch_add(s * 1_000_000_000, Ordering::SeqCst);
    }
}

pub fn demo_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("demo")
}

pub fn demo_model() -> SiteModel {
    let text = std::fs::read_to_string(demo_dir().join("site.json")).unwrap();
    SiteModel::new(serde_json::from_str::<SiteModelConfig>(&text).unwrap()).unwrap()
}

pub fn demo_permissions() -> PermissionSet {
    let text = std::fs::read_to_string(demo_dir().join("permissions.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

/// Demo permissions plus extra grants, given as JSON grant objects.
pub fn permissions_with(extra: serde_json::Value) -> PermissionSet {
    let mut v: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(demo_dir().join("permissions.json")).unwrap(),
    )
    .unwrap();
    for g in extra.as_array().unwrap() {
        v["grants"].as_array_mut().unwrap().push(g.clone());
    }
    serde_json::from_value(v).unwrap()
}

pub fn grant(id: &str, tier: &str, prefix: &str, approval: &str) -> serde_json::Value {
    serde_json::json!({
        "grant_id": id, "tier": tier, "approval": approval, "limits": null,
        "scope": { "subjects": null, "tenant": "demo-tenant", "site": "demo-site",
                   "asset_prefix": prefix, "tags": null, "valid_from_ns": null, "valid_until_ns": null }
    })
}

fn principal(sub: &str, roles: &[&str]) -> AuthenticationContext {
    AuthenticationContext {
        caller_sub: sub.into(),
        mechanism: AuthMechanism::LocalOfflineRbac,
        tenant_id: TenantId::new("demo-tenant").unwrap(),
        allowed_site: "demo-site".into(),
        roles: roles.iter().map(|r| r.to_string()).collect(),
    }
}

pub struct Harness {
    pub gateway: Arc<Gateway>,
    pub plant: Arc<SimulatedPlant>,
    pub audit: Arc<InMemoryAuditLedger>,
    pub clock: Arc<ManualClock>,
}

impl Harness {
    pub fn new(perms: PermissionSet) -> Self {
        let mut tokens = BTreeMap::new();
        tokens.insert(
            AGENT_TOKEN.to_string(),
            principal("demo-agent", &["ergon:agent"]),
        );
        tokens.insert(
            APPROVER_A.to_string(),
            principal("alice", &[roles::APPROVER]),
        );
        tokens.insert(APPROVER_B.to_string(), principal("bob", &[roles::APPROVER]));
        tokens.insert(ADMIN.to_string(), principal("carol", &[roles::ADMIN]));
        tokens.insert(ADMIN_2.to_string(), principal("dave", &[roles::ADMIN]));
        let tag = |s: &str| TagId::new(s).unwrap();
        let plant = Arc::new(SimulatedPlant::new(
            SourceId::new("plc-line1").unwrap(),
            [
                (tag("oven1_temp_pv"), 178.0),
                (tag("oven1_temp_sp"), 180.0),
                (tag("conv1_speed"), 12.5),
                (tag("sis_trip"), 0.0),
            ],
        ));
        let audit = Arc::new(InMemoryAuditLedger::default());
        let clock = Arc::new(ManualClock(AtomicI64::new(1_800_000_000_000_000_000)));
        let gateway = Arc::new(Gateway::new(
            demo_model(),
            perms,
            GatewayDeps {
                identity: Arc::new(LocalOfflineIdentityProvider::new(tokens)),
                audit: audit.clone(),
                actuator: plant.clone(),
                clock: clock.clone(),
                connectors: vec![plant.clone()],
            },
            GatewayOptions::default(),
        ));
        Self {
            gateway,
            plant,
            audit,
            clock,
        }
    }

    pub async fn login(&self, token: &str) -> AuthenticationContext {
        self.gateway.authenticate(token).await.unwrap()
    }
}
