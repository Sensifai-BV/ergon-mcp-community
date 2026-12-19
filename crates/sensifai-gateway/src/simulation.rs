//! In-memory simulated plant for demos and tests. It implements both the connector port
//! (reads) and the actuator port (writes), so the whole permission and approval flow can be
//! exercised without hardware. Never use it against a real site: it touches nothing real.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;

use sensifai_application::{
    ActuationCommand, ActuationReceipt, ActuationRequest, ActuatorPort, AppError, ConnectorPort,
};
use sensifai_connector_proto::{ConnectorManifest, TransportProfile};
use sensifai_domain::{
    CapabilityFlags, ClockOrigin, DataQuality, ProtocolStatusCode, SourceId, TagId,
    TelemetrySample, TenantId, TypedValue,
};

pub struct SimulatedPlant {
    source_id: SourceId,
    manifest: ConnectorManifest,
    transport: TransportProfile,
    caps: CapabilityFlags,
    values: Mutex<BTreeMap<TagId, f64>>,
    executed: Mutex<Vec<ActuationRequest>>,
    /// When true, reads fail as if the connector were down.
    pub offline: std::sync::atomic::AtomicBool,
}

impl SimulatedPlant {
    pub fn new(source_id: SourceId, values: impl IntoIterator<Item = (TagId, f64)>) -> Self {
        let caps = CapabilityFlags::read_only_default();
        Self {
            manifest: ConnectorManifest {
                connector_id: format!("simulated-{source_id}"),
                connector_version: "0.0.0-sim".into(),
                contract_version: "sim".into(),
                protocol_family: "simulation".into(),
                spdx_license: "BUSL-1.1".into(),
                binary_sha256: String::new(),
                ed25519_signature_hex: String::new(),
                capabilities: caps,
            },
            transport: TransportProfile::LocalUds {
                socket_path: "/dev/null".into(),
                require_same_uid: true,
            },
            caps,
            source_id,
            values: Mutex::new(values.into_iter().collect()),
            executed: Mutex::new(Vec::new()),
            offline: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub fn value(&self, tag: &TagId) -> Option<f64> {
        self.values
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(tag)
            .copied()
    }

    pub fn executed(&self) -> Vec<ActuationRequest> {
        self.executed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

#[async_trait]
impl ConnectorPort for SimulatedPlant {
    fn source_id(&self) -> &SourceId {
        &self.source_id
    }
    fn transport_profile(&self) -> &TransportProfile {
        &self.transport
    }
    fn manifest(&self) -> &ConnectorManifest {
        &self.manifest
    }
    fn capabilities(&self) -> &CapabilityFlags {
        &self.caps
    }

    async fn read_batch(
        &self,
        tenant_id: &TenantId,
        tags: &[TagId],
    ) -> Result<Vec<TelemetrySample>, AppError> {
        if self.offline.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(AppError::ConnectorUnavailable("simulated outage".into()));
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        let values = self.values.lock().unwrap_or_else(|p| p.into_inner());
        tags.iter()
            .map(|tag| {
                let (quality, value) = match values.get(tag) {
                    Some(v) => (DataQuality::Good, TypedValue::F64(*v)),
                    None => (DataQuality::BadConfig, TypedValue::Null),
                };
                TelemetrySample::new(
                    tenant_id.clone(),
                    tag.clone(),
                    self.source_id.clone(),
                    now,
                    now,
                    ClockOrigin::GatewayIngestFallback,
                    quality,
                    ProtocolStatusCode(0),
                    None,
                    value,
                )
                .map_err(AppError::from)
            })
            .collect()
    }

    async fn diagnose(&self) -> Result<(bool, String), AppError> {
        Ok((true, "simulated plant".into()))
    }
}

#[async_trait]
impl ActuatorPort for SimulatedPlant {
    async fn execute(&self, request: &ActuationRequest) -> Result<ActuationReceipt, AppError> {
        let detail = match &request.command {
            ActuationCommand::WriteSetpoint { tag, value } => {
                self.values
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(tag.clone(), *value);
                format!("simulated write {tag} = {value}")
            }
            ActuationCommand::Operate(cmd) => format!("simulated operation {cmd:?}"),
            ActuationCommand::EngineeringChange {
                kind,
                artifact_sha256,
                ..
            } => {
                format!("simulated {kind:?} change {artifact_sha256}")
            }
        };
        self.executed
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(request.clone());
        Ok(ActuationReceipt { detail })
    }
}
