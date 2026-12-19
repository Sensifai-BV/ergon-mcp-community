//! Hexagonal `ConnectorPort` infrastructure adapter bridging `sensifai-application`
//! use cases (`ReadSnapshotUseCase`) to supervised out-of-process gRPC/UDS connectors.

use async_trait::async_trait;
use sensifai_application::{AppError, ConnectorPort};
use sensifai_connector_proto::{ConnectorManifest, TransportProfile, pb};
use sensifai_domain::{
    CapabilityFlags, ClockOrigin, DataQuality, DomainError, EngineeringUnit, ProtocolStatusCode,
    SourceId, TagId, TelemetrySample, TenantId, TypedValue, UntrustedIndustrialText,
};
use tokio::sync::Mutex;

use crate::{ConnectorState, HardenedUdsClient, RuntimeError, SupervisedConnector};

/// Application-layer `ConnectorPort` adapter backed by a peer-verified `HardenedUdsClient`.
pub struct SupervisedUdsConnectorAdapter {
    source_id: SourceId,
    transport: TransportProfile,
    manifest: ConnectorManifest,
    capabilities: CapabilityFlags,
    client: Mutex<HardenedUdsClient>,
}

impl SupervisedUdsConnectorAdapter {
    pub fn new(
        source_id: SourceId,
        transport: TransportProfile,
        manifest: ConnectorManifest,
        capabilities: CapabilityFlags,
        client: HardenedUdsClient,
    ) -> Self {
        Self {
            source_id,
            transport,
            manifest,
            capabilities,
            client: Mutex::new(client),
        }
    }

    /// Constructs a `ConnectorPort` adapter from an active `Running` supervised connector.
    ///
    /// Fails closed if the connector is not currently `Running` or lacks an authenticated UDS client.
    pub fn from_supervised(
        supervised: &SupervisedConnector,
        source_id: SourceId,
    ) -> Result<Self, RuntimeError> {
        if supervised.state() != ConnectorState::Running {
            return Err(RuntimeError::IllegalStateTransition {
                connector_id: supervised.spec().manifest.connector_id.clone(),
                from: supervised.state(),
                to: ConnectorState::Running,
            });
        }
        let client = supervised.client.as_ref().cloned().ok_or_else(|| {
            RuntimeError::IpcFailed("supervised connector has no UDS client".into())
        })?;
        let spec = supervised.spec();
        let manifest = ConnectorManifest {
            connector_id: spec.manifest.connector_id.clone(),
            connector_version: spec.manifest.connector_version.clone(),
            contract_version: spec.manifest.contract_version.clone(),
            protocol_family: spec.manifest.package_metadata.protocol_family.clone(),
            spdx_license: spec.manifest.package_metadata.spdx_license.clone(),
            binary_sha256: spec.manifest.binary_sha256.clone(),
            ed25519_signature_hex: spec.manifest.ed25519_signature_hex.clone(),
            capabilities: spec.manifest.capabilities,
        };
        let transport = TransportProfile::LocalUds {
            socket_path: supervised.host_uds_path().display().to_string(),
            require_same_uid: true,
        };
        Ok(Self::new(
            source_id,
            transport,
            manifest,
            spec.manifest.capabilities,
            client,
        ))
    }
}

#[async_trait]
impl ConnectorPort for SupervisedUdsConnectorAdapter {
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
        &self.capabilities
    }

    async fn read_batch(
        &self,
        tenant_id: &TenantId,
        tags: &[TagId],
    ) -> Result<Vec<TelemetrySample>, AppError> {
        let point_ids: Vec<String> = tags.iter().map(|t| t.as_str().to_string()).collect();
        let resp = {
            let mut client = self.client.lock().await;
            client
                .read_batch(self.source_id.as_str(), point_ids)
                .await
                .map_err(|e| AppError::ConnectorUnavailable(e.to_string()))?
        };

        let mut samples = Vec::with_capacity(resp.points.len());
        for pt in resp.points {
            samples.push(pb_point_to_sample(tenant_id, &self.source_id, pt)?);
        }
        Ok(samples)
    }

    async fn diagnose(&self) -> Result<(bool, String), AppError> {
        let resp = {
            let mut client = self.client.lock().await;
            client
                .diagnose(self.source_id.as_str())
                .await
                .map_err(|e| AppError::ConnectorUnavailable(e.to_string()))?
        };
        Ok((resp.ok, resp.detail))
    }
}

pub fn pb_point_to_sample(
    tenant_id: &TenantId,
    source_id: &SourceId,
    pt: pb::DataPoint,
) -> Result<TelemetrySample, AppError> {
    let tag_id = TagId::new(&pt.point_id).map_err(AppError::Domain)?;
    let (mut quality, code) = match pt.quality.as_ref() {
        Some(q) => {
            let mapped = match pb::data_quality::Status::try_from(q.status) {
                Ok(pb::data_quality::Status::Good) => DataQuality::Good,
                Ok(pb::data_quality::Status::Uncertain) => DataQuality::Uncertain,
                Ok(pb::data_quality::Status::BadComm) => DataQuality::BadComm,
                Ok(pb::data_quality::Status::BadConfig) => DataQuality::BadConfig,
                Ok(pb::data_quality::Status::Stale) => DataQuality::Stale,
                Ok(pb::data_quality::Status::BadData) => DataQuality::BadData,
                _ => DataQuality::BadType,
            };
            (mapped, ProtocolStatusCode(q.protocol_status_code))
        }
        None => (DataQuality::BadData, ProtocolStatusCode(0x8000_0000)),
    };

    if !quality.is_usable() && pt.value.is_some() {
        return Err(AppError::Domain(DomainError::QualityInvariantViolation {
            detail: format!(
                "untrusted worker sent non-null value for bad quality sample `{}`",
                tag_id.as_str()
            ),
        }));
    }

    let value = match pt.value {
        Some(pb::data_point::Value::Float64Val(v)) => {
            if v.is_finite() {
                TypedValue::F64(v)
            } else {
                quality = DataQuality::BadData;
                TypedValue::Null
            }
        }
        Some(pb::data_point::Value::Int64Val(v)) => TypedValue::I64(v),
        Some(pb::data_point::Value::BoolVal(v)) => TypedValue::Bool(v),
        Some(pb::data_point::Value::StringVal(s)) => {
            TypedValue::Text(UntrustedIndustrialText::from_raw(s))
        }
        Some(pb::data_point::Value::RawJsonVal(raw)) => TypedValue::Text(
            UntrustedIndustrialText::from_raw(String::from_utf8_lossy(&raw).into_owned()),
        ),
        None => {
            if quality.is_usable() {
                quality = DataQuality::BadData;
            }
            TypedValue::Null
        }
    };

    let clock_origin = match pb::ClockOrigin::try_from(pt.clock_origin) {
        Ok(pb::ClockOrigin::ProtocolSource) if pt.has_source_timestamp => {
            ClockOrigin::ProtocolSource
        }
        _ => ClockOrigin::GatewayIngestFallback,
    };

    let unit = if pt.engineering_unit.trim().is_empty() {
        None
    } else {
        Some(EngineeringUnit::new(&pt.engineering_unit).map_err(AppError::Domain)?)
    };

    TelemetrySample::new(
        tenant_id.clone(),
        tag_id,
        source_id.clone(),
        pt.source_timestamp_ns,
        pt.ingest_timestamp_ns,
        clock_origin,
        quality,
        code,
        unit,
        value,
    )
    .map_err(AppError::Domain)
}
