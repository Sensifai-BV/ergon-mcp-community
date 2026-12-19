#![forbid(unsafe_code)]
//! `sensifai.connector.v1.IndustrialConnector` gRPC service exposing the passive MQTT / Sparkplug
//! telemetry store without any broker publish/command capability.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use sensifai_connector_proto::pb::industrial_connector_server::IndustrialConnector;
use sensifai_connector_proto::pb::*;
use sensifai_connector_proto::{
    CONTRACT_VERSION_V1, MqttConsumerConfig, MqttProtocolVersion, domain_sample_to_pb_point,
};
use sensifai_domain::{SourceId, TenantId};
use tokio::sync::{RwLock, broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use crate::sparkplug::PassiveMqttStore;

const MAX_READ_BATCH_POINTS: usize = 256;

#[derive(Debug, Clone)]
pub struct MqttWorkerIdentity {
    pub connector_id: String,
    pub connector_version: String,
    pub self_sha256: String,
    pub tenant_id: TenantId,
    pub source_id: SourceId,
}

#[derive(Debug)]
pub struct MqttRuntimeHealth {
    pub connected: AtomicBool,
    pub reconnects: AtomicU64,
    pub active_subscriptions: AtomicU64,
    pub last_error: std::sync::Mutex<Option<String>>,
}

impl Default for MqttRuntimeHealth {
    fn default() -> Self {
        Self {
            connected: AtomicBool::new(false),
            reconnects: AtomicU64::new(0),
            active_subscriptions: AtomicU64::new(0),
            last_error: std::sync::Mutex::new(None),
        }
    }
}

pub struct PassiveMqttConnectorService {
    pub identity: MqttWorkerIdentity,
    pub config: MqttConsumerConfig,
    pub store: Arc<RwLock<PassiveMqttStore>>,
    pub health: Arc<MqttRuntimeHealth>,
    pub updates_tx: broadcast::Sender<DataPoint>,
}

impl PassiveMqttConnectorService {
    pub fn new(
        identity: MqttWorkerIdentity,
        config: MqttConsumerConfig,
        store: Arc<RwLock<PassiveMqttStore>>,
        health: Arc<MqttRuntimeHealth>,
        updates_tx: broadcast::Sender<DataPoint>,
    ) -> Result<Self, String> {
        config.validate().map_err(|e| e.to_string())?;
        Ok(Self {
            identity,
            config,
            store,
            health,
            updates_tx,
        })
    }

    pub fn now_ns() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0)
    }

    fn protocol_family_name(&self) -> &'static str {
        if self.config.sparkplug_b_mode {
            "mqtt-sparkplug-b"
        } else {
            match self.config.protocol_version {
                MqttProtocolVersion::Mqtt311 => "mqtt-3.1.1",
                MqttProtocolVersion::Mqtt50 => "mqtt-5.0",
            }
        }
    }
}

#[async_trait]
impl IndustrialConnector for PassiveMqttConnectorService {
    async fn handshake(
        &self,
        req: Request<HandshakeRequest>,
    ) -> Result<Response<HandshakeResponse>, Status> {
        let r = req.into_inner();
        if r.expected_contract_version != CONTRACT_VERSION_V1 {
            return Err(Status::failed_precondition(format!(
                "contract version `{}` != `{CONTRACT_VERSION_V1}`",
                r.expected_contract_version
            )));
        }
        let pb_caps = CapabilityFlags {
            supports_browse: true,
            supports_subscribe: true,
            supports_history: false,
            supports_aggregates: false,
            supports_alarms: false,
            supports_tls: self.config.tls_ca_pem_path.is_some(),
            supports_metadata_units: true,
            // Hardcoded read-only structural lock in v1.x.
            supports_controlled_write: false,
        };
        Ok(Response::new(HandshakeResponse {
            connector_id: self.identity.connector_id.clone(),
            connector_version: self.identity.connector_version.clone(),
            protocol_family: self.protocol_family_name().to_string(),
            capabilities: Some(pb_caps),
            spdx_license: "Apache-2.0".to_string(),
            contract_version: CONTRACT_VERSION_V1.to_string(),
            manifest_sha256: self.identity.self_sha256.clone(),
        }))
    }

    async fn health_check(
        &self,
        _req: Request<HealthCheckRequest>,
    ) -> Result<Response<HealthCheckResponse>, Status> {
        let connected = self.health.connected.load(Ordering::Relaxed);
        let guard = self.store.read().await;
        let out_of_sync = guard.any_out_of_sync();
        let tracked = guard.points().len();
        let status = if connected && !out_of_sync {
            health_check_response::ServingStatus::Serving
        } else {
            health_check_response::ServingStatus::Degraded
        };
        let detail = if !connected {
            self.health
                .last_error
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or_else(|| "MQTT passive consumer awaiting broker connection".into())
        } else if out_of_sync {
            format!(
                "Sparkplug consumer detected {} seq gap(s); passive mode awaits natural NBIRTH (no NCMD)",
                guard.total_seq_gaps()
            )
        } else {
            format!(
                "{} passive ready ({tracked} points tracked)",
                self.protocol_family_name()
            )
        };
        Ok(Response::new(HealthCheckResponse {
            status: status as i32,
            detail,
            active_subscriptions: self.health.active_subscriptions.load(Ordering::Relaxed),
            reconnect_count: self.health.reconnects.load(Ordering::Relaxed),
        }))
    }

    async fn diagnose_connection(
        &self,
        req: Request<DiagnoseRequest>,
    ) -> Result<Response<DiagnoseResponse>, Status> {
        let r = req.into_inner();
        if r.source_id != self.identity.source_id.as_str() {
            return Err(Status::invalid_argument(format!(
                "source_id `{}` does not match `{}`",
                r.source_id,
                self.identity.source_id.as_str()
            )));
        }
        let connected = self.health.connected.load(Ordering::Relaxed);
        let guard = self.store.read().await;
        let out_of_sync = guard.any_out_of_sync();
        let seq_gaps = guard.total_seq_gaps();
        let stale_ignored = guard.total_stale_ndeaths_ignored();
        let cmd_ignored = guard.ignored_command_messages;
        let tracked = guard.points().len();

        let last_err = self.health.last_error.lock().ok().and_then(|g| g.clone());
        let ok = connected && !out_of_sync;
        let detail = if ok {
            format!(
                "passive MQTT {:?} broker={} tracked_points={} seq_gaps={} stale_ndeath_ignored={} cmd_ignored={}",
                self.config.protocol_version,
                self.config.broker_host,
                tracked,
                seq_gaps,
                stale_ignored,
                cmd_ignored
            )
        } else if !connected {
            last_err.unwrap_or_else(|| "broker disconnected".into())
        } else {
            format!(
                "Sparkplug sequence gaps={seq_gaps} stale_ndeath_ignored={stale_ignored} tracked={tracked}"
            )
        };
        Ok(Response::new(DiagnoseResponse {
            ok,
            failing_layer: if ok {
                String::new()
            } else if !connected {
                "mqtt_transport".into()
            } else {
                "sparkplug_seq_sync".into()
            },
            detail,
            rtt_us: 0,
        }))
    }

    async fn browse(
        &self,
        req: Request<BrowseRequest>,
    ) -> Result<Response<BrowseResponse>, Status> {
        let r = req.into_inner();
        let page_size = usize::try_from(r.page_size.clamp(1, 500)).unwrap_or(500);
        let offset = r.cursor.parse::<usize>().unwrap_or(0);
        let guard = self.store.read().await;
        let all: Vec<&crate::sparkplug::TrackedMqttPoint> = guard.points().values().collect();
        let end = offset.saturating_add(page_size).min(all.len());
        let nodes = all
            .get(offset..end)
            .unwrap_or(&[])
            .iter()
            .map(|pt| NodeDescriptor {
                node_id: pt.point_id.clone(),
                display_name: pt.display_name.safe_rendered().to_string(),
                data_type: pt.data_type_label.clone(),
                engineering_unit: pt
                    .sample
                    .unit
                    .as_ref()
                    .map(|u| u.as_str().to_string())
                    .unwrap_or_default(),
                readable: true,
            })
            .collect();
        let truncated = end < all.len();
        Ok(Response::new(BrowseResponse {
            nodes,
            next_cursor: if truncated {
                end.to_string()
            } else {
                String::new()
            },
            truncated,
        }))
    }

    async fn describe_node(
        &self,
        req: Request<DescribeNodeRequest>,
    ) -> Result<Response<DescribeNodeResponse>, Status> {
        let r = req.into_inner();
        let guard = self.store.read().await;
        let pt = guard
            .points()
            .get(&r.node_id)
            .ok_or_else(|| Status::not_found(format!("unknown MQTT point `{}`", r.node_id)))?;
        Ok(Response::new(DescribeNodeResponse {
            node: Some(NodeDescriptor {
                node_id: pt.point_id.clone(),
                display_name: pt.display_name.safe_rendered().to_string(),
                data_type: pt.data_type_label.clone(),
                engineering_unit: pt
                    .sample
                    .unit
                    .as_ref()
                    .map(|u| u.as_str().to_string())
                    .unwrap_or_default(),
                readable: true,
            }),
            description: format!(
                "MQTT passive consumer point (sparkplug={:?}/{:?}/{:?})",
                pt.group_id, pt.edge_node_id, pt.device_id
            ),
            companion_spec_uri: if self.config.sparkplug_b_mode {
                "https://sparkplug.eclipse.org/specification/version/3.0".into()
            } else {
                format!("{:?}", self.config.protocol_version)
            },
        }))
    }

    async fn read_batch(
        &self,
        req: Request<ReadBatchRequest>,
    ) -> Result<Response<ReadBatchResponse>, Status> {
        let r = req.into_inner();
        if r.source_id != self.identity.source_id.as_str() {
            return Err(Status::invalid_argument(format!(
                "source_id `{}` does not match `{}`",
                r.source_id,
                self.identity.source_id.as_str()
            )));
        }
        if r.point_ids.is_empty() || r.point_ids.len() > MAX_READ_BATCH_POINTS {
            return Err(Status::invalid_argument(format!(
                "point_ids length must be within 1..={MAX_READ_BATCH_POINTS}"
            )));
        }
        let guard = self.store.read().await;
        let mut points = Vec::with_capacity(r.point_ids.len());
        for pid in &r.point_ids {
            let pt = guard
                .points()
                .get(pid)
                .ok_or_else(|| Status::invalid_argument(format!("unknown MQTT point `{pid}`")))?;
            let detail = match pt.sample.quality {
                sensifai_domain::DataQuality::Stale => {
                    "Sparkplug node/device offline (NDEATH/DDEATH)".into()
                }
                _ => String::new(),
            };
            points.push(domain_sample_to_pb_point(&pt.sample, &detail));
        }
        Ok(Response::new(ReadBatchResponse { points }))
    }

    type SubscribeStream = ReceiverStream<Result<TelemetryBatch, Status>>;

    async fn subscribe(
        &self,
        req: Request<SubscribeRequest>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        let r = req.into_inner();
        if r.source_id != self.identity.source_id.as_str() {
            return Err(Status::invalid_argument("mismatched source_id"));
        }
        if r.point_ids.is_empty() || r.point_ids.len() > MAX_READ_BATCH_POINTS {
            return Err(Status::invalid_argument("invalid point_ids count"));
        }
        let wanted: BTreeSet<String> = r.point_ids.into_iter().collect();
        let (tx, rx) = mpsc::channel(32);
        let mut broadcast_rx = self.updates_tx.subscribe();
        let health = Arc::clone(&self.health);
        health.active_subscriptions.fetch_add(1, Ordering::Relaxed);
        let source_id = self.identity.source_id.as_str().to_string();

        tokio::spawn(async move {
            let mut seq = 0u64;
            while let Ok(dp) = broadcast_rx.recv().await {
                if wanted.contains(&dp.point_id) {
                    seq += 1;
                    if tx
                        .send(Ok(TelemetryBatch {
                            source_id: source_id.clone(),
                            sequence_no: seq,
                            points: vec![dp],
                        }))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
            health.active_subscriptions.fetch_sub(1, Ordering::Relaxed);
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn query_history(
        &self,
        _req: Request<HistoryQueryRequest>,
    ) -> Result<Response<HistoryQueryResponse>, Status> {
        Err(Status::unimplemented(
            "MQTT / Sparkplug B consumer is real-time passive stream only",
        ))
    }

    async fn query_alarms(
        &self,
        _req: Request<AlarmQueryRequest>,
    ) -> Result<Response<AlarmQueryResponse>, Status> {
        Err(Status::unimplemented(
            "MQTT / Sparkplug B consumer does not expose native alarm buffers",
        ))
    }
}
