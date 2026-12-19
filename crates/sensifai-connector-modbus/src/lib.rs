#![forbid(unsafe_code)]
//! Structurally read-only Modbus TCP connector worker (`sensifai-modbus-tcp`).
//!
//! Only Modbus read functions (`0x01` Coils, `0x02` Discrete Inputs, `0x03` Holding Registers,
//! `0x04` Input Registers) exist in this crate; write function codes are impossible both in
//! `ModbusDeviceMap` and in the `ModbusReadTransport` trait.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub mod tls802;

use async_trait::async_trait;
use sensifai_connector_proto::pb::industrial_connector_server::IndustrialConnector;
use sensifai_connector_proto::pb::*;
use sensifai_connector_proto::{CONTRACT_VERSION_V1, ModbusEndpointMode, ModbusTcpConfig};
use sensifai_domain::{
    DataQuality as DomainQuality, SourceId, TelemetrySample, TenantId, UntrustedIndustrialText,
};
use sensifai_modbus_map::{
    ModbusDeviceMap, ModbusMapError, ModbusReadFunction, decode_bits_to_sample,
    decode_registers_to_sample, failure_sample, plan_read_spans,
};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, mpsc};
use tokio_modbus::{
    ExceptionCode, Slave,
    client::{Context as ModbusContext, Reader as _, tcp},
    prelude::ReadCode,
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

const MAX_READ_BATCH_POINTS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModbusDeviceIdentity {
    pub vendor_name: Option<String>,
    pub product_code: Option<String>,
    pub major_minor_revision: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ModbusTransportFailure {
    Exception(ExceptionCode),
    Comm(String),
}

/// Strictly read-only Modbus transport trait. Write methods are structurally omitted.
#[async_trait]
pub trait ModbusReadTransport: Send + Sync {
    async fn read_coils(&self, addr: u16, count: u16) -> Result<Vec<bool>, ModbusTransportFailure>;
    async fn read_discrete_inputs(
        &self,
        addr: u16,
        count: u16,
    ) -> Result<Vec<bool>, ModbusTransportFailure>;
    async fn read_holding_registers(
        &self,
        addr: u16,
        count: u16,
    ) -> Result<Vec<u16>, ModbusTransportFailure>;
    async fn read_input_registers(
        &self,
        addr: u16,
        count: u16,
    ) -> Result<Vec<u16>, ModbusTransportFailure>;
    async fn read_device_identification(
        &self,
    ) -> Result<Option<ModbusDeviceIdentity>, ModbusTransportFailure> {
        Ok(None)
    }
    fn reconnect_count(&self) -> u64;
    fn is_healthy(&self) -> bool;
}

/// Production Modbus TCP read-only client pooling one unit-addressed `tokio-modbus` connection.
pub struct TokioModbusTcpTransport {
    target: SocketAddr,
    unit_id: u8,
    timeout: Duration,
    tls: Option<tls802::ModbusTls802ClientProfile>,
    session: Mutex<Option<ModbusContext>>,
    reconnects: AtomicU64,
    healthy: AtomicBool,
}

impl TokioModbusTcpTransport {
    pub fn new(target: SocketAddr, unit_id: u8, timeout: Duration) -> Self {
        Self {
            target,
            unit_id,
            timeout,
            tls: None,
            session: Mutex::new(None),
            reconnects: AtomicU64::new(0),
            healthy: AtomicBool::new(true),
        }
    }

    pub fn new_tls802(
        target: SocketAddr,
        unit_id: u8,
        timeout: Duration,
        tls: tls802::ModbusTls802ClientProfile,
    ) -> Self {
        Self {
            target,
            unit_id,
            timeout,
            tls: Some(tls),
            session: Mutex::new(None),
            reconnects: AtomicU64::new(0),
            healthy: AtomicBool::new(true),
        }
    }

    async fn connect_fresh(&self) -> Result<ModbusContext, ModbusTransportFailure> {
        let ctx = if let Some(tls) = &self.tls {
            let tcp_stream = tokio::time::timeout(self.timeout, TcpStream::connect(self.target))
                .await
                .map_err(|_| {
                    self.healthy.store(false, Ordering::Relaxed);
                    ModbusTransportFailure::Comm(format!(
                        "Modbus TLS-802 TCP connect timeout to {}",
                        self.target
                    ))
                })?
                .map_err(|e| {
                    self.healthy.store(false, Ordering::Relaxed);
                    ModbusTransportFailure::Comm(format!("Modbus TLS-802 TCP connect failed: {e}"))
                })?;

            let tls_stream = tokio::time::timeout(
                self.timeout,
                tls.connector.connect(tls.server_name.clone(), tcp_stream),
            )
            .await
            .map_err(|_| {
                self.healthy.store(false, Ordering::Relaxed);
                ModbusTransportFailure::Comm(format!(
                    "Modbus TLS-802 handshake timeout with {}",
                    self.target
                ))
            })?
            .map_err(|e| {
                self.healthy.store(false, Ordering::Relaxed);
                ModbusTransportFailure::Comm(format!(
                    "Modbus TLS-802 mTLS verification/handshake failed: {e}"
                ))
            })?;

            tcp::attach_slave(tls_stream, Slave(self.unit_id))
        } else {
            let fut = tcp::connect_slave(self.target, Slave(self.unit_id));
            tokio::time::timeout(self.timeout, fut)
                .await
                .map_err(|_| {
                    self.healthy.store(false, Ordering::Relaxed);
                    ModbusTransportFailure::Comm(format!(
                        "Modbus TCP connect timeout to {}",
                        self.target
                    ))
                })?
                .map_err(|e| {
                    self.healthy.store(false, Ordering::Relaxed);
                    ModbusTransportFailure::Comm(format!("Modbus TCP connect failed: {e}"))
                })?
        };
        self.reconnects.fetch_add(1, Ordering::Relaxed);
        Ok(ctx)
    }

    async fn with_timeout_session<T>(
        &self,
        mut call_op: impl FnMut(
            &mut ModbusContext,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<Result<T, ExceptionCode>, tokio_modbus::Error>,
                    > + Send
                    + '_,
            >,
        >,
    ) -> Result<T, ModbusTransportFailure> {
        let mut guard = self.session.lock().await;
        if guard.is_none() {
            *guard = Some(self.connect_fresh().await?);
        }
        let ctx = guard.as_mut().expect("session checked above");
        match tokio::time::timeout(self.timeout, call_op(ctx)).await {
            Ok(Ok(Ok(val))) => {
                self.healthy.store(true, Ordering::Relaxed);
                Ok(val)
            }
            Ok(Ok(Err(exc))) => {
                self.healthy.store(true, Ordering::Relaxed);
                Err(ModbusTransportFailure::Exception(exc))
            }
            Ok(Err(transport_err)) => {
                *guard = None;
                self.healthy.store(false, Ordering::Relaxed);
                Err(ModbusTransportFailure::Comm(format!(
                    "Modbus transport error: {transport_err}"
                )))
            }
            Err(_) => {
                *guard = None;
                self.healthy.store(false, Ordering::Relaxed);
                Err(ModbusTransportFailure::Comm(
                    "Modbus request timed out".into(),
                ))
            }
        }
    }
}

#[async_trait]
impl ModbusReadTransport for TokioModbusTcpTransport {
    async fn read_coils(&self, addr: u16, count: u16) -> Result<Vec<bool>, ModbusTransportFailure> {
        self.with_timeout_session(|ctx| Box::pin(ctx.read_coils(addr, count)))
            .await
    }

    async fn read_discrete_inputs(
        &self,
        addr: u16,
        count: u16,
    ) -> Result<Vec<bool>, ModbusTransportFailure> {
        self.with_timeout_session(|ctx| Box::pin(ctx.read_discrete_inputs(addr, count)))
            .await
    }

    async fn read_holding_registers(
        &self,
        addr: u16,
        count: u16,
    ) -> Result<Vec<u16>, ModbusTransportFailure> {
        self.with_timeout_session(|ctx| Box::pin(ctx.read_holding_registers(addr, count)))
            .await
    }

    async fn read_input_registers(
        &self,
        addr: u16,
        count: u16,
    ) -> Result<Vec<u16>, ModbusTransportFailure> {
        self.with_timeout_session(|ctx| Box::pin(ctx.read_input_registers(addr, count)))
            .await
    }

    async fn read_device_identification(
        &self,
    ) -> Result<Option<ModbusDeviceIdentity>, ModbusTransportFailure> {
        match self
            .with_timeout_session(|ctx| {
                Box::pin(ctx.read_device_identification(ReadCode::Basic, 0x00))
            })
            .await
        {
            Ok(rsp) => {
                let mut id = ModbusDeviceIdentity::default();
                for obj in rsp.device_id_objects {
                    let safe = UntrustedIndustrialText::from_raw(
                        String::from_utf8_lossy(&obj.value).into_owned(),
                    )
                    .safe_rendered()
                    .to_string();
                    match obj.id {
                        0x00 => id.vendor_name = Some(safe),
                        0x01 => id.product_code = Some(safe),
                        0x02 => id.major_minor_revision = Some(safe),
                        _ => {}
                    }
                }
                Ok(Some(id))
            }
            Err(ModbusTransportFailure::Exception(
                ExceptionCode::IllegalFunction | ExceptionCode::IllegalDataAddress,
            )) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn reconnect_count(&self) -> u64 {
        self.reconnects.load(Ordering::Relaxed)
    }

    fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }
}

pub struct ModbusWorkerIdentity {
    pub connector_id: String,
    pub connector_version: String,
    pub self_sha256: String,
    pub tenant_id: TenantId,
    pub source_id: SourceId,
}

/// gRPC implementation of `sensifai.connector.v1.IndustrialConnector` for Modbus TCP (read-only).
pub struct ModbusConnectorService {
    pub identity: ModbusWorkerIdentity,
    pub config: ModbusTcpConfig,
    pub map: Arc<ModbusDeviceMap>,
    pub transport: Arc<dyn ModbusReadTransport>,
    active_subscriptions: AtomicU64,
}

impl ModbusConnectorService {
    pub fn new(
        identity: ModbusWorkerIdentity,
        config: ModbusTcpConfig,
        map: Arc<ModbusDeviceMap>,
        transport: Arc<dyn ModbusReadTransport>,
    ) -> Result<Self, String> {
        config.validate().map_err(|e| e.to_string())?;
        Ok(Self {
            identity,
            config,
            map,
            transport,
            active_subscriptions: AtomicU64::new(0),
        })
    }

    fn now_ns() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0)
    }

    pub async fn read_mapped_points(&self, point_ids: &[String]) -> Result<Vec<DataPoint>, Status> {
        if point_ids.is_empty() || point_ids.len() > MAX_READ_BATCH_POINTS {
            return Err(Status::invalid_argument(format!(
                "point_ids length must be within 1..={MAX_READ_BATCH_POINTS}"
            )));
        }

        let refs: Vec<&str> = point_ids.iter().map(String::as_str).collect();
        let plan = plan_read_spans(
            &self.map,
            &refs,
            self.config.max_registers_per_pdu,
            self.config.max_coils_per_pdu,
            self.config.max_register_coalesce_gap,
        )
        .map_err(|e| match e {
            ModbusMapError::UnknownPoint(_) => Status::invalid_argument(e.to_string()),
            other => Status::internal(other.to_string()),
        })?;

        let mut results: Vec<Option<DataPoint>> = vec![None; point_ids.len()];
        let ingest_ns = Self::now_ns();

        for pdu in &plan.pdus {
            match pdu.function {
                ModbusReadFunction::Coils01 | ModbusReadFunction::DiscreteInputs02 => {
                    let res = if pdu.function == ModbusReadFunction::Coils01 {
                        self.transport
                            .read_coils(pdu.start_address, pdu.count)
                            .await
                    } else {
                        self.transport
                            .read_discrete_inputs(pdu.start_address, pdu.count)
                            .await
                    };
                    self.assign_bit_pdu_results(pdu, res, ingest_ns, &mut results);
                }
                ModbusReadFunction::HoldingRegisters03 | ModbusReadFunction::InputRegisters04 => {
                    let res = if pdu.function == ModbusReadFunction::HoldingRegisters03 {
                        self.transport
                            .read_holding_registers(pdu.start_address, pdu.count)
                            .await
                    } else {
                        self.transport
                            .read_input_registers(pdu.start_address, pdu.count)
                            .await
                    };
                    self.assign_reg_pdu_results(pdu, res, ingest_ns, &mut results);
                }
            }
        }

        let mut out = Vec::with_capacity(point_ids.len());
        for slot in results {
            out.push(slot.ok_or_else(|| Status::internal("incomplete point mapping"))?);
        }
        Ok(out)
    }

    fn assign_bit_pdu_results(
        &self,
        pdu: &sensifai_modbus_map::PlannedPduRead,
        res: Result<Vec<bool>, ModbusTransportFailure>,
        ingest_ns: i64,
        out: &mut [Option<DataPoint>],
    ) {
        for slice in &pdu.slices {
            let pt = &self.map.points()[slice.map_point_index];
            let dp = match &res {
                Ok(bits) => {
                    // Fail closed if simulator/device returned fewer or more bits than requested.
                    if bits.len() != usize::from(pdu.count) {
                        domain_failure_dp(
                            pt,
                            &self.identity.source_id,
                            &self.identity.tenant_id,
                            ingest_ns,
                            DomainQuality::BadData,
                            format!(
                                "bit response count mismatch: got {}, expected {}",
                                bits.len(),
                                pdu.count
                            ),
                        )
                    } else if let Some(chunk) =
                        bits.get(slice.offset_in_pdu..slice.offset_in_pdu + slice.count)
                    {
                        match decode_bits_to_sample(
                            pt,
                            chunk,
                            &self.identity.source_id,
                            &self.identity.tenant_id,
                            ingest_ns,
                        ) {
                            Ok(sample) => domain_to_pb_point(&sample, ""),
                            Err(e) => domain_failure_dp(
                                pt,
                                &self.identity.source_id,
                                &self.identity.tenant_id,
                                ingest_ns,
                                DomainQuality::BadData,
                                e.to_string(),
                            ),
                        }
                    } else {
                        domain_failure_dp(
                            pt,
                            &self.identity.source_id,
                            &self.identity.tenant_id,
                            ingest_ns,
                            DomainQuality::BadData,
                            "slice out of bounds".into(),
                        )
                    }
                }
                Err(fail) => transport_failure_dp(
                    pt,
                    &self.identity.source_id,
                    &self.identity.tenant_id,
                    ingest_ns,
                    fail,
                ),
            };
            out[slice.request_index] = Some(dp);
        }
    }

    fn assign_reg_pdu_results(
        &self,
        pdu: &sensifai_modbus_map::PlannedPduRead,
        res: Result<Vec<u16>, ModbusTransportFailure>,
        ingest_ns: i64,
        out: &mut [Option<DataPoint>],
    ) {
        for slice in &pdu.slices {
            let pt = &self.map.points()[slice.map_point_index];
            let dp = match &res {
                Ok(regs) => {
                    if regs.len() != usize::from(pdu.count) {
                        domain_failure_dp(
                            pt,
                            &self.identity.source_id,
                            &self.identity.tenant_id,
                            ingest_ns,
                            DomainQuality::BadData,
                            format!(
                                "register response count mismatch: got {}, expected {}",
                                regs.len(),
                                pdu.count
                            ),
                        )
                    } else if let Some(chunk) =
                        regs.get(slice.offset_in_pdu..slice.offset_in_pdu + slice.count)
                    {
                        match decode_registers_to_sample(
                            pt,
                            chunk,
                            &self.identity.source_id,
                            &self.identity.tenant_id,
                            ingest_ns,
                        ) {
                            Ok(sample) => domain_to_pb_point(&sample, ""),
                            Err(e) => domain_failure_dp(
                                pt,
                                &self.identity.source_id,
                                &self.identity.tenant_id,
                                ingest_ns,
                                DomainQuality::BadData,
                                e.to_string(),
                            ),
                        }
                    } else {
                        domain_failure_dp(
                            pt,
                            &self.identity.source_id,
                            &self.identity.tenant_id,
                            ingest_ns,
                            DomainQuality::BadData,
                            "slice out of bounds".into(),
                        )
                    }
                }
                Err(fail) => transport_failure_dp(
                    pt,
                    &self.identity.source_id,
                    &self.identity.tenant_id,
                    ingest_ns,
                    fail,
                ),
            };
            out[slice.request_index] = Some(dp);
        }
    }
}

fn transport_failure_dp(
    pt: &sensifai_modbus_map::ValidatedModbusPoint,
    source_id: &SourceId,
    tenant_id: &TenantId,
    ingest_ns: i64,
    fail: &ModbusTransportFailure,
) -> DataPoint {
    match fail {
        ModbusTransportFailure::Exception(exc) => {
            let q = match exc {
                ExceptionCode::IllegalDataAddress
                | ExceptionCode::IllegalFunction
                | ExceptionCode::IllegalDataValue => DomainQuality::BadConfig,
                _ => DomainQuality::BadComm,
            };
            domain_failure_dp(
                pt,
                source_id,
                tenant_id,
                ingest_ns,
                q,
                format!("Modbus exception {exc:?}"),
            )
        }
        ModbusTransportFailure::Comm(msg) => domain_failure_dp(
            pt,
            source_id,
            tenant_id,
            ingest_ns,
            DomainQuality::BadComm,
            msg.clone(),
        ),
    }
}

fn domain_failure_dp(
    pt: &sensifai_modbus_map::ValidatedModbusPoint,
    source_id: &SourceId,
    tenant_id: &TenantId,
    ingest_ns: i64,
    quality: DomainQuality,
    detail: String,
) -> DataPoint {
    match failure_sample(
        pt,
        source_id,
        tenant_id,
        ingest_ns,
        quality,
        sensifai_domain::ProtocolStatusCode(0x8002_0000),
    ) {
        Ok(sample) => domain_to_pb_point(&sample, &detail),
        Err(_) => DataPoint {
            point_id: pt.tag_id.as_str().to_string(),
            source_timestamp_ns: ingest_ns,
            ingest_timestamp_ns: ingest_ns,
            has_source_timestamp: false,
            clock_origin: ClockOrigin::GatewayIngestFallback as i32,
            value: None,
            quality: Some(DataQuality {
                status: data_quality::Status::BadData as i32,
                protocol_status_code: 0x8002_0000,
                detail,
            }),
            engineering_unit: pt
                .unit
                .as_ref()
                .map(|u| u.as_str().to_string())
                .unwrap_or_default(),
        },
    }
}

fn domain_to_pb_point(sample: &TelemetrySample, detail: &str) -> DataPoint {
    sensifai_connector_proto::domain_sample_to_pb_point(sample, detail)
}

#[async_trait]
impl IndustrialConnector for ModbusConnectorService {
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
            supports_tls: matches!(self.config.endpoint_mode, ModbusEndpointMode::Tls802 { .. }),
            supports_metadata_units: true,
            // Hardcoded read-only structural lock in v1.x.
            supports_controlled_write: false,
        };
        Ok(Response::new(HandshakeResponse {
            connector_id: self.identity.connector_id.clone(),
            connector_version: self.identity.connector_version.clone(),
            protocol_family: "modbus".to_string(),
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
        let healthy = self.transport.is_healthy();
        Ok(Response::new(HealthCheckResponse {
            status: if healthy {
                health_check_response::ServingStatus::Serving as i32
            } else {
                health_check_response::ServingStatus::Degraded as i32
            },
            detail: if healthy {
                format!("modbus tcp `{}` ready", self.map.profile_id)
            } else {
                "last modbus poll hit transport failure".to_string()
            },
            active_subscriptions: self.active_subscriptions.load(Ordering::Relaxed),
            reconnect_count: self.transport.reconnect_count(),
        }))
    }

    async fn diagnose_connection(
        &self,
        req: Request<DiagnoseRequest>,
    ) -> Result<Response<DiagnoseResponse>, Status> {
        let r = req.into_inner();
        if r.source_id != self.identity.source_id.as_str() {
            return Err(Status::invalid_argument(format!(
                "source_id `{}` does not match configured `{}`",
                r.source_id,
                self.identity.source_id.as_str()
            )));
        }
        let first = self
            .map
            .points()
            .first()
            .ok_or_else(|| Status::failed_precondition("empty Modbus map"))?;
        let start = Instant::now();
        let pids = vec![first.tag_id.as_str().to_string()];
        let points = self.read_mapped_points(&pids).await?;
        let rtt_us = start.elapsed().as_micros() as i64;
        let q_ok = points
            .first()
            .and_then(|p| p.quality.as_ref())
            .is_some_and(|q| q.status == data_quality::Status::Good as i32);
        let detail = points
            .first()
            .and_then(|p| p.quality.as_ref())
            .map(|q| q.detail.clone())
            .unwrap_or_default();
        let ok_detail = if q_ok {
            let mut summary = format!("diagnosed point `{}` OK", first.tag_id.as_str());
            if let Ok(Some(dev_id)) = self.transport.read_device_identification().await {
                summary.push_str(&format!(
                    " (0x2B/0x0E vendor={:?} product={:?} rev={:?})",
                    dev_id.vendor_name.as_deref().unwrap_or(""),
                    dev_id.product_code.as_deref().unwrap_or(""),
                    dev_id.major_minor_revision.as_deref().unwrap_or("")
                ));
            }
            summary
        } else {
            detail
        };
        Ok(Response::new(DiagnoseResponse {
            ok: q_ok,
            failing_layer: if q_ok {
                String::new()
            } else {
                "modbus_tcp".into()
            },
            detail: ok_detail,
            rtt_us,
        }))
    }

    async fn browse(
        &self,
        req: Request<BrowseRequest>,
    ) -> Result<Response<BrowseResponse>, Status> {
        let r = req.into_inner();
        let page_size = usize::try_from(r.page_size.clamp(1, 500)).unwrap_or(500);
        let offset = r.cursor.parse::<usize>().unwrap_or(0);
        let all = self.map.points();
        let end = offset.saturating_add(page_size).min(all.len());
        let nodes = all
            .get(offset..end)
            .unwrap_or(&[])
            .iter()
            .map(|p| NodeDescriptor {
                node_id: p.tag_id.as_str().to_string(),
                display_name: p.display_name.safe_rendered().to_string(),
                data_type: format!("{:?}({:?})", p.value_type, p.byte_order),
                engineering_unit: p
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
        let pt = self
            .map
            .get_point(&r.node_id)
            .ok_or_else(|| Status::not_found(format!("unknown Modbus node `{}`", r.node_id)))?;
        Ok(Response::new(DescribeNodeResponse {
            node: Some(NodeDescriptor {
                node_id: pt.tag_id.as_str().to_string(),
                display_name: pt.display_name.safe_rendered().to_string(),
                data_type: format!("{:?}({:?})", pt.value_type, pt.byte_order),
                engineering_unit: pt
                    .unit
                    .as_ref()
                    .map(|u| u.as_str().to_string())
                    .unwrap_or_default(),
                readable: true,
            }),
            description: pt
                .description
                .as_ref()
                .map(|d| d.safe_rendered().to_string())
                .unwrap_or_else(|| {
                    format!(
                        "Modbus FC0x{:02X} addr {}",
                        pt.function.function_code(),
                        pt.address
                    )
                }),
            companion_spec_uri: self.map.schema_version.clone(),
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
        let points = self.read_mapped_points(&r.point_ids).await?;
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
        for id in &r.point_ids {
            if self.map.get_point(id).is_none() {
                return Err(Status::invalid_argument(format!("unknown point `{id}`")));
            }
        }

        let interval_ms = u64::from(r.publishing_interval_ms).max(self.config.min_poll_interval_ms);
        let (tx, rx) = mpsc::channel(16);
        let map = Arc::clone(&self.map);
        let transport = Arc::clone(&self.transport);
        let cfg = self.config.clone();
        let source_id = self.identity.source_id.clone();
        let tenant_id = self.identity.tenant_id.clone();
        let point_ids = r.point_ids;

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
            let mut seq = 0u64;
            loop {
                ticker.tick().await;
                let helper = ModbusConnectorService {
                    identity: ModbusWorkerIdentity {
                        connector_id: String::new(),
                        connector_version: String::new(),
                        self_sha256: String::new(),
                        tenant_id: tenant_id.clone(),
                        source_id: source_id.clone(),
                    },
                    config: cfg.clone(),
                    map: Arc::clone(&map),
                    transport: Arc::clone(&transport),
                    active_subscriptions: AtomicU64::new(0),
                };
                match helper.read_mapped_points(&point_ids).await {
                    Ok(points) => {
                        seq += 1;
                        if tx
                            .send(Ok(TelemetryBatch {
                                source_id: source_id.as_str().to_string(),
                                sequence_no: seq,
                                points,
                            }))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        break;
                    }
                }
            }
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn query_history(
        &self,
        _req: Request<HistoryQueryRequest>,
    ) -> Result<Response<HistoryQueryResponse>, Status> {
        Err(Status::unimplemented(
            "Modbus TCP does not expose native history buffers",
        ))
    }

    async fn query_alarms(
        &self,
        _req: Request<AlarmQueryRequest>,
    ) -> Result<Response<AlarmQueryResponse>, Status> {
        Err(Status::unimplemented(
            "Modbus TCP does not expose native alarm event buffers",
        ))
    }
}
