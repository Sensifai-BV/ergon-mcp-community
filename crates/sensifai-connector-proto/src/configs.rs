//! Fail-closed connector configuration schemas for Stage 04 protocols (`ModbusTcp`,
//! `RestReadOnly`, `SqlAllowlist`), structurally enforcing read-only boundaries and
//! preventing wildcard network scanning, SSRF, and arbitrary SQL execution.

use std::collections::HashSet;

use sensifai_domain::{ProtocolFamily, SourceId, validate_strict_identifier};
use serde::{Deserialize, Serialize};

use crate::ConnectorContractError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModbusEndpointMode {
    /// Standard Modbus TCP over segmented local/OT zone (`OtEgressBroker` or `netns` ACL).
    TcpPlaintext,
    /// Modbus/TCP Security Port 802 mTLS with server verification, client certificate auth, and
    /// fail-closed Role OID (`1.3.6.1.4.1.50316.802.1`) enforcement.
    Tls802 {
        server_ca_pem_path: String,
        client_cert_pem_path: String,
        client_key_pem_path: String,
        expected_server_san: Option<String>,
        reject_write_role_oids: bool,
    },
}

/// Validated configuration bounds for a read-only Modbus TCP connector worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModbusTcpConfig {
    pub source_id: String,
    pub host: String,
    pub port: u16,
    pub unit_id: u8,
    pub endpoint_mode: ModbusEndpointMode,
    pub request_timeout_ms: u64,
    pub min_poll_interval_ms: u64,
    /// Modbus Application Protocol max registers per holding/input PDU (`1..=125`).
    pub max_registers_per_pdu: u16,
    /// Modbus Application Protocol max coils/discrete inputs per PDU (`1..=2000`).
    pub max_coils_per_pdu: u16,
    pub max_register_coalesce_gap: u16,
    pub register_map_path: Option<String>,
}

impl Default for ModbusTcpConfig {
    fn default() -> Self {
        Self {
            source_id: "modbus-plc-1".to_string(),
            host: "127.0.0.1".to_string(),
            port: 502,
            unit_id: 1,
            endpoint_mode: ModbusEndpointMode::TcpPlaintext,
            request_timeout_ms: 1_500,
            min_poll_interval_ms: 500,
            max_registers_per_pdu: 125,
            max_coils_per_pdu: 2_000,
            max_register_coalesce_gap: 8,
            register_map_path: None,
        }
    }
}

impl ModbusTcpConfig {
    pub fn validate(&self) -> Result<(), ConnectorContractError> {
        SourceId::new(&self.source_id)?;
        validate_explicit_host(&self.host)?;

        if self.port == 0 {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "Modbus TCP port must be > 0".into(),
            ));
        }
        if let ModbusEndpointMode::Tls802 {
            server_ca_pem_path,
            client_cert_pem_path,
            client_key_pem_path,
            expected_server_san,
            reject_write_role_oids,
        } = &self.endpoint_mode
        {
            if !*reject_write_role_oids {
                return Err(ConnectorContractError::WriteCapabilityForbidden(
                    "Modbus TLS Port 802 reject_write_role_oids must stay true in v1.x".into(),
                ));
            }
            validate_pem_file_path("server_ca_pem_path", server_ca_pem_path)?;
            validate_pem_file_path("client_cert_pem_path", client_cert_pem_path)?;
            validate_pem_file_path("client_key_pem_path", client_key_pem_path)?;
            if let Some(san) = expected_server_san {
                let trimmed = san.trim();
                if trimmed.is_empty()
                    || trimmed != san
                    || trimmed.contains('*')
                    || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
                        "Modbus TLS-802 expected_server_san `{san}` must be explicit and wildcard-free"
                    )));
                }
            }
        }
        if !(100..=30_000).contains(&self.request_timeout_ms) {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "Modbus request_timeout_ms must be within 100..=30000 ms".into(),
            ));
        }
        if !(100..=3_600_000).contains(&self.min_poll_interval_ms) {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "Modbus min_poll_interval_ms must be within 100..=3600000 ms".into(),
            ));
        }
        if !(1..=125).contains(&self.max_registers_per_pdu) {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "Modbus max_registers_per_pdu must stay within spec limit 1..=125".into(),
            ));
        }
        if !(1..=2_000).contains(&self.max_coils_per_pdu) {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "Modbus max_coils_per_pdu must stay within spec limit 1..=2000".into(),
            ));
        }
        if self.max_register_coalesce_gap > 32 {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "Modbus max_register_coalesce_gap must be <= 32 registers".into(),
            ));
        }
        if let Some(path) = &self.register_map_path
            && (path.trim().is_empty() || path.contains("..") || path.contains('\0'))
        {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "Modbus register_map_path cannot be empty or contain traversal/NUL".into(),
            ));
        }
        Ok(())
    }
}

/// Read-only HTTP methods permitted by `RestReadOnlyConfig`. Write verbs (`POST`, `PUT`,
/// `PATCH`, `DELETE`) are structurally unrepresentable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpReadMethod {
    Get,
    Head,
}

/// Secondary-scope fail-closed configuration for REST/OpenAPI read-only connectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestReadOnlyConfig {
    pub source_id: String,
    pub base_url: String,
    pub allowed_methods: Vec<HttpReadMethod>,
    pub allowed_path_prefixes: Vec<String>,
    pub follow_redirects: bool,
    pub timeout_ms: u64,
    pub max_response_bytes: usize,
}

impl RestReadOnlyConfig {
    pub fn validate(
        &self,
        allow_secondary_protocols: bool,
        allow_loopback_plaintext_for_sil: bool,
    ) -> Result<(), ConnectorContractError> {
        ProtocolFamily::RestOpenApiReadOnly.validate_enabled(allow_secondary_protocols)?;
        SourceId::new(&self.source_id)?;

        validate_http_connector_base_url("REST", &self.base_url, allow_loopback_plaintext_for_sil)?;

        if self.allowed_methods.is_empty() {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "REST allowed_methods cannot be empty".into(),
            ));
        }
        if self.allowed_path_prefixes.is_empty() {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "REST allowed_path_prefixes must allowlist explicit paths".into(),
            ));
        }
        for prefix in &self.allowed_path_prefixes {
            if !prefix.starts_with('/')
                || prefix.contains("..")
                || prefix.contains('*')
                || prefix.contains('?')
                || prefix.contains('#')
                || prefix.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
                    "REST path prefix `{prefix}` is invalid or overly broad"
                )));
            }
        }
        if self.follow_redirects {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "REST follow_redirects must be false to prevent SSRF redirect bypass".into(),
            ));
        }
        if !(100..=30_000).contains(&self.timeout_ms) {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "REST timeout_ms must stay within 100..=30000 ms".into(),
            ));
        }
        if self.max_response_bytes == 0 || self.max_response_bytes > 4 * 1024 * 1024 {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "REST max_response_bytes must stay within 1..=4194304 bytes".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SqlEngineKind {
    PostgresReadOnly,
    SqliteReadOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistedSqlQuery {
    pub query_id: String,
    pub view_or_table: String,
    pub explicit_columns: Vec<String>,
    pub statement_sql: String,
    pub max_rows: u32,
    pub statement_timeout_ms: u64,
}

/// Secondary-scope fail-closed configuration for allowlisted SQL view/query connectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlAllowlistConfig {
    pub source_id: String,
    pub engine: SqlEngineKind,
    pub read_only_connection_mode: bool,
    pub no_arbitrary_sql: bool,
    pub allowlisted_queries: Vec<AllowlistedSqlQuery>,
}

impl SqlAllowlistConfig {
    pub fn validate(&self, allow_secondary_protocols: bool) -> Result<(), ConnectorContractError> {
        ProtocolFamily::SqlAllowlistedReadOnly.validate_enabled(allow_secondary_protocols)?;
        SourceId::new(&self.source_id)?;

        if !self.read_only_connection_mode {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "SQL read_only_connection_mode must be enabled".into(),
            ));
        }
        if !self.no_arbitrary_sql {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "SQL no_arbitrary_sql invariant must remain true".into(),
            ));
        }
        if self.allowlisted_queries.is_empty() || self.allowlisted_queries.len() > 128 {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "SQL allowlisted_queries must contain 1..=128 entries".into(),
            ));
        }

        let mut seen_ids = HashSet::new();
        for q in &self.allowlisted_queries {
            let norm_id = validate_strict_identifier("query_id", &q.query_id, 64)?;
            if !seen_ids.insert(norm_id) {
                return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
                    "duplicate allowlisted query_id `{}`",
                    q.query_id
                )));
            }
            validate_sql_object_name(&q.view_or_table)?;
            if q.explicit_columns.is_empty() || q.explicit_columns.len() > 128 {
                return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
                    "query `{}` must list 1..=128 explicit columns",
                    q.query_id
                )));
            }
            for col in &q.explicit_columns {
                validate_sql_column_name(col)?;
            }
            if !(1..=10_000).contains(&q.max_rows) {
                return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
                    "query `{}` max_rows must be within 1..=10000",
                    q.query_id
                )));
            }
            if !(100..=15_000).contains(&q.statement_timeout_ms) {
                return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
                    "query `{}` statement_timeout_ms must be within 100..=15000",
                    q.query_id
                )));
            }
            validate_single_readonly_select(&q.query_id, &q.statement_sql, &q.view_or_table)?;
        }
        Ok(())
    }
}

/// MQTT wire protocol revision supported by the passive v1.x consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MqttProtocolVersion {
    Mqtt311,
    Mqtt50,
}

/// Fail-closed configuration for passive read-only MQTT 3.1.1 / 5.0 and Sparkplug B v3.0 consumer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MqttConsumerConfig {
    pub source_id: String,
    pub protocol_version: MqttProtocolVersion,
    pub broker_host: String,
    pub broker_port: u16,
    pub client_id: String,
    pub sparkplug_b_mode: bool,
    pub passive_readonly_only: bool,
    pub allow_command_topics: bool,
    pub topic_filters: Vec<String>,
    pub tls_ca_pem_path: Option<String>,
    pub tls_client_cert_pem_path: Option<String>,
    pub tls_client_key_pem_path: Option<String>,
    pub expected_server_san: Option<String>,
    pub keep_alive_secs: u16,
    pub max_incoming_packet_bytes: usize,
    pub max_tracked_metrics: usize,
}

impl Default for MqttConsumerConfig {
    fn default() -> Self {
        Self {
            source_id: "mqtt-spb-1".into(),
            protocol_version: MqttProtocolVersion::Mqtt50,
            broker_host: "127.0.0.1".into(),
            broker_port: 1883,
            client_id: "sensifai-passive-ro".into(),
            sparkplug_b_mode: true,
            passive_readonly_only: true,
            allow_command_topics: false,
            topic_filters: vec!["spBv1.0/plant1/+/edge01/#".into()],
            tls_ca_pem_path: None,
            tls_client_cert_pem_path: None,
            tls_client_key_pem_path: None,
            expected_server_san: None,
            keep_alive_secs: 30,
            max_incoming_packet_bytes: 512 * 1024,
            max_tracked_metrics: 4_096,
        }
    }
}

impl MqttConsumerConfig {
    pub fn validate(&self) -> Result<(), ConnectorContractError> {
        SourceId::new(&self.source_id)?;
        validate_explicit_host(&self.broker_host)?;
        if self.broker_port == 0 {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "MQTT broker_port must be > 0".into(),
            ));
        }
        let cid = self.client_id.trim();
        if cid.is_empty()
            || cid != self.client_id
            || cid.len() > 64
            || cid.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "MQTT client_id must be 1..=64 printable non-whitespace chars".into(),
            ));
        }
        if !self.passive_readonly_only {
            return Err(ConnectorContractError::WriteCapabilityForbidden(
                "MQTT consumer passive_readonly_only must remain true in v1.x".into(),
            ));
        }
        if self.allow_command_topics {
            return Err(ConnectorContractError::WriteCapabilityForbidden(
                "MQTT consumer allow_command_topics (NCMD/DCMD/STATE) forbidden in v1.x".into(),
            ));
        }
        if self.topic_filters.is_empty() || self.topic_filters.len() > 256 {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "MQTT topic_filters must contain 1..=256 filters".into(),
            ));
        }
        for filter in &self.topic_filters {
            let tf = filter.trim();
            if tf.is_empty()
                || tf != filter
                || tf == "#"
                || tf == "/#"
                || tf == "spBv1.0/#"
                || tf.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
                    "MQTT topic_filter `{filter}` is overly broad or contains invalid characters"
                )));
            }
            if is_sparkplug_command_or_state_topic(tf) {
                return Err(ConnectorContractError::WriteCapabilityForbidden(format!(
                    "MQTT topic_filter `{filter}` targets forbidden Sparkplug NCMD/DCMD/STATE command space"
                )));
            }
        }
        if let Some(ca) = &self.tls_ca_pem_path {
            validate_pem_file_path("tls_ca_pem_path", ca)?;
        }
        match (
            &self.tls_client_cert_pem_path,
            &self.tls_client_key_pem_path,
        ) {
            (None, None) => {}
            (Some(cert), Some(key)) => {
                if self.tls_ca_pem_path.is_none() {
                    return Err(ConnectorContractError::UnsafeConnectorConfig(
                        "MQTT mTLS requires tls_ca_pem_path when client certificate is set".into(),
                    ));
                }
                validate_pem_file_path("tls_client_cert_pem_path", cert)?;
                validate_pem_file_path("tls_client_key_pem_path", key)?;
            }
            _ => {
                return Err(ConnectorContractError::UnsafeConnectorConfig(
                    "MQTT mTLS requires both tls_client_cert_pem_path and tls_client_key_pem_path"
                        .into(),
                ));
            }
        }
        if !(5..=300).contains(&self.keep_alive_secs) {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "MQTT keep_alive_secs must stay within 5..=300".into(),
            ));
        }
        if !(1_024..=1_048_576).contains(&self.max_incoming_packet_bytes) {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "MQTT max_incoming_packet_bytes must stay within 1024..=1048576".into(),
            ));
        }
        if !(1..=10_000).contains(&self.max_tracked_metrics) {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "MQTT max_tracked_metrics must stay within 1..=10000".into(),
            ));
        }
        Ok(())
    }
}

fn is_sparkplug_command_or_state_topic(topic: &str) -> bool {
    let parts: Vec<&str> = topic.split('/').collect();
    if parts.first() == Some(&"STATE") {
        return true;
    }
    if parts.first() == Some(&"spBv1.0")
        && let Some(&msg_type) = parts.get(2)
    {
        return matches!(msg_type, "NCMD" | "DCMD" | "STATE");
    }
    false
}

/// Read-only operations allowed in the feature-flagged CESMII `i3X` v1.0.0 preview contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum I3xReadOperation {
    GetNamespaces,
    GetObjectTypes,
    GetObjectById,
    QueryObjectsBatchRead,
    QueryObjectHistory,
    SyncReadSubscription,
}

/// Secondary-scope preview configuration for CESMII `i3X` v1.0.0 read-only integration.
/// Requires both secondary-protocol opt-in and explicit `i3x-v1-preview` activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct I3xPreviewConfig {
    pub source_id: String,
    pub base_url: String,
    pub allowed_operations: Vec<I3xReadOperation>,
    pub allow_mutating_routes: bool,
    pub allow_wildcard_queries: bool,
    pub follow_redirects: bool,
    pub timeout_ms: u64,
    pub max_response_bytes: usize,
    pub max_batch_ids: u32,
}

impl I3xPreviewConfig {
    pub fn validate(
        &self,
        allow_secondary_protocols: bool,
        allow_i3x_preview: bool,
        allow_loopback_plaintext_for_sil: bool,
    ) -> Result<(), ConnectorContractError> {
        ProtocolFamily::CesmiiI3x.validate_enabled(allow_secondary_protocols)?;
        if !allow_i3x_preview {
            return Err(ConnectorContractError::UnauthorizedCapability(
                "CESMII i3X integration requires explicit `i3x-v1-preview` feature opt-in".into(),
            ));
        }
        SourceId::new(&self.source_id)?;
        if self.allow_mutating_routes {
            return Err(ConnectorContractError::WriteCapabilityForbidden(
                "CESMII i3X allow_mutating_routes (`PUT /objects/...` and write routes) forbidden in v1.x"
                    .into(),
            ));
        }
        if self.allow_wildcard_queries {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "CESMII i3X allow_wildcard_queries forbidden to prevent unbounded discovery".into(),
            ));
        }
        validate_http_connector_base_url("i3X", &self.base_url, allow_loopback_plaintext_for_sil)?;
        if self.allowed_operations.is_empty() {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "i3X allowed_operations cannot be empty".into(),
            ));
        }
        if self.follow_redirects {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "i3X follow_redirects must be false to prevent SSRF redirect bypass".into(),
            ));
        }
        if !(100..=30_000).contains(&self.timeout_ms) {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "i3X timeout_ms must stay within 100..=30000 ms".into(),
            ));
        }
        if self.max_response_bytes == 0 || self.max_response_bytes > 4 * 1024 * 1024 {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "i3X max_response_bytes must stay within 1..=4194304 bytes".into(),
            ));
        }
        if !(1..=500).contains(&self.max_batch_ids) {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "i3X max_batch_ids must stay within 1..=500".into(),
            ));
        }
        Ok(())
    }
}

fn validate_pem_file_path(field: &str, path: &str) -> Result<(), ConnectorContractError> {
    let trimmed = path.trim();
    if trimmed.is_empty()
        || trimmed != path
        || !trimmed.starts_with('/')
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
            "Modbus TLS-802 {field} `{path}` must be a clean absolute path without traversal"
        )));
    }
    Ok(())
}

fn validate_http_connector_base_url(
    label: &str,
    base_url: &str,
    allow_loopback_plaintext_for_sil: bool,
) -> Result<(), ConnectorContractError> {
    let url = base_url.trim();
    if url.is_empty() || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
            "{label} base_url contains invalid whitespace or control characters"
        )));
    }
    if url.contains('*') {
        return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
            "{label} base_url must not contain wildcards"
        )));
    }
    let authority = if let Some(rest) = url.strip_prefix("https://") {
        rest
    } else if allow_loopback_plaintext_for_sil
        && (url.starts_with("http://127.0.0.1") || url.starts_with("http://[::1]"))
    {
        url.strip_prefix("http://").unwrap_or("")
    } else {
        return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
            "{label} base_url requires https:// (plaintext http permitted only for explicit loopback SIL tests)"
        )));
    };

    let authority_host_port = authority.split('/').next().unwrap_or("");
    if authority_host_port.is_empty() || authority_host_port.contains('@') {
        return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
            "{label} base_url must specify an explicit host without embedded userinfo `@`"
        )));
    }
    let host_only = extract_authority_host(authority_host_port)?;
    if is_ssrf_metadata_or_wildcard_host(host_only) {
        return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
            "{label} base_url host `{host_only}` blocked by anti-SSRF metadata policy"
        )));
    }
    Ok(())
}

fn validate_explicit_host(host: &str) -> Result<(), ConnectorContractError> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed != host
        || trimmed.contains('*')
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed.contains("://")
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
            "Modbus host `{host}` must be an explicit IP or hostname without wildcards/CIDR/userinfo"
        )));
    }
    if trimmed == "0.0.0.0" || trimmed == "::" {
        return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
            "Modbus host `{host}` cannot target unspecified wildcard bind address"
        )));
    }
    Ok(())
}

fn extract_authority_host(authority: &str) -> Result<&str, ConnectorContractError> {
    if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err(ConnectorContractError::UnsafeConnectorConfig(
                "unterminated IPv6 bracket in REST authority".into(),
            ));
        };
        Ok(&authority[1..end])
    } else {
        Ok(authority.split(':').next().unwrap_or(""))
    }
}

fn is_ssrf_metadata_or_wildcard_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "0.0.0.0"
            | "::"
            | "169.254.169.254"
            | "169.254.170.2"
            | "metadata.google.internal"
            | "metadata"
            | "fd00:ec2::254"
    )
}

fn validate_sql_object_name(name: &str) -> Result<(), ConnectorContractError> {
    if name.is_empty() || name.len() > 128 {
        return Err(ConnectorContractError::UnsafeConnectorConfig(
            "SQL view_or_table name length out of range".into(),
        ));
    }
    let parts: Vec<&str> = name.split('.').collect();
    if parts.is_empty() || parts.len() > 2 {
        return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
            "SQL view_or_table `{name}` must be `view` or `schema.view`"
        )));
    }
    for part in parts {
        validate_sql_column_name(part)?;
    }
    Ok(())
}

fn validate_sql_column_name(col: &str) -> Result<(), ConnectorContractError> {
    let mut chars = col.chars();
    let Some(first) = chars.next() else {
        return Err(ConnectorContractError::UnsafeConnectorConfig(
            "SQL identifier cannot be empty".into(),
        ));
    };
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
            "SQL identifier `{col}` must match [A-Za-z_][A-Za-z0-9_]* (wildcards `*` forbidden)"
        )));
    }
    Ok(())
}

fn validate_single_readonly_select(
    query_id: &str,
    sql: &str,
    expected_view: &str,
) -> Result<(), ConnectorContractError> {
    let trimmed = sql.trim();
    if trimmed.is_empty()
        || trimmed.contains(';')
        || trimmed.contains("--")
        || trimmed.contains("/*")
        || trimmed.contains("*/")
        || trimmed.contains('\0')
    {
        return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
            "allowlisted query `{query_id}` contains forbidden multi-statement, comment, or NUL token"
        )));
    }

    let upper = trimmed.to_ascii_uppercase();
    if !upper.starts_with("SELECT ") {
        return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
            "allowlisted query `{query_id}` must begin with `SELECT `"
        )));
    }
    if upper.contains('*') {
        return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
            "allowlisted query `{query_id}` must not use wildcard `*` projection"
        )));
    }

    let expected_upper = format!("FROM {}", expected_view.to_ascii_uppercase());
    if !upper.contains(&expected_upper) {
        return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
            "allowlisted query `{query_id}` must reference allowlisted view `{expected_view}`"
        )));
    }

    const FORBIDDEN_KEYWORDS: &[&str] = &[
        "INSERT",
        "UPDATE",
        "DELETE",
        "MERGE",
        "UPSERT",
        "REPLACE",
        "CREATE",
        "ALTER",
        "DROP",
        "TRUNCATE",
        "GRANT",
        "REVOKE",
        "CALL",
        "EXEC",
        "EXECUTE",
        "COPY",
        "ATTACH",
        "DETACH",
        "PRAGMA",
        "VACUUM",
        "INTO",
        "LOCK",
        "SET",
        "DO",
        "PG_SLEEP",
        "DBLINK",
        "LO_IMPORT",
        "LO_EXPORT",
        "UNION",
    ];
    for tok in upper.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if !tok.is_empty() && FORBIDDEN_KEYWORDS.contains(&tok) {
            return Err(ConnectorContractError::UnsafeConnectorConfig(format!(
                "allowlisted query `{query_id}` contains disallowed SQL keyword `{tok}`"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modbus_config_rejects_wildcards_oversized_pdu_and_unverified_tls802() {
        let ok = ModbusTcpConfig::default();
        assert!(ok.validate().is_ok());

        let wildcard = ModbusTcpConfig {
            host: "10.0.0.*".into(),
            ..ModbusTcpConfig::default()
        };
        assert!(wildcard.validate().is_err());

        let cidr = ModbusTcpConfig {
            host: "192.168.1.0/24".into(),
            ..ModbusTcpConfig::default()
        };
        assert!(cidr.validate().is_err());

        let over_pdu = ModbusTcpConfig {
            max_registers_per_pdu: 126,
            ..ModbusTcpConfig::default()
        };
        assert!(over_pdu.validate().is_err());

        let tls_valid = ModbusTcpConfig {
            port: 802,
            endpoint_mode: ModbusEndpointMode::Tls802 {
                server_ca_pem_path: "/etc/sensifai/pki/modbus-ca.pem".into(),
                client_cert_pem_path: "/etc/sensifai/pki/modbus-viewer.crt".into(),
                client_key_pem_path: "/etc/sensifai/pki/modbus-viewer.key".into(),
                expected_server_san: Some("plc-01.ot.local".into()),
                reject_write_role_oids: true,
            },
            ..ModbusTcpConfig::default()
        };
        assert!(tls_valid.validate().is_ok());

        let tls_write_role_optout = ModbusTcpConfig {
            port: 802,
            endpoint_mode: ModbusEndpointMode::Tls802 {
                server_ca_pem_path: "/etc/sensifai/pki/modbus-ca.pem".into(),
                client_cert_pem_path: "/etc/sensifai/pki/modbus-viewer.crt".into(),
                client_key_pem_path: "/etc/sensifai/pki/modbus-viewer.key".into(),
                expected_server_san: None,
                reject_write_role_oids: false,
            },
            ..ModbusTcpConfig::default()
        };
        assert!(matches!(
            tls_write_role_optout.validate(),
            Err(ConnectorContractError::WriteCapabilityForbidden(_))
        ));

        let tls_path_traversal = ModbusTcpConfig {
            port: 802,
            endpoint_mode: ModbusEndpointMode::Tls802 {
                server_ca_pem_path: "/etc/sensifai/../secrets/ca.pem".into(),
                client_cert_pem_path: "/etc/sensifai/pki/modbus-viewer.crt".into(),
                client_key_pem_path: "/etc/sensifai/pki/modbus-viewer.key".into(),
                expected_server_san: None,
                reject_write_role_oids: true,
            },
            ..ModbusTcpConfig::default()
        };
        assert!(tls_path_traversal.validate().is_err());
    }

    #[test]
    fn i3x_preview_config_blocks_disabled_flag_mutations_wildcards_and_ssrf() {
        let cfg = I3xPreviewConfig {
            source_id: "cesmii-i3x-1".into(),
            base_url: "https://i3x.plant.local".into(),
            allowed_operations: vec![
                I3xReadOperation::GetNamespaces,
                I3xReadOperation::GetObjectTypes,
                I3xReadOperation::QueryObjectsBatchRead,
            ],
            allow_mutating_routes: false,
            allow_wildcard_queries: false,
            follow_redirects: false,
            timeout_ms: 2_000,
            max_response_bytes: 512 * 1024,
            max_batch_ids: 100,
        };
        assert!(cfg.validate(false, false, false).is_err());
        assert!(cfg.validate(true, false, false).is_err());
        assert!(cfg.validate(true, true, false).is_ok());

        let mut mutating = cfg.clone();
        mutating.allow_mutating_routes = true;
        assert!(matches!(
            mutating.validate(true, true, false),
            Err(ConnectorContractError::WriteCapabilityForbidden(_))
        ));

        let mut wildcard = cfg.clone();
        wildcard.allow_wildcard_queries = true;
        assert!(wildcard.validate(true, true, false).is_err());

        let mut ssrf = cfg;
        ssrf.base_url = "https://169.254.169.254".into();
        assert!(ssrf.validate(true, true, false).is_err());
    }

    #[test]
    fn mqtt_consumer_config_blocks_command_topics_wildcards_and_non_passive_modes() {
        let valid = MqttConsumerConfig::default();
        assert!(valid.validate().is_ok());

        let mut non_passive = valid.clone();
        non_passive.passive_readonly_only = false;
        assert!(matches!(
            non_passive.validate(),
            Err(ConnectorContractError::WriteCapabilityForbidden(_))
        ));

        let mut cmd_flag = valid.clone();
        cmd_flag.allow_command_topics = true;
        assert!(matches!(
            cmd_flag.validate(),
            Err(ConnectorContractError::WriteCapabilityForbidden(_))
        ));

        for bad_topic in [
            "#",
            "spBv1.0/#",
            "spBv1.0/plant1/NCMD/edge01",
            "spBv1.0/plant1/DCMD/edge01/dev1",
            "spBv1.0/plant1/STATE/scada1",
            "STATE/scada1",
        ] {
            let mut bad = valid.clone();
            bad.topic_filters = vec![bad_topic.into()];
            assert!(
                bad.validate().is_err(),
                "expected rejection for `{bad_topic}`"
            );
        }
    }

    #[test]
    fn rest_config_blocks_secondary_opt_out_plaintext_ssrf_and_redirects() {
        let cfg = RestReadOnlyConfig {
            source_id: "cmms-api-1".into(),
            base_url: "https://cmms.plant.local".into(),
            allowed_methods: vec![HttpReadMethod::Get],
            allowed_path_prefixes: vec!["/api/v1/assets".into()],
            follow_redirects: false,
            timeout_ms: 2_000,
            max_response_bytes: 512 * 1024,
        };
        assert!(cfg.validate(false, false).is_err());
        assert!(cfg.validate(true, false).is_ok());

        let ssrf = RestReadOnlyConfig {
            base_url: "https://169.254.169.254".into(),
            ..cfg.clone()
        };
        assert!(ssrf.validate(true, false).is_err());

        let redirect = RestReadOnlyConfig {
            follow_redirects: true,
            ..cfg.clone()
        };
        assert!(redirect.validate(true, false).is_err());
    }

    #[test]
    fn sql_allowlist_blocks_injection_select_star_and_dml() {
        let valid = SqlAllowlistConfig {
            source_id: "historian-ro-1".into(),
            engine: SqlEngineKind::PostgresReadOnly,
            read_only_connection_mode: true,
            no_arbitrary_sql: true,
            allowlisted_queries: vec![AllowlistedSqlQuery {
                query_id: "shift_oee_summary".into(),
                view_or_table: "analytics.v_shift_oee".into(),
                explicit_columns: vec!["line_id".into(), "oee_pct".into()],
                statement_sql:
                    "SELECT line_id, oee_pct FROM analytics.v_shift_oee WHERE site_id = $1".into(),
                max_rows: 500,
                statement_timeout_ms: 3_000,
            }],
        };
        assert!(valid.validate(false).is_err());
        assert!(valid.validate(true).is_ok());

        for bad_sql in [
            "SELECT * FROM analytics.v_shift_oee",
            "SELECT line_id FROM analytics.v_shift_oee; DROP TABLE x",
            "SELECT line_id FROM analytics.v_shift_oee -- comment",
            "DELETE FROM analytics.v_shift_oee WHERE 1=1",
            "SELECT line_id FROM analytics.v_shift_oee UNION SELECT pw FROM users",
        ] {
            let mut bad = valid.clone();
            bad.allowlisted_queries[0].statement_sql = bad_sql.into();
            assert!(
                bad.validate(true).is_err(),
                "expected failure for `{bad_sql}`"
            );
        }
    }
}
