use sensifai_domain::{DomainError, EditionTier, ProtocolFamily};
use serde::{Deserialize, Serialize};

use crate::AppError;

/// Supported Community v1.0 & planned deployment targets (§7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeploymentTarget {
    LinuxX86_64DockerCompose,
    LinuxX86_64SignedOfflineBundle,
    LinuxX86_64StandaloneBinary,
    K3sValidatedLater,
    Arm64PlannedLater,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AirGapConfig {
    /// Mirrors `SENSIFAI_NO_EGRESS=1`; blocks external cloud adapters at boot.
    pub no_egress: bool,
    /// Explicit local-only allowlisted OT source endpoints (CIDR wildcard scanning forbidden).
    pub configured_source_endpoints: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformEndpointConfig {
    /// Optional external OIDC issuer (e.g. Logto). `None` in offline/local RBAC mode.
    pub external_oidc_issuer: Option<String>,
    /// Optional Gatekeeper base URL. Must never be consulted on OT read hot paths.
    pub gatekeeper_base_url: Option<String>,
    /// Optional inference base URL (BYOM local vLLM/Ollama or optional LiteLLM proxy).
    pub inference_base_url: Option<String>,
}

/// Fail-closed runtime configuration for Sensifai Industrial MCP Gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayConfig {
    pub edition: EditionTier,
    pub deployment_target: DeploymentTarget,
    pub air_gap: AirGapConfig,
    pub enabled_protocols: Vec<ProtocolFamily>,
    pub allow_secondary_protocols: bool,
    pub platform_endpoints: PlatformEndpointConfig,
    pub max_snapshot_tags_hard_cap: usize,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            edition: EditionTier::Community,
            deployment_target: DeploymentTarget::LinuxX86_64DockerCompose,
            air_gap: AirGapConfig {
                no_egress: true,
                configured_source_endpoints: vec!["opc.tcp://127.0.0.1:4840/".to_string()],
            },
            enabled_protocols: vec![
                ProtocolFamily::OpcUaClient,
                ProtocolFamily::ModbusTcpClient,
                ProtocolFamily::Mqtt311Client,
                ProtocolFamily::Mqtt50Client,
                ProtocolFamily::SparkplugBConsumer,
            ],
            allow_secondary_protocols: false,
            platform_endpoints: PlatformEndpointConfig {
                external_oidc_issuer: None,
                gatekeeper_base_url: None,
                inference_base_url: None,
            },
            max_snapshot_tags_hard_cap: 100,
        }
    }
}

impl GatewayConfig {
    /// Validates startup configuration fail-closed (§6, §7, §8).
    pub fn validate(&self) -> Result<(), AppError> {
        if self.max_snapshot_tags_hard_cap == 0 || self.max_snapshot_tags_hard_cap > 100 {
            return Err(AppError::InvalidConfiguration(
                "max_snapshot_tags_hard_cap must be within 1..=100".to_string(),
            ));
        }

        for proto in &self.enabled_protocols {
            proto
                .validate_enabled(self.allow_secondary_protocols)
                .map_err(AppError::Domain)?;
        }

        if self.air_gap.configured_source_endpoints.is_empty() {
            return Err(AppError::InvalidConfiguration(
                "at least one explicit OT source endpoint must be allowlisted (fail-closed)"
                    .to_string(),
            ));
        }
        for ep in &self.air_gap.configured_source_endpoints {
            if ep.contains('*') || ep.contains("/0") {
                return Err(AppError::InvalidConfiguration(format!(
                    "wildcard or arbitrary subnet scanning forbidden in endpoint `{ep}`"
                )));
            }
        }

        if self.air_gap.no_egress {
            if self.platform_endpoints.external_oidc_issuer.is_some()
                || self.platform_endpoints.gatekeeper_base_url.is_some()
            {
                return Err(AppError::InvalidConfiguration(
                    "SENSIFAI_NO_EGRESS=1 forbids external OIDC or Gatekeeper URLs at boot"
                        .to_string(),
                ));
            }
            if let Some(ref inf) = self.platform_endpoints.inference_base_url
                && !is_loopback_url(inf)
            {
                return Err(AppError::InvalidConfiguration(format!(
                    "SENSIFAI_NO_EGRESS=1 allows only loopback local/BYOM inference URL, rejected `{inf}`"
                )));
            }
        }
        let _: fn(&str) -> Result<(), DomainError> = |_| Ok(());
        Ok(())
    }
}

fn is_loopback_url(url: &str) -> bool {
    url.starts_with("http://127.0.0.1")
        || url.starts_with("http://localhost")
        || url.starts_with("https://127.0.0.1")
        || url.starts_with("https://localhost")
}
