#![forbid(unsafe_code)]
//! Embedded deterministic Rego v1 policy evaluator (`ADR-006`).
//!
//! Enforces:
//! - SHA-256 bundle integrity verification at load time (fail-closed).
//! - Deterministic `default allow := false` Rego v1 evaluation.
//! - Zero LLM / network / clock side effects inside authorization.

use std::sync::Arc;

use regorus::{CompiledPolicy, Engine, Value};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use sensifai_application::{AppError, AuthorizationDecision, AuthorizationQuery, PolicyPort};
use sensifai_domain::ToolRiskTier;

/// Default read-only ISA-95 baseline policy shipped in Community Edition.
pub const DEFAULT_V1_REGO: &str = r#"
package sensifai.authz
import rego.v1

default allow := false
default max_tags := 0

allow if {
    input.read_only_mode == true
    input.risk_tier in {"R0ReadMetadata", "R1ReadAggregate", "R2ReportDraft"}
    input.site == input.allowed_site
    input.requested_tag_count > 0
    input.requested_tag_count <= 100
    some role in input.roles
    role in {"operator", "reliability_engineer", "ot_admin"}
    some prefix in input.allowed_prefixes
    prefix_match(input.asset_path, prefix)
}

prefix_match(path, prefix) if {
    path == prefix
}

prefix_match(path, prefix) if {
    startswith(path, concat("", [prefix, "/"]))
}

max_tags := 100 if {
    allow
}
"#;

/// Versioned, integrity-sealed Rego v1 policy bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyBundle {
    pub version: String,
    pub module_name: String,
    pub entrypoint_allow: String,
    pub rego_source: String,
    pub data_json: String,
    pub bundle_sha256: String,
}

impl PolicyBundle {
    /// Computes canonical SHA-256 over version, entrypoint, Rego source, and policy data.
    pub fn compute_digest(
        version: &str,
        module_name: &str,
        entrypoint_allow: &str,
        rego_source: &str,
        data_json: &str,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(version.as_bytes());
        hasher.update(b"\n");
        hasher.update(module_name.as_bytes());
        hasher.update(b"\n");
        hasher.update(entrypoint_allow.as_bytes());
        hasher.update(b"\n");
        hasher.update(rego_source.as_bytes());
        hasher.update(b"\n");
        hasher.update(data_json.as_bytes());
        hex::encode(hasher.finalize())
    }

    pub fn new_signed(
        version: impl Into<String>,
        module_name: impl Into<String>,
        entrypoint_allow: impl Into<String>,
        rego_source: impl Into<String>,
        data_json: impl Into<String>,
    ) -> Self {
        let version = version.into();
        let module_name = module_name.into();
        let entrypoint_allow = entrypoint_allow.into();
        let rego_source = rego_source.into();
        let data_json = data_json.into();
        let bundle_sha256 = Self::compute_digest(
            &version,
            &module_name,
            &entrypoint_allow,
            &rego_source,
            &data_json,
        );
        Self {
            version,
            module_name,
            entrypoint_allow,
            rego_source,
            data_json,
            bundle_sha256,
        }
    }

    pub fn default_v1_bundle(allowed_prefixes: &[&str]) -> Self {
        let data_json = serde_json::json!({
            "sensifai": {
                "allowed_prefixes": allowed_prefixes,
            }
        })
        .to_string();
        Self::new_signed(
            "v1.0.0-ce-default",
            "authz.rego",
            "data.sensifai.authz.allow",
            DEFAULT_V1_REGO,
            data_json,
        )
    }

    pub fn verify_integrity(&self) -> Result<(), AppError> {
        let actual = Self::compute_digest(
            &self.version,
            &self.module_name,
            &self.entrypoint_allow,
            &self.rego_source,
            &self.data_json,
        );
        if !actual.eq_ignore_ascii_case(&self.bundle_sha256) {
            return Err(AppError::PolicyError(format!(
                "policy bundle `{}` SHA-256 integrity mismatch: expected {}, got {}",
                self.version, self.bundle_sha256, actual
            )));
        }
        Ok(())
    }
}

/// Thread-safe, zero-egress in-process Regorus evaluator.
pub struct RegorusPolicyEngine {
    version: String,
    bundle_sha256: String,
    compiled_allow: CompiledPolicy,
    allowed_prefixes: Vec<String>,
}

impl RegorusPolicyEngine {
    /// Loads and compiles a versioned policy bundle, failing closed on any hash mismatch,
    /// Rego syntax error, or missing data schema.
    pub fn from_verified_bundle(bundle: &PolicyBundle) -> Result<Self, AppError> {
        bundle.verify_integrity()?;

        let data_val: serde_json::Value = serde_json::from_str(&bundle.data_json)
            .map_err(|e| AppError::PolicyError(format!("invalid policy data JSON: {e}")))?;
        let allowed_prefixes: Vec<String> = data_val
            .get("sensifai")
            .and_then(|s| s.get("allowed_prefixes"))
            .and_then(|arr| arr.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();

        let mut engine = Engine::new();
        engine
            .add_policy(bundle.module_name.clone(), bundle.rego_source.clone())
            .map_err(|e| AppError::PolicyError(format!("Rego compile error: {e}")))?;

        let ep: Arc<str> = bundle.entrypoint_allow.as_str().into();
        let compiled_allow = engine
            .compile_with_entrypoint(&ep)
            .map_err(|e| AppError::PolicyError(format!("Rego entrypoint compile error: {e}")))?;

        Ok(Self {
            version: bundle.version.clone(),
            bundle_sha256: bundle.bundle_sha256.clone(),
            compiled_allow,
            allowed_prefixes,
        })
    }
}

impl PolicyPort for RegorusPolicyEngine {
    fn bundle_version(&self) -> &str {
        &self.version
    }

    fn bundle_sha256(&self) -> &str {
        &self.bundle_sha256
    }

    fn authorize(&self, query: &AuthorizationQuery) -> Result<AuthorizationDecision, AppError> {
        // Extract site segment from canonical ISA-95 path (`enterprise/site/...`) or match single site segment
        let path_site = query
            .asset_path
            .as_str()
            .split('/')
            .nth(1)
            .unwrap_or(query.auth.allowed_site.as_str());

        let risk_str = match query.risk_tier {
            ToolRiskTier::R0ReadMetadata => "R0ReadMetadata",
            ToolRiskTier::R1ReadAggregate => "R1ReadAggregate",
            ToolRiskTier::R2ReportDraft => "R2ReportDraft",
            // Write tiers are never authorised by the read-path Rego bundle; the gateway's
            // permission engine (ADR-016) is their decision point.
            ToolRiskTier::W3BoundedWrite => "W3BoundedWrite",
            ToolRiskTier::W4Operate => "W4Operate",
            ToolRiskTier::W5Engineer => "W5Engineer",
        };

        let input_json = serde_json::json!({
            "principal": query.auth.caller_sub,
            "tenant_id": query.auth.tenant_id.as_str(),
            "site": path_site,
            "allowed_site": query.auth.allowed_site,
            "roles": query.auth.roles,
            "tool_name": query.tool_name,
            "risk_tier": risk_str,
            "asset_path": query.asset_path.as_str(),
            "source_id": query.source_id.as_str(),
            "requested_tag_count": query.requested_tag_count,
            "read_only_mode": query.read_only_mode,
            "allowed_prefixes": self.allowed_prefixes,
        });

        let regorus_val = Value::from_json_str(&input_json.to_string())
            .map_err(|e| AppError::PolicyError(format!("policy input encode error: {e}")))?;
        let out = self
            .compiled_allow
            .eval_with_input(regorus_val)
            .map_err(|e| AppError::PolicyError(format!("Regorus eval error: {e}")))?;

        // Fail closed unless Regorus returns an exact boolean `true`
        let allowed = matches!(out, Value::Bool(true));
        Ok(AuthorizationDecision {
            allowed,
            reason: if allowed {
                "allowed by verified Rego v1 bundle".to_string()
            } else {
                "denied by Rego v1 fail-closed policy".to_string()
            },
            bundle_version: self.version.clone(),
            bundle_sha256: self.bundle_sha256.clone(),
            effective_tag_limit: if allowed { 100 } else { 0 },
        })
    }
}
