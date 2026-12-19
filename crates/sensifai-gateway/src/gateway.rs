//! Transport-independent gateway core.
//!
//! Every tool call follows the same path:
//! 1. the caller is authenticated (once per session) and must belong to this tenant and site;
//! 2. the tool's capability tier is checked by the customer's [`PermissionSet`], with
//!    server-side facts only (safety flag from the site model, clock, fresh process values);
//! 3. the decision is written to the hash-chained audit trail *before* anything executes
//!    (if the audit write fails, nothing executes);
//! 4. read tiers run at once; write tiers run at once (`Autonomous`) or wait in the approval
//!    queue, and are re-checked against the then-current grants and values before execution.
//!
//! The approval, kill-switch and permission-change functions form the dashboard API. They are
//! deliberately not exposed as MCP tools: the agent can never approve its own actions.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use sensifai_application::{
    ActuationCommand, ActuationRequest, ActuatorPort, AuditPort, AuthenticationContext,
    ConnectorPort, IdentityProviderPort,
};
use sensifai_domain::{
    ApprovalMode, AssetPath, AuditOutcome, AuditRecord, CapabilityTier, DenyReason, OeeInput,
    PermissionDecision, PermissionSet, RequestedAction, SourceId, TagId, TelemetrySample,
    ToolRiskTier, TypedValue, compute_oee,
};

use crate::catalog::{self, ToolId, ToolSpec};
use crate::model::{AssetConfig, SiteModel};

/// Roles carried by `AuthenticationContext::roles` for dashboard functions.
pub mod roles {
    /// May approve or reject pending actions and engage the kill switch.
    pub const APPROVER: &str = "ergon:approver";
    /// May change permissions and release the kill switch.
    pub const ADMIN: &str = "ergon:admin";
}

pub trait Clock: Send + Sync {
    fn now_ns(&self) -> i64;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ns(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolError {
    pub code: &'static str,
    pub message: String,
}

impl ToolError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ToolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ToolError {}

pub type ToolResult = Result<Value, ToolError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionState {
    PendingApproval,
    Executing,
    Executed,
    Failed,
    Rejected,
    Expired,
    /// Re-check at execution time failed (grant revoked, kill switch, limits).
    Denied,
}

/// An action the agent requested at a write tier, as seen by the agent and the dashboard.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ActionView {
    pub action_id: String,
    pub state: ActionState,
    pub tier: CapabilityTier,
    pub asset_path: AssetPath,
    pub command: ActuationCommand,
    pub rationale: String,
    pub requested_by: String,
    pub approval_mode: ApprovalMode,
    pub approvals_required: usize,
    pub approved_by: Vec<String>,
    pub created_ns: i64,
    pub expires_ns: i64,
    pub detail: String,
}

/// A permission change that adds or widens write-tier grants, waiting for a second admin.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PendingPermissionChange {
    pub change_id: String,
    pub proposed_by: String,
    pub summary: String,
    pub added_or_widened_write_grants: Vec<String>,
    pub proposed_ns: i64,
    pub expires_ns: i64,
    pub permissions: PermissionSet,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum PermissionChangeOutcome {
    Applied { digest: String },
    PendingSecondAdmin { change: PendingPermissionChange },
}

/// Where permission and kill-switch changes are saved.
pub trait PermissionStore: Send + Sync {
    fn save(&self, set: &PermissionSet) -> Result<(), String>;
}

/// Saves the permission set as JSON with an atomic replace (temp file, fsync, rename), mode 0600.
pub struct FilePermissionStore {
    pub path: std::path::PathBuf,
}

impl PermissionStore for FilePermissionStore {
    fn save(&self, set: &PermissionSet) -> Result<(), String> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let tmp = self.path.with_extension("json.tmp");
        let text = serde_json::to_vec_pretty(set).map_err(|e| e.to_string())?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.write_all(&text)
            .and_then(|_| f.write_all(b"\n"))
            .and_then(|_| f.sync_all())
            .map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &self.path).map_err(|e| format!("{}: {e}", self.path.display()))
    }
}

#[derive(Debug, Clone)]
pub struct GatewayOptions {
    /// How long a pending action waits for approval before it expires.
    pub approval_ttl_ns: i64,
    pub max_tags_per_read: usize,
    pub max_text_len: usize,
}

impl Default for GatewayOptions {
    fn default() -> Self {
        Self {
            approval_ttl_ns: 15 * 60 * 1_000_000_000,
            max_tags_per_read: 100,
            max_text_len: 4000,
        }
    }
}

pub struct GatewayDeps {
    pub identity: Arc<dyn IdentityProviderPort>,
    pub audit: Arc<dyn AuditPort>,
    pub actuator: Arc<dyn ActuatorPort>,
    pub clock: Arc<dyn Clock>,
    pub connectors: Vec<Arc<dyn ConnectorPort>>,
}

pub struct Gateway {
    model: SiteModel,
    permissions: RwLock<PermissionSet>,
    identity: Arc<dyn IdentityProviderPort>,
    audit: Arc<dyn AuditPort>,
    audit_lock: Mutex<()>,
    actuator: Arc<dyn ActuatorPort>,
    clock: Arc<dyn Clock>,
    connectors: BTreeMap<SourceId, Arc<dyn ConnectorPort>>,
    actions: Mutex<BTreeMap<String, ActionView>>,
    drafts: Mutex<Vec<Value>>,
    counter: AtomicU64,
    opts: GatewayOptions,
    permission_changes: Mutex<BTreeMap<String, PendingPermissionChange>>,
    store: Option<Arc<dyn PermissionStore>>,
}

/// Arguments common to every audit record of one call.
struct Ctx<'a> {
    auth: &'a AuthenticationContext,
    tool: &'a str,
    risk: ToolRiskTier,
}

impl Gateway {
    pub fn new(
        model: SiteModel,
        permissions: PermissionSet,
        deps: GatewayDeps,
        opts: GatewayOptions,
    ) -> Self {
        let connectors = deps
            .connectors
            .into_iter()
            .map(|c| (c.source_id().clone(), c))
            .collect();
        Self {
            model,
            permissions: RwLock::new(permissions),
            identity: deps.identity,
            audit: deps.audit,
            audit_lock: Mutex::new(()),
            actuator: deps.actuator,
            clock: deps.clock,
            connectors,
            actions: Mutex::new(BTreeMap::new()),
            drafts: Mutex::new(Vec::new()),
            counter: AtomicU64::new(0),
            opts,
            permission_changes: Mutex::new(BTreeMap::new()),
            store: None,
        }
    }

    /// Saves every permission and kill-switch change (for example to the permissions file).
    pub fn with_permission_store(mut self, store: Arc<dyn PermissionStore>) -> Self {
        self.store = Some(store);
        self
    }

    pub fn model(&self) -> &SiteModel {
        &self.model
    }

    // ---------------------------------------------------------------------------------------
    // Authentication
    // ---------------------------------------------------------------------------------------

    /// Authenticates a principal and checks it belongs to this tenant and site. Failures are
    /// audited.
    pub async fn authenticate(&self, token: &str) -> Result<AuthenticationContext, ToolError> {
        match self.identity.authenticate(token).await {
            Ok(auth) => {
                if auth.tenant_id != self.model.tenant
                    || auth.allowed_site != self.model.site.as_str()
                {
                    let ctx = Ctx {
                        auth: &auth,
                        tool: "authenticate",
                        risk: ToolRiskTier::R0ReadMetadata,
                    };
                    self.record(
                        &ctx,
                        &[],
                        AuditOutcome::DeniedAuth,
                        "principal is not bound to this tenant and site",
                    )?;
                    return Err(ToolError::new(
                        "WRONG_SITE",
                        "this principal is not authorised for this site",
                    ));
                }
                Ok(auth)
            }
            Err(e) => {
                let bundle = self.permissions_digest();
                let _guard = self.audit_lock.lock().unwrap_or_else(|p| p.into_inner());
                self.append_sealed(
                    self.model.tenant.clone(),
                    "<unauthenticated>",
                    "authenticate",
                    ToolRiskTier::R0ReadMetadata,
                    vec![],
                    AuditOutcome::DeniedAuth,
                    &e.to_string(),
                    &bundle,
                )?;
                Err(ToolError::new(
                    "UNAUTHENTICATED",
                    "unknown or missing credential",
                ))
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // MCP tool dispatch
    // ---------------------------------------------------------------------------------------

    pub async fn call_tool(
        &self,
        auth: &AuthenticationContext,
        name: &str,
        args: Option<Value>,
    ) -> ToolResult {
        let Some(spec) = catalog::find(name) else {
            return Err(ToolError::new(
                "UNKNOWN_TOOL",
                format!("no tool named `{name}`"),
            ));
        };
        let ctx = Ctx {
            auth,
            tool: spec.name,
            risk: spec.risk,
        };
        if auth.tenant_id != self.model.tenant || auth.allowed_site != self.model.site.as_str() {
            self.record(&ctx, &[], AuditOutcome::DeniedAuth, "wrong tenant or site")?;
            return Err(ToolError::new(
                "WRONG_SITE",
                "principal is not bound to this site",
            ));
        }
        let args = args.unwrap_or_else(|| json!({}));
        match spec.id {
            ToolId::MyPermissions => self.my_permissions(&ctx),
            ToolId::ListAssets => self.list_assets(&ctx, parse(args)?),
            ToolId::ReadTags => self.read_tags(&ctx, parse(args)?).await,
            ToolId::CalculateOee => self.calculate_oee(&ctx, parse(args)?),
            ToolId::DraftWorkOrder => self.draft_work_order(&ctx, parse(args)?),
            ToolId::ProposeSetpointChange => self.propose_setpoint(&ctx, parse(args)?),
            ToolId::WriteSetpoint => self.write_setpoint(&ctx, spec, parse(args)?).await,
            ToolId::OperateEquipment => self.operate(&ctx, spec, parse(args)?).await,
            ToolId::ApplyEngineeringChange => {
                self.engineering_change(&ctx, spec, parse(args)?).await
            }
            ToolId::GetActionStatus => self.action_status(&ctx, parse(args)?),
        }
    }

    fn my_permissions(&self, ctx: &Ctx) -> ToolResult {
        let set = self.permissions_snapshot();
        let grants: Vec<_> = set
            .grants()
            .iter()
            .filter(|g| {
                g.scope.tenant == self.model.tenant
                    && g.scope.site == self.model.site
                    && g.scope
                        .subjects
                        .as_ref()
                        .is_none_or(|s| s.contains(&ctx.auth.caller_sub))
            })
            .collect();
        self.record(
            ctx,
            &[],
            AuditOutcome::Allowed,
            &format!("{} grants listed", grants.len()),
        )?;
        Ok(json!({
            "subject": ctx.auth.caller_sub,
            "tenant": self.model.tenant,
            "site": self.model.site,
            "write_kill_switch_engaged": set.write_kill_switch,
            "grants": grants,
            "note": "Safety instrumented systems are never accessible. Write tiers off unless granted.",
        }))
    }

    fn list_assets(&self, ctx: &Ctx, args: catalog::ListAssetsArgs) -> ToolResult {
        let prefix = match args.prefix {
            Some(p) => Some(self.asset_path(ctx, &p)?),
            None => None,
        };
        let mut out = Vec::new();
        for asset in self.model.assets() {
            if prefix
                .as_ref()
                .is_some_and(|p| !asset.path.matches_prefix(p))
                || self.model.is_safety_system(&asset.path)
            {
                continue;
            }
            let asset_ok = self.allowed(ctx, CapabilityTier::Observe, &asset.path, None);
            let tags: Vec<_> = asset
                .tags
                .iter()
                .filter(|t| asset_ok || self.allowed(ctx, CapabilityTier::Observe, &asset.path, Some(&t.id)))
                .map(|t| json!({"id": t.id, "unit": t.unit, "description": t.description, "writable": t.writable}))
                .collect();
            if asset_ok || !tags.is_empty() {
                out.push(
                    json!({"path": asset.path, "description": asset.description, "tags": tags}),
                );
            }
        }
        self.record(
            ctx,
            prefix.as_slice(),
            AuditOutcome::Allowed,
            &format!("{} assets listed", out.len()),
        )?;
        Ok(json!({ "assets": out }))
    }

    async fn read_tags(&self, ctx: &Ctx<'_>, args: catalog::ReadTagsArgs) -> ToolResult {
        let (asset, path) = self.known_asset(ctx, &args.asset_path)?;
        if args.tags.is_empty() || args.tags.len() > self.opts.max_tags_per_read {
            return Err(ToolError::new(
                "INVALID_ARGUMENT",
                format!("request 1 to {} tags", self.opts.max_tags_per_read),
            ));
        }
        let mut tags = Vec::new();
        for raw in &args.tags {
            let tag = self.known_tag(asset, raw)?;
            if !self.allowed(ctx, CapabilityTier::Observe, &path, Some(&tag)) {
                return self.deny(
                    ctx,
                    &path,
                    CapabilityTier::Observe,
                    &DenyReason::NoMatchingGrant,
                    Some(&tag),
                );
            }
            if !tags.contains(&tag) {
                tags.push(tag);
            }
        }
        let connector = self.connector(ctx, asset)?;
        let requested: BTreeSet<&TagId> = tags.iter().collect();
        let (values, outcome, detail) = match connector.read_batch(&self.model.tenant, &tags).await
        {
            Ok(samples) => {
                let mut by_tag: BTreeMap<TagId, TelemetrySample> = BTreeMap::new();
                let mut unrequested = 0;
                for s in samples {
                    if requested.contains(&s.tag_id) {
                        by_tag.insert(s.tag_id.clone(), s);
                    } else {
                        unrequested += 1;
                    }
                }
                let values: Vec<Value> = tags
                    .iter()
                    .map(|t| match by_tag.get(t) {
                        Some(s) => json!({
                            "tag": t, "value": s.value, "quality": s.quality,
                            "source_timestamp_ns": s.source_timestamp_ns, "unit": s.unit,
                        }),
                        None => json!({"tag": t, "value": null, "quality": "BadComm", "detail": "no value returned"}),
                    })
                    .collect();
                let detail = format!(
                    "read {} tags; {unrequested} unrequested samples dropped",
                    tags.len()
                );
                (values, AuditOutcome::Allowed, detail)
            }
            Err(e) => {
                let values = tags
                    .iter()
                    .map(|t| json!({"tag": t, "value": null, "quality": "BadComm", "detail": "connector unavailable"}))
                    .collect();
                (values, AuditOutcome::UpstreamBadComm, e.to_string())
            }
        };
        self.record(ctx, std::slice::from_ref(&path), outcome, &detail)?;
        Ok(json!({ "asset_path": path, "values": values }))
    }

    fn calculate_oee(&self, ctx: &Ctx, a: catalog::CalculateOeeArgs) -> ToolResult {
        let (_, path) = self.known_asset(ctx, &a.asset_path)?;
        self.require_allow(ctx, CapabilityTier::Analyse, &path, None)?;
        let result = compute_oee(OeeInput {
            planned_sec: a.planned_sec,
            run_sec: a.run_sec,
            ideal_cycle_sec: a.ideal_cycle_sec,
            total_count: a.total_count,
            good_count: a.good_count,
        });
        match result {
            Ok(r) => {
                self.record(
                    ctx,
                    std::slice::from_ref(&path),
                    AuditOutcome::Allowed,
                    &format!("oee={:.4}", r.oee),
                )?;
                let warning = (r.performance > 1.0).then_some(
                    "performance above 100%: the ideal cycle time or counts are probably wrong",
                );
                Ok(json!({"asset_path": path, "result": r, "warning": warning}))
            }
            Err(e) => {
                self.record(
                    ctx,
                    &[path],
                    AuditOutcome::InsufficientEvidence,
                    &e.to_string(),
                )?;
                Err(ToolError::new("INSUFFICIENT_EVIDENCE", e.to_string()))
            }
        }
    }

    fn draft_work_order(&self, ctx: &Ctx, a: catalog::DraftWorkOrderArgs) -> ToolResult {
        let (_, path) = self.known_asset(ctx, &a.asset_path)?;
        self.text(&a.title, "title", 200)?;
        self.text(&a.description, "description", self.opts.max_text_len)?;
        self.require_allow(ctx, CapabilityTier::Draft, &path, None)?;
        let id = self.next_id("draft");
        let draft = json!({
            "draft_id": id, "kind": "work_order", "asset_path": path, "title": a.title,
            "description": a.description, "priority": format!("{:?}", a.priority).to_lowercase(),
            "author": ctx.auth.caller_sub, "created_ns": self.clock.now_ns(),
        });
        self.record(
            ctx,
            &[path],
            AuditOutcome::Allowed,
            &format!("{id} created"),
        )?;
        self.drafts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(draft.clone());
        Ok(
            json!({"draft": draft, "note": "Draft only. Nothing was sent or changed; a person must review it."}),
        )
    }

    fn propose_setpoint(&self, ctx: &Ctx, a: catalog::SetpointArgs) -> ToolResult {
        let (asset, path) = self.known_asset(ctx, &a.asset_path)?;
        let tag = self.known_tag(asset, &a.tag)?;
        self.text(&a.rationale, "rationale", self.opts.max_text_len)?;
        finite(a.value)?;
        self.require_allow(ctx, CapabilityTier::Draft, &path, Some(&tag))?;
        let id = self.next_id("draft");
        let draft = json!({
            "draft_id": id, "kind": "setpoint_proposal", "asset_path": path, "tag": tag,
            "proposed_value": a.value, "rationale": a.rationale, "author": ctx.auth.caller_sub,
            "created_ns": self.clock.now_ns(),
        });
        self.record(
            ctx,
            &[path],
            AuditOutcome::Allowed,
            &format!("{id}: {tag} -> {}", a.value),
        )?;
        self.drafts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(draft.clone());
        Ok(json!({"draft": draft, "note": "Proposal only. Nothing was written to the plant."}))
    }

    async fn write_setpoint(
        &self,
        ctx: &Ctx<'_>,
        spec: &ToolSpec,
        a: catalog::SetpointArgs,
    ) -> ToolResult {
        let (asset, path) = self.known_asset(ctx, &a.asset_path)?;
        let tag = self.known_tag(asset, &a.tag)?;
        finite(a.value)?;
        self.text(&a.rationale, "rationale", self.opts.max_text_len)?;
        if !asset.tags.iter().any(|t| t.id == tag && t.writable) {
            self.record(
                ctx,
                &[path],
                AuditOutcome::DeniedSafetyInvariant,
                &format!("{tag} is not writable"),
            )?;
            return Err(ToolError::new(
                "NOT_WRITABLE",
                format!("tag `{tag}` is configured as read-only in the site model"),
            ));
        }
        // Cheap check first: no point reading the process if no grant could ever allow it.
        let first = self.decide(
            ctx,
            CapabilityTier::BoundedWrite,
            &path,
            Some(&tag),
            Some(a.value),
            None,
        );
        if let PermissionDecision::Deny { reason } = &first
            && !matches!(reason, DenyReason::OutsideEngineeringLimits { .. })
        {
            return self.deny(ctx, &path, CapabilityTier::BoundedWrite, reason, Some(&tag));
        }
        let current = self.read_current(asset, &tag).await;
        let decision = self.decide(
            ctx,
            CapabilityTier::BoundedWrite,
            &path,
            Some(&tag),
            Some(a.value),
            current,
        );
        let command = ActuationCommand::WriteSetpoint {
            tag: tag.clone(),
            value: a.value,
        };
        self.submit(ctx, spec, asset, path, command, a.rationale, decision)
            .await
    }

    async fn operate(&self, ctx: &Ctx<'_>, spec: &ToolSpec, a: catalog::OperateArgs) -> ToolResult {
        let (asset, path) = self.known_asset(ctx, &a.asset_path)?;
        self.text(&a.rationale, "rationale", self.opts.max_text_len)?;
        match &a.operation {
            sensifai_application::OperateCommand::SetMode { mode } => {
                self.text(mode, "mode", 128)?
            }
            sensifai_application::OperateCommand::AcknowledgeAlarm { alarm_id } => {
                self.text(alarm_id, "alarm_id", 128)?
            }
            _ => {}
        }
        let decision = self.decide(ctx, CapabilityTier::Operate, &path, None, None, None);
        let command = ActuationCommand::Operate(a.operation);
        self.submit(ctx, spec, asset, path, command, a.rationale, decision)
            .await
    }

    async fn engineering_change(
        &self,
        ctx: &Ctx<'_>,
        spec: &ToolSpec,
        a: catalog::EngineeringChangeArgs,
    ) -> ToolResult {
        let (asset, path) = self.known_asset(ctx, &a.asset_path)?;
        self.text(&a.description, "description", self.opts.max_text_len)?;
        let sha = a.artifact_sha256.to_ascii_lowercase();
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ToolError::new(
                "INVALID_ARGUMENT",
                "artifact_sha256 must be 64 hex characters",
            ));
        }
        let decision = self.decide(ctx, CapabilityTier::Engineer, &path, None, None, None);
        let command = ActuationCommand::EngineeringChange {
            kind: a.kind,
            artifact_sha256: sha,
            description: a.description.clone(),
        };
        self.submit(ctx, spec, asset, path, command, a.description, decision)
            .await
    }

    fn action_status(&self, ctx: &Ctx, a: catalog::ActionStatusArgs) -> ToolResult {
        self.expire_due();
        let actions = self.actions.lock().unwrap_or_else(|p| p.into_inner());
        match actions.get(&a.action_id) {
            Some(v) if v.requested_by == ctx.auth.caller_sub => {
                serde_json::to_value(v).map_err(|e| ToolError::new("INTERNAL", e.to_string()))
            }
            _ => Err(ToolError::new(
                "NOT_FOUND",
                "no action with that id was requested by you",
            )),
        }
    }

    // ---------------------------------------------------------------------------------------
    // Write-tier submission and execution
    // ---------------------------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    async fn submit(
        &self,
        ctx: &Ctx<'_>,
        spec: &ToolSpec,
        asset: &AssetConfig,
        path: AssetPath,
        command: ActuationCommand,
        rationale: String,
        decision: PermissionDecision,
    ) -> ToolResult {
        let tier = spec.tier.unwrap_or(CapabilityTier::Engineer);
        let tag = match &command {
            ActuationCommand::WriteSetpoint { tag, .. } => Some(tag.clone()),
            _ => None,
        };
        let (grant_id, mode) = match decision {
            PermissionDecision::Deny { reason } => {
                return self.deny(ctx, &path, tier, &reason, tag.as_ref());
            }
            PermissionDecision::Allow { grant_id } => (grant_id, ApprovalMode::Autonomous),
            PermissionDecision::RequireApproval { grant_id, mode } => (grant_id, mode),
        };
        let now = self.clock.now_ns();
        let id = self.next_id("act");
        let view = ActionView {
            action_id: id.clone(),
            state: ActionState::PendingApproval,
            tier,
            asset_path: path.clone(),
            command,
            rationale,
            requested_by: ctx.auth.caller_sub.clone(),
            approval_mode: mode,
            approvals_required: approvals_required(mode),
            approved_by: vec![],
            created_ns: now,
            expires_ns: now.saturating_add(self.opts.approval_ttl_ns),
            detail: format!("grant {grant_id}"),
        };
        self.actions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id.clone(), view);

        if mode == ApprovalMode::Autonomous {
            let view = self
                .execute(&id, ctx.auth, &asset.source_id, grant_id)
                .await?;
            return Ok(json!({"status": view.state, "action": view}));
        }
        self.record(
            ctx,
            &[path],
            AuditOutcome::PendingApproval,
            &format!("{id} waits for {mode:?} under grant {grant_id}"),
        )?;
        let view = self.view(&id)?;
        Ok(json!({
            "status": "pending_approval",
            "action": view,
            "note": "A person must approve this in the Ergon dashboard. Use get_action_status to follow it.",
        }))
    }

    /// Runs an action whose approvals are complete. The caller has already re-checked grants.
    async fn execute(
        &self,
        id: &str,
        actor: &AuthenticationContext,
        source_id: &SourceId,
        grant_id: String,
    ) -> Result<ActionView, ToolError> {
        let view = self.set_state(id, ActionState::Executing, None)?;
        let ctx = Ctx {
            auth: actor,
            tool: "execute_action",
            risk: risk_for(view.tier),
        };
        // Audit first: if the trail cannot be written, nothing executes.
        if let Err(e) = self.record(
            &ctx,
            std::slice::from_ref(&view.asset_path),
            AuditOutcome::Allowed,
            &format!("{id} authorised, executing"),
        ) {
            self.set_state(
                id,
                ActionState::Failed,
                Some("audit trail unavailable; not executed".into()),
            )?;
            return Err(e);
        }
        let request = ActuationRequest {
            action_id: id.to_string(),
            tenant_id: self.model.tenant.clone(),
            asset_path: view.asset_path.clone(),
            source_id: source_id.clone(),
            command: view.command.clone(),
            requested_by: view.requested_by.clone(),
            approved_by: view.approved_by.clone(),
            grant_id,
        };
        match self.actuator.execute(&request).await {
            Ok(receipt) => {
                let post = self.post_check(&view).await;
                let detail = format!("{}; post-check: {post}", receipt.detail);
                self.record(
                    &ctx,
                    std::slice::from_ref(&view.asset_path),
                    AuditOutcome::Executed,
                    &format!("{id}: {detail}"),
                )?;
                self.set_state(id, ActionState::Executed, Some(detail))
            }
            Err(e) => {
                self.record(
                    &ctx,
                    std::slice::from_ref(&view.asset_path),
                    AuditOutcome::ExecutionFailed,
                    &format!("{id}: {e}"),
                )?;
                self.set_state(id, ActionState::Failed, Some(e.to_string()))
            }
        }
    }

    /// After a setpoint write, reads the tag back and reports whether it holds the new value.
    async fn post_check(&self, view: &ActionView) -> &'static str {
        let ActionView {
            command: ActuationCommand::WriteSetpoint { tag, value },
            asset_path,
            ..
        } = view
        else {
            return "not applicable";
        };
        let Some(asset) = self.model.asset(asset_path) else {
            return "unavailable";
        };
        match self.read_current(asset, tag).await {
            Some(v) if (v - value).abs() <= 1e-6 * value.abs().max(1.0) => "verified",
            Some(_) => "MISMATCH (value read back differs; investigate)",
            None => "unavailable",
        }
    }

    // ---------------------------------------------------------------------------------------
    // Dashboard API (not exposed over MCP)
    // ---------------------------------------------------------------------------------------

    pub fn pending_actions(
        &self,
        actor: &AuthenticationContext,
    ) -> Result<Vec<ActionView>, ToolError> {
        self.require_role(actor, &[roles::APPROVER, roles::ADMIN])?;
        self.expire_due();
        Ok(self
            .actions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .filter(|v| v.state == ActionState::PendingApproval)
            .cloned()
            .collect())
    }

    /// Records an approval. When enough people have approved, the action is re-checked against
    /// the current grants and values and then executed.
    pub async fn approve(
        &self,
        actor: &AuthenticationContext,
        id: &str,
    ) -> Result<ActionView, ToolError> {
        self.require_role(actor, &[roles::APPROVER])?;
        self.expire_due();
        let view = self.view(id)?;
        if view.state != ActionState::PendingApproval {
            return Err(ToolError::new(
                "INVALID_STATE",
                format!("action is {:?}", view.state),
            ));
        }
        if view.requested_by == actor.caller_sub {
            return Err(ToolError::new(
                "FORBIDDEN",
                "the requester cannot approve their own action",
            ));
        }
        if view.approved_by.contains(&actor.caller_sub) {
            return Err(ToolError::new(
                "FORBIDDEN",
                "each approval must come from a different person",
            ));
        }
        let ctx = Ctx {
            auth: actor,
            tool: "approve_action",
            risk: risk_for(view.tier),
        };
        let view = {
            let mut actions = self.actions.lock().unwrap_or_else(|p| p.into_inner());
            let v = actions.get_mut(id).ok_or_else(not_found)?;
            v.approved_by.push(actor.caller_sub.clone());
            v.clone()
        };
        self.record(
            &ctx,
            std::slice::from_ref(&view.asset_path),
            AuditOutcome::ApprovalRecorded,
            &format!(
                "{id} approved ({}/{})",
                view.approved_by.len(),
                view.approvals_required
            ),
        )?;
        if view.approved_by.len() < view.approvals_required {
            return Ok(view);
        }

        // Re-check with the grants, kill switch and process values as they are *now*.
        let asset = self.model.asset(&view.asset_path).ok_or_else(not_found)?;
        let requester = AuthenticationContext {
            caller_sub: view.requested_by.clone(),
            ..actor.clone()
        };
        let rctx = Ctx {
            auth: &requester,
            tool: "execute_action",
            risk: risk_for(view.tier),
        };
        let decision = match &view.command {
            ActuationCommand::WriteSetpoint { tag, value } => {
                let current = self.read_current(asset, tag).await;
                self.decide(
                    &rctx,
                    view.tier,
                    &view.asset_path,
                    Some(tag),
                    Some(*value),
                    current,
                )
            }
            _ => self.decide(&rctx, view.tier, &view.asset_path, None, None, None),
        };
        let grant_id = match decision {
            PermissionDecision::Deny { reason } => {
                let detail = format!(
                    "re-check at execution failed: {}",
                    deny_message(&reason, view.tier, &view.asset_path, None)
                );
                self.record(
                    &ctx,
                    std::slice::from_ref(&view.asset_path),
                    AuditOutcome::DeniedPermission,
                    &format!("{id}: {detail}"),
                )?;
                return self.set_state(id, ActionState::Denied, Some(detail));
            }
            PermissionDecision::RequireApproval { mode, .. }
                if approvals_required(mode) > view.approved_by.len() =>
            {
                // The grant became stricter while waiting: collect the extra approvals.
                let mut actions = self.actions.lock().unwrap_or_else(|p| p.into_inner());
                let v = actions.get_mut(id).ok_or_else(not_found)?;
                v.approval_mode = mode;
                v.approvals_required = approvals_required(mode);
                return Ok(v.clone());
            }
            PermissionDecision::RequireApproval { grant_id, .. }
            | PermissionDecision::Allow { grant_id } => grant_id,
        };
        self.execute(id, actor, &asset.source_id, grant_id).await
    }

    pub fn reject(
        &self,
        actor: &AuthenticationContext,
        id: &str,
        reason: &str,
    ) -> Result<ActionView, ToolError> {
        self.require_role(actor, &[roles::APPROVER, roles::ADMIN])?;
        let view = self.view(id)?;
        if view.state != ActionState::PendingApproval {
            return Err(ToolError::new(
                "INVALID_STATE",
                format!("action is {:?}", view.state),
            ));
        }
        let ctx = Ctx {
            auth: actor,
            tool: "reject_action",
            risk: risk_for(view.tier),
        };
        self.record(
            &ctx,
            std::slice::from_ref(&view.asset_path),
            AuditOutcome::ApprovalRejected,
            &format!("{id}: {reason}"),
        )?;
        self.set_state(
            id,
            ActionState::Rejected,
            Some(format!("rejected by {}: {reason}", actor.caller_sub)),
        )
    }

    /// Engaging needs approver or admin rights; releasing needs admin rights.
    ///
    /// Engaging takes effect in memory first (it must never be blocked by a disk problem) and
    /// is then saved; releasing is saved first and only then takes effect.
    pub fn set_kill_switch(
        &self,
        actor: &AuthenticationContext,
        engaged: bool,
    ) -> Result<(), ToolError> {
        if engaged {
            self.require_role(actor, &[roles::APPROVER, roles::ADMIN])?;
        } else {
            self.require_role(actor, &[roles::ADMIN])?;
        }
        let ctx = Ctx {
            auth: actor,
            tool: "set_kill_switch",
            risk: ToolRiskTier::W5Engineer,
        };
        self.record(
            &ctx,
            &[],
            AuditOutcome::AdminChange,
            &format!("write kill switch engaged={engaged}"),
        )?;
        let mut next = self.permissions_snapshot();
        next.write_kill_switch = engaged;
        if engaged {
            self.permissions
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .write_kill_switch = true;
            if let Err(e) = self.persist(&next) {
                eprintln!("ergon-mcp: kill switch engaged but not saved: {e}");
            }
        } else {
            self.persist(&next)?;
            self.permissions
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .write_kill_switch = false;
        }
        Ok(())
    }

    /// Proposes a new permission set (admin only).
    ///
    /// Changes that add or widen a write-tier grant need a second, different admin
    /// (ADR-016, rule 7) and wait in a queue. Changes that only remove or narrow write grants,
    /// or touch read tiers only, apply at once. The kill-switch state is never changed here.
    pub fn replace_permissions(
        &self,
        actor: &AuthenticationContext,
        set: PermissionSet,
    ) -> Result<PermissionChangeOutcome, ToolError> {
        self.replace_permissions_with_summary(actor, set, "")
    }

    pub fn replace_permissions_with_summary(
        &self,
        actor: &AuthenticationContext,
        set: PermissionSet,
        summary: &str,
    ) -> Result<PermissionChangeOutcome, ToolError> {
        self.require_role(actor, &[roles::ADMIN])?;
        if summary.chars().count() > self.opts.max_text_len {
            return Err(ToolError::new("INVALID_ARGUMENT", "summary is too long"));
        }
        for g in set.grants() {
            if g.scope.tenant != self.model.tenant || g.scope.site != self.model.site {
                return Err(ToolError::new(
                    "INVALID_ARGUMENT",
                    format!("grant `{}` is for another tenant or site", g.grant_id),
                ));
            }
        }
        let current = self.permissions_snapshot();
        let added_write: Vec<String> = set
            .grants()
            .iter()
            .filter(|g| g.tier.is_write() && !current.grants().contains(g))
            .map(|g| g.grant_id.clone())
            .collect();
        let ctx = Ctx {
            auth: actor,
            tool: "replace_permissions",
            risk: ToolRiskTier::W5Engineer,
        };
        if added_write.is_empty() {
            self.apply_permissions(&ctx, set, &format!("applied directly: {summary}"))?;
            return Ok(PermissionChangeOutcome::Applied {
                digest: self.permissions_digest(),
            });
        }
        let now = self.clock.now_ns();
        let id = self.next_id("perm");
        let change = PendingPermissionChange {
            change_id: id.clone(),
            proposed_by: actor.caller_sub.clone(),
            summary: summary.to_string(),
            added_or_widened_write_grants: added_write,
            proposed_ns: now,
            expires_ns: now.saturating_add(24 * 3600 * 1_000_000_000),
            permissions: set,
        };
        self.record(
            &ctx,
            &[],
            AuditOutcome::PendingApproval,
            &format!(
                "{id} proposed; adds or widens write grants {:?}: {summary}",
                change.added_or_widened_write_grants
            ),
        )?;
        self.permission_changes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id.clone(), change.clone());
        Ok(PermissionChangeOutcome::PendingSecondAdmin { change })
    }

    pub fn pending_permission_changes(
        &self,
        actor: &AuthenticationContext,
    ) -> Result<Vec<PendingPermissionChange>, ToolError> {
        self.require_role(actor, &[roles::APPROVER, roles::ADMIN])?;
        let now = self.clock.now_ns();
        let mut changes = self
            .permission_changes
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        changes.retain(|_, c| c.expires_ns > now);
        Ok(changes.values().cloned().collect())
    }

    /// A second admin confirms a pending permission change; it then applies.
    pub fn approve_permission_change(
        &self,
        actor: &AuthenticationContext,
        id: &str,
    ) -> Result<String, ToolError> {
        self.require_role(actor, &[roles::ADMIN])?;
        let change = self
            .pending_permission_changes(actor)?
            .into_iter()
            .find(|c| c.change_id == id)
            .ok_or_else(|| ToolError::new("NOT_FOUND", "no such pending permission change"))?;
        if change.proposed_by == actor.caller_sub {
            return Err(ToolError::new(
                "FORBIDDEN",
                "a different admin must confirm this change",
            ));
        }
        let ctx = Ctx {
            auth: actor,
            tool: "approve_permission_change",
            risk: ToolRiskTier::W5Engineer,
        };
        self.apply_permissions(
            &ctx,
            change.permissions,
            &format!("{id} proposed by {} confirmed", change.proposed_by),
        )?;
        self.permission_changes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(id);
        Ok(self.permissions_digest())
    }

    pub fn reject_permission_change(
        &self,
        actor: &AuthenticationContext,
        id: &str,
    ) -> Result<(), ToolError> {
        self.require_role(actor, &[roles::ADMIN])?;
        let removed = self
            .permission_changes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(id);
        if removed.is_none() {
            return Err(ToolError::new(
                "NOT_FOUND",
                "no such pending permission change",
            ));
        }
        let ctx = Ctx {
            auth: actor,
            tool: "reject_permission_change",
            risk: ToolRiskTier::W5Engineer,
        };
        self.record(&ctx, &[], AuditOutcome::ApprovalRejected, id)
    }

    /// Current permission set (approvers and admins).
    pub fn permissions_for(
        &self,
        actor: &AuthenticationContext,
    ) -> Result<PermissionSet, ToolError> {
        self.require_role(actor, &[roles::APPROVER, roles::ADMIN])?;
        Ok(self.permissions_snapshot())
    }

    /// Every action requested in this process, newest first (approvers and admins).
    pub fn actions(&self, actor: &AuthenticationContext) -> Result<Vec<ActionView>, ToolError> {
        self.require_role(actor, &[roles::APPROVER, roles::ADMIN])?;
        self.expire_due();
        let mut all: Vec<ActionView> = self
            .actions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .cloned()
            .collect();
        all.sort_by(|a, b| {
            b.created_ns
                .cmp(&a.created_ns)
                .then(b.action_id.cmp(&a.action_id))
        });
        Ok(all)
    }

    /// The most recent audit records, newest first (approvers and admins).
    pub fn audit_tail(
        &self,
        actor: &AuthenticationContext,
        limit: usize,
    ) -> Result<Vec<AuditRecord>, ToolError> {
        self.require_role(actor, &[roles::APPROVER, roles::ADMIN])?;
        let records = self
            .audit
            .records()
            .map_err(|e| ToolError::new("AUDIT_FAILURE", e.to_string()))?;
        Ok(records.into_iter().rev().take(limit).collect())
    }

    /// Saves (when a store is configured), audits, then applies a permission set.
    fn apply_permissions(
        &self,
        ctx: &Ctx,
        mut set: PermissionSet,
        detail: &str,
    ) -> Result<(), ToolError> {
        let old = self.permissions_digest();
        set.write_kill_switch = self.permissions_snapshot().write_kill_switch;
        let new = digest(&set);
        self.persist(&set)?;
        self.record_with_bundle(
            ctx,
            &[],
            AuditOutcome::AdminChange,
            &format!("permissions {old} -> {new}; {detail}"),
            &old,
        )?;
        let mut current = self.permissions.write().unwrap_or_else(|p| p.into_inner());
        set.write_kill_switch = current.write_kill_switch;
        *current = set;
        Ok(())
    }

    fn persist(&self, set: &PermissionSet) -> Result<(), ToolError> {
        match &self.store {
            Some(store) => store
                .save(set)
                .map_err(|e| ToolError::new("PERSIST_FAILED", e)),
            None => Ok(()),
        }
    }

    // ---------------------------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------------------------

    fn permissions_snapshot(&self) -> PermissionSet {
        self.permissions
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn permissions_digest(&self) -> String {
        digest(&self.permissions_snapshot())
    }

    fn decide(
        &self,
        ctx: &Ctx,
        tier: CapabilityTier,
        path: &AssetPath,
        tag: Option<&TagId>,
        proposed: Option<f64>,
        current: Option<f64>,
    ) -> PermissionDecision {
        let action = RequestedAction {
            subject: ctx.auth.caller_sub.clone(),
            tenant: self.model.tenant.clone(),
            site: self.model.site.clone(),
            asset_path: path.clone(),
            tag: tag.cloned(),
            tier,
            targets_safety_system: self.model.is_safety_system(path),
            proposed_value: proposed,
            current_value: current,
            now_ns: self.clock.now_ns(),
        };
        self.permissions
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .evaluate(&action)
    }

    fn allowed(
        &self,
        ctx: &Ctx,
        tier: CapabilityTier,
        path: &AssetPath,
        tag: Option<&TagId>,
    ) -> bool {
        matches!(
            self.decide(ctx, tier, path, tag, None, None),
            PermissionDecision::Allow { .. }
        )
    }

    /// For read tiers: must be allowed outright (approval modes only exist on write tiers).
    fn require_allow(
        &self,
        ctx: &Ctx,
        tier: CapabilityTier,
        path: &AssetPath,
        tag: Option<&TagId>,
    ) -> Result<(), ToolError> {
        match self.decide(ctx, tier, path, tag, None, None) {
            PermissionDecision::Allow { .. } => Ok(()),
            PermissionDecision::Deny { reason } => {
                self.deny(ctx, path, tier, &reason, tag).map(|_| ())
            }
            PermissionDecision::RequireApproval { .. } => self
                .deny(ctx, path, tier, &DenyReason::NoMatchingGrant, tag)
                .map(|_| ()),
        }
    }

    fn deny(
        &self,
        ctx: &Ctx,
        path: &AssetPath,
        tier: CapabilityTier,
        reason: &DenyReason,
        tag: Option<&TagId>,
    ) -> ToolResult {
        let outcome = match reason {
            DenyReason::SafetySystemNeverPermitted => AuditOutcome::DeniedSafetyInvariant,
            _ => AuditOutcome::DeniedPermission,
        };
        let msg = deny_message(reason, tier, path, tag);
        self.record(ctx, std::slice::from_ref(path), outcome, &msg)?;
        let code = match reason {
            DenyReason::SafetySystemNeverPermitted => "SAFETY_SYSTEM",
            DenyReason::KillSwitchEngaged => "KILL_SWITCH_ENGAGED",
            DenyReason::NoMatchingGrant => "PERMISSION_DENIED",
            DenyReason::OutsideEngineeringLimits { .. } => "OUTSIDE_ENGINEERING_LIMITS",
        };
        Err(ToolError::new(code, msg))
    }

    fn asset_path(&self, ctx: &Ctx, raw: &str) -> Result<AssetPath, ToolError> {
        let path =
            AssetPath::parse(raw).map_err(|e| ToolError::new("INVALID_ARGUMENT", e.to_string()))?;
        if self.model.is_safety_system(&path) {
            self.record(
                ctx,
                std::slice::from_ref(&path),
                AuditOutcome::DeniedSafetyInvariant,
                "safety system requested",
            )?;
            return Err(ToolError::new(
                "SAFETY_SYSTEM",
                format!("`{path}` is a safety system; it is never accessible to the agent"),
            ));
        }
        Ok(path)
    }

    fn known_asset(&self, ctx: &Ctx, raw: &str) -> Result<(&AssetConfig, AssetPath), ToolError> {
        let path = self.asset_path(ctx, raw)?;
        let asset = self.model.asset(&path).ok_or_else(|| {
            ToolError::new(
                "UNKNOWN_ASSET",
                format!("`{path}` is not in the site model; use list_assets"),
            )
        })?;
        Ok((asset, path))
    }

    fn known_tag(&self, asset: &AssetConfig, raw: &str) -> Result<TagId, ToolError> {
        let tag = TagId::new(raw).map_err(|e| ToolError::new("INVALID_ARGUMENT", e.to_string()))?;
        if !asset.tags.iter().any(|t| t.id == tag) {
            return Err(ToolError::new(
                "UNKNOWN_TAG",
                format!("`{tag}` is not a tag of `{}`; use list_assets", asset.path),
            ));
        }
        Ok(tag)
    }

    fn connector(
        &self,
        ctx: &Ctx,
        asset: &AssetConfig,
    ) -> Result<&Arc<dyn ConnectorPort>, ToolError> {
        match self.connectors.get(&asset.source_id) {
            Some(c) => Ok(c),
            None => {
                self.record(
                    ctx,
                    std::slice::from_ref(&asset.path),
                    AuditOutcome::UpstreamBadComm,
                    "no connector for source",
                )?;
                Err(ToolError::new(
                    "CONNECTOR_UNAVAILABLE",
                    format!("no connector is running for source `{}`", asset.source_id),
                ))
            }
        }
    }

    /// Fresh, Good-quality numeric value of one tag, or `None`.
    async fn read_current(&self, asset: &AssetConfig, tag: &TagId) -> Option<f64> {
        let connector = self.connectors.get(&asset.source_id)?;
        let samples = connector
            .read_batch(&self.model.tenant, std::slice::from_ref(tag))
            .await
            .ok()?;
        samples
            .into_iter()
            .find(|s| &s.tag_id == tag && s.quality.is_good())
            .and_then(|s| match s.value {
                TypedValue::F64(v) if v.is_finite() => Some(v),
                TypedValue::I64(v) => Some(v as f64),
                _ => None,
            })
    }

    fn text(&self, s: &str, field: &str, max: usize) -> Result<(), ToolError> {
        if s.trim().is_empty() || s.chars().count() > max {
            return Err(ToolError::new(
                "INVALID_ARGUMENT",
                format!("`{field}` must be 1 to {max} characters"),
            ));
        }
        Ok(())
    }

    fn require_role(
        &self,
        actor: &AuthenticationContext,
        any_of: &[&str],
    ) -> Result<(), ToolError> {
        let bound =
            actor.tenant_id == self.model.tenant && actor.allowed_site == self.model.site.as_str();
        if bound && actor.roles.iter().any(|r| any_of.contains(&r.as_str())) {
            Ok(())
        } else {
            Err(ToolError::new(
                "FORBIDDEN",
                format!("requires one of the roles {any_of:?} at this site"),
            ))
        }
    }

    fn next_id(&self, prefix: &str) -> String {
        format!(
            "{prefix}-{:06}",
            self.counter.fetch_add(1, Ordering::SeqCst) + 1
        )
    }

    fn view(&self, id: &str) -> Result<ActionView, ToolError> {
        self.actions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id)
            .cloned()
            .ok_or_else(not_found)
    }

    fn set_state(
        &self,
        id: &str,
        state: ActionState,
        detail: Option<String>,
    ) -> Result<ActionView, ToolError> {
        let mut actions = self.actions.lock().unwrap_or_else(|p| p.into_inner());
        let v = actions.get_mut(id).ok_or_else(not_found)?;
        v.state = state;
        if let Some(d) = detail {
            v.detail = d;
        }
        Ok(v.clone())
    }

    fn expire_due(&self) {
        let now = self.clock.now_ns();
        let expired: Vec<ActionView> = {
            let mut actions = self.actions.lock().unwrap_or_else(|p| p.into_inner());
            actions
                .values_mut()
                .filter(|v| v.state == ActionState::PendingApproval && now >= v.expires_ns)
                .map(|v| {
                    v.state = ActionState::Expired;
                    v.detail = "approval window elapsed".into();
                    v.clone()
                })
                .collect()
        };
        let bundle = self.permissions_digest();
        for v in expired {
            let _guard = self.audit_lock.lock().unwrap_or_else(|p| p.into_inner());
            let _ = self.append_sealed(
                self.model.tenant.clone(),
                &v.requested_by,
                "expire_action",
                risk_for(v.tier),
                vec![v.asset_path.clone()],
                AuditOutcome::ApprovalExpired,
                &v.action_id,
                &bundle,
            );
        }
    }

    fn record(
        &self,
        ctx: &Ctx,
        assets: &[AssetPath],
        outcome: AuditOutcome,
        detail: &str,
    ) -> Result<(), ToolError> {
        let bundle = self.permissions_digest();
        self.record_with_bundle(ctx, assets, outcome, detail, &bundle)
    }

    fn record_with_bundle(
        &self,
        ctx: &Ctx,
        assets: &[AssetPath],
        outcome: AuditOutcome,
        detail: &str,
        bundle: &str,
    ) -> Result<(), ToolError> {
        let _guard = self.audit_lock.lock().unwrap_or_else(|p| p.into_inner());
        self.append_sealed(
            ctx.auth.tenant_id.clone(),
            &ctx.auth.caller_sub,
            ctx.tool,
            ctx.risk,
            assets.to_vec(),
            outcome,
            detail,
            bundle,
        )
    }

    /// Caller must hold `audit_lock` and must NOT hold the permissions lock
    /// (lock order is always permissions, then audit).
    #[allow(clippy::too_many_arguments)]
    fn append_sealed(
        &self,
        tenant: sensifai_domain::TenantId,
        caller: &str,
        tool: &str,
        risk: ToolRiskTier,
        assets: Vec<AssetPath>,
        outcome: AuditOutcome,
        detail: &str,
        bundle: &str,
    ) -> Result<(), ToolError> {
        let fail =
            |e: sensifai_application::AppError| ToolError::new("AUDIT_FAILURE", e.to_string());
        let existing = self.audit.records().map_err(fail)?;
        let prev = existing
            .last()
            .map(|r| r.record_sha256.clone())
            .unwrap_or_else(|| AuditRecord::GENESIS_HASH.to_string());
        let rec = AuditRecord::seal(
            tenant,
            existing.len() as u64 + 1,
            prev,
            self.clock.now_ns(),
            caller,
            tool,
            risk,
            assets,
            bundle,
            outcome,
            detail,
        );
        self.audit.append(rec).map_err(fail)
    }
}

fn parse<T: DeserializeOwned>(args: Value) -> Result<T, ToolError> {
    serde_json::from_value(args).map_err(|e| ToolError::new("INVALID_ARGUMENT", e.to_string()))
}

fn finite(v: f64) -> Result<(), ToolError> {
    if v.is_finite() {
        Ok(())
    } else {
        Err(ToolError::new(
            "INVALID_ARGUMENT",
            "value must be a finite number",
        ))
    }
}

fn not_found() -> ToolError {
    ToolError::new("NOT_FOUND", "no such action")
}

fn approvals_required(mode: ApprovalMode) -> usize {
    match mode {
        ApprovalMode::Autonomous => 0,
        ApprovalMode::HumanApproval => 1,
        ApprovalMode::TwoPersonApproval => 2,
    }
}

fn risk_for(tier: CapabilityTier) -> ToolRiskTier {
    match tier {
        CapabilityTier::Observe => ToolRiskTier::R1ReadAggregate,
        CapabilityTier::Analyse => ToolRiskTier::R1ReadAggregate,
        CapabilityTier::Draft => ToolRiskTier::R2ReportDraft,
        CapabilityTier::BoundedWrite => ToolRiskTier::W3BoundedWrite,
        CapabilityTier::Operate => ToolRiskTier::W4Operate,
        CapabilityTier::Engineer => ToolRiskTier::W5Engineer,
    }
}

fn digest(set: &PermissionSet) -> String {
    let bytes = serde_json::to_vec(set).unwrap_or_default();
    format!("perm-{}", &hex::encode(Sha256::digest(bytes))[..16])
}

fn deny_message(
    reason: &DenyReason,
    tier: CapabilityTier,
    path: &AssetPath,
    tag: Option<&TagId>,
) -> String {
    let target = match tag {
        Some(t) => format!("`{path}` tag `{t}`"),
        None => format!("`{path}`"),
    };
    match reason {
        DenyReason::SafetySystemNeverPermitted => {
            format!("{target} is a safety system; it is never accessible to the agent")
        }
        DenyReason::KillSwitchEngaged => {
            "the site's write kill switch is engaged; all write actions are blocked".into()
        }
        DenyReason::NoMatchingGrant => format!(
            "no current grant gives you the {tier:?} permission on {target}. A site administrator \
             can grant it in the Ergon dashboard."
        ),
        DenyReason::OutsideEngineeringLimits { detail } => {
            format!("outside the engineering limits of your {tier:?} grant on {target}: {detail}")
        }
    }
}
