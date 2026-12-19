//! The agent's tool catalogue. Every tool declares the capability tier it needs, so the
//! permission engine, not the tool code, decides whether it may run.

use schemars::JsonSchema;
use serde::Deserialize;

use sensifai_application::{EngineeringChangeKind, OperateCommand};
use sensifai_domain::{CapabilityTier, ToolRiskTier};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolId {
    MyPermissions,
    ListAssets,
    ReadTags,
    CalculateOee,
    DraftWorkOrder,
    ProposeSetpointChange,
    WriteSetpoint,
    OperateEquipment,
    ApplyEngineeringChange,
    GetActionStatus,
}

pub struct ToolSpec {
    pub id: ToolId,
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    /// Tier the permission engine checks. `None` = information about the caller's own
    /// permissions and actions, always available to an authenticated principal.
    pub tier: Option<CapabilityTier>,
    pub risk: ToolRiskTier,
    pub schema: fn() -> serde_json::Value,
}

fn schema<T: JsonSchema>() -> serde_json::Value {
    serde_json::to_value(schemars::schema_for!(T)).unwrap_or_else(|_| serde_json::json!({}))
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoArgs {}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListAssetsArgs {
    /// Only list assets under this ISA-95 path prefix (for example `gent/line2`).
    #[serde(default)]
    pub prefix: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadTagsArgs {
    /// Asset path as returned by `list_assets`.
    pub asset_path: String,
    /// Tag ids of that asset (1 to 100).
    pub tags: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CalculateOeeArgs {
    pub asset_path: String,
    /// Planned production time in seconds.
    pub planned_sec: f64,
    /// Actual run time in seconds.
    pub run_sec: f64,
    /// Ideal cycle time per unit in seconds.
    pub ideal_cycle_sec: f64,
    pub total_count: i64,
    pub good_count: i64,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    Low,
    Medium,
    High,
    Urgent,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DraftWorkOrderArgs {
    pub asset_path: String,
    pub title: String,
    pub description: String,
    pub priority: Priority,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetpointArgs {
    pub asset_path: String,
    pub tag: String,
    pub value: f64,
    /// Why the change is needed. Recorded in the audit trail and shown to approvers.
    pub rationale: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OperateArgs {
    pub asset_path: String,
    #[schemars(with = "OperateCommandSchema")]
    pub operation: OperateCommand,
    pub rationale: String,
}

/// Schema mirror of `OperateCommand` (the application type carries no schemars derive).
#[derive(JsonSchema)]
#[serde(rename_all = "snake_case", tag = "command")]
#[allow(dead_code)]
enum OperateCommandSchema {
    Start,
    Stop,
    Reset,
    SetMode { mode: String },
    AcknowledgeAlarm { alarm_id: String },
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EngineeringChangeArgs {
    pub asset_path: String,
    #[schemars(with = "EngineeringChangeKindSchema")]
    pub kind: EngineeringChangeKind,
    /// SHA-256 (64 hex characters) of the program, firmware or configuration to apply.
    pub artifact_sha256: String,
    pub description: String,
}

#[derive(JsonSchema)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)]
enum EngineeringChangeKindSchema {
    PlcLogic,
    Firmware,
    Configuration,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ActionStatusArgs {
    pub action_id: String,
}

pub static TOOLS: &[ToolSpec] = &[
    ToolSpec {
        id: ToolId::MyPermissions,
        name: "my_permissions",
        title: "What am I allowed to do?",
        description: "Lists the capabilities the customer has granted to you at this site \
            (tier, asset scope, tags, time window, approval mode) and whether the write kill \
            switch is engaged. Call this first to plan within your permissions.",
        tier: None,
        risk: ToolRiskTier::R0ReadMetadata,
        schema: schema::<NoArgs>,
    },
    ToolSpec {
        id: ToolId::ListAssets,
        name: "list_assets",
        title: "List assets",
        description: "Lists the plant assets you may observe, with their tags, units and \
            whether each tag is writable. Needs the Observe permission.",
        tier: Some(CapabilityTier::Observe),
        risk: ToolRiskTier::R0ReadMetadata,
        schema: schema::<ListAssetsArgs>,
    },
    ToolSpec {
        id: ToolId::ReadTags,
        name: "read_tags",
        title: "Read live values",
        description: "Reads current values of up to 100 tags of one asset, each with data \
            quality and timestamps. Bad or stale data is reported as such, never as zero. \
            Needs the Observe permission.",
        tier: Some(CapabilityTier::Observe),
        risk: ToolRiskTier::R1ReadAggregate,
        schema: schema::<ReadTagsArgs>,
    },
    ToolSpec {
        id: ToolId::CalculateOee,
        name: "calculate_oee",
        title: "Calculate OEE",
        description: "Deterministic OEE = availability x performance x quality for an asset. \
            Needs the Analyse permission.",
        tier: Some(CapabilityTier::Analyse),
        risk: ToolRiskTier::R1ReadAggregate,
        schema: schema::<CalculateOeeArgs>,
    },
    ToolSpec {
        id: ToolId::DraftWorkOrder,
        name: "draft_work_order",
        title: "Draft a work order",
        description: "Creates a work-order draft for a human to review. Changes nothing in \
            the plant. Needs the Draft permission.",
        tier: Some(CapabilityTier::Draft),
        risk: ToolRiskTier::R2ReportDraft,
        schema: schema::<DraftWorkOrderArgs>,
    },
    ToolSpec {
        id: ToolId::ProposeSetpointChange,
        name: "propose_setpoint_change",
        title: "Propose a setpoint change",
        description: "Records a proposed setpoint change for a human to apply. Changes \
            nothing in the plant. Needs the Draft permission.",
        tier: Some(CapabilityTier::Draft),
        risk: ToolRiskTier::R2ReportDraft,
        schema: schema::<SetpointArgs>,
    },
    ToolSpec {
        id: ToolId::WriteSetpoint,
        name: "write_setpoint",
        title: "Write a setpoint",
        description: "Writes a new value to a writable tag, within the engineering limits of \
            your grant (range and maximum step from the current value). Depending on the grant \
            it runs at once or waits for human approval; use get_action_status to follow it. \
            Needs the BoundedWrite permission.",
        tier: Some(CapabilityTier::BoundedWrite),
        risk: ToolRiskTier::W3BoundedWrite,
        schema: schema::<SetpointArgs>,
    },
    ToolSpec {
        id: ToolId::OperateEquipment,
        name: "operate_equipment",
        title: "Operate equipment",
        description: "Starts, stops or resets equipment, changes its mode or acknowledges an \
            alarm. Depending on the grant it runs at once or waits for human approval. Needs \
            the Operate permission.",
        tier: Some(CapabilityTier::Operate),
        risk: ToolRiskTier::W4Operate,
        schema: schema::<OperateArgs>,
    },
    ToolSpec {
        id: ToolId::ApplyEngineeringChange,
        name: "apply_engineering_change",
        title: "Apply an engineering change",
        description: "Requests a PLC logic, firmware or configuration change identified by the \
            SHA-256 of its artifact. Always needs approval by two people. Needs the Engineer \
            permission.",
        tier: Some(CapabilityTier::Engineer),
        risk: ToolRiskTier::W5Engineer,
        schema: schema::<EngineeringChangeArgs>,
    },
    ToolSpec {
        id: ToolId::GetActionStatus,
        name: "get_action_status",
        title: "Get action status",
        description: "Shows the status of an action you requested: pending approval, \
            approved, executed, failed, rejected or expired.",
        tier: None,
        risk: ToolRiskTier::R0ReadMetadata,
        schema: schema::<ActionStatusArgs>,
    },
];

pub fn find(name: &str) -> Option<&'static ToolSpec> {
    TOOLS.iter().find(|t| t.name == name)
}
