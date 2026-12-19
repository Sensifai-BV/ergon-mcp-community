#![forbid(unsafe_code)]
//! Ergon MCP gateway (ADR-016, ADR-018).
//!
//! An MCP server that lets an AI agent work on an industrial site like an engineer would,
//! strictly within the permissions the customer grants: every tool call is authenticated,
//! checked by the deterministic permission engine with server-side facts, audited in a hash
//! chain before it runs, and (for write tiers) executed only through an `ActuatorPort`,
//! immediately or after human approval.

pub mod audit_file;
pub mod catalog;
pub mod dashboard;
pub mod gateway;
pub mod identity;
pub mod live;
pub mod mcp;
pub mod model;
pub mod simulation;

pub use audit_file::JsonlAuditLedger;
pub use gateway::{
    ActionState, ActionView, Clock, FilePermissionStore, Gateway, GatewayDeps, GatewayOptions,
    PendingPermissionChange, PermissionChangeOutcome, PermissionStore, SystemClock, ToolError,
    ToolResult, roles,
};
pub use identity::{HashedTokenIdentityProvider, PrincipalEntry};
pub use mcp::{ErgonMcpServer, tool_list};
pub use model::{AssetConfig, SiteModel, SiteModelConfig, TagConfig};
