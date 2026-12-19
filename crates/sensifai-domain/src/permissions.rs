//! Customer-managed agent permission model (ADR-016).
//!
//! The agent may do anything an engineer can do, **only** within grants issued by the customer
//! from the access-management dashboard. This module is the pure, deterministic decision core:
//! no I/O, no clock, no LLM. The policy engine and edge protocol guards enforce its decisions.
//!
//! Invariants (tested below):
//! - Safety instrumented systems are never permitted: no grant, tier or mode can change that.
//! - Deny by default: an action needs a grant whose tier, tenant, site, asset prefix, optional
//!   tag set and validity window all match.
//! - Grants are per-tier and not cumulative: an `Engineer` grant does not imply `Operate`.
//! - `BoundedWrite` grants must carry engineering limits, and every proposed value is checked.
//! - `Engineer` actions always need at least two-person approval.
//! - The site kill switch revokes every write-capable tier (`BoundedWrite`, `Operate`,
//!   `Engineer`) instantly. Read tiers keep working.
//!
//! Note: writes are still structurally blocked at the connector contract until the write path
//! and its safety case land (see ADR-016 status). This model is the gate they will pass through.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{AssetPath, DomainError, SiteId, TagId, TenantId};

/// What the agent is trying to do, from least to most consequential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CapabilityTier {
    /// Read tags, alarms, history and metadata.
    Observe,
    /// Deterministic analytics, reports, root-cause analysis.
    Analyse,
    /// Proposals and drafts (setpoint suggestions, work orders) for a human to act on.
    Draft,
    /// Setpoint and parameter writes within configured engineering limits.
    BoundedWrite,
    /// Start/stop, mode changes, alarm acknowledgement.
    Operate,
    /// PLC logic download, firmware and configuration updates.
    Engineer,
}

impl CapabilityTier {
    /// Tiers that change the physical process or the control system.
    pub fn is_write(self) -> bool {
        self >= CapabilityTier::BoundedWrite
    }

    /// Minimum approval the tier always requires, whatever the grant says.
    pub fn approval_floor(self) -> ApprovalMode {
        match self {
            CapabilityTier::Engineer => ApprovalMode::TwoPersonApproval,
            _ => ApprovalMode::Autonomous,
        }
    }
}

/// How much human involvement an allowed action needs, from least to most strict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ApprovalMode {
    Autonomous,
    HumanApproval,
    TwoPersonApproval,
}

/// Engineering limits for `BoundedWrite` grants.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct EngineeringLimits {
    pub min: f64,
    pub max: f64,
    /// Largest allowed change between the current and the proposed value in one write.
    pub max_step: Option<f64>,
}

impl EngineeringLimits {
    pub fn validate(&self) -> Result<(), DomainError> {
        let finite = self.min.is_finite()
            && self.max.is_finite()
            && self.max_step.is_none_or(|s| s.is_finite() && s > 0.0);
        if !finite || self.min > self.max {
            return Err(invalid_grant(
                "engineering limits must be finite, min <= max, max_step > 0",
            ));
        }
        Ok(())
    }
}

/// Where a grant applies.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PermissionScope {
    /// Principals (agent or user subjects) the grant applies to; `None` means every
    /// authenticated principal of the tenant.
    #[serde(default)]
    pub subjects: Option<BTreeSet<String>>,
    pub tenant: TenantId,
    pub site: SiteId,
    /// Grant covers this asset and everything below it (ISA-95 path prefix).
    pub asset_prefix: AssetPath,
    /// Optional restriction to specific tags; `None` means every tag under the prefix.
    pub tags: Option<BTreeSet<TagId>>,
    /// Optional validity window, Unix epoch nanoseconds (inclusive start, exclusive end).
    pub valid_from_ns: Option<i64>,
    pub valid_until_ns: Option<i64>,
}

/// One capability granted by the customer for one scope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PermissionGrant {
    pub grant_id: String,
    pub tier: CapabilityTier,
    pub scope: PermissionScope,
    pub approval: ApprovalMode,
    /// Required for `BoundedWrite`, ignored otherwise.
    pub limits: Option<EngineeringLimits>,
}

impl PermissionGrant {
    /// Rejects grants the dashboard must never be able to issue.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.grant_id.trim().is_empty() {
            return Err(invalid_grant("grant_id must not be empty"));
        }
        if let (Some(from), Some(until)) = (self.scope.valid_from_ns, self.scope.valid_until_ns)
            && from >= until
        {
            return Err(invalid_grant("validity window must have from < until"));
        }
        if self.scope.subjects.as_ref().is_some_and(BTreeSet::is_empty) {
            return Err(invalid_grant(
                "an empty subject set grants nothing; use None for all principals",
            ));
        }
        if self.scope.tags.as_ref().is_some_and(BTreeSet::is_empty) {
            return Err(invalid_grant(
                "an empty tag set grants nothing; use None for all tags",
            ));
        }
        if !self.tier.is_write() && self.approval != ApprovalMode::Autonomous {
            return Err(invalid_grant(
                "approval modes apply to write tiers only; read tiers are granted or not",
            ));
        }
        if self.approval < self.tier.approval_floor() {
            return Err(invalid_grant("Engineer grants require two-person approval"));
        }
        match (self.tier, &self.limits) {
            (CapabilityTier::BoundedWrite, None) => Err(invalid_grant(
                "BoundedWrite grants require engineering limits",
            )),
            (CapabilityTier::BoundedWrite, Some(l)) => l.validate(),
            _ => Ok(()),
        }
    }

    fn covers(&self, action: &RequestedAction) -> bool {
        let s = &self.scope;
        self.tier == action.tier
            && s.subjects
                .as_ref()
                .is_none_or(|set| set.contains(&action.subject))
            && s.tenant == action.tenant
            && s.site == action.site
            && action.asset_path.matches_prefix(&s.asset_prefix)
            && match (&s.tags, &action.tag) {
                (None, _) => true,
                (Some(set), Some(tag)) => set.contains(tag),
                // Tag-restricted grants never cover tag-less (asset-wide) actions.
                (Some(_), None) => false,
            }
            && s.valid_from_ns.is_none_or(|from| action.now_ns >= from)
            && s.valid_until_ns.is_none_or(|until| action.now_ns < until)
    }
}

/// An action the agent asks to perform. Built by the gateway from server-side state:
/// `targets_safety_system` comes from asset configuration, `now_ns` from the server clock,
/// and `current_value` from a fresh read. None of these come from the model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestedAction {
    /// Authenticated principal making the request (from the identity provider).
    pub subject: String,
    pub tenant: TenantId,
    pub site: SiteId,
    pub asset_path: AssetPath,
    pub tag: Option<TagId>,
    pub tier: CapabilityTier,
    pub targets_safety_system: bool,
    pub proposed_value: Option<f64>,
    pub current_value: Option<f64>,
    pub now_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DenyReason {
    /// SIS / safety functions: never permitted, not configurable.
    SafetySystemNeverPermitted,
    /// The site kill switch has revoked all write tiers.
    KillSwitchEngaged,
    /// No grant matches tier, tenant, site, asset, tag and time.
    NoMatchingGrant,
    /// A matching grant exists but the value breaks its engineering limits.
    OutsideEngineeringLimits { detail: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PermissionDecision {
    /// Execute without asking anyone.
    Allow {
        grant_id: String,
    },
    /// Execute only after the required human approval.
    RequireApproval {
        grant_id: String,
        mode: ApprovalMode,
    },
    Deny {
        reason: DenyReason,
    },
}

/// The customer's current grants for one site, as delivered in a signed policy bundle.
///
/// Deserialisation runs the same validation as [`PermissionSet::new`], so an invalid bundle
/// can never be loaded.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "PermissionSetWire")]
pub struct PermissionSet {
    grants: Vec<PermissionGrant>,
    /// On-site kill switch: when true, every write tier is denied.
    pub write_kill_switch: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PermissionSetWire {
    grants: Vec<PermissionGrant>,
    #[serde(default)]
    write_kill_switch: bool,
}

impl TryFrom<PermissionSetWire> for PermissionSet {
    type Error = DomainError;
    fn try_from(w: PermissionSetWire) -> Result<Self, Self::Error> {
        let mut set = PermissionSet::new(w.grants)?;
        set.write_kill_switch = w.write_kill_switch;
        Ok(set)
    }
}

impl PermissionSet {
    /// Builds a set, validating every grant (fail closed on any invalid grant).
    pub fn new(grants: Vec<PermissionGrant>) -> Result<Self, DomainError> {
        for g in &grants {
            g.validate()?;
        }
        Ok(Self {
            grants,
            write_kill_switch: false,
        })
    }

    /// The default profile: Observe, Analyse and Draft for a scope, nothing that writes.
    pub fn read_only_default(
        tenant: TenantId,
        site: SiteId,
        asset_prefix: AssetPath,
    ) -> Result<Self, DomainError> {
        let grants = [
            CapabilityTier::Observe,
            CapabilityTier::Analyse,
            CapabilityTier::Draft,
        ]
        .into_iter()
        .map(|tier| PermissionGrant {
            grant_id: format!("default-{tier:?}").to_lowercase(),
            tier,
            scope: PermissionScope {
                subjects: None,
                tenant: tenant.clone(),
                site: site.clone(),
                asset_prefix: asset_prefix.clone(),
                tags: None,
                valid_from_ns: None,
                valid_until_ns: None,
            },
            approval: ApprovalMode::Autonomous,
            limits: None,
        })
        .collect();
        Self::new(grants)
    }

    pub fn grants(&self) -> &[PermissionGrant] {
        &self.grants
    }

    /// Deterministic decision for one requested action.
    pub fn evaluate(&self, action: &RequestedAction) -> PermissionDecision {
        if action.targets_safety_system {
            return deny(DenyReason::SafetySystemNeverPermitted);
        }
        if action.tier.is_write() && self.write_kill_switch {
            return deny(DenyReason::KillSwitchEngaged);
        }

        let mut limit_failure: Option<String> = None;
        // Among covering grants whose limits pass, pick the least strict approval mode the
        // customer granted; ties break on grant_id so the decision is reproducible.
        let best = self
            .grants
            .iter()
            .filter(|g| g.covers(action))
            .filter(|g| match check_limits(g, action) {
                Ok(()) => true,
                Err(detail) => {
                    limit_failure.get_or_insert(detail);
                    false
                }
            })
            .min_by(|a, b| (a.approval, &a.grant_id).cmp(&(b.approval, &b.grant_id)));

        match best {
            Some(g) => {
                let mode = g.approval.max(action.tier.approval_floor());
                if mode == ApprovalMode::Autonomous {
                    PermissionDecision::Allow {
                        grant_id: g.grant_id.clone(),
                    }
                } else {
                    PermissionDecision::RequireApproval {
                        grant_id: g.grant_id.clone(),
                        mode,
                    }
                }
            }
            None => deny(match limit_failure {
                Some(detail) => DenyReason::OutsideEngineeringLimits { detail },
                None => DenyReason::NoMatchingGrant,
            }),
        }
    }
}

fn check_limits(grant: &PermissionGrant, action: &RequestedAction) -> Result<(), String> {
    if grant.tier != CapabilityTier::BoundedWrite {
        return Ok(());
    }
    let limits = grant
        .limits
        .as_ref()
        .ok_or_else(|| "grant has no engineering limits".to_string())?;
    let value = action
        .proposed_value
        .filter(|v| v.is_finite())
        .ok_or_else(|| "bounded write needs a finite proposed value".to_string())?;
    if value < limits.min || value > limits.max {
        return Err(format!(
            "value {value} outside [{}, {}]",
            limits.min, limits.max
        ));
    }
    if let Some(step) = limits.max_step {
        let current = action
            .current_value
            .filter(|v| v.is_finite())
            .ok_or_else(|| "step-limited write needs a fresh finite current value".to_string())?;
        if (value - current).abs() > step {
            return Err(format!(
                "change {} exceeds max step {step}",
                (value - current).abs()
            ));
        }
    }
    Ok(())
}

fn deny(reason: DenyReason) -> PermissionDecision {
    PermissionDecision::Deny { reason }
}

fn invalid_grant(reason: &str) -> DomainError {
    DomainError::InvalidIdentifier {
        field: "permission_grant",
        reason: reason.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000_000_000_000;

    fn tenant() -> TenantId {
        TenantId::new("tenant-be-01").unwrap()
    }
    fn site() -> SiteId {
        SiteId::new("site-gent").unwrap()
    }
    fn path(p: &str) -> AssetPath {
        AssetPath::parse(p).unwrap()
    }

    fn grant(
        id: &str,
        tier: CapabilityTier,
        prefix: &str,
        approval: ApprovalMode,
    ) -> PermissionGrant {
        PermissionGrant {
            grant_id: id.into(),
            tier,
            scope: PermissionScope {
                subjects: None,
                tenant: tenant(),
                site: site(),
                asset_prefix: path(prefix),
                tags: None,
                valid_from_ns: None,
                valid_until_ns: None,
            },
            approval,
            limits: None,
        }
    }

    fn bounded(id: &str, prefix: &str, min: f64, max: f64, step: Option<f64>) -> PermissionGrant {
        PermissionGrant {
            limits: Some(EngineeringLimits {
                min,
                max,
                max_step: step,
            }),
            ..grant(
                id,
                CapabilityTier::BoundedWrite,
                prefix,
                ApprovalMode::Autonomous,
            )
        }
    }

    fn action(tier: CapabilityTier, asset: &str) -> RequestedAction {
        RequestedAction {
            subject: "agent-1".into(),
            tenant: tenant(),
            site: site(),
            asset_path: path(asset),
            tag: None,
            tier,
            targets_safety_system: false,
            proposed_value: None,
            current_value: None,
            now_ns: NOW,
        }
    }

    #[test]
    fn default_profile_reads_but_never_writes() {
        let set = PermissionSet::read_only_default(tenant(), site(), path("gent")).unwrap();
        for tier in [
            CapabilityTier::Observe,
            CapabilityTier::Analyse,
            CapabilityTier::Draft,
        ] {
            assert!(matches!(
                set.evaluate(&action(tier, "gent/line2/press")),
                PermissionDecision::Allow { .. }
            ));
        }
        for tier in [
            CapabilityTier::BoundedWrite,
            CapabilityTier::Operate,
            CapabilityTier::Engineer,
        ] {
            assert_eq!(
                set.evaluate(&action(tier, "gent/line2/press")),
                deny(DenyReason::NoMatchingGrant)
            );
        }
    }

    #[test]
    fn safety_systems_are_denied_even_with_every_grant() {
        let mut grants: Vec<_> = [CapabilityTier::Observe, CapabilityTier::Operate]
            .into_iter()
            .map(|t| grant(&format!("{t:?}"), t, "gent", ApprovalMode::Autonomous))
            .collect();
        grants.push(grant(
            "eng",
            CapabilityTier::Engineer,
            "gent",
            ApprovalMode::TwoPersonApproval,
        ));
        grants.push(bounded("bw", "gent", f64::MIN, f64::MAX, None));
        let set = PermissionSet::new(grants).unwrap();
        for tier in [
            CapabilityTier::Observe,
            CapabilityTier::BoundedWrite,
            CapabilityTier::Operate,
            CapabilityTier::Engineer,
        ] {
            let mut a = action(tier, "gent/line2/sis-1");
            a.targets_safety_system = true;
            a.proposed_value = Some(1.0);
            assert_eq!(
                set.evaluate(&a),
                deny(DenyReason::SafetySystemNeverPermitted),
                "{tier:?}"
            );
        }
    }

    #[test]
    fn grants_are_per_tier_and_scoped_by_asset_prefix() {
        let set = PermissionSet::new(vec![grant(
            "op-line2",
            CapabilityTier::Operate,
            "gent/line2",
            ApprovalMode::HumanApproval,
        )])
        .unwrap();
        assert_eq!(
            set.evaluate(&action(CapabilityTier::Operate, "gent/line2/press")),
            PermissionDecision::RequireApproval {
                grant_id: "op-line2".into(),
                mode: ApprovalMode::HumanApproval
            }
        );
        // Sibling with a shared string prefix is not covered.
        assert_eq!(
            set.evaluate(&action(CapabilityTier::Operate, "gent/line20/press")),
            deny(DenyReason::NoMatchingGrant)
        );
        // Operate does not imply Observe or BoundedWrite.
        assert_eq!(
            set.evaluate(&action(CapabilityTier::Observe, "gent/line2")),
            deny(DenyReason::NoMatchingGrant)
        );
        // Wrong site.
        let mut other = action(CapabilityTier::Operate, "gent/line2/press");
        other.site = SiteId::new("site-antwerp").unwrap();
        assert_eq!(set.evaluate(&other), deny(DenyReason::NoMatchingGrant));
    }

    #[test]
    fn bounded_writes_enforce_range_and_step() {
        let set = PermissionSet::new(vec![bounded("temp", "gent/oven1", 150.0, 220.0, Some(5.0))])
            .unwrap();
        let mut a = action(CapabilityTier::BoundedWrite, "gent/oven1");
        a.current_value = Some(200.0);
        a.proposed_value = Some(204.0);
        assert!(matches!(set.evaluate(&a), PermissionDecision::Allow { .. }));

        a.proposed_value = Some(230.0);
        assert!(matches!(
            set.evaluate(&a),
            PermissionDecision::Deny {
                reason: DenyReason::OutsideEngineeringLimits { .. }
            }
        ));
        a.proposed_value = Some(210.0); // step 10 > 5
        assert!(matches!(
            set.evaluate(&a),
            PermissionDecision::Deny {
                reason: DenyReason::OutsideEngineeringLimits { .. }
            }
        ));
        a.proposed_value = Some(f64::NAN);
        assert!(matches!(set.evaluate(&a), PermissionDecision::Deny { .. }));
        a.proposed_value = Some(204.0);
        a.current_value = None; // step limit needs a fresh read
        assert!(matches!(set.evaluate(&a), PermissionDecision::Deny { .. }));
    }

    #[test]
    fn kill_switch_revokes_writes_but_not_reads() {
        let mut set = PermissionSet::new(vec![
            grant(
                "obs",
                CapabilityTier::Observe,
                "gent",
                ApprovalMode::Autonomous,
            ),
            grant(
                "op",
                CapabilityTier::Operate,
                "gent",
                ApprovalMode::Autonomous,
            ),
        ])
        .unwrap();
        set.write_kill_switch = true;
        assert!(matches!(
            set.evaluate(&action(CapabilityTier::Observe, "gent/a")),
            PermissionDecision::Allow { .. }
        ));
        assert_eq!(
            set.evaluate(&action(CapabilityTier::Operate, "gent/a")),
            deny(DenyReason::KillSwitchEngaged)
        );
    }

    #[test]
    fn engineer_tier_always_needs_two_people() {
        let bad = grant(
            "eng",
            CapabilityTier::Engineer,
            "gent",
            ApprovalMode::Autonomous,
        );
        assert!(PermissionSet::new(vec![bad]).is_err());
        let set = PermissionSet::new(vec![grant(
            "eng",
            CapabilityTier::Engineer,
            "gent",
            ApprovalMode::TwoPersonApproval,
        )])
        .unwrap();
        assert_eq!(
            set.evaluate(&action(CapabilityTier::Engineer, "gent/plc-3")),
            PermissionDecision::RequireApproval {
                grant_id: "eng".into(),
                mode: ApprovalMode::TwoPersonApproval
            }
        );
    }

    #[test]
    fn invalid_grants_are_rejected() {
        // BoundedWrite without limits.
        assert!(
            PermissionSet::new(vec![grant(
                "bw",
                CapabilityTier::BoundedWrite,
                "gent",
                ApprovalMode::Autonomous
            )])
            .is_err()
        );
        // Inverted limits.
        assert!(PermissionSet::new(vec![bounded("bw", "gent", 10.0, 1.0, None)]).is_err());
        // Empty tag set.
        let mut g = grant(
            "o",
            CapabilityTier::Observe,
            "gent",
            ApprovalMode::Autonomous,
        );
        g.scope.tags = Some(BTreeSet::new());
        assert!(PermissionSet::new(vec![g]).is_err());
        // Inverted window.
        let mut g = grant(
            "o",
            CapabilityTier::Observe,
            "gent",
            ApprovalMode::Autonomous,
        );
        g.scope.valid_from_ns = Some(NOW);
        g.scope.valid_until_ns = Some(NOW);
        assert!(PermissionSet::new(vec![g]).is_err());
    }

    #[test]
    fn time_windows_and_tag_lists_restrict_grants() {
        let mut g = grant(
            "op",
            CapabilityTier::Operate,
            "gent",
            ApprovalMode::Autonomous,
        );
        g.scope.valid_from_ns = Some(NOW - 10);
        g.scope.valid_until_ns = Some(NOW + 10);
        g.scope.tags = Some([TagId::new("pump_start").unwrap()].into_iter().collect());
        let set = PermissionSet::new(vec![g]).unwrap();

        let mut a = action(CapabilityTier::Operate, "gent/pump1");
        a.tag = Some(TagId::new("pump_start").unwrap());
        assert!(matches!(set.evaluate(&a), PermissionDecision::Allow { .. }));
        a.now_ns = NOW + 10; // window end is exclusive
        assert_eq!(set.evaluate(&a), deny(DenyReason::NoMatchingGrant));
        a.now_ns = NOW;
        a.tag = Some(TagId::new("pump_stop").unwrap());
        assert_eq!(set.evaluate(&a), deny(DenyReason::NoMatchingGrant));
        a.tag = None;
        assert_eq!(set.evaluate(&a), deny(DenyReason::NoMatchingGrant));
    }

    #[test]
    fn subject_restricted_grants_apply_only_to_named_principals() {
        let mut g = grant(
            "op",
            CapabilityTier::Operate,
            "gent",
            ApprovalMode::Autonomous,
        );
        g.scope.subjects = Some(["agent-1".to_string()].into_iter().collect());
        let set = PermissionSet::new(vec![g]).unwrap();
        assert!(matches!(
            set.evaluate(&action(CapabilityTier::Operate, "gent/a")),
            PermissionDecision::Allow { .. }
        ));
        let mut other = action(CapabilityTier::Operate, "gent/a");
        other.subject = "agent-2".into();
        assert_eq!(set.evaluate(&other), deny(DenyReason::NoMatchingGrant));
    }

    #[test]
    fn deserialisation_validates_every_grant() {
        let good = serde_json::to_string(
            &PermissionSet::read_only_default(tenant(), site(), path("gent")).unwrap(),
        )
        .unwrap();
        assert!(serde_json::from_str::<PermissionSet>(&good).is_ok());
        // An Engineer grant without two-person approval must not load.
        let bad = good.replacen("\"Observe\"", "\"Engineer\"", 1);
        assert!(serde_json::from_str::<PermissionSet>(&bad).is_err());
        // Invalid identifiers are rejected at load time too.
        let bad_path = good.replacen("\"gent\"", "\"../etc\"", 1);
        assert!(serde_json::from_str::<PermissionSet>(&bad_path).is_err());
    }

    #[test]
    fn least_strict_matching_grant_wins_deterministically() {
        let set = PermissionSet::new(vec![
            grant(
                "b-human",
                CapabilityTier::Operate,
                "gent",
                ApprovalMode::HumanApproval,
            ),
            grant(
                "a-auto",
                CapabilityTier::Operate,
                "gent/line2",
                ApprovalMode::Autonomous,
            ),
        ])
        .unwrap();
        assert_eq!(
            set.evaluate(&action(CapabilityTier::Operate, "gent/line2/x")),
            PermissionDecision::Allow {
                grant_id: "a-auto".into()
            }
        );
        assert_eq!(
            set.evaluate(&action(CapabilityTier::Operate, "gent/line3/x")),
            PermissionDecision::RequireApproval {
                grant_id: "b-human".into(),
                mode: ApprovalMode::HumanApproval
            }
        );
    }
}
