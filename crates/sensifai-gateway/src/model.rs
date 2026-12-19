//! Site model: the assets and tags the gateway knows about, as configured by the customer's
//! engineers. It is the server-side source of truth for facts the agent must never supply
//! itself: which connector serves an asset, which assets are safety systems, and which tags
//! may be written at all.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use sensifai_domain::{AssetPath, DomainError, SiteId, SourceId, TagId, TenantId};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TagConfig {
    pub id: TagId,
    #[serde(default)]
    pub unit: Option<String>,
    #[serde(default)]
    pub description: String,
    /// Engineering decision that this tag may ever be written. Grants cannot override it.
    #[serde(default)]
    pub writable: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetConfig {
    pub path: AssetPath,
    pub source_id: SourceId,
    #[serde(default)]
    pub description: String,
    /// Safety instrumented system or safety function. This asset and everything below it is
    /// never accessible to the agent, whatever the grants say.
    #[serde(default)]
    pub safety_system: bool,
    #[serde(default)]
    pub tags: Vec<TagConfig>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteModelConfig {
    pub tenant: TenantId,
    pub site: SiteId,
    pub assets: Vec<AssetConfig>,
}

/// Validated, indexed site model.
#[derive(Debug, Clone)]
pub struct SiteModel {
    pub tenant: TenantId,
    pub site: SiteId,
    assets: BTreeMap<String, AssetConfig>,
    safety_roots: Vec<AssetPath>,
}

impl SiteModel {
    pub fn new(cfg: SiteModelConfig) -> Result<Self, DomainError> {
        let mut assets = BTreeMap::new();
        let mut safety_roots = Vec::new();
        for asset in cfg.assets {
            let mut seen = BTreeSet::new();
            for tag in &asset.tags {
                if !seen.insert(tag.id.clone()) {
                    return Err(invalid(format!(
                        "duplicate tag `{}` in asset `{}`",
                        tag.id, asset.path
                    )));
                }
            }
            if asset.safety_system {
                safety_roots.push(asset.path.clone());
            }
            let key = asset.path.as_str().to_string();
            if assets.insert(key, asset).is_some() {
                return Err(invalid("duplicate asset path".into()));
            }
        }
        Ok(Self {
            tenant: cfg.tenant,
            site: cfg.site,
            assets,
            safety_roots,
        })
    }

    pub fn asset(&self, path: &AssetPath) -> Option<&AssetConfig> {
        self.assets.get(path.as_str())
    }

    /// True when the path is a safety system or lies below one.
    pub fn is_safety_system(&self, path: &AssetPath) -> bool {
        self.safety_roots
            .iter()
            .any(|root| path.matches_prefix(root))
    }

    pub fn assets(&self) -> impl Iterator<Item = &AssetConfig> {
        self.assets.values()
    }

    pub fn sources(&self) -> BTreeSet<SourceId> {
        self.assets.values().map(|a| a.source_id.clone()).collect()
    }
}

fn invalid(reason: String) -> DomainError {
    DomainError::InvalidIdentifier {
        field: "site_model",
        reason,
    }
}
