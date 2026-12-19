use serde::{Deserialize, Serialize};

use crate::{DomainError, unicode::validate_strict_identifier};

macro_rules! id_newtype {
    ($name:ident, $field:literal, $max:expr) => {
        /// Validated, NFC-normalized strict domain identifier.
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl TryFrom<String> for $name {
            type Error = DomainError;
            fn try_from(raw: String) -> Result<Self, Self::Error> {
                Self::new(raw)
            }
        }

        impl From<$name> for String {
            fn from(id: $name) -> String {
                id.0
            }
        }

        impl $name {
            /// Parses and validates an identifier under `StrictIdentifier` Unicode rules.
            pub fn new(raw: impl AsRef<str>) -> Result<Self, DomainError> {
                let norm = validate_strict_identifier($field, raw.as_ref(), $max)?;
                if norm.chars().any(|c| c.is_control() || c == '\0') {
                    return Err(DomainError::InvalidIdentifier {
                        field: $field,
                        reason: "control character rejected".to_string(),
                    });
                }
                Ok(Self(norm))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

id_newtype!(TenantId, "tenant_id", 64);
id_newtype!(SiteId, "site_id", 64);
id_newtype!(GatewayId, "gateway_id", 64);
id_newtype!(SourceId, "source_id", 128);
id_newtype!(TagId, "tag_id", 256);

/// ISA-95 hierarchical asset path (`enterprise/site/area/line/unit/asset`).
///
/// Rejects path traversal segments (`.`, `..`), empty segments, backslash separators,
/// and dangerous Unicode bidi/zero-width/control characters while preserving valid
/// multilingual engineering names (after NFC normalization).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AssetPath(String);

impl AssetPath {
    /// Parses an ISA-95 slash-delimited hierarchy path (`1..=8` segments, max `512` chars).
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, DomainError> {
        let normalized = validate_strict_identifier("asset_path", raw.as_ref(), 512)?;
        if normalized.starts_with('/') || normalized.ends_with('/') || normalized.contains('\\') {
            return Err(DomainError::InvalidIdentifier {
                field: "asset_path",
                reason: "must not begin/end with `/` or contain `\\`".to_string(),
            });
        }

        let segments: Vec<&str> = normalized.split('/').collect();
        if segments.is_empty() || segments.len() > 8 {
            return Err(DomainError::InvalidIdentifier {
                field: "asset_path",
                reason: format!("segment count {} must be within 1..=8", segments.len()),
            });
        }

        for seg in segments {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(DomainError::InvalidIdentifier {
                    field: "asset_path",
                    reason: format!("disallowed path segment `{seg}`"),
                });
            }
        }

        Ok(Self(normalized))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn matches_prefix(&self, prefix: &AssetPath) -> bool {
        if self.0 == prefix.0 {
            return true;
        }
        self.0
            .strip_prefix(&prefix.0)
            .is_some_and(|rest| rest.starts_with('/'))
    }
}

impl TryFrom<String> for AssetPath {
    type Error = DomainError;
    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(raw)
    }
}

impl From<AssetPath> for String {
    fn from(p: AssetPath) -> String {
        p.0
    }
}

impl std::fmt::Display for AssetPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
