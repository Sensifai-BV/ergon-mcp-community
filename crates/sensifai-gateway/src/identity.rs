//! Local principal store for the Community edition: tokens are kept only as SHA-256 hashes,
//! so the principals file never contains a usable credential.

use std::collections::BTreeMap;

use async_trait::async_trait;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use sensifai_application::{AppError, AuthenticationContext, IdentityProviderPort};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrincipalEntry {
    /// Lowercase hex SHA-256 of the principal's token.
    pub token_sha256: String,
    pub principal: AuthenticationContext,
}

pub struct HashedTokenIdentityProvider {
    by_hash: BTreeMap<String, AuthenticationContext>,
}

impl HashedTokenIdentityProvider {
    pub fn new(entries: Vec<PrincipalEntry>) -> Result<Self, AppError> {
        let mut by_hash = BTreeMap::new();
        for e in entries {
            let h = e.token_sha256.to_ascii_lowercase();
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(AppError::InvalidConfiguration(format!(
                    "principal `{}`: token_sha256 must be 64 hex characters",
                    e.principal.caller_sub
                )));
            }
            if by_hash.insert(h, e.principal).is_some() {
                return Err(AppError::InvalidConfiguration(
                    "duplicate token hash".into(),
                ));
            }
        }
        Ok(Self { by_hash })
    }

    pub fn hash_token(token: &str) -> String {
        hex::encode(Sha256::digest(token.as_bytes()))
    }
}

#[async_trait]
impl IdentityProviderPort for HashedTokenIdentityProvider {
    async fn authenticate(&self, token: &str) -> Result<AuthenticationContext, AppError> {
        if token.len() < 16 {
            return Err(AppError::Unauthenticated("token too short".into()));
        }
        self.by_hash
            .get(&Self::hash_token(token))
            .cloned()
            .ok_or_else(|| AppError::Unauthenticated("unknown credential".into()))
    }
}
