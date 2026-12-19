#![forbid(unsafe_code)]
//! `ring`-backed Rustls TLS / mTLS builder for read-only MQTT 3.1.1 / 5.0 connections.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};

pub fn build_mqtt_rustls_client_config(
    ca_pem_path: &Path,
    client_cert_pem_path: Option<&Path>,
    client_key_pem_path: Option<&Path>,
) -> Result<Arc<ClientConfig>, String> {
    let ca_bytes = fs::read(ca_pem_path).map_err(|e| {
        format!(
            "failed reading MQTT CA PEM `{}`: {e}",
            ca_pem_path.display()
        )
    })?;
    let mut root_store = RootCertStore::empty();
    let mut loaded = 0usize;
    for cert in CertificateDer::pem_slice_iter(&ca_bytes) {
        let der = cert.map_err(|e| format!("invalid MQTT CA certificate PEM: {e}"))?;
        root_store
            .add(der)
            .map_err(|e| format!("failed adding MQTT CA root: {e}"))?;
        loaded += 1;
    }
    if loaded == 0 {
        return Err("MQTT CA PEM contains zero certificates".into());
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let base = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol config failed: {e}"))?
        .with_root_certificates(root_store);

    let cfg = match (client_cert_pem_path, client_key_pem_path) {
        (Some(cert_path), Some(key_path)) => {
            let cert_bytes = fs::read(cert_path).map_err(|e| {
                format!(
                    "failed reading MQTT client cert `{}`: {e}",
                    cert_path.display()
                )
            })?;
            let key_bytes = fs::read(key_path).map_err(|e| {
                format!(
                    "failed reading MQTT client key `{}`: {e}",
                    key_path.display()
                )
            })?;
            let mut certs = Vec::new();
            for c in CertificateDer::pem_slice_iter(&cert_bytes) {
                certs.push(c.map_err(|e| format!("invalid MQTT client cert PEM: {e}"))?);
            }
            if certs.is_empty() {
                return Err("MQTT client cert PEM contains zero certificates".into());
            }
            let key = PrivateKeyDer::from_pem_slice(&key_bytes)
                .map_err(|e| format!("invalid MQTT client private key PEM: {e}"))?;
            base.with_client_auth_cert(certs, key)
                .map_err(|e| format!("invalid MQTT mTLS credentials: {e}"))?
        }
        (None, None) => base.with_no_client_auth(),
        _ => {
            return Err("MQTT mTLS requires both client cert and client key PEM files".into());
        }
    };

    Ok(Arc::new(cfg))
}
