#![forbid(unsafe_code)]
//! Modbus/TCP Security Port 802 mTLS client builder and X.509 Role OID (`1.3.6.1.4.1.50316.802.1`)
//! fail-closed v1.x verifier.

use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

/// Official Modbus/TCP Security Role OID: `1.3.6.1.4.1.50316.802.1` in DER value encoding.
const MODBUS_ROLE_OID_BYTES: &[u8] = &[
    0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0x89, 0x0c, 0x86, 0x22, 0x01,
];

/// Explicit read-only Role OID names permitted by v1.x Sensifai gateways.
const READ_ONLY_ROLE_ALLOWLIST: &[&str] = &[
    "viewer",
    "readonly",
    "read_only",
    "read-only",
    "observer",
    "auditor",
    "monitor",
];

#[derive(Clone)]
pub struct ModbusTls802ClientProfile {
    pub connector: TlsConnector,
    pub server_name: ServerName<'static>,
    pub detected_role: Option<String>,
}

impl ModbusTls802ClientProfile {
    #[allow(clippy::too_many_arguments)]
    pub fn from_pem_files(
        server_ca_pem_path: &Path,
        client_cert_pem_path: &Path,
        client_key_pem_path: &Path,
        expected_server_san: Option<&str>,
        fallback_host_or_ip: &str,
        reject_write_role_oids: bool,
    ) -> Result<Self, String> {
        if !reject_write_role_oids {
            return Err("Modbus TLS-802 reject_write_role_oids must be true in v1.x".to_string());
        }

        let ca_bytes = fs::read(server_ca_pem_path).map_err(|e| {
            format!(
                "failed reading Modbus TLS-802 server CA `{}`: {e}",
                server_ca_pem_path.display()
            )
        })?;
        let mut root_store = RootCertStore::empty();
        let mut loaded_roots = 0usize;
        for cert in CertificateDer::pem_slice_iter(&ca_bytes) {
            let der = cert.map_err(|e| format!("invalid server CA PEM certificate: {e}"))?;
            root_store
                .add(der)
                .map_err(|e| format!("failed adding server CA root certificate: {e}"))?;
            loaded_roots += 1;
        }
        if loaded_roots == 0 {
            return Err("server CA PEM file contains zero certificates".into());
        }

        let client_cert_bytes = fs::read(client_cert_pem_path).map_err(|e| {
            format!(
                "failed reading Modbus TLS-802 client cert `{}`: {e}",
                client_cert_pem_path.display()
            )
        })?;
        let mut client_certs = Vec::new();
        for cert in CertificateDer::pem_slice_iter(&client_cert_bytes) {
            client_certs.push(cert.map_err(|e| format!("invalid client PEM certificate: {e}"))?);
        }
        let leaf = client_certs
            .first()
            .ok_or_else(|| "client certificate PEM file contains zero certificates".to_string())?;
        let detected_role = verify_client_role_oid(leaf.as_ref(), reject_write_role_oids)?;

        let client_key_bytes = fs::read(client_key_pem_path).map_err(|e| {
            format!(
                "failed reading Modbus TLS-802 client key `{}`: {e}",
                client_key_pem_path.display()
            )
        })?;
        let client_key = PrivateKeyDer::from_pem_slice(&client_key_bytes)
            .map_err(|e| format!("invalid client private key PEM: {e}"))?;

        let provider = hardened_ring_provider()?;
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("failed configuring TLS 1.2/1.3 protocol versions: {e}"))?
            .with_root_certificates(root_store)
            .with_client_auth_cert(client_certs, client_key)
            .map_err(|e| format!("failed configuring mTLS client auth credentials: {e}"))?;

        let target_name = expected_server_san.unwrap_or(fallback_host_or_ip);
        let server_name = parse_server_name(target_name)?;

        Ok(Self {
            connector: TlsConnector::from(Arc::new(client_cfg)),
            server_name,
            detected_role,
        })
    }
}

/// Builds a `ring`-backed TLS provider guaranteed free of NULL, anonymous, or weak cipher suites.
pub fn hardened_ring_provider() -> Result<CryptoProvider, String> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites.retain(|suite| {
        let name = format!("{:?}", suite.suite()).to_ascii_uppercase();
        !name.contains("NULL") && !name.contains("ANON") && !name.contains("RC4")
    });
    if provider.cipher_suites.is_empty() {
        return Err("no approved AEAD TLS cipher suites remain in provider".into());
    }
    Ok(provider)
}

fn parse_server_name(raw: &str) -> Result<ServerName<'static>, String> {
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(raw.to_string())
        .map_err(|e| format!("invalid TLS-802 server identity `{raw}`: {e}"))
}

/// Inspects an X.509 DER leaf certificate for the Modbus/TCP Security Role OID
/// (`1.3.6.1.4.1.50316.802.1`) and fails closed on write/privileged/unrecognized roles.
pub fn verify_client_role_oid(
    cert_der: &[u8],
    reject_write_role_oids: bool,
) -> Result<Option<String>, String> {
    if !reject_write_role_oids {
        return Err("Role OID write-rejection cannot be disabled in v1.x".into());
    }
    let Some(role) = extract_modbus_role_oid(cert_der)? else {
        return Ok(None);
    };
    let normalized = role.trim().to_ascii_lowercase();
    if normalized.is_empty() || !READ_ONLY_ROLE_ALLOWLIST.contains(&normalized.as_str()) {
        return Err(format!(
            "client certificate Role OID 1.3.6.1.4.1.50316.802.1 `{role}` denied by v1.x read-only policy"
        ));
    }
    Ok(Some(normalized))
}

/// Pure-Rust DER parser extracting Modbus Role OID (`1.3.6.1.4.1.50316.802.1`) from X.509 v3
/// certificate extensions `[3] EXPLICIT SEQUENCE OF Extension`.
pub fn extract_modbus_role_oid(cert_der: &[u8]) -> Result<Option<String>, String> {
    let (cert_tag, cert_body, trailing) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 || !trailing.is_empty() {
        return Err("malformed X.509 DER Certificate top-level SEQUENCE".into());
    }
    let (tbs_tag, tbs_body, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return Err("malformed X.509 DER tbsCertificate SEQUENCE".into());
    }

    let mut cur = tbs_body;
    while !cur.is_empty() {
        let (tag, val, rest) = read_der_tlv(cur)?;
        cur = rest;
        if tag == 0xA3 {
            let (ext_seq_tag, mut ext_list, ext_trailing) = read_der_tlv(val)?;
            if ext_seq_tag != 0x30 || !ext_trailing.is_empty() {
                return Err("malformed X.509 DER extensions SEQUENCE".into());
            }
            while !ext_list.is_empty() {
                let (e_tag, e_body, e_rest) = read_der_tlv(ext_list)?;
                ext_list = e_rest;
                if e_tag != 0x30 {
                    return Err("malformed X.509 DER Extension entry".into());
                }
                if let Some(role) = parse_extension_for_role_oid(e_body)? {
                    return Ok(Some(role));
                }
            }
            return Ok(None);
        }
    }
    Ok(None)
}

fn parse_extension_for_role_oid(ext_body: &[u8]) -> Result<Option<String>, String> {
    let (oid_tag, oid_val, after_oid) = read_der_tlv(ext_body)?;
    if oid_tag != 0x06 {
        return Err("malformed X.509 Extension: missing extnID OID".into());
    }
    if oid_val != MODBUS_ROLE_OID_BYTES {
        return Ok(None);
    }

    let (next_tag, next_val, rest) = read_der_tlv(after_oid)?;
    let extn_octets = if next_tag == 0x01 {
        let (oct_tag, oct_val, rem) = read_der_tlv(rest)?;
        if oct_tag != 0x04 || !rem.is_empty() {
            return Err("malformed Role OID extnValue OCTET STRING after critical flag".into());
        }
        oct_val
    } else if next_tag == 0x04 && rest.is_empty() {
        next_val
    } else {
        return Err("malformed Role OID Extension payload".into());
    };

    let (str_tag, str_bytes, str_rem) = read_der_tlv(extn_octets)?;
    if !matches!(str_tag, 0x0C | 0x13 | 0x16) || !str_rem.is_empty() {
        return Err(
            "Modbus Role OID extnValue must encode UTF8String/PrintableString/IA5String".into(),
        );
    }
    let decoded = std::str::from_utf8(str_bytes)
        .map_err(|_| "Modbus Role OID string contains invalid UTF-8".to_string())?;
    Ok(Some(decoded.to_string()))
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    let (&tag, after_tag) = input
        .split_first()
        .ok_or_else(|| "unexpected EOF reading DER tag".to_string())?;
    let (&first_len, after_first_len) = after_tag
        .split_first()
        .ok_or_else(|| "unexpected EOF reading DER length".to_string())?;

    let (len, content_start) = if first_len < 0x80 {
        (usize::from(first_len), after_first_len)
    } else {
        let count = usize::from(first_len & 0x7f);
        if count == 0 || count > 4 || after_first_len.len() < count {
            return Err("unsupported or truncated DER length octets".into());
        }
        let mut acc = 0usize;
        for &b in &after_first_len[..count] {
            acc = (acc << 8) | usize::from(b);
        }
        if acc < 0x80 {
            return Err("non-canonical long-form DER length".into());
        }
        (acc, &after_first_len[count..])
    };

    if content_start.len() < len {
        return Err("truncated DER element payload".into());
    }
    Ok((tag, &content_start[..len], &content_start[len..]))
}
