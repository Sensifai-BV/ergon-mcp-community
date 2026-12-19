use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

use crate::error::DomainError;

/// Defines how Unicode strings must be handled depending on data context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnicodeContext {
    /// Strict identifiers (asset paths, tag keys, principal IDs): NFC-normalized and
    /// fails closed if any bidi override, zero-width char, or C0/C1 control char appears.
    StrictIdentifier,
    /// Untrusted human-readable industrial metadata (alarm messages, descriptions, P&ID text):
    /// preserves original source string + SHA-256 while producing an escaped safe representation
    /// for logs, prompts, and rendered UIs.
    DisplayMetadataAndPrompts,
    /// Numerical measurements: Unicode transformations never apply; only finite value rules apply.
    NumericProcessValue,
}

/// Returns `true` if `ch` is a Unicode bidirectional control/isolate character (`U+202A..=U+202E`,
/// `U+2066..=U+2069`, `U+200E`, `U+200F`, `U+061C`).
pub fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Returns `true` if `ch` is an invisible zero-width format character or BOM (`U+200B..=U+200D`,
/// `U+2060`, `U+FEFF`).
pub fn is_zero_width_invisible(ch: char) -> bool {
    matches!(ch, '\u{200B}'..='\u{200D}' | '\u{2060}' | '\u{FEFF}')
}

/// Returns `true` if `ch` is a C0/C1 control character (`\u{0000}..=\u{001F}`, `\u{007F}..=\u{009F}`),
/// optionally permitting benign tab/newline when rendering multi-line documents.
pub fn is_c0_c1_control(ch: char, allow_whitespace_controls: bool) -> bool {
    if allow_whitespace_controls && matches!(ch, '\n' | '\r' | '\t') {
        return false;
    }
    ('\u{0000}'..='\u{001F}').contains(&ch) || ('\u{007F}'..='\u{009F}').contains(&ch)
}

/// Validates and NFC-normalizes a strict identifier (`StrictIdentifier` context).
///
/// Multilingual graphic characters (e.g. `Müller_Pumpe_1`, `ラインA`, `خط_۱`) are preserved
/// faithfully after NFC normalization, whereas bidi controls, zero-width invisibles, C0/C1
/// controls (including ANSI escapes), and leading/trailing whitespace fail closed.
pub fn validate_strict_identifier(
    field: &'static str,
    raw: &str,
    max_chars: usize,
) -> Result<String, DomainError> {
    if raw.is_empty() || raw.trim() != raw {
        return Err(DomainError::InvalidIdentifier {
            field,
            reason: "identifier cannot be empty or have leading/trailing whitespace".to_string(),
        });
    }

    let normalized: String = raw.nfc().collect();
    let count = normalized.chars().count();
    if count == 0 || count > max_chars {
        return Err(DomainError::InvalidIdentifier {
            field,
            reason: format!("identifier length {count} outside bounds 1..={max_chars}"),
        });
    }

    for ch in normalized.chars() {
        if is_bidi_control(ch) || is_zero_width_invisible(ch) || is_c0_c1_control(ch, false) {
            return Err(DomainError::ForbiddenUnicodeControl {
                field,
                codepoint: ch as u32,
            });
        }
    }

    Ok(normalized)
}

/// Preserves original untrusted OT text verbatim alongside its provenance hash while offering
/// safe escaped rendering for logs, rendered UIs, and LLM prompt envelopes.
///
/// This fulfills context-aware handling without globally mutating raw industrial strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UntrustedIndustrialText {
    raw_source: String,
    raw_sha256: String,
    safe_rendered: String,
    detected_control_chars: usize,
}

impl UntrustedIndustrialText {
    /// Constructs a provenance-preserving envelope from raw untrusted connector text.
    ///
    /// - Keeps `raw_source` byte-for-byte intact.
    /// - Computes `raw_sha256` over raw UTF-8 bytes.
    /// - Generates `safe_rendered` using NFC normalization and explicit `\u{XXXX}` escaping
    ///   for dangerous bidi controls, zero-width characters, and C0/C1/ANSI escape bytes.
    pub fn from_raw(raw: impl Into<String>) -> Self {
        let raw_source = raw.into();
        let mut hasher = Sha256::new();
        hasher.update(raw_source.as_bytes());
        let raw_sha256 = hex::encode(hasher.finalize());

        let mut safe_rendered = String::with_capacity(raw_source.len());
        let mut detected_control_chars = 0usize;

        for ch in raw_source.nfc() {
            if is_bidi_control(ch) || is_zero_width_invisible(ch) || is_c0_c1_control(ch, true) {
                detected_control_chars += 1;
                safe_rendered.push_str(&format!("\\u{{{:04X}}}", ch as u32));
            } else {
                safe_rendered.push(ch);
            }
        }

        Self {
            raw_source,
            raw_sha256,
            safe_rendered,
            detected_control_chars,
        }
    }

    /// Original unaltered bytes from the OT source (never mutated).
    pub fn raw_source(&self) -> &str {
        &self.raw_source
    }

    /// SHA-256 hex digest of `raw_source`.
    pub fn raw_sha256(&self) -> &str {
        &self.raw_sha256
    }

    /// Safe display/log/prompt text with dangerous control/bidi sequences visibly neutralized.
    pub fn safe_rendered(&self) -> &str {
        &self.safe_rendered
    }

    /// Number of bidi/zero-width/C0/C1 sequences neutralized in `safe_rendered`.
    pub fn detected_control_chars(&self) -> usize {
        self.detected_control_chars
    }

    /// Wraps `safe_rendered` inside an untrusted JSON data frame suitable for LLM context.
    pub fn untrusted_prompt_frame(&self, source_id: &str) -> String {
        format!(
            "{{\"untrusted_ot_data\":true,\"source_id\":{:?},\"sha256\":{:?},\"text\":{:?}}}",
            source_id, self.raw_sha256, self.safe_rendered
        )
    }
}
