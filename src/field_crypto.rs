//! Field ciphertext — the frozen `enc:v1` FLE envelope: grammar + crypto ops.
//!
//! Manual mirror-port of the reference pair — core/field-ciphertext.ts
//! (pure-data grammar) and dal-pg/crypto/field-seal.ts (seal/open), through
//! the verified python mirror `field_crypto.py` — the mechanical conversion
//! tier does not exist for Rust (D-RS6 ledgered RS-W52). Byte-exactness is
//! proven against the frozen golden vectors (golden/fle-crypto — open_frozen
//! carries REAL TS seal outputs; opening them is the strongest interop
//! proof possible).
//!
//! Contract (field-security.mdx:70-97):
//! - format FROZEN: `enc:v1:<subject>:<base64url(iv||ct||tag)>` — every
//!   ciphertext ever written carries this shape; the grammar can never drift.
//! - AES-256-GCM, 32-byte DEK, random 12-byte iv per seal — the same
//!   plaintext sealed twice never yields the same ciphertext.
//! - the subject (the row's uuid) is embedded in the envelope AND bound
//!   into the GCM additional-authenticated-data: a transplanted ciphertext
//!   fails authentication even under a hypothetically correct key.
//! - authentication failure is NEVER a wrong plaintext: opening rejects
//!   with integrity violation.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::aes::cipher::consts::U12;
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use regex::Regex;

use crate::os_random::random_bytes;

pub const FIELD_CRYPTO_VERSION: &str = "v1";
pub const IV_BYTES: usize = 12;
pub const TAG_BYTES: usize = 16;
pub const DEK_BYTES: usize = 32;

/// The closed error taxonomy — the variant names ARE the byte contract
/// (the golden negative vectors carry them verbatim); never rename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldCryptoError {
    /// The input claims the `enc:` shape but violates the format grammar.
    FieldCiphertextFormatError(String),
    /// The ciphertext failed GCM authentication — tampered, foreign, opened
    /// with the wrong key, or transplanted under a different subject. NEVER
    /// a wrong plaintext: rejection is the contract.
    FieldIntegrityViolationError(String),
}

impl FieldCryptoError {
    /// The contractual class name — wire identity in the golden vectors.
    pub fn class_name(&self) -> &'static str {
        match self {
            FieldCryptoError::FieldCiphertextFormatError(_) => "FieldCiphertextFormatError",
            FieldCryptoError::FieldIntegrityViolationError(_) => "FieldIntegrityViolationError",
        }
    }
}

impl std::fmt::Display for FieldCryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FieldCryptoError::FieldCiphertextFormatError(m)
            | FieldCryptoError::FieldIntegrityViolationError(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for FieldCryptoError {}

fn format_error(message: &str) -> FieldCryptoError {
    FieldCryptoError::FieldCiphertextFormatError(message.to_string())
}

fn format_re() -> &'static Regex {
    // The closed grammar. Subject can never contain ':' — uuids satisfy
    // this by construction, which is why they are safe subjects. The
    // payload charset is base64url; padding is tolerated if present because
    // producers in other ecosystems may emit it, and the payload is opaque
    // to this layer anyway.
    static RE: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^enc:v1:([^:]+):([A-Za-z0-9_-]+=*)$").expect("static regex"))
}

/// Type guard — the value is a well-formed v1 field ciphertext.
pub fn is_field_ciphertext(value: &str) -> bool {
    format_re().is_match(value)
}

/// Parse a ciphertext value into (subject, payload) segments.
pub fn parse_field_ciphertext(value: &str) -> Result<(String, String), FieldCryptoError> {
    let caps = format_re()
        .captures(value)
        .ok_or_else(|| format_error("not a v1 field ciphertext"))?;
    Ok((caps[1].to_string(), caps[2].to_string()))
}

/// Compose the frozen envelope shape from its segments — the inverse of
/// parse, for producers that already hold ciphertext bytes.
pub fn build_field_ciphertext(subject: &str, payload: &str) -> Result<String, FieldCryptoError> {
    check_subject(subject)?;
    Ok(format!("enc:{FIELD_CRYPTO_VERSION}:{subject}:{payload}"))
}

fn check_dek(dek: &[u8]) -> Result<(), FieldCryptoError> {
    if dek.len() != DEK_BYTES {
        return Err(format_error("DEK must be 32 bytes"));
    }
    Ok(())
}

fn check_subject(subject: &str) -> Result<(), FieldCryptoError> {
    if subject.is_empty() || subject.contains(':') {
        return Err(format_error(
            "subject must be non-empty and never contain ':'",
        ));
    }
    Ok(())
}

/// base64url without padding — the canonical producer form (node base64url
/// emits none; the grammar tolerates it on read only).
fn b64url_encode(raw: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(raw)
}

/// base64url tolerant of absent padding — the mirror of the reference
/// `Buffer.from(x, 'base64url')` leniency.
fn b64url_decode(text: &str) -> Result<Vec<u8>, FieldCryptoError> {
    let padded = format!("{}{}", text, "=".repeat((4 - text.len() % 4) % 4));
    use base64::engine::general_purpose::URL_SAFE;
    URL_SAFE
        .decode(padded)
        .map_err(|_| format_error("payload is not valid base64url"))
}

/// Seal a plaintext field value under the subject's DEK. Random 12-byte iv
/// per seal — the same plaintext+key never yields the same ciphertext twice.
pub fn seal_field_value(
    dek: &[u8],
    subject: &str,
    plaintext: &str,
) -> Result<String, FieldCryptoError> {
    check_dek(dek)?;
    check_subject(subject)?;
    let iv = random_bytes(IV_BYTES);
    // aes-gcm's encrypt emits ciphertext||tag concatenated — byte-identical
    // to the reference manual assembly (fabric envelope precedent). The
    // subject is the AAD — binding defense in depth.
    let cipher = Aes256Gcm::new_from_slice(dek).expect("dek length validated above");
    let iv12: [u8; IV_BYTES] = iv.try_into().expect("iv is 12 bytes by construction");
    let nonce = Nonce::<U12>::from(iv12);
    let ct_tag = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad: subject.as_bytes(),
            },
        )
        .expect("AES-GCM encryption of in-memory plaintext is infallible");
    let mut assembled = iv12.to_vec();
    assembled.extend_from_slice(&ct_tag);
    build_field_ciphertext(subject, &b64url_encode(&assembled))
}

/// Open a sealed field value. The envelope's own subject segment is bound
/// into the GCM AAD — a transplanted or tampered subject self-defeats.
/// Authentication failure ALWAYS raises integrity violation.
pub fn open_field_value(dek: &[u8], value: &str) -> Result<String, FieldCryptoError> {
    check_dek(dek)?;
    let (subject, payload) = parse_field_ciphertext(value)?;
    let raw = b64url_decode(&payload)?;
    if raw.len() < IV_BYTES + TAG_BYTES {
        return Err(format_error("payload too short to be authentic"));
    }
    let iv: [u8; IV_BYTES] = raw[..IV_BYTES].try_into().expect("slice length checked");
    let ct_tag = &raw[IV_BYTES..];
    let cipher = Aes256Gcm::new_from_slice(dek).expect("dek length validated above");
    let nonce = Nonce::<U12>::from(iv);
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ct_tag,
                aad: subject.as_bytes(),
            },
        )
        .map_err(|_| {
            FieldCryptoError::FieldIntegrityViolationError(
                "field ciphertext integrity violation".to_string(),
            )
        })?;
    String::from_utf8(plaintext).map_err(|_| format_error("plaintext is not valid utf-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEK_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn dek() -> Vec<u8> {
        (0..DEK_HEX.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&DEK_HEX[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn grammar_roundtrip() {
        let wire = build_field_ciphertext("subj-1", "cGF5bG9hZA").unwrap();
        assert_eq!(wire, "enc:v1:subj-1:cGF5bG9hZA");
        assert!(is_field_ciphertext(&wire));
        let (s, p) = parse_field_ciphertext(&wire).unwrap();
        assert_eq!((s.as_str(), p.as_str()), ("subj-1", "cGF5bG9hZA"));
        assert!(!is_field_ciphertext("enc:v2:subj:xyz"));
        assert!(!is_field_ciphertext("not-encrypted"));
    }

    #[test]
    fn seal_open_roundtrip_never_deterministic() {
        let k = dek();
        let sealed = seal_field_value(&k, "row-uuid-1", "hello world").unwrap();
        assert!(is_field_ciphertext(&sealed));
        assert_eq!(open_field_value(&k, &sealed).unwrap(), "hello world");
        // same plaintext+key never yields the same ciphertext twice.
        let again = seal_field_value(&k, "row-uuid-1", "hello world").unwrap();
        assert_ne!(sealed, again);
        // empty string is a legitimate sealable value.
        let empty = seal_field_value(&k, "row-uuid-1", "").unwrap();
        assert_eq!(open_field_value(&k, &empty).unwrap(), "");
    }

    #[test]
    fn transplant_and_wrong_key_violate_integrity_never_format() {
        let k = dek();
        let sealed = seal_field_value(&k, "row-uuid-1", "secret").unwrap();
        // wrong key: integrity, never a wrong plaintext.
        let mut other = k.clone();
        other[0] ^= 0xff;
        let err = open_field_value(&other, &sealed).unwrap_err();
        assert_eq!(err.class_name(), "FieldIntegrityViolationError");
        // tampered payload: flip one bit inside the ciphertext bytes.
        let (subject, payload) = parse_field_ciphertext(&sealed).unwrap();
        let mut raw = b64url_decode(&payload).unwrap();
        raw[IV_BYTES] ^= 0x01;
        let tampered = build_field_ciphertext(&subject, &b64url_encode(&raw)).unwrap();
        let err = open_field_value(&k, &tampered).unwrap_err();
        assert_eq!(err.class_name(), "FieldIntegrityViolationError");
    }

    #[test]
    fn format_errors_carry_the_contractual_class() {
        let k = dek();
        assert_eq!(
            seal_field_value(&k, "has:colon", "x")
                .unwrap_err()
                .class_name(),
            "FieldCiphertextFormatError"
        );
        assert_eq!(
            seal_field_value(&k, "", "x").unwrap_err().class_name(),
            "FieldCiphertextFormatError"
        );
        assert_eq!(
            seal_field_value(&[0u8; 8], "subj", "x")
                .unwrap_err()
                .class_name(),
            "FieldCiphertextFormatError"
        );
        assert_eq!(
            open_field_value(&k, "enc:v1:subj:AAAA")
                .unwrap_err()
                .class_name(),
            "FieldCiphertextFormatError"
        );
    }
}
