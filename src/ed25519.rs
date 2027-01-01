//! ed25519 — the platform signature primitive (RFC 8032), the rust shell of
//! the `signature-ed25519` fabric contract (primebrick-v3-fabric-spec
//! spec/signature-ed25519.md). Schema pinned `sig:v1` — a single versioned
//! scheme for the whole platform, never per-key algorithm agility
//! (DECISIONS 2026-12-30).
//!
//! Contract pinned byte-exact by the golden corpus:
//! - seeds are 32 raw bytes, public keys 32 raw bytes, signatures 64 raw
//!   bytes — deterministic: same key + same message = same signature, always;
//! - verify mismatch is boolean false, NEVER an exception — exceptions are
//!   reserved for malformed input lengths and carry stable machine codes;
//! - fingerprint = lowercase hex SHA-256 of the raw 32-byte public key.
//!
//! The shell is thin by construction (D-RS6): every byte of mathematics is
//! ed25519-dalek (the crate ratified by name in the platform decision), the
//! contract layer is input-length discipline and the boolean-verify shape.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

/// Malformed-input error — mirrors the reference `Ed25519InputError`:
/// a stable machine code (contractual as substring) plus the human message.
/// Display shape `{code}: {message}` mirrors the reference byte-for-byte.
#[derive(Debug, Clone)]
pub struct Ed25519InputError {
    pub code: &'static str,
    pub message: String,
}

impl Ed25519InputError {
    fn new(code: &'static str, message: String) -> Self {
        Self { code, message }
    }
}

impl std::fmt::Display for Ed25519InputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for Ed25519InputError {}

fn assert_length(
    bytes: &[u8],
    expected: usize,
    code: &'static str,
    what: &str,
) -> Result<(), Ed25519InputError> {
    if bytes.len() != expected {
        return Err(Ed25519InputError::new(
            code,
            format!(
                "{what} must be exactly {expected} bytes, got {}",
                bytes.len()
            ),
        ));
    }
    Ok(())
}

/// Derive the raw 32-byte public key from a raw 32-byte seed.
/// Errors: ED25519_INVALID_SEED_LENGTH on malformed input.
pub fn ed25519_public_from_seed(seed: &[u8]) -> Result<[u8; 32], Ed25519InputError> {
    assert_length(seed, 32, "ED25519_INVALID_SEED_LENGTH", "ed25519 seed")?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(seed);
    let signing = SigningKey::from_bytes(&arr);
    Ok(signing.verifying_key().to_bytes())
}

/// Sign message bytes with a raw 32-byte seed — deterministic RFC 8032:
/// same input always yields the same 64-byte signature, in every conformant
/// implementation, bit for bit (the property cross-language conformance
/// stands on).
/// Errors: ED25519_INVALID_SEED_LENGTH on malformed input.
pub fn ed25519_sign(seed: &[u8], message: &[u8]) -> Result<[u8; 64], Ed25519InputError> {
    assert_length(seed, 32, "ED25519_INVALID_SEED_LENGTH", "ed25519 seed")?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(seed);
    let signing = SigningKey::from_bytes(&arr);
    Ok(signing.sign(message).to_bytes())
}

/// Verify a signature — the critical contract semantics: a verification
/// mismatch (tampered message, tampered signature, wrong key) is boolean
/// `false`, NEVER an exception. Verification failure is an ordinary outcome:
/// every install-time rejection and every runtime forgery attempt flows
/// through it. Length-malformed input is a programming error instead and
/// raises with the stable machine codes.
///
/// A well-formed-length public key whose bytes are not a valid curve point
/// cannot verify anything by construction — fail closed boolean false
/// (uncorstrained by the corpus: the reference throws the host import error
/// there; both reject, the divergence is convergent).
/// Errors: ED25519_INVALID_PUBLIC_KEY_LENGTH / ED25519_INVALID_SIGNATURE_LENGTH.
pub fn ed25519_verify(
    pub_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Ed25519InputError> {
    assert_length(
        pub_key,
        32,
        "ED25519_INVALID_PUBLIC_KEY_LENGTH",
        "ed25519 public key",
    )?;
    assert_length(
        signature,
        64,
        "ED25519_INVALID_SIGNATURE_LENGTH",
        "ed25519 signature",
    )?;
    let mut pub_arr = [0u8; 32];
    pub_arr.copy_from_slice(pub_key);
    let verifying = match VerifyingKey::from_bytes(&pub_arr) {
        Ok(k) => k,
        Err(_) => return Ok(false),
    };
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(signature);
    let sig = Signature::from_bytes(&sig_arr);
    Ok(verifying.verify(message, &sig).is_ok())
}

/// The operator-facing fingerprint: lowercase hex SHA-256 of the raw
/// 32-byte public key — 64 characters, copied and pasted at install time
/// (the active TOFU verification).
/// Errors: ED25519_INVALID_PUBLIC_KEY_LENGTH on malformed input.
pub fn ed25519_fingerprint_hex(pub_key: &[u8]) -> Result<String, Ed25519InputError> {
    assert_length(
        pub_key,
        32,
        "ED25519_INVALID_PUBLIC_KEY_LENGTH",
        "ed25519 public key",
    )?;
    let digest = Sha256::digest(pub_key);
    // lowercase hex without the hex crate — admitted testee-side only,
    // never in the product graph (RS-W03 register note).
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}
