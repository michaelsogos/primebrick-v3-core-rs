//! brick_certification — the brick runtime certification algebra
//! (primebrick-v3-fabric-spec spec/brick-certification.md): the wire-level
//! mathematics every brick SDK reproduces byte-exactly in every language —
//! enrollment proof-of-possession, runtime certificate verification, service
//! payload proofs. Pure composition of the two contract primitives:
//! canonical_json (every signature is computed over it) and ed25519
//! (the pinned sig:v1 scheme). Zero I/O by construction — the enrollment
//! transport seam lives in the sdk, never here.
//!
//! Boolean discipline (contractual): verify operations return boolean
//! verdicts for every malformed/forged/tampered input — missing fields,
//! wrong types, malformed base64, wrong spki lengths, bad signatures are
//! ALL `false`, never an error and never a panic. Verification failure is
//! an ordinary outcome of the operation — every install-time rejection and
//! every runtime forgery attempt flows through it.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use sha2::{Digest, Sha256};

use crate::{Ed25519InputError, Value, canonical_json, ed25519_sign, ed25519_verify};

/// The fixed 12-byte SPKI prefix for curve ed25519 (RFC 8410) — wrapping is
/// a pure byte concatenation, no key material transformation.
pub const SPKI_ED25519_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Wrap a raw 32-byte ed25519 public key in its SPKI envelope (prefix + raw).
pub fn spki_wrap_ed25519(raw_pub: &[u8; 32]) -> [u8; 44] {
    let mut out = [0u8; 44];
    out[..12].copy_from_slice(&SPKI_ED25519_PREFIX);
    out[12..].copy_from_slice(raw_pub);
    out
}

/// Extract the raw key from an spki envelope — mirroring the reference
/// byte-exactly: the ONLY check is total length (12+32), the raw key is the
/// trailing 32 bytes. The prefix bytes themselves are never validated (a
/// wrong-prefix key simply fails every verification downstream — rejection
/// converges, the algebra does not pre-judge it).
fn spki_raw_tail(spki: &[u8]) -> Option<[u8; 32]> {
    if spki.len() != 44 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&spki[12..]);
    Some(out)
}

/// The object entries with one key removed — the `unsigned` shape of the
/// reference destructuring (`const { signature, ...unsigned } = x`). All
/// other keys pass through verbatim, insertion-ordered — canonical_json
/// re-sorts anyway, so order here carries no semantics.
fn without_key(obj: &crate::OrderedObject, skip: &str) -> Value {
    Value::object(
        obj.iter()
            .filter(|(k, _)| *k != skip)
            .map(|(k, v)| (k.to_string(), v.clone())),
    )
}

fn lowercase_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// sha256 hex of canonicalJson(manifest without `signature`) — the artifact
/// identity pinned in `installed_bricks` at install time. Binds brick code,
/// version and every file hash in one value.
pub fn artifact_hash_of_manifest(manifest: &Value) -> String {
    let unsigned = match manifest {
        Value::Object(obj) => without_key(obj, "signature"),
        other => other.clone(),
    };
    lowercase_hex(&Sha256::digest(canonical_json(&unsigned).as_bytes()))
}

/// Gate-a math: the manifest signature must verify against the embedded
/// author public key — universal offline ed25519, no KMS involved.
/// Constraints: `signature`/`public_key` must be strings, `algo` must be
/// exactly `sig:v1`, the spki envelope must be exactly 44 bytes. Every
/// malformed shape is boolean false, never an error.
pub fn verify_manifest_signature(manifest: &Value) -> bool {
    let obj = match manifest {
        Value::Object(o) => o,
        _ => return false,
    };
    let signature = match obj.get("signature").and_then(|v| v.as_str()) {
        Some(s) => s,
        None => return false,
    };
    let unsigned = without_key(obj, "signature");
    let public_key = match unsigned
        .as_object()
        .and_then(|o| o.get("public_key"))
        .and_then(|v| v.as_str())
    {
        Some(s) => s,
        None => return false,
    };
    if unsigned
        .as_object()
        .and_then(|o| o.get("algo"))
        .and_then(|v| v.as_str())
        != Some("sig:v1")
    {
        return false;
    }
    let spki = match B64.decode(public_key) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let raw_pub = match spki_raw_tail(&spki) {
        Some(k) => k,
        None => return false,
    };
    let sig = match B64.decode(signature) {
        Ok(b) => b,
        Err(_) => return false,
    };
    ed25519_verify(&raw_pub, canonical_json(&unsigned).as_bytes(), &sig).unwrap_or(false)
}

/// Sign the proof-of-possession: ed25519 by the runtime private key over
/// canonicalJson of the unsigned request — CSR semantics: the very key
/// being certified proves possession of its private half. The seed never
/// leaves the caller. Output: base64 signature.
pub fn sign_enrollment_pop(
    unsigned_request: &Value,
    runtime_seed: &[u8],
) -> Result<String, Ed25519InputError> {
    let sig = ed25519_sign(runtime_seed, canonical_json(unsigned_request).as_bytes())?;
    Ok(B64.encode(sig))
}

/// Verify the proof-of-possession against the very key being certified —
/// the raw ed25519 key extracted from the request's own spki envelope.
pub fn verify_enrollment_pop(request: &Value) -> bool {
    let obj = match request {
        Value::Object(o) => o,
        _ => return false,
    };
    let pop_signature = match obj.get("pop_signature").and_then(|v| v.as_str()) {
        Some(s) => s,
        None => return false,
    };
    let unsigned = without_key(obj, "pop_signature");
    let runtime_public_key = match obj.get("runtime_public_key").and_then(|v| v.as_str()) {
        Some(s) => s,
        None => return false,
    };
    let spki = match B64.decode(runtime_public_key) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let raw_pub = match spki_raw_tail(&spki) {
        Some(k) => k,
        None => return false,
    };
    let sig = match B64.decode(pop_signature) {
        Ok(b) => b,
        Err(_) => return false,
    };
    ed25519_verify(&raw_pub, canonical_json(&unsigned).as_bytes(), &sig).unwrap_or(false)
}

/// Sign a runtime certificate (KMS side): ed25519 over canonicalJson of the
/// unsigned certificate. Output: the base64 signature — composition into the
/// certificate shape is the caller's one-line spread, mirroring the reference.
pub fn sign_certificate(
    unsigned_cert: &Value,
    cert_seed: &[u8],
) -> Result<String, Ed25519InputError> {
    let sig = ed25519_sign(cert_seed, canonical_json(unsigned_cert).as_bytes())?;
    Ok(B64.encode(sig))
}

/// Offline mathematical verification — the verifier needs NOTHING but the
/// certificate and the KMS certification public key (derived independently
/// from the mesh root). No KMS roundtrip, no transport trust.
pub fn verify_certificate_offline(cert: &Value, kms_raw_public_key: &[u8]) -> bool {
    let obj = match cert {
        Value::Object(o) => o,
        _ => return false,
    };
    let signature = match obj.get("signature").and_then(|v| v.as_str()) {
        Some(s) => s,
        None => return false,
    };
    let unsigned = without_key(obj, "signature");
    let sig = match B64.decode(signature) {
        Ok(b) => b,
        Err(_) => return false,
    };
    ed25519_verify(
        kms_raw_public_key,
        canonical_json(&unsigned).as_bytes(),
        &sig,
    )
    .unwrap_or(false)
}

/// Sign a service payload with the runtime private key: ed25519 over
/// canonicalJson of the payload itself, verbatim — every volatile field
/// (health, checks, timestamps) is covered exactly as sent, so mutation of
/// any bit after signing kills the proof.
pub fn sign_service_payload(
    payload: &Value,
    runtime_seed: &[u8],
) -> Result<String, Ed25519InputError> {
    let sig = ed25519_sign(runtime_seed, canonical_json(payload).as_bytes())?;
    Ok(B64.encode(sig))
}

/// Verify a service-payload proof: the signature must verify against the
/// raw runtime key bound in the presented certificate. This is ONE of the
/// two verification legs — the verifier must ALSO verify the certificate
/// itself against the KMS certification key (verify_certificate_offline);
/// a valid signature under a forged certificate is worthless.
pub fn verify_service_payload_proof(
    payload: &Value,
    payload_signature: &str,
    certificate: &Value,
) -> bool {
    let runtime_public_key = match certificate
        .as_object()
        .and_then(|o| o.get("runtime_public_key"))
        .and_then(|v| v.as_str())
    {
        Some(s) => s,
        None => return false,
    };
    let spki = match B64.decode(runtime_public_key) {
        Ok(b) => b,
        Err(_) => return false,
    };
    let raw_pub = match spki_raw_tail(&spki) {
        Some(k) => k,
        None => return false,
    };
    let sig = match B64.decode(payload_signature) {
        Ok(b) => b,
        Err(_) => return false,
    };
    ed25519_verify(&raw_pub, canonical_json(payload).as_bytes(), &sig).unwrap_or(false)
}
