//! os_random — the crate OS-randomness binding, hand-written shell.
//!
//! The generated envelope machinery already draws its per-message IVs from
//! this same entropy source (aes-gcm's `Generate`, backed by the OS CSPRNG
//! through the crate ecosystem). This module exposes the same binding for
//! the rare non-envelope consumer — instance identity's per-boot suffix is
//! the first one — so no crate ever needs its own randomness admission.
//!
//! Never a general-purpose primitive: fabric machinery draws here; business
//! code has no legitimate use for raw randomness outside identity/crypto.

use aes_gcm::Nonce;
use aes_gcm::aead::Generate;
use aes_gcm::aes::cipher::consts::U12;

/// Fresh random bytes — `count` octets from the OS CSPRNG, assembled from
/// 12-byte nonce generations (the exact binding the envelope IVs already
/// use — same source, same entropy, zero new machinery).
pub fn random_bytes(count: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        let nonce = Nonce::<U12>::generate();
        out.extend_from_slice(&nonce);
    }
    out.truncate(count);
    out
}

/// Lowercase hex encoding of fresh random bytes — the exact shape the
/// instance-identity per-boot suffix carries (4 bytes → 8 chars), byte-exact
/// with the reference `bytes.toString("hex")` / `os.urandom(4).hex()`.
pub fn random_hex(byte_count: usize) -> String {
    random_bytes(byte_count)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_bytes_lengths_and_entropy() {
        assert_eq!(random_bytes(4).len(), 4);
        assert_eq!(random_bytes(13).len(), 13);
        // two draws never collide in practice — the entropy proof is the
        // OS source itself, this is the non-vacuity probe.
        assert_ne!(random_bytes(16), random_bytes(16));
    }

    #[test]
    fn random_hex_is_lowercase_and_exact_length() {
        let hex = random_hex(4);
        assert_eq!(hex.len(), 8);
        assert!(
            hex.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }
}
