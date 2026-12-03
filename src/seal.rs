//! Sealed-output: encrypt a decrypted plaintext to the caller's
//! [`sealingKey`](crate::permit::AcpData::sealing_key) using NaCl
//! `crypto_box` (X25519 + XSalsa20-Poly1305). Byte-for-byte compatible with
//! cofhe dispatcher's `encrypt_for_user` in
//! `threshold-network/crates/dispatcher/src/operations/sealoutput.rs`,
//! so the same caller-side decrypt code that consumes the dispatcher's
//! sealed responses consumes Teecryptor's unchanged.
//!
//! Threat-model notes (read before deploying):
//!
//! * **Confidentiality:** the sealed bytes are decryptable only by the
//!   holder of the secret key corresponding to `sealingKey`. The
//!   permit's EIP-712 signature binds `sealingKey` to the issuer's EOA
//!   when permit verification is enabled.
//!
//! * **Response binding gap:** Teecryptor does **not** sign the
//!   `(handle, sealed, ephemeral_pk, nonce)` tuple — Phase 1 has no
//!   in-TEE signing key. An MITM with network access to the response
//!   path could in principle replay or swap an older valid response
//!   from the same `sealingKey`. Deploy behind TLS until a Phase 3
//!   attested-signing-key feature lands. The same gap exists in cofhe
//!   dispatcher when its signing service is not configured.
//!
//! * **Caller-side responsibilities:** caller chooses a fresh
//!   `sealingKey` per permit, never reuses the keypair across distinct
//!   permission contexts, and verifies the response matches the
//!   handle it requested (out-of-band, since the wire format does not
//!   carry the handle inside the sealed payload — matching cofhe).

use dryoc::dryocbox::{DryocBox, Nonce, PublicKey, StackKeyPair};
use dryoc::types::NewByteArray;
use thiserror::Error;

/// Bytes the caller needs to decrypt the sealed output:
///
/// * `data` — the dryoc `crypto_box`: 16-byte Poly1305 tag followed by the
///   ciphertext (same length as the plaintext).
/// * `public_key` — the **ephemeral** X25519 public key Teecryptor generated
///   for this single response. The caller combines this with their own
///   secret key (the secret half of `sealingKey`) to derive the shared
///   secret.
/// * `nonce` — 24-byte random nonce. Never reused.
#[derive(Debug, Clone)]
pub struct SealedOutput {
    /// Sealed ciphertext (tag-prefixed). Wire field name: `data`.
    pub data: Vec<u8>,
    /// Ephemeral X25519 public key (32 bytes). Wire field name: `public_key`.
    pub public_key: Vec<u8>,
    /// XSalsa20 nonce (24 bytes). Wire field name: `nonce`.
    pub nonce: Vec<u8>,
}

/// Errors from sealing a plaintext to a caller's pubkey.
#[derive(Debug, Error)]
pub enum SealError {
    /// `sealingKey` was not exactly 32 bytes after hex decode.
    #[error("sealingKey must be 32 bytes, got {0}")]
    BadKeyLength(usize),
    /// `sealingKey` is a low-order Curve25519 point. Treating it as a valid
    /// pubkey produces a constant / attacker-known shared secret, which would
    /// let the attacker decrypt.
    #[error("sealingKey is a degenerate (low-order) Curve25519 point")]
    DegenerateKey,
    /// The underlying NaCl `crypto_box` call failed. Should not happen with
    /// valid inputs; if it does, treat as an internal fault.
    #[error("crypto_box encryption failed: {0}")]
    EncryptFailed(String),
}

/// Seal `plaintext` to `recipient_public_key`. Mirrors cofhe's
/// `encrypt_for_user`. Generates a fresh ephemeral keypair and nonce per call.
///
/// `recipient_public_key` must be exactly 32 bytes (a Curve25519 public key).
/// Low-order pubkeys are rejected as [`SealError::DegenerateKey`]. This is
/// stricter than cofhe's dispatcher, whose dryoc 0.6.2 accepts them; for every
/// other key the sealed bytes are identical.
pub fn seal_to_user(
    recipient_public_key: &[u8],
    plaintext: &[u8],
) -> Result<SealedOutput, SealError> {
    if recipient_public_key.len() != 32 {
        return Err(SealError::BadKeyLength(recipient_public_key.len()));
    }
    // Reject the all-zero pubkey before generating any key material: it would
    // produce a deterministic shared secret an attacker can reproduce — and in
    // cofhe parlance this would be a "permit with no real recipient". dryoc
    // screens the remaining low-order points during encryption, below.
    if recipient_public_key.iter().all(|&b| b == 0) {
        return Err(SealError::DegenerateKey);
    }

    let ephemeral_keypair = StackKeyPair::generate();
    let nonce = Nonce::generate();

    // The length check above guarantees TryFrom succeeds; the .expect is
    // unreachable in practice but kept rather than `unwrap` for grep-ability.
    let recipient_pk = PublicKey::try_from(recipient_public_key)
        .expect("recipient_public_key length already checked");

    let dryocbox = DryocBox::encrypt_to_vecbox(
        plaintext,
        &nonce,
        &recipient_pk,
        &ephemeral_keypair.secret_key,
    )
    .map_err(|e| match e {
        dryoc::Error::InvalidKey {
            context: dryoc::ErrorContext::Curve25519PublicKey,
        } => SealError::DegenerateKey,
        other => SealError::EncryptFailed(other.to_string()),
    })?;

    Ok(SealedOutput {
        data: dryocbox.to_vec(),
        public_key: ephemeral_keypair.public_key.to_vec(),
        nonce: nonce.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use dryoc::dryocbox::DryocBox;

    use dryoc::types::Bytes;

    /// Pull the 32 raw bytes out of a dryoc `PublicKey` for tests.
    fn pk_bytes(p: &PublicKey) -> &[u8] {
        Bytes::as_slice(p)
    }

    #[test]
    fn round_trips_to_a_fresh_keypair() {
        // The caller generates an X25519 keypair, hands the public key to
        // Teecryptor as `sealingKey`, and decrypts the response with the
        // secret half. We simulate that here.
        let caller = StackKeyPair::generate();
        let plaintext = b"hello teecryptor, this is the plaintext from a real decrypt";

        let sealed = seal_to_user(pk_bytes(&caller.public_key), plaintext).expect("seal");

        // Reconstruct the dryoc box from wire bytes and decrypt with the
        // caller's secret key + the ephemeral public key we returned.
        let dryocbox = DryocBox::from_bytes(&sealed.data).expect("parse sealed box");
        let eph_pk = PublicKey::try_from(sealed.public_key.as_slice()).expect("eph pk len");
        let nonce = Nonce::try_from(sealed.nonce.as_slice()).expect("nonce len");

        let recovered = dryocbox
            .decrypt_to_vec(&nonce, &eph_pk, &caller.secret_key)
            .expect("decrypt");
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn rejects_wrong_length_pubkey() {
        let plaintext = b"x";
        for bad_len in [0usize, 1, 31, 33, 64] {
            let bad_key = vec![0xab; bad_len];
            let err = seal_to_user(&bad_key, plaintext).unwrap_err();
            assert!(
                matches!(err, SealError::BadKeyLength(n) if n == bad_len),
                "len {bad_len} should error, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_zero_pubkey() {
        let zero = [0u8; 32];
        let err = seal_to_user(&zero, b"x").unwrap_err();
        assert!(matches!(err, SealError::DegenerateKey), "got {err:?}");
    }

    #[test]
    fn rejects_low_order_pubkey() {
        // u = 1 has order 1: the shared secret is all-zero for any secret key.
        let mut low_order = [0u8; 32];
        low_order[0] = 1;
        let err = seal_to_user(&low_order, b"x").unwrap_err();
        assert!(matches!(err, SealError::DegenerateKey), "got {err:?}");
    }

    #[test]
    fn sealed_bytes_match_dryoc_0_6_2() {
        // Output of dryoc 0.6.2 (the version cofhe's dispatcher runs) for these
        // exact inputs. Callers decrypt both services with the same code, so a
        // dryoc bump must keep producing these bytes.
        const SEALED_BY_DRYOC_0_6_2: &str = "82662399191d838fcb3cbbad285b21020a2d1c659de8302487412fe7eb141fbcca9c0c713b2425e3e4d53b070d26963467890550b9fab7cd2c";
        let recipient = StackKeyPair::from_secret_key([7u8; 32].into());
        let ephemeral = StackKeyPair::from_secret_key([9u8; 32].into());
        let nonce = Nonce::from([3u8; 24]);
        let plaintext = b"teecryptor sealed-output wire compat \x00\x01\x02\xff";

        let sealed = DryocBox::encrypt_to_vecbox(
            plaintext,
            &nonce,
            &recipient.public_key,
            &ephemeral.secret_key,
        )
        .expect("seal");

        assert_eq!(hex::encode(sealed.to_vec()), SEALED_BY_DRYOC_0_6_2);
    }

    #[test]
    fn fresh_ephemeral_keypair_per_call() {
        // Two seals to the same recipient should produce different ephemeral
        // public keys + nonces (so reuse-of-nonce attacks against XSalsa20 are
        // not possible across requests).
        let caller = StackKeyPair::generate();
        let pk = pk_bytes(&caller.public_key);
        let a = seal_to_user(pk, b"a").unwrap();
        let b = seal_to_user(pk, b"a").unwrap();
        assert_ne!(a.public_key, b.public_key, "ephemeral pk reused");
        assert_ne!(a.nonce, b.nonce, "nonce reused");
        // And the sealed payloads MUST be different (different keys/nonces).
        assert_ne!(a.data, b.data, "sealed payload reused");
    }

    #[test]
    fn output_byte_lengths_match_nacl() {
        let caller = StackKeyPair::generate();
        let plaintext = vec![0u8; 100];
        let sealed = seal_to_user(pk_bytes(&caller.public_key), &plaintext).unwrap();
        assert_eq!(sealed.public_key.len(), 32, "X25519 public key is 32 bytes");
        assert_eq!(sealed.nonce.len(), 24, "XSalsa20 nonce is 24 bytes");
        // crypto_box ciphertext = 16-byte Poly1305 tag + ciphertext.
        assert_eq!(
            sealed.data.len(),
            16 + plaintext.len(),
            "crypto_box adds a 16-byte tag"
        );
    }
}
