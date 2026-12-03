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
    /// `sealingKey` is a low-order Curve25519 point, the all-zero key among
    /// them. The shared secret is then all zero, so anyone could open the box.
    #[error("sealingKey is a degenerate (low-order) Curve25519 point")]
    DegenerateKey,
    /// The underlying NaCl `crypto_box` call failed: an internal fault.
    #[error("crypto_box encryption failed: {0}")]
    EncryptFailed(String),
}

/// Seal `plaintext` to `recipient_public_key`. Mirrors cofhe's
/// `encrypt_for_user`. Generates a fresh ephemeral keypair and nonce per call.
///
/// `recipient_public_key` must be exactly 32 bytes (a Curve25519 public key).
/// A low-order key is [`SealError::DegenerateKey`]. cofhe's dryoc 0.6 has no
/// such check and seals to every low-order key.
pub fn seal_to_user(
    recipient_public_key: &[u8],
    plaintext: &[u8],
) -> Result<SealedOutput, SealError> {
    if recipient_public_key.len() != 32 {
        return Err(SealError::BadKeyLength(recipient_public_key.len()));
    }
    let ephemeral_keypair = StackKeyPair::generate();
    let nonce = Nonce::generate();
    seal_with(recipient_public_key, plaintext, &ephemeral_keypair, &nonce)
}

/// The deterministic half of [`seal_to_user`]: the caller supplies the
/// ephemeral keypair and nonce. It is split out so a known-answer test can pin
/// the exact sealed bytes. `recipient_public_key` must already be 32 bytes.
fn seal_with(
    recipient_public_key: &[u8],
    plaintext: &[u8],
    ephemeral_keypair: &StackKeyPair,
    nonce: &Nonce,
) -> Result<SealedOutput, SealError> {
    // The length check in `seal_to_user` guarantees TryFrom succeeds; the
    // .expect is unreachable in practice but kept rather than `unwrap` for
    // grep-ability.
    let recipient_pk = PublicKey::try_from(recipient_public_key)
        .expect("recipient_public_key length already checked");

    let dryocbox = DryocBox::encrypt_to_vecbox(
        plaintext,
        nonce,
        &recipient_pk,
        &ephemeral_keypair.secret_key,
    )
    .map_err(|e| match e {
        // dryoc's check for a low-order key: the shared secret is all zero.
        dryoc::Error::InvalidKey {
            context: dryoc::ErrorContext::Curve25519PublicKey,
        } => SealError::DegenerateKey,
        e => SealError::EncryptFailed(e.to_string()),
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

    /// libsodium's blocklist of low-order Curve25519 encodings
    /// (`crypto_scalarmult/curve25519/ref10`), each also with bit 255 set,
    /// which X25519 ignores: the shared secret with any of them is all zero,
    /// so anyone could open the box. A check of the bytes alone misses the
    /// bit-255 forms, such as `00…0080`.
    #[test]
    fn rejects_low_order_pubkeys() {
        for key in [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ] {
            let low = hex::decode(key).unwrap();
            let mut high = low.clone();
            high[31] |= 0x80;
            for key in [low, high] {
                let err = seal_to_user(&key, b"x").unwrap_err();
                assert!(
                    matches!(err, SealError::DegenerateKey),
                    "{}: got {err:?}",
                    hex::encode(&key)
                );
            }
        }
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

    /// Pins the exact sealed bytes for a fixed ephemeral key, recipient key,
    /// nonce and message, so a dryoc upgrade cannot change the wire output
    /// unnoticed. The inputs and the expected box are NaCl's `crypto_box`
    /// test vector (`tests/box.c`; Bernstein, "Cryptography in NaCl",
    /// section 10). `data` is in libsodium's `crypto_box_easy` layout: the
    /// 16-byte tag, then the ciphertext.
    #[test]
    fn sealed_bytes_match_nacl_known_answer() {
        const EPHEMERAL_SK: &str =
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
        const EPHEMERAL_PK: &str =
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
        const RECIPIENT_PK: &str =
            "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
        const NONCE: &str = "69696ee955b62b73cd62bda875fc73d68219e0036b7a0b37";
        const MESSAGE: &str = concat!(
            "be075fc53c81f2d5cf141316ebeb0c7b5228c52a4c62cbd44b66849b64244ffc",
            "e5ecbaaf33bd751a1ac728d45e6c61296cdc3c01233561f41db66cce314adb31",
            "0e3be8250c46f06dceea3a7fa1348057e2f6556ad6b1318a024a838f21af1fde",
            "048977eb48f59ffd4924ca1c60902e52f0a089bc76897040e082f93776384864",
            "5e0705",
        );
        const SEALED: &str = concat!(
            "f3ffc7703f9400e52a7dfb4b3d3305d9",
            "8e993b9f48681273c29650ba32fc76ce48332ea7164d96a4476fb8c531a1186a",
            "c0dfc17c98dce87b4da7f011ec48c97271d2c20f9b928fe2270d6fb863d51738",
            "b48eeee314a7cc8ab932164548e526ae90224368517acfeabd6bb3732bc0e9da",
            "99832b61ca01b6de56244a9e88d5f9b37973f622a43d14a6599b1f654cb45a74",
            "e355a5",
        );

        let sk = hex::decode(EPHEMERAL_SK).unwrap();
        let ephemeral = StackKeyPair::from_secret_key(sk.as_slice().try_into().unwrap());
        let nonce = Nonce::try_from(hex::decode(NONCE).unwrap().as_slice()).unwrap();
        let recipient_pk = hex::decode(RECIPIENT_PK).unwrap();
        let message = hex::decode(MESSAGE).unwrap();

        let sealed = seal_with(&recipient_pk, &message, &ephemeral, &nonce).expect("seal");

        assert_eq!(hex::encode(&sealed.data), SEALED);
        assert_eq!(hex::encode(&sealed.public_key), EPHEMERAL_PK);
        assert_eq!(hex::encode(&sealed.nonce), NONCE);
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
