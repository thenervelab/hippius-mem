//! Hybrid sr25519 + ML-DSA-65 signatures for the team's trust-root objects.
//!
//! The manifest, the member keys and the team-key wraps decide who may read a
//! team's notes. Their sr25519 signatures stay as they are, so a release that
//! predates this module still verifies them. A [`PqSignature`] travels next to
//! that signature. It carries the signer's ML-DSA-65 public key and two
//! signatures over the same message: one sr25519, which binds the ML-DSA key to
//! the classical identity for an attacker without a quantum computer, and one
//! ML-DSA-65, which a quantum attacker cannot forge. The message is the
//! classical signed bytes, the signer's ML-DSA key and whatever the object adds
//! for the hybrid form only, under a domain tag per object type.
//!
//! The ML-DSA-65 key is derived from the sr25519 seed under its own tag, like
//! the ML-KEM-768 key, so the mnemonic or seed alone still recovers it.
//!
//! An ML-DSA key vouched for only by an sr25519 signature protects nothing once
//! sr25519 can be forged: the forger publishes its own ML-DSA key with a valid
//! sr25519 binding. The protection therefore comes from where a reader learns
//! the key it expects: the founder's key from a pinned fingerprint
//! ([`pq_fingerprint`]) or from the manifest chain it already trusts, and a
//! member's key from the founder-signed manifest that commits to it.

use std::sync::OnceLock;

use blake2::{Blake2b512, Digest as _};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, SigningKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize as _, Zeroizing};

use crate::oplog::{Signature, Signer, VerifyingKey, verify};

/// Bytes of an encoded ML-DSA-65 public (verifying) key.
pub const MLDSA65_PUBLIC_LEN: usize = 1952;

/// Bytes of an encoded ML-DSA-65 signature.
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;

/// KDF tag that derives the ML-DSA-65 seed from the sr25519 seed.
const MLDSA65_KDF_INFO: &[u8] = b"hippius-memory-mldsa65";

/// BLAKE3 context of [`pq_fingerprint`].
const FINGERPRINT_CONTEXT: &str = "hippius-memory mldsa65 fingerprint v1";

/// A signer's ML-DSA-65 key pair, derived from its sr25519 seed.
///
/// Holds only the 32-byte derived seed until the first use, then the expanded
/// key. Both are wiped on drop.
pub struct PqSigningKey {
    seed: Zeroizing<[u8; 32]>,
    key: OnceLock<Box<SigningKey<MlDsa65>>>,
}

impl std::fmt::Debug for PqSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqSigningKey")
            .field("fingerprint", &pq_fingerprint(&self.public()))
            .finish_non_exhaustive()
    }
}

impl PqSigningKey {
    /// Derive the key from an sr25519 mini-secret seed (Blake2b-512 under
    /// `MLDSA65_KDF_INFO`, first 32 bytes as the FIPS 204 seed ξ).
    #[must_use]
    pub fn from_sr25519_seed(sr25519_seed: &[u8; 32]) -> Self {
        let mut hasher = Blake2b512::new();
        hasher.update(MLDSA65_KDF_INFO);
        hasher.update(sr25519_seed);
        let mut digest = hasher.finalize();
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&digest[..32]);
        digest.as_mut_slice().zeroize();
        Self {
            seed,
            key: OnceLock::new(),
        }
    }

    fn key(&self) -> &SigningKey<MlDsa65> {
        self.key.get_or_init(|| {
            let mut xi = ml_dsa::Seed::default();
            xi.copy_from_slice(&self.seed[..]);
            let key = Box::new(SigningKey::<MlDsa65>::from_seed(&xi));
            xi.as_mut_slice().zeroize();
            key
        })
    }

    /// The encoded ML-DSA-65 public key ([`MLDSA65_PUBLIC_LEN`] bytes).
    #[must_use]
    pub fn public(&self) -> Vec<u8> {
        self.key().expanded_key().verifying_key().encode().to_vec()
    }

    /// Sign `msg` under the context string `ctx` (deterministic ML-DSA).
    ///
    /// `None` only for a context over 255 bytes; every context in this crate
    /// is a short constant.
    #[must_use]
    pub fn sign(&self, ctx: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
        self.key()
            .expanded_key()
            .sign_deterministic(msg, ctx)
            .ok()
            .map(|sig| sig.encode().to_vec())
    }
}

/// Whether `sig` is a valid ML-DSA-65 signature by `public` over `msg` under
/// the context `ctx`. Malformed keys and signatures are `false`.
#[must_use]
pub fn verify_mldsa65(public: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(public) = EncodedVerifyingKey::<MlDsa65>::try_from(public) else {
        return false;
    };
    let Ok(sig) = EncodedSignature::<MlDsa65>::try_from(sig) else {
        return false;
    };
    let Some(sig) = ml_dsa::Signature::<MlDsa65>::decode(&sig) else {
        return false;
    };
    ml_dsa::VerifyingKey::<MlDsa65>::decode(&public).verify_with_context(msg, ctx, &sig)
}

/// The fingerprint of an ML-DSA-65 public key: 64 lowercase hex characters of
/// a domain-separated BLAKE3 hash. This is what a founder's pin
/// (`founder_pq_fingerprint`) and `team add-member --pq-fingerprint` compare.
#[must_use]
pub fn pq_fingerprint(public: &[u8]) -> String {
    crate::hex::encode(pq_key_digest(public))
}

/// The 32-byte digest behind [`pq_fingerprint`], which a manifest commits to
/// for each member.
#[must_use]
pub fn pq_key_digest(public: &[u8]) -> [u8; 32] {
    *blake3::Hasher::new_derive_key(FINGERPRINT_CONTEXT)
        .update(public)
        .finalize()
        .as_bytes()
}

/// The post-quantum half of a hybrid signature on a trust-root object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqSignature {
    /// The signer's ML-DSA-65 public key ([`MLDSA65_PUBLIC_LEN`] bytes).
    #[serde(with = "crate::serde_compact::bytes")]
    pub mldsa65_public: Vec<u8>,
    /// The signer's sr25519 signature over the hybrid message, which binds
    /// `mldsa65_public` to the classical identity.
    pub sr25519: Signature,
    /// The ML-DSA-65 signature over the hybrid message.
    #[serde(with = "crate::serde_compact::bytes")]
    pub mldsa65: Vec<u8>,
}

impl PqSignature {
    /// Sign the hybrid message for `classical`, with `extra` appended.
    ///
    /// The message is `domain ‖ framed(classical) ‖ framed(mldsa65_public) ‖
    /// framed(extra)`; ML-DSA signs it under `domain` as its context string.
    /// Returns `None` when `signer` has no ML-DSA key.
    #[must_use]
    pub fn create<S: Signer + ?Sized>(
        signer: &S,
        domain: &[u8],
        classical: &[u8],
        extra: &[u8],
    ) -> Option<Self> {
        let key = signer.pq_signing_key()?;
        let mldsa65_public = key.public();
        let msg = hybrid_message(domain, classical, &mldsa65_public, extra);
        Some(Self {
            sr25519: signer.sign(&msg),
            mldsa65: key.sign(domain, &msg)?,
            mldsa65_public,
        })
    }

    /// Whether both halves verify: the sr25519 signature by `sr25519_key` and
    /// the ML-DSA-65 signature by `mldsa65_public`, over the same message.
    #[must_use]
    pub fn verify(
        &self,
        sr25519_key: &VerifyingKey,
        domain: &[u8],
        classical: &[u8],
        extra: &[u8],
    ) -> bool {
        if self.mldsa65_public.len() != MLDSA65_PUBLIC_LEN
            || self.mldsa65.len() != MLDSA65_SIGNATURE_LEN
        {
            return false;
        }
        let msg = hybrid_message(domain, classical, &self.mldsa65_public, extra);
        verify(sr25519_key, &msg, &self.sr25519)
            && verify_mldsa65(&self.mldsa65_public, domain, &msg, &self.mldsa65)
    }

    /// [`pq_key_digest`] of the signer's ML-DSA-65 key.
    #[must_use]
    pub fn key_digest(&self) -> [u8; 32] {
        pq_key_digest(&self.mldsa65_public)
    }
}

fn hybrid_message(domain: &[u8], classical: &[u8], mldsa65_public: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(
        domain.len() + classical.len() + mldsa65_public.len() + extra.len() + 24,
    );
    msg.extend_from_slice(domain);
    crate::framing::push_framed(&mut msg, classical);
    crate::framing::push_framed(&mut msg, mldsa65_public);
    crate::framing::push_framed(&mut msg, extra);
    msg
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for fallible fixtures but still assert on outcomes; the assertions are the test"
    )]

    use super::*;
    use crate::NetworkPrefix;
    use crate::oplog::Sr25519Signer;

    const DOMAIN: &[u8] = b"hippius-memory-test-hybrid/v1";

    fn signer(seed: u8) -> Result<Sr25519Signer, crate::MemError> {
        Sr25519Signer::from_seed_with_prefix(&[seed; 32], NetworkPrefix::HIPPIUS)
    }

    #[test]
    fn the_key_is_derived_from_the_seed_and_has_the_fips_sizes() -> Result<(), crate::MemError> {
        let a = PqSigningKey::from_sr25519_seed(&[1; 32]);
        let again = PqSigningKey::from_sr25519_seed(&[1; 32]);
        let b = PqSigningKey::from_sr25519_seed(&[2; 32]);
        assert_eq!(a.public().len(), MLDSA65_PUBLIC_LEN);
        assert_eq!(a.public(), again.public(), "same seed, same key");
        assert_ne!(a.public(), b.public());
        let sig = a
            .sign(DOMAIN, b"msg")
            .ok_or_else(|| crate::MemError::Malformed("a short context signs".to_owned()))?;
        assert_eq!(sig.len(), MLDSA65_SIGNATURE_LEN);
        assert!(verify_mldsa65(&a.public(), DOMAIN, b"msg", &sig));
        assert!(
            !verify_mldsa65(&a.public(), b"other", b"msg", &sig),
            "context is bound"
        );
        assert!(!verify_mldsa65(&b.public(), DOMAIN, b"msg", &sig));
        assert!(!verify_mldsa65(&a.public()[1..], DOMAIN, b"msg", &sig));
        assert_eq!(pq_fingerprint(&a.public()).len(), 64);
        let _ = signer(1)?;
        Ok(())
    }

    #[test]
    fn a_hybrid_signature_needs_both_halves_over_the_same_message() -> Result<(), crate::MemError> {
        let alice = signer(1)?;
        let bob = signer(2)?;
        let sig = PqSignature::create(&alice, DOMAIN, b"classical", b"extra")
            .ok_or(crate::MemError::Crypto)?;
        let key = alice.verifying_key();
        assert!(sig.verify(&key, DOMAIN, b"classical", b"extra"));
        assert!(!sig.verify(&key, DOMAIN, b"classical", b"other"));
        assert!(!sig.verify(&key, b"hippius-memory-other/v1", b"classical", b"extra"));
        assert!(!sig.verify(&bob.verifying_key(), DOMAIN, b"classical", b"extra"));

        // Swapping in another signer's ML-DSA key breaks the sr25519 binding.
        let mut swapped = sig.clone();
        swapped.mldsa65_public = PqSigningKey::from_sr25519_seed(&[9; 32]).public();
        assert!(!swapped.verify(&key, DOMAIN, b"classical", b"extra"));

        // A valid sr25519 half alone is not enough.
        let mut forged = sig.clone();
        forged.mldsa65 = vec![0; MLDSA65_SIGNATURE_LEN];
        assert!(!forged.verify(&key, DOMAIN, b"classical", b"extra"));

        let json = serde_json::to_string(&sig).map_err(|_| crate::MemError::Crypto)?;
        let back: PqSignature = serde_json::from_str(&json).map_err(|_| crate::MemError::Crypto)?;
        assert_eq!(back, sig);
        Ok(())
    }
}
