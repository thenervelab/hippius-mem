//! Team-key provisioning and rotation: distributing the shared symmetric team
//! key to members cryptographically, and rotating it when membership changes.
//!
//! # Why this exists
//!
//! Notes are sealed under one 32-byte team [`SecretKey`] ([`crate::crypto`]).
//! Earlier phases hand-configured that key out of band. This module distributes
//! it instead: the founder *wraps* the team key to each member's x25519 public
//! key, a member *unwraps* it with their own x25519 secret, and removing a
//! member is handled by *rotating* to a new key at a new epoch that only the
//! remaining members receive a wrap of.
//!
//! # Per-member encryption key (x25519)
//!
//! Each [`Identity`] carries an x25519 encryption keypair *derived* from the
//! same mnemonic seed as its sr25519 signing key, but domain-separated by the
//! KDF info string `X25519_KDF_INFO` so the two are cryptographically
//! independent — compromising one does not yield the other, and a member never
//! manages a second secret. See [`Identity::x25519_public`].
//!
//! # Sealed-box construction
//!
//! [`wrap_team_key`] is an ephemeral-static ECDH sealed box:
//!
//! 1. Draw a fresh ephemeral x25519 keypair from the OS CSPRNG.
//! 2. ECDH the ephemeral secret against the recipient's static public key.
//! 3. Derive a 32-byte AEAD key from the shared secret with a Blake2b KDF,
//!    domain-separated (`KDF_DOMAIN`) and bound to both public keys so the
//!    key is unique to this exact (ephemeral, recipient) transcript.
//! 4. Seal the team-key bytes under that AEAD key with the existing
//!    XChaCha20-Poly1305 layer ([`crate::crypto::seal`]), authenticating the
//!    epoch and both public keys as additional data.
//!
//! Only the ephemeral public key travels in the [`WrappedKey`]; the ephemeral
//! secret is discarded, so each wrap is forward-secret — recovering one
//! recipient's static secret later does not expose the team keys wrapped to
//! *other* recipients. [`unwrap_team_key`] reverses the ECDH with the
//! recipient's static secret and recovers the team key; any other party gets a
//! detail-free [`MemError::Crypto`].
//!
//! # Forward-readable rotation
//!
//! [`rotate_team_key`] provisions a *new* team key at a *new* epoch for the
//! current members only. A removed member is simply absent from the new
//! epoch's wraps, so they cannot read notes written under the new key. They
//! retain the wraps for *older* epochs, so previously shared notes stay
//! readable to them — the model is forward-readable, not retroactively
//! revoking. Re-encrypting historical notes is out of scope here.
//!
//! This module delivers the distribution, rotation, and bootstrap primitives;
//! [`crate::MemoryStore`] wires per-epoch sealing and multi-epoch decryption
//! across `get` and `sync`.

use std::collections::{BTreeMap, BTreeSet};

use blake2::{Blake2b512, Digest};
use futures_util::StreamExt;
use ml_kem::{Decapsulate, DecapsulationKey768, Encapsulate, EncapsulationKey768, KeyExport};
use serde::{Deserialize, Serialize};
use sha3::Sha3_256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{self, SecretKey};
use crate::domain::{NetworkPrefix, Ss58};
use crate::error::MemError;
use crate::identity::manifest::{TeamManifest, load_manifest};
use crate::oplog::{Signature, Signer, VerifyingKey, verify};
use crate::store::{BlobStore, CreateOutcome, get_in_order};

use super::Identity;
use super::pq_sig::PqSignature;

/// Domain-separation tag for the x25519 encryption key derivation. Distinct
/// from any sr25519 use of the seed, so the two keys are independent.
const X25519_KDF_INFO: &[u8] = b"hippius-memory-x25519";
/// Domain-separation tag for the sealed-box AEAD key derivation.
const KDF_DOMAIN: &[u8] = b"hippius-memory-teamkey-kdf-v1";
/// Domain-separation tag mixed into the sealed-box additional authenticated
/// data, so a wrap cannot be reinterpreted under a different protocol.
const WRAP_AAD_DOMAIN: &[u8] = b"hippius-memory-teamkey-wrap-v1";
/// Domain-separation tag mixed into the additional authenticated data of a key
/// share (see [`seal_key_share`]), distinct from [`WRAP_AAD_DOMAIN`] so a share
/// never opens as a wrap of a team key, nor a wrap as a share.
const SHARE_AAD_DOMAIN: &[u8] = b"hippius-memory-keyshare-v1";
/// Domain tag for the provisioner signature over a [`WrappedKey`]. Distinct from
/// `WRAP_AAD_DOMAIN` (the AEAD AAD tag): the AAD binds the AEAD open; this binds
/// the signature that proves an AUTHORIZED provisioner produced the wrap.
///
/// Bumped `/v1`→`/v2` when `epoch` joined the length-framed field set (it was
/// raw LE on `/v1`), and `/v2`→`/v3` when `team`, `recipient`, and
/// `recipient_x25519_public` joined the signed transcript so slot binding is
/// verified without decryption. Same convention as the op signing domain: a new
/// signed layout gets a new tag so earlier wraps cannot verify under the new
/// transcript.
const WRAP_SIGN_DOMAIN: &[u8] = b"hippius-memory-teamkey-wrap-sign/v3";
/// The `/v2` signing domain releases up to 0.9.1 wrote wraps under. Read for a
/// transition period only, see [`WrapFormat::LegacyV2`]; nothing is signed
/// under it any more.
const LEGACY_V2_WRAP_SIGN_DOMAIN: &[u8] = b"hippius-memory-teamkey-wrap-sign/v2";
/// Domain-separation tag for a [`MemberKey`]'s signed bytes.
pub(crate) const MEMBERKEY_DOMAIN: &[u8] = b"hippius-memory-memberkey-v1";
/// Domain-separation tag for the second [`MemberKey`] signature, the one that
/// also covers the ML-KEM-768 encapsulation key. Distinct from
/// [`MEMBERKEY_DOMAIN`] so neither signature verifies as the other.
pub(crate) const MEMBERKEY_PQ_DOMAIN: &[u8] = b"hippius-memory-memberkey-v2";
/// Domain-separation tag for the ML-KEM-768 seed derivation. Distinct from
/// `X25519_KDF_INFO` and any sr25519 use of the seed, so the three keys are
/// independent.
const MLKEM768_KDF_INFO: &[u8] = b"hippius-memory-mlkem768";

/// Domain tag and ML-DSA context of a [`MemberKey`]'s hybrid signature.
const MEMBERKEY_HYBRID_SIG_DOMAIN: &[u8] = b"hippius-memory-member-key-hybrid-sig/v1";
/// Domain-separation tag for the AEAD key derivation of a hybrid box.
const HYBRID_KDF_DOMAIN: &[u8] = b"hippius-memory-teamkey-kdf-v2-hybrid";
/// Leading tag of a hybrid wrap's associated data, distinct from
/// [`WRAP_AAD_DOMAIN`] so a hybrid wrap never opens as a classical one.
const HYBRID_WRAP_AAD_DOMAIN: &[u8] = b"hippius-memory-teamkey-wrap-v2-hybrid";
/// Leading tag of a hybrid key share's associated data.
const HYBRID_SHARE_AAD_DOMAIN: &[u8] = b"hippius-memory-keyshare-v2-hybrid";
/// Signing domain of a hybrid wrap: the `/v3` transcript plus the recipient's
/// ML-KEM key digest and the ML-KEM ciphertext.
const HYBRID_WRAP_SIGN_DOMAIN: &[u8] = b"hippius-memory-teamkey-wrap-sign/v4";

/// Domain tag and ML-DSA context of a wrap's hybrid signature (see
/// [`WrappedKey::pq_signature`]).
const WRAP_HYBRID_SIG_DOMAIN: &[u8] = b"hippius-memory-teamkey-wrap-hybrid-sig/v1";
/// The X-Wing combiner label (draft-connolly-cfrg-xwing-kem), the ASCII art
/// `\.//^\`.
const XWING_LABEL: &[u8] = b"\\.//^\\";
/// Length of an ML-KEM-768 encapsulation (public) key.
pub const MLKEM768_PUBLIC_LEN: usize = 1184;
/// Length of an ML-KEM-768 ciphertext.
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

impl Identity {
    /// This identity's x25519 encryption public key.
    ///
    /// Derived deterministically from the same mnemonic seed as the sr25519
    /// signing key but domain-separated by `X25519_KDF_INFO`, so it is
    /// independent of [`Identity::verifying_key`]: the same mnemonic always
    /// yields the same x25519 public key, and it is what other members wrap the
    /// team key to.
    #[must_use]
    pub fn x25519_public(&self) -> [u8; 32] {
        PublicKey::from(&self.x25519_secret()).to_bytes()
    }

    /// This identity's x25519 encryption secret, used to unwrap a team key.
    ///
    /// Returned as an [`x25519_dalek::StaticSecret`], which is zeroized on drop
    /// and carries no `Debug` impl, so the secret cannot leak through logs or
    /// error chains. Hold it briefly: per the zeroize contract, copies left by
    /// moves cannot be reclaimed. The bytes are derived (not stored) from the
    /// mnemonic seed on each call, domain-separated from the signing key.
    #[must_use]
    pub fn x25519_secret(&self) -> StaticSecret {
        let mut hasher = Blake2b512::new();
        hasher.update(X25519_KDF_INFO);
        // The sr25519 mini-secret seed (private to the `identity` module, read
        // here from a descendant module). The KDF domain tag keeps the x25519
        // key independent of any sr25519 use of the same seed.
        hasher.update(&self.sr25519_seed[..]);

        let mut digest = hasher.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&digest[..32]);

        // The lower 32 bytes of the digest ARE the secret; wipe the hasher output.
        digest.as_mut_slice().zeroize();

        let secret = StaticSecret::from(bytes);
        // `bytes` is `Copy`, so `StaticSecret::from` copied rather than moved it;
        // wipe the residual stack copy. The `StaticSecret` holds its own
        // zeroize-on-drop copy and clamps on use.
        bytes.zeroize();

        secret
    }

    /// This identity's ML-KEM-768 decapsulation key.
    ///
    /// Built with `DecapsulationKey::from_seed` from a 64-byte seed (FIPS 203
    /// `d ‖ z`) that a Blake2b-512 KDF derives from the same mnemonic seed as
    /// the signing key, under its own tag `MLKEM768_KDF_INFO`. The same
    /// mnemonic always yields the same key, so a member's whole key set is
    /// still recoverable from the mnemonic alone. Zeroized on drop.
    #[must_use]
    pub fn mlkem768_secret(&self) -> DecapsulationKey768 {
        let mut hasher = Blake2b512::new();
        hasher.update(MLKEM768_KDF_INFO);
        hasher.update(&self.sr25519_seed[..]);
        let mut digest = hasher.finalize();
        let mut seed = ml_kem::Seed::default();
        seed.copy_from_slice(&digest[..]);
        digest.as_mut_slice().zeroize();
        let key = DecapsulationKey768::from_seed(seed);
        // `Seed` is `Copy`: wipe the residual stack copy.
        seed.as_mut_slice().zeroize();
        key
    }

    /// This identity's ML-KEM-768 encapsulation (public) key, the
    /// [`MLKEM768_PUBLIC_LEN`] bytes published in its [`MemberKey`].
    #[must_use]
    pub fn mlkem768_public(&self) -> Vec<u8> {
        self.mlkem768_secret()
            .encapsulation_key()
            .to_bytes()
            .to_vec()
    }

    /// Both encryption secrets of this identity, as the unwrap paths take them.
    #[must_use]
    pub fn recipient_secret(&self) -> RecipientSecret {
        RecipientSecret {
            x25519: self.x25519_secret(),
            mlkem768: self.mlkem768_secret(),
        }
    }
}

/// A recipient's two encryption secrets: the x25519 static secret and the
/// ML-KEM-768 decapsulation key, both derived from one identity seed (see
/// [`Identity::recipient_secret`]). Opens a classical wrap with the first and a
/// hybrid wrap with both. Neither key has a `Debug` impl that shows it, and both
/// are zeroized on drop.
pub struct RecipientSecret {
    x25519: StaticSecret,
    mlkem768: DecapsulationKey768,
}

impl RecipientSecret {
    /// Build from raw key material: an x25519 static secret and a 64-byte
    /// FIPS 203 ML-KEM-768 seed (`d ‖ z`). [`Identity::recipient_secret`] is the
    /// usual source; this is for a caller that holds the keys some other way.
    #[must_use]
    pub fn from_parts(x25519: StaticSecret, mlkem768_seed: &[u8; 64]) -> Self {
        let mut seed = ml_kem::Seed::default();
        seed.copy_from_slice(mlkem768_seed);
        let mlkem768 = DecapsulationKey768::from_seed(seed);
        seed.as_mut_slice().zeroize();
        Self { x25519, mlkem768 }
    }

    /// The ML-KEM-768 encapsulation key matching this secret.
    #[must_use]
    pub fn mlkem768_public(&self) -> Vec<u8> {
        self.mlkem768.encapsulation_key().to_bytes().to_vec()
    }

    /// The x25519 static secret.
    #[must_use]
    pub fn x25519(&self) -> &StaticSecret {
        &self.x25519
    }

    /// The x25519 public key.
    #[must_use]
    pub fn x25519_public(&self) -> [u8; 32] {
        PublicKey::from(&self.x25519).to_bytes()
    }

    /// The SHA3-256 digest of the ML-KEM-768 encapsulation key, as a hybrid
    /// wrap records it.
    #[must_use]
    pub fn mlkem768_public_digest(&self) -> [u8; 32] {
        mlkem768_digest(&self.mlkem768.encapsulation_key().to_bytes())
    }
}

/// A recipient's public encryption keys, as a wrap is sealed to them: the
/// x25519 key and, when the recipient published one, the ML-KEM-768 key. A wrap
/// to keys with an ML-KEM key is hybrid; without, classical.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientKeys {
    /// The x25519 public key.
    pub x25519: [u8; 32],
    /// The ML-KEM-768 encapsulation key, if published.
    pub mlkem768: Option<Vec<u8>>,
}

impl RecipientKeys {
    /// The keys a verified [`MemberKey`] publishes.
    #[must_use]
    pub fn of_member(member_key: &MemberKey) -> Self {
        Self {
            x25519: member_key.x25519_public,
            mlkem768: member_key.mlkem768_public.clone(),
        }
    }

    /// The keys `identity` derives (always both).
    #[must_use]
    pub fn of_identity(identity: &Identity) -> Self {
        Self {
            x25519: identity.x25519_public(),
            mlkem768: Some(identity.mlkem768_public()),
        }
    }

    /// Whether `wrapped` is sealed to exactly these keys: the same x25519 key,
    /// and hybrid to this ML-KEM key exactly when these keys have one.
    #[must_use]
    pub fn sealed_by(&self, wrapped: &WrappedKey) -> bool {
        wrapped.recipient_x25519_public == self.x25519
            && wrapped.pq.as_ref().map(|pq| pq.recipient_mlkem768_digest)
                == self.mlkem768.as_deref().map(mlkem768_digest)
    }
}

impl std::fmt::Debug for RecipientSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecipientSecret(..)")
    }
}

/// The SHA3-256 digest of an ML-KEM-768 encapsulation key (FIPS 203's `H(ek)`).
#[must_use]
pub fn mlkem768_digest(public: &[u8]) -> [u8; 32] {
    Sha3_256::digest(public).into()
}

/// Parse `bytes` as an ML-KEM-768 encapsulation key, with FIPS 203's input
/// checks (length and modulus).
fn parse_mlkem768_public(bytes: &[u8]) -> Option<EncapsulationKey768> {
    let key = ml_kem::Key::<EncapsulationKey768>::try_from(bytes).ok()?;
    EncapsulationKey768::new(&key).ok()
}

/// A member's published x25519 encryption key, signed by their sr25519 key.
///
/// Publishing this lets other members wrap the team key to `x25519_public`
/// while the sr25519 signature binds that encryption key to the member's
/// identity: an attacker cannot substitute their own x25519 key for a member's
/// without also forging that member's sr25519 signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberKey {
    /// The member's SS58 account address.
    pub ss58: Ss58,
    /// The member's x25519 encryption public key.
    pub x25519_public: [u8; 32],
    /// The sr25519 public key that signed this record.
    pub key_owner: VerifyingKey,
    /// The sr25519 signature over [`MemberKey::signing_bytes`].
    pub sig: Signature,
    /// The member's ML-KEM-768 encapsulation key ([`MLKEM768_PUBLIC_LEN`]
    /// bytes), when the member runs a release that publishes one. A provisioner
    /// seals a hybrid wrap to a member that has it and a classical one
    /// otherwise.
    ///
    /// Optional and outside [`MemberKey::signing_bytes`] so a release that
    /// predates it still verifies `sig` and wraps to `x25519_public`. `pq_sig`
    /// is what binds it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mlkem768_public: Option<Vec<u8>>,
    /// The sr25519 signature over [`MemberKey::pq_signing_bytes`]: every field
    /// `sig` covers plus `mlkem768_public`. Present exactly when
    /// `mlkem768_public` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_sig: Option<Signature>,
    /// The hybrid sr25519 + ML-DSA-65 signature over the record (see
    /// [`MemberKey::hybrid_classical_bytes`]), or `None` for a record from a
    /// release that predates it, which a reader still accepts during the
    /// transition. A founder-signed manifest that commits to this member's
    /// ML-DSA key (see [`crate::TeamManifest::member_pq_keys`]) makes it
    /// required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<PqSignature>,
}

impl MemberKey {
    /// The classical bytes [`MemberKey::pq_signature`] signs over: the
    /// [`pq_signing_bytes`](Self::pq_signing_bytes) when the record carries an
    /// ML-KEM key, otherwise the [`signing_bytes`](Self::signing_bytes).
    #[must_use]
    pub fn hybrid_classical_bytes(&self) -> Vec<u8> {
        self.pq_signing_bytes()
            .unwrap_or_else(|| self.signing_bytes())
    }

    /// The member's ML-DSA-65 public key from a record whose
    /// [`pq_signature`](Self::pq_signature) verified, or `None`.
    #[must_use]
    pub fn mldsa65_public(&self) -> Option<&[u8]> {
        self.pq_signature
            .as_ref()
            .map(|sig| sig.mldsa65_public.as_slice())
    }

    /// The [`crate::pq_key_digest`] of [`mldsa65_public`](Self::mldsa65_public).
    #[must_use]
    pub fn pq_key_digest(&self) -> Option<[u8; 32]> {
        self.pq_signature.as_ref().map(PqSignature::key_digest)
    }

    /// The bytes [`MemberKey::pq_sig`] signs: a domain-tagged, length-framed
    /// concatenation of `ss58`, `x25519_public`, `mlkem768_public` and
    /// `key_owner`, under its own domain tag. `None` when the record has
    /// no ML-KEM key.
    #[must_use]
    pub fn pq_signing_bytes(&self) -> Option<Vec<u8>> {
        let mlkem = self.mlkem768_public.as_deref()?;
        let mut buf = Vec::new();
        buf.extend_from_slice(MEMBERKEY_PQ_DOMAIN);
        push_framed(&mut buf, self.ss58.as_str().as_bytes());
        push_framed(&mut buf, &self.x25519_public);
        push_framed(&mut buf, mlkem);
        push_framed(&mut buf, self.key_owner.as_bytes());
        Some(buf)
    }

    /// The member's verified ML-KEM-768 encapsulation key, or `None` when the
    /// record carries none. Call on a record that passed [`MemberKey::verify`],
    /// which checks the key's signature and encoding.
    #[must_use]
    pub fn mlkem768_public(&self) -> Option<&[u8]> {
        self.mlkem768_public.as_deref()
    }

    /// The exact bytes that are signed and verified.
    ///
    /// A domain-tagged, length-framed concatenation of every field except
    /// `sig`. Hand-built (not `serde_json`) so it is total and host-independent,
    /// mirroring [`crate::TeamManifest::signing_bytes`]: the variable-length
    /// `ss58` is length-prefixed, the fixed-width 32-byte keys are emitted
    /// verbatim, so the bytes — and the signature over them — agree across
    /// 32- and 64-bit machines.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(MEMBERKEY_DOMAIN);
        push_framed(&mut buf, self.ss58.as_str().as_bytes());
        buf.extend_from_slice(&self.x25519_public);
        buf.extend_from_slice(self.key_owner.as_bytes());
        buf
    }

    /// Build a [`MemberKey`] for `identity`, signed by `signer`.
    ///
    /// `ss58`/`key_owner` come from the `signer` and `x25519_public` from the
    /// `identity`; the caller is expected to pass a `signer` and `identity`
    /// derived from the same mnemonic so the published encryption key is the
    /// one the member actually controls. `S: ?Sized` so a `&dyn Signer` is
    /// accepted, mirroring [`crate::TeamManifest::create_signed`].
    #[must_use]
    pub fn create_signed<S: Signer + ?Sized>(signer: &S, identity: &Identity) -> Self {
        let mut member_key = Self {
            ss58: signer.author_ss58(),
            x25519_public: identity.x25519_public(),
            key_owner: signer.verifying_key(),
            // Placeholder: `signing_bytes` excludes `sig`, so this value does
            // not affect the message that gets signed.
            sig: Signature::new([0u8; 64]),
            mlkem768_public: Some(identity.mlkem768_public()),
            pq_sig: None,
            pq_signature: None,
        };

        let msg = member_key.signing_bytes();
        member_key.sig = signer.sign(&msg);
        member_key.pq_sig = member_key
            .pq_signing_bytes()
            .map(|pq_msg| signer.sign(&pq_msg));
        member_key.pq_signature = PqSignature::create(
            signer,
            MEMBERKEY_HYBRID_SIG_DOMAIN,
            &member_key.hybrid_classical_bytes(),
            &[],
        );

        member_key
    }

    /// Whether this record is authentic: the signature verifies under
    /// `key_owner`, AND `ss58` decodes to exactly `key_owner`, AND, when the
    /// record carries an ML-KEM key, `pq_sig` verifies over it and the key is a
    /// well-formed ML-KEM-768 encapsulation key. A record with only one of
    /// `mlkem768_public` and `pq_sig` fails.
    ///
    /// The second check is the identity binding — without it a writer could
    /// publish someone else's `ss58` alongside their own key.
    #[must_use]
    pub fn verify(&self) -> bool {
        let pq_ok = match (&self.mlkem768_public, &self.pq_sig) {
            (None, None) => true,
            (Some(mlkem), Some(pq_sig)) => {
                mlkem.len() == MLKEM768_PUBLIC_LEN
                    && self
                        .pq_signing_bytes()
                        .is_some_and(|msg| verify(&self.key_owner, &msg, pq_sig))
                    && parse_mlkem768_public(mlkem).is_some()
            }
            _ => false,
        };
        let hybrid_ok = self.pq_signature.as_ref().is_none_or(|sig| {
            sig.verify(
                &self.key_owner,
                MEMBERKEY_HYBRID_SIG_DOMAIN,
                &self.hybrid_classical_bytes(),
                &[],
            )
        });
        pq_ok
            && hybrid_ok
            && verify(&self.key_owner, &self.signing_bytes(), &self.sig)
            && super::ss58_decode(&self.ss58).is_ok_and(|(key, prefix)| {
                // Bind the network prefix to Hippius, exactly as Op::verify_identity
                // does: the ss58 string is the wrap lookup key, so the same key
                // under a different prefix is a different (wrong) slot.
                key == self.key_owner && prefix == NetworkPrefix::HIPPIUS
            })
    }

    /// Whether this record publishes the same encryption keys as `identity`:
    /// its x25519 key, and an ML-KEM key equal to `identity`'s. A record from a
    /// release that published no ML-KEM key does not match, so the member
    /// republishes it.
    #[must_use]
    pub fn matches_identity(&self, identity: &Identity) -> bool {
        self.x25519_public == identity.x25519_public()
            && self
                .mlkem768_public
                .as_deref()
                .is_some_and(|mlkem| mlkem == identity.mlkem768_public().as_slice())
    }
}

/// A team key sealed to one recipient's x25519 public key at a given epoch,
/// signed by the provisioner who sealed it.
///
/// Holds only public material plus ciphertext: the ephemeral public key of the
/// sealed box, the AEAD blob, and the provisioner's signature over both. Safe to
/// store and serve publicly — only the matching x25519 secret can unwrap it, and
/// [`WrappedKey::verify`] proves the wrap was produced by whoever holds
/// `provisioner`'s secret key, not merely planted by a bucket writer who knows
/// the recipient's PUBLIC x25519 key (see [`unwrap_team_key`]'s docs for why
/// that gap mattered before this signature existed).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappedKey {
    /// The team this wrap belongs to.
    pub team: String,
    /// The member address this wrap is addressed to.
    pub recipient: Ss58,
    /// The recipient's x25519 public key this wrap is sealed to.
    pub recipient_x25519_public: [u8; 32],
    /// The key epoch this wrap belongs to.
    pub epoch: u64,
    /// The sender's per-wrap ephemeral x25519 public key.
    pub ephemeral_public: [u8; 32],
    /// `nonce ‖ ciphertext+tag` over the team-key bytes (see [`crate::crypto`]).
    pub ciphertext: Vec<u8>,
    /// The sr25519 public key of the provisioner who produced this wrap.
    pub provisioner: VerifyingKey,
    /// The provisioner's signature over `WrappedKey::signing_bytes`.
    pub sig: Signature,
    /// The post-quantum half of a hybrid wrap (X25519 + ML-KEM-768), or `None`
    /// for a classical, X25519-only wrap. Signed under its own domain when
    /// present, so a release that predates it fails the signature check
    /// rather than misreading the wrap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq: Option<HybridPart>,
    /// The provisioner's hybrid sr25519 + ML-DSA-65 signature over
    /// [`WrappedKey::signing_bytes`], or `None` for a wrap from a release that
    /// predates it. When the manifest that authorizes the provisioner names
    /// its ML-DSA key, a hybrid signature must carry that key, and a reader
    /// with a pinned founder ML-DSA key refuses a wrap without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<PqSignature>,
    /// Which stored format this wrap was decoded from. Never serialized: plain
    /// deserialization only reads [`WrapFormat::Current`], and only
    /// [`read_wrapped_key`] and the slot-aware reads of the newest-epoch lookup
    /// and the recovery audits accept the legacy format.
    #[serde(skip)]
    pub format: WrapFormat,
}

/// The ML-KEM-768 half of a hybrid box (a wrap or a key share).
///
/// The box's AEAD key comes from the X-Wing combiner over both shared
/// secrets, so opening it needs the recipient's x25519 secret AND its ML-KEM
/// decapsulation key: an attacker who later breaks X25519 still has to break
/// ML-KEM-768.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridPart {
    /// SHA3-256 of the recipient's ML-KEM-768 encapsulation key (see
    /// [`mlkem768_digest`]), so a wrap names the exact key it is sealed to and
    /// a stale wrap is told apart without decrypting.
    pub recipient_mlkem768_digest: [u8; 32],
    /// The ML-KEM-768 ciphertext ([`MLKEM768_CIPHERTEXT_LEN`] bytes).
    pub mlkem768_ciphertext: Vec<u8>,
}

/// The stored format a [`WrappedKey`] was decoded from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum WrapFormat {
    /// The `/v3` format: `team`, `recipient` and `recipient_x25519_public` are
    /// stored and signed.
    #[default]
    Current,
    /// The `/v2` format releases up to 0.9.1 wrote, accepted for a transition
    /// period so a team that rotated its key before upgrading can still open its
    /// rotated epochs until the founder runs `hippius-mem provision`, which
    /// rewrites every wrap it holds the key for in the current format.
    ///
    /// Its signature covers only `epoch`, `ephemeral_public`, `ciphertext` and
    /// `provisioner`. `team` and `recipient` are filled from the slot the wrap
    /// was read from and are NOT signed, and `recipient_x25519_public` is
    /// unknown (all zero). Opening it is still bound to the slot: the sealed
    /// box's associated data covers the team, the epoch and the recipient's
    /// x25519 key, so a v2 wrap copied from another slot does not open. A check
    /// that does not open the wrap cannot tell a copy from another team's slot
    /// apart, which is why this format is transitional.
    LegacyV2,
}

/// The fields of a wrap stored in the `/v2` format (see
/// [`WrapFormat::LegacyV2`]).
#[derive(Deserialize)]
#[cfg_attr(test, derive(Serialize))]
#[serde(deny_unknown_fields)]
struct LegacyWrappedKeyV2 {
    epoch: u64,
    ephemeral_public: [u8; 32],
    ciphertext: Vec<u8>,
    provisioner: VerifyingKey,
    sig: Signature,
}

/// Decode the wrap stored in `team`'s slot addressed to `recipient`: the
/// current format, or a `/v2` wrap with its unsigned `team` and `recipient`
/// taken from the slot (see [`WrapFormat::LegacyV2`]).
///
/// # Errors
///
/// The current format's decode error when the bytes are neither format.
pub(crate) fn decode_stored_wrap(
    bytes: &[u8],
    team: &str,
    recipient: &Ss58,
) -> Result<WrappedKey, serde_json::Error> {
    serde_json::from_slice::<WrappedKey>(bytes).or_else(|err| {
        let legacy = serde_json::from_slice::<LegacyWrappedKeyV2>(bytes).map_err(|_| err)?;
        Ok(WrappedKey {
            team: team.to_owned(),
            recipient: recipient.clone(),
            recipient_x25519_public: [0u8; 32],
            epoch: legacy.epoch,
            ephemeral_public: legacy.ephemeral_public,
            ciphertext: legacy.ciphertext,
            provisioner: legacy.provisioner,
            sig: legacy.sig,
            pq: None,
            pq_signature: None,
            format: WrapFormat::LegacyV2,
        })
    })
}

/// A wrap of `team_key` exactly as releases up to 0.9.1 stored it (see
/// [`WrapFormat::LegacyV2`]), for tests of the transition read.
#[cfg(test)]
pub(crate) fn seal_legacy_v2_wrap<S: Signer + ?Sized>(
    team: &str,
    team_key: &SecretKey,
    recipient_x25519_public: &[u8; 32],
    epoch: u64,
    signer: &S,
) -> Result<Vec<u8>, MemError> {
    let sealed = seal_box(
        BoxKind::Wrap,
        team,
        team_key,
        recipient_x25519_public,
        None,
        epoch,
    )?;
    let mut wrapped = WrappedKey {
        team: team.to_owned(),
        recipient: signer.author_ss58(),
        recipient_x25519_public: [0u8; 32],
        epoch,
        ephemeral_public: sealed.ephemeral_public,
        ciphertext: sealed.ciphertext,
        provisioner: signer.verifying_key(),
        sig: Signature::new([0u8; 64]),
        pq: None,
        pq_signature: None,
        format: WrapFormat::LegacyV2,
    };
    wrapped.sig = signer.sign(&wrapped.signing_bytes());
    Ok(serde_json::to_vec(&LegacyWrappedKeyV2 {
        epoch,
        ephemeral_public: wrapped.ephemeral_public,
        ciphertext: wrapped.ciphertext,
        provisioner: wrapped.provisioner,
        sig: wrapped.sig,
    })?)
}

impl WrappedKey {
    /// The exact bytes that are signed and verified.
    ///
    /// A domain-tagged, length-framed concatenation of every field except `sig`:
    /// `team`, `recipient`, `recipient_x25519_public`, `epoch`,
    /// `ephemeral_public`, `ciphertext`, and `provisioner`. Every field is
    /// length-framed so the concatenation stays unambiguous. A
    /// [`WrapFormat::LegacyV2`] wrap signed only `epoch`, `ephemeral_public`,
    /// `ciphertext` and `provisioner`, under the `/v2` domain.
    fn signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        if self.format == WrapFormat::LegacyV2 {
            buf.extend_from_slice(LEGACY_V2_WRAP_SIGN_DOMAIN);
            push_framed(&mut buf, &self.epoch.to_le_bytes());
            push_framed(&mut buf, &self.ephemeral_public);
            push_framed(&mut buf, &self.ciphertext);
            push_framed(&mut buf, self.provisioner.as_bytes());
            return buf;
        }
        buf.extend_from_slice(if self.pq.is_some() {
            HYBRID_WRAP_SIGN_DOMAIN
        } else {
            WRAP_SIGN_DOMAIN
        });
        push_framed(&mut buf, self.team.as_bytes());
        push_framed(&mut buf, self.recipient.as_str().as_bytes());
        push_framed(&mut buf, &self.recipient_x25519_public);
        push_framed(&mut buf, &self.epoch.to_le_bytes());
        push_framed(&mut buf, &self.ephemeral_public);
        push_framed(&mut buf, &self.ciphertext);
        push_framed(&mut buf, self.provisioner.as_bytes());
        if let Some(pq) = &self.pq {
            push_framed(&mut buf, &pq.recipient_mlkem768_digest);
            push_framed(&mut buf, &pq.mlkem768_ciphertext);
        }
        buf
    }

    /// Whether this is a hybrid (X25519 + ML-KEM-768) wrap.
    #[must_use]
    pub fn is_hybrid(&self) -> bool {
        self.pq.is_some()
    }

    /// Whether this wrap's signed slot fields match the `(team, epoch, recipient)`
    /// slot it was fetched from. For a [`WrapFormat::LegacyV2`] wrap only the
    /// epoch is signed; `team` and `recipient` are the slot's own.
    #[must_use]
    pub fn matches_slot(&self, team: &str, epoch: u64, recipient: &Ss58) -> bool {
        self.team == team && self.epoch == epoch && self.recipient == *recipient
    }

    /// Whether the provisioner signature is valid over the wrap's signed fields.
    ///
    /// This closes the finding that [`WrappedKey`] was the only bucket-stored
    /// type with no author signature: every other input to the AEAD open
    /// (`epoch`, both public keys) is public, so without this check a bucket
    /// writer who merely knows a recipient's PUBLIC x25519 key could seal an
    /// attacker-chosen team key to them and have it accepted as genuine.
    /// [`unwrap_team_key`] calls this FIRST, before any ECDH work is spent, so a
    /// forged wrap is rejected on the cheapest possible check.
    ///
    /// A hybrid signature, when present, must verify too.
    #[must_use]
    pub fn verify(&self) -> bool {
        let msg = self.signing_bytes();
        verify(&self.provisioner, &msg, &self.sig)
            && self
                .pq_signature
                .as_ref()
                .is_none_or(|sig| sig.verify(&self.provisioner, WRAP_HYBRID_SIG_DOMAIN, &msg, &[]))
    }
}

/// What a member sends the founder so the founder can open the member's own
/// founder-signed wrap of an epoch (see [`seal_key_share`]): that wrap's AEAD
/// key, sealed to the founder's encryption keys. Stored at
/// `{team}/_keyshares/{epoch:020}/{holder}`.
///
/// Unsigned on purpose: the founder trusts a share for nothing. The key it
/// loads comes out of the founder-signed wrap the share opens, and a share
/// carrying any other AEAD key fails that wrap's tag, so a signature by the
/// sender would prove nothing a reader checks. Its own type, not a
/// [`WrappedKey`]: it has no `provisioner` or signature, so a share copied into
/// a wrap slot does not parse as a wrap, and unknown fields are refused, so a
/// wrap does not parse as a share.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeyShare {
    /// The sender's per-share ephemeral x25519 public key.
    pub(crate) ephemeral_public: [u8; 32],
    /// `nonce ‖ ciphertext+tag` over the wrap's AEAD key. Its additional data
    /// binds the team, the epoch and both x25519 keys (and, for a hybrid
    /// share, the ML-KEM ciphertext and the founder's ML-KEM key digest).
    pub(crate) ciphertext: Vec<u8>,
    /// The ML-KEM-768 half when the share is sealed to a founder that
    /// published an ML-KEM key; `None` for a classical share.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pq: Option<HybridPart>,
}

/// Wrap `team_key` to a recipient for `team` at `epoch`, sealed-box style, and
/// sign the result with `signer`.
///
/// With `recipient_mlkem768_public` set this seals a HYBRID wrap: an x25519
/// ECDH and an ML-KEM-768 encapsulation, their shared secrets combined with
/// the X-Wing combiner, so the wrap stays confidential unless both X25519 and
/// ML-KEM-768 are broken. With `None` it seals a classical X25519 wrap, for a
/// member whose release has not published an ML-KEM key.
///
/// Generates a fresh ephemeral x25519 keypair (and a fresh ML-KEM
/// encapsulation), derives an AEAD key from the shared secret(s), and seals
/// the team-key bytes. The result is forward-secret per wrap: the ephemeral
/// secrets are never stored. `team` is bound into the AEAD AAD so a wrap cannot
/// be relocated to a different team's slot (see `wrap_aad`).
///
/// `signer` is the PROVISIONER performing this wrap (the founder, or whoever the
/// caller trusts to provision) — never the recipient. Its public key is recorded
/// as [`WrappedKey::provisioner`] and its signature over
/// `WrappedKey::signing_bytes` is what [`unwrap_team_key`] checks before
/// trusting the wrap: without it, every input to the AEAD open is public, so a
/// bucket writer who merely knows the recipient's public keys could forge a
/// wrap installing an attacker-chosen team key. `S: ?Sized` so a `&dyn Signer`
/// is accepted, mirroring [`MemberKey::create_signed`].
///
/// # Errors
///
/// Returns [`MemError::Crypto`] if `recipient_x25519_public` is a low-order
/// point (the ECDH would not be contributory — see the check below), if
/// `recipient_mlkem768_public` is not a well-formed ML-KEM-768 key, or if the
/// AEAD layer rejects the message (only the documented max-length path; see
/// [`crate::crypto::seal`]).
pub fn wrap_team_key<S: Signer + ?Sized>(
    team: &str,
    team_key: &SecretKey,
    recipient: &Ss58,
    recipient_x25519_public: &[u8; 32],
    recipient_mlkem768_public: Option<&[u8]>,
    epoch: u64,
    signer: &S,
) -> Result<WrappedKey, MemError> {
    let sealed = seal_box(
        BoxKind::Wrap,
        team,
        team_key,
        recipient_x25519_public,
        recipient_mlkem768_public,
        epoch,
    )?;
    let mut wrapped = WrappedKey {
        team: team.to_owned(),
        recipient: recipient.clone(),
        recipient_x25519_public: *recipient_x25519_public,
        epoch,
        ephemeral_public: sealed.ephemeral_public,
        ciphertext: sealed.ciphertext,
        provisioner: signer.verifying_key(),
        // Placeholder: `signing_bytes` excludes `sig`, so this value does not
        // affect the message that gets signed.
        sig: Signature::new([0u8; 64]),
        pq: sealed.pq,
        pq_signature: None,
        format: WrapFormat::Current,
    };
    let msg = wrapped.signing_bytes();
    wrapped.sig = signer.sign(&msg);
    wrapped.pq_signature = PqSignature::create(signer, WRAP_HYBRID_SIG_DOMAIN, &msg, &[]);
    Ok(wrapped)
}

/// What a sealed box carries: a team-key wrap or a key share. Picks the
/// associated-data domain, so neither opens as the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoxKind {
    Wrap,
    Share,
}

impl BoxKind {
    fn aad_domain(self, hybrid: bool) -> &'static [u8] {
        match (self, hybrid) {
            (Self::Wrap, false) => WRAP_AAD_DOMAIN,
            (Self::Wrap, true) => HYBRID_WRAP_AAD_DOMAIN,
            (Self::Share, false) => SHARE_AAD_DOMAIN,
            (Self::Share, true) => HYBRID_SHARE_AAD_DOMAIN,
        }
    }
}

/// The unsigned part of a wrap or a key share: the ephemeral public key, the
/// AEAD ciphertext and, for a hybrid box, the ML-KEM half.
struct SealedBox {
    ephemeral_public: [u8; 32],
    ciphertext: Vec<u8>,
    pq: Option<HybridPart>,
}

/// Whether `point` is a low-order X25519 u-coordinate (one whose ECDH shared
/// secret against any clamped scalar is all-zero, i.e. non-contributory).
///
/// Uses the exact same `x25519_dalek` multiplication and `was_contributory`
/// check that `seal_box` enforces, including MSB masking and non-canonical
/// `p`/`p+1` encodings. Because every clamped scalar is a multiple of 8 in
/// `[2^254, 2^255)` and neither the curve's prime subgroup order `l` nor its
/// twist's `l'` divides any such scalar, a point fails `was_contributory`
/// against one fixed clamped scalar if and only if it fails against every
/// ephemeral scalar `seal_box` could draw.
pub(crate) fn is_low_order_x25519(point: &[u8; 32]) -> bool {
    let probe = StaticSecret::from([1u8; 32]);
    !probe
        .diffie_hellman(&PublicKey::from(*point))
        .was_contributory()
}

/// The sealed box [`wrap_team_key`] and [`seal_key_share`] build, over any
/// 32-byte `payload`. Hybrid when `recipient_mlkem768_public` is set. The
/// caller signs it.
fn seal_box(
    kind: BoxKind,
    team: &str,
    payload: &SecretKey,
    recipient_x25519_public: &[u8; 32],
    recipient_mlkem768_public: Option<&[u8]>,
    epoch: u64,
) -> Result<SealedBox, MemError> {
    let ephemeral = StaticSecret::random();
    let ephemeral_public = PublicKey::from(&ephemeral).to_bytes();
    let shared = ephemeral.diffie_hellman(&PublicKey::from(*recipient_x25519_public));

    // Contributory check: a low-order recipient point yields an all-zero shared
    // secret, and every OTHER input to `derive_aead_key` is public — so a wrap
    // to such a point would be openable by anyone, publishing the team key.
    // Reaching here requires a manifest-authorized member to publish a signed
    // low-order MemberKey (an insider who could leak the key anyway), so this
    // is defense-in-depth, not a primary barrier — but it is one line.
    if !shared.was_contributory() {
        return Err(MemError::Crypto);
    }

    let (aead_key, pq) = match recipient_mlkem768_public {
        None => (
            derive_aead_key(
                shared.as_bytes(),
                &ephemeral_public,
                recipient_x25519_public,
            ),
            None,
        ),
        Some(mlkem_public) => {
            let encapsulation_key = parse_mlkem768_public(mlkem_public).ok_or(MemError::Crypto)?;
            let (mlkem_ciphertext, mut raw_shared) = encapsulation_key.encapsulate();
            let mlkem_shared = Zeroizing::new(<[u8; 32]>::from(raw_shared));
            // The array type is `Copy`: wipe the copy the conversion left behind.
            raw_shared.as_mut_slice().zeroize();
            let aead_key = derive_hybrid_aead_key(
                &mlkem_shared,
                shared.as_bytes(),
                &ephemeral_public,
                recipient_x25519_public,
            );
            (
                aead_key,
                Some(HybridPart {
                    recipient_mlkem768_digest: mlkem768_digest(mlkem_public),
                    mlkem768_ciphertext: mlkem_ciphertext.to_vec(),
                }),
            )
        }
    };
    let aad = box_aad(
        kind,
        team,
        epoch,
        &ephemeral_public,
        recipient_x25519_public,
        pq.as_ref(),
    );
    let ciphertext = crypto::seal(&aead_key, payload.expose_bytes(), &aad)?;
    Ok(SealedBox {
        ephemeral_public,
        ciphertext,
        pq,
    })
}

/// Unwrap a [`WrappedKey`] with the recipient's secrets, requiring it to be the
/// wrap for `expected_epoch`.
///
/// The FIRST check is [`WrappedKey::verify`]: a wrap whose provisioner signature
/// does not check out is rejected before any ECDH work is spent on it. This is
/// the security-critical fix for `WrappedKey` having been the only
/// bucket-stored type with no author signature — every OTHER input to the AEAD
/// open below (`team`, `expected_epoch`, both public keys) is public, so without
/// this check a bucket writer who merely knows the recipient's public x25519 key
/// could seal an attacker-chosen team key to them and have it accepted.
///
/// Reverses the ECDH against the wrap's ephemeral public key (and, for a hybrid
/// wrap, decapsulates the ML-KEM ciphertext), re-derives the AEAD key, and
/// opens the ciphertext.
///
/// `team`/`expected_epoch` are what the CALLER asked for (the slot it read the
/// wrap from), not the wrap's self-asserted `epoch`. Both are bound into the AEAD
/// AAD: a wrap could be relocated by an untrusted bucket across epoch
/// slots — a member's epoch-N wrap copied over their epoch-M slot — or across team
/// slots — teamA's wrap served from teamB's slot for a member of both. Deriving
/// the AAD from the caller's `team`/`expected_epoch` makes either relocation fail
/// authentication instead of silently returning the wrong key (an epoch downgrade
/// that defeats forward-readable rotation, or cross-team key confusion).
///
/// # Errors
///
/// Returns [`MemError::Crypto`] — with no detail — if the wrap's provisioner
/// signature fails [`WrappedKey::verify`], if `wrapped.team`, `wrapped.epoch`,
/// `wrapped.recipient_x25519_public` or a hybrid wrap's ML-KEM key digest does
/// not match the caller's `team`, `expected_epoch`, or `recipient`, if
/// `wrapped.ephemeral_public` is a low-order point (the ECDH would not be
/// contributory), if the ciphertext was tampered with, or if the recovered
/// plaintext is not exactly 32 bytes.
pub fn unwrap_team_key(
    team: &str,
    wrapped: &WrappedKey,
    recipient: &RecipientSecret,
    expected_epoch: u64,
) -> Result<SecretKey, MemError> {
    // Cheapest possible rejection: an unsigned or forged wrap never reaches the
    // ECDH/AEAD work at all. See `WrappedKey::verify`'s docs for why this check
    // exists. A wrap served from the wrong epoch slot is refused next; the AAD
    // binding would also catch it, but this gives the cheap, clear rejection.
    // A legacy v2 wrap does not store the recipient's x25519 key; the AEAD
    // associated data below binds it (and the team and epoch) instead.
    if !wrapped.verify()
        || wrapped.team != team
        || wrapped.epoch != expected_epoch
        || (wrapped.format == WrapFormat::Current
            && wrapped.recipient_x25519_public != recipient.x25519_public())
    {
        return Err(MemError::Crypto);
    }
    open_box(
        BoxKind::Wrap,
        team,
        expected_epoch,
        &wrapped.ephemeral_public,
        wrapped.pq.as_ref(),
        &wrapped.ciphertext,
        recipient,
    )
}

/// Open a sealed box [`seal_box`] built as `kind` for `team` and
/// `expected_epoch`. The caller has already checked the signature of the wrap
/// or share the box came in.
fn open_box(
    kind: BoxKind,
    team: &str,
    expected_epoch: u64,
    ephemeral_public: &[u8; 32],
    pq: Option<&HybridPart>,
    ciphertext: &[u8],
    recipient: &RecipientSecret,
) -> Result<SecretKey, MemError> {
    let aead_key = box_aead_key(ephemeral_public, pq, recipient)?;
    // Bind the caller's expected team + epoch, not the box's self-asserted ones.
    let aad = box_aad(
        kind,
        team,
        expected_epoch,
        ephemeral_public,
        &recipient.x25519_public(),
        pq,
    );
    open_secret_key(&aead_key, ciphertext, &aad)
}

/// The AEAD key of a sealed box whose ephemeral public key is
/// `ephemeral_public` (and whose ML-KEM half is `pq`, for a hybrid box), which
/// only the holder of `recipient`'s secrets can derive.
///
/// # Errors
///
/// [`MemError::Crypto`] when `ephemeral_public` is a low-order point, or a
/// hybrid box names another ML-KEM key than `recipient`'s or carries a
/// ciphertext of the wrong length.
fn box_aead_key(
    ephemeral_public: &[u8; 32],
    pq: Option<&HybridPart>,
    recipient: &RecipientSecret,
) -> Result<SecretKey, MemError> {
    let recipient_public = recipient.x25519_public();
    let shared = recipient
        .x25519
        .diffie_hellman(&PublicKey::from(*ephemeral_public));

    // Mirror of the wrap-side contributory check: a bucket-supplied WrappedKey
    // carrying a low-order `ephemeral_public` would force an all-zero shared
    // secret, collapsing the AEAD key to a function of public inputs.
    if !shared.was_contributory() {
        return Err(MemError::Crypto);
    }

    let Some(pq) = pq else {
        return Ok(derive_aead_key(
            shared.as_bytes(),
            ephemeral_public,
            &recipient_public,
        ));
    };
    if pq.recipient_mlkem768_digest != recipient.mlkem768_public_digest() {
        return Err(MemError::Crypto);
    }
    let mut raw_shared = recipient
        .mlkem768
        .decapsulate_slice(&pq.mlkem768_ciphertext)
        .map_err(|_| MemError::Crypto)?;
    let mlkem_shared = Zeroizing::new(<[u8; 32]>::from(raw_shared));
    // The array type is `Copy`: wipe the copy the conversion left behind.
    raw_shared.as_mut_slice().zeroize();
    Ok(derive_hybrid_aead_key(
        &mlkem_shared,
        shared.as_bytes(),
        ephemeral_public,
        &recipient_public,
    ))
}

/// Open `ciphertext` under `aead_key` and `aad` into a 32-byte key.
///
/// # Errors
///
/// [`MemError::Crypto`] when authentication fails or the plaintext is not
/// exactly 32 bytes.
fn open_secret_key(
    aead_key: &SecretKey,
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<SecretKey, MemError> {
    // The opened plaintext is the raw key; keep it in a zeroizing buffer so the
    // heap copy is wiped once it has been moved into the `SecretKey`.
    let plaintext = Zeroizing::new(crypto::open(aead_key, ciphertext, aad)?);
    let mut bytes: [u8; 32] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| MemError::Crypto)?;
    let secret = SecretKey::from_bytes(bytes);

    // Wipe the residual stack copy: `bytes` is `Copy`, so `from_bytes` copied
    // rather than moved it; the `SecretKey` holds its own zeroize-on-drop copy.
    bytes.zeroize();

    Ok(secret)
}

/// Seal, to the founder, what the founder needs to open `holder_wrap` itself:
/// that wrap's AEAD key. `holder_wrap` is a wrap of `team`'s `epoch` addressed
/// to the holder of `holder_secret`.
///
/// The share is hybrid when `founder_mlkem768_public` is set: a share carries
/// the AEAD key of a (possibly hybrid) wrap, so a classical share of a hybrid
/// wrap would put that wrap back within reach of an attacker who breaks X25519.
///
/// # Why the AEAD key, and not the team key
///
/// The founder trusts a key only when it came out of a wrap the founder (or
/// the recovery key) signed. A member who sends the team key itself asks the
/// founder to trust the member. A member who sends the AEAD key of its own
/// founder-signed wrap lets the founder open that founder-signed ciphertext,
/// so the key the founder gets is the one the founder sealed: under any other
/// AEAD key the Poly1305 tag of that fixed ciphertext fails. The AEAD key is
/// unique to the one wrap (a fresh ephemeral key per wrap) and opens nothing
/// but the team key the member already holds.
///
/// The holder's wrap is opened first, so a member whose mnemonic does not
/// open it shares nothing.
///
/// # Errors
///
/// [`MemError::Crypto`] when `holder_secret` does not open `holder_wrap` or a
/// key is a low-order point, or whatever sealing reports.
pub(crate) fn seal_key_share(
    team: &str,
    epoch: u64,
    holder_wrap: &WrappedKey,
    holder_secret: &RecipientSecret,
    founder_x25519_public: &[u8; 32],
    founder_mlkem768_public: Option<&[u8]>,
) -> Result<KeyShare, MemError> {
    unwrap_team_key(team, holder_wrap, holder_secret, epoch)?;
    let aead_key = box_aead_key(
        &holder_wrap.ephemeral_public,
        holder_wrap.pq.as_ref(),
        holder_secret,
    )?;
    let sealed = seal_box(
        BoxKind::Share,
        team,
        &aead_key,
        founder_x25519_public,
        founder_mlkem768_public,
        epoch,
    )?;
    Ok(KeyShare {
        ephemeral_public: sealed.ephemeral_public,
        ciphertext: sealed.ciphertext,
        pq: sealed.pq,
    })
}

/// The team key of `epoch`, from `holder_wrap` opened with the AEAD key
/// `share` carries (see [`seal_key_share`]). `holder_x25519_public` is the
/// x25519 key `holder_wrap` is addressed to. The caller checks the slot
/// recipient and that the founder or the recovery key signed `holder_wrap`;
/// this checks its signature, `team`, `epoch`, and `recipient_x25519_public`,
/// and opens it.
///
/// # Errors
///
/// [`MemError::Crypto`] when `founder_secret` does not open `share`, or the
/// AEAD key it carries does not open `holder_wrap`.
pub(crate) fn open_key_share(
    team: &str,
    epoch: u64,
    share: &KeyShare,
    founder_secret: &RecipientSecret,
    holder_wrap: &WrappedKey,
    holder_x25519_public: &[u8; 32],
) -> Result<SecretKey, MemError> {
    let aead_key = open_box(
        BoxKind::Share,
        team,
        epoch,
        &share.ephemeral_public,
        share.pq.as_ref(),
        &share.ciphertext,
        founder_secret,
    )?;
    // The associated data below binds `holder_x25519_public` for a legacy v2
    // wrap, which does not store it.
    if holder_wrap.team != team
        || holder_wrap.epoch != epoch
        || (holder_wrap.format == WrapFormat::Current
            && holder_wrap.recipient_x25519_public != *holder_x25519_public)
        || !holder_wrap.verify()
    {
        return Err(MemError::Crypto);
    }
    let aad = box_aad(
        BoxKind::Wrap,
        team,
        epoch,
        &holder_wrap.ephemeral_public,
        holder_x25519_public,
        holder_wrap.pq.as_ref(),
    );
    open_secret_key(&aead_key, &holder_wrap.ciphertext, &aad)
}

/// The object key of the key share `holder` publishes for `team`'s `epoch`.
pub(crate) fn key_share_key(team: &str, epoch: u64, holder: &str) -> String {
    format!("{}{epoch:020}/{holder}", key_shares_prefix(team))
}

/// The prefix every key share of `team` sits under.
pub(crate) fn key_shares_prefix(team: &str) -> String {
    format!("{team}/_keyshares/")
}

/// The epoch and holder address of `key` when it has exactly the shape
/// [`key_share_key`] writes.
pub(crate) fn parse_key_share_key<'k>(team: &str, key: &'k str) -> Option<(u64, &'k str)> {
    parse_wrap_key(&key_shares_prefix(team), key)
}

/// Provision `team_key` at `epoch` to every VERIFIED, MANIFEST-AUTHORIZED
/// member in `member_keys`.
///
/// Wraps the key to each member's x25519 public key and publishes the
/// [`WrappedKey`] under that member's per-epoch object key, through
/// `provision_wraps`: a slot that already holds a wrap a reader accepts is
/// kept, never overwritten. A member key that fails [`MemberKey::verify`] is
/// skipped with a warning (never wrapped to), so the team key is never handed
/// to an x25519 key not cryptographically bound to its claimed ss58.
///
/// # Membership authorization
///
/// `verify()` proves an x25519 key is cryptographically bound to its claimed
/// `ss58` — it proves nothing about whether that `ss58` is a CURRENT team
/// member. The untrusted bucket lets anyone with write access plant a
/// self-signed [`MemberKey`] under `{team}/_memberkeys/` for their own
/// address, so `verify()` alone would let a bucket writer get the team key
/// wrapped to them without ever appearing in the founder-signed roster.
/// Authorization instead comes from the [`crate::TeamManifest`]: this function loads
/// the current one ([`load_manifest`], honouring `expected_founder`) and skips
/// any verified member whose `ss58` is not in `manifest.members`. When no
/// manifest has been published yet, the load returns `None` and every verified
/// member is still provisioned on an unpinned team — matching the documented
/// "a team is open until a founder publishes a signed `crate::TeamManifest`"
/// model.
///
/// # Provisioner signature
///
/// `provisioner` signs every wrap this call produces (recorded as
/// [`WrappedKey::provisioner`]/[`WrappedKey::sig`]) — it is the identity
/// PERFORMING the provision, never the recipient. This free function does not
/// check that `provisioner` is authorized: a reader ([`fetch_team_key`])
/// refuses a wrap whose provisioner is not the live manifest's founder or
/// recovery key, and [`crate::MemoryStore::provision_members`] refuses an
/// unauthorized signer before it writes anything.
///
/// # Errors
///
/// Returns [`MemError::Crypto`] if a wrap fails, [`MemError::Serialize`] if a
/// wrap cannot be encoded, or [`MemError::Storage`] if the manifest listing or
/// a wrap read or write fails.
pub async fn provision_team_key<S: Signer + ?Sized>(
    blob: &dyn BlobStore,
    team: &str,
    team_key: &SecretKey,
    epoch: u64,
    member_keys: &[MemberKey],
    expected_founder: Option<&Ss58>,
    provisioner: &S,
) -> Result<Provisioned, MemError> {
    // `expected_founder` must be the SAME operator pin `MemoryStore::sync` threads
    // into its own `load_manifest`; see `seal_wraps`.
    let manifest = load_manifest(blob, team, expected_founder).await?;
    let wraps = seal_wraps(
        team,
        team_key,
        epoch,
        member_keys,
        manifest.as_ref(),
        expected_founder,
        provisioner,
    )?;
    provision_wraps(blob, team, wraps, manifest.as_ref(), expected_founder).await
}

/// What a provisioning write did: the wrap slots it wrote and how many it
/// left alone because they already held a wrap a reader accepts.
#[derive(Debug, Default)]
pub struct Provisioned {
    /// The `(epoch, member)` slots this call wrote a wrap to.
    pub written: BTreeSet<(u64, Ss58)>,
    /// Slots that already held a wrap a reader accepts, kept as they were.
    pub kept: usize,
}

/// Detailed progress of [`provision_wraps_into`]: the [`Provisioned`] summary
/// plus every `(epoch, member)` slot that already held an accepted wrap and was
/// kept, so a caller knows the exact confirmed wrap set both on completion and
/// if a later slot fails.
#[derive(Debug, Default)]
pub(crate) struct ProvisionProgress {
    pub(crate) provisioned: Provisioned,
    /// Each kept slot with the signer of the wrap it holds.
    pub(crate) kept_slots: BTreeMap<(u64, Ss58), Option<VerifyingKey>>,
}

impl ProvisionProgress {
    /// Every member confirmed to hold an accepted wrap of `epoch` (either
    /// written by this call or already present and accepted).
    pub(crate) fn confirmed_for_epoch(&self, epoch: u64) -> BTreeSet<Ss58> {
        self.provisioned
            .written
            .iter()
            .chain(self.kept_slots.keys())
            .filter(|(slot_epoch, _)| *slot_epoch == epoch)
            .map(|(_, member)| member.clone())
            .collect()
    }

    /// Members whose kept wrap of `epoch` was signed by anyone but `signer`.
    pub(crate) fn kept_from_other_signers(
        &self,
        epoch: u64,
        signer: &VerifyingKey,
    ) -> BTreeSet<Ss58> {
        self.kept_slots
            .iter()
            .filter(|((slot_epoch, _), kept)| *slot_epoch == epoch && kept.as_ref() != Some(signer))
            .map(|((_, member), _)| member.clone())
            .collect()
    }
}

/// Write `wraps` without ever replacing a wrap a reader accepts.
///
/// Each slot is read first, because a gateway that ignores `If-None-Match`
/// overwrites on a create-only write. A slot holding a wrap that names the
/// slot's epoch, carries a valid provisioner signature and comes from a
/// provisioner `manifest` authorizes (the rules [`fetch_team_key`] applies) is
/// kept. An empty slot is written create-only. Anything else in the slot (a
/// wrap another member signed, or bytes that are no wrap) is replaced, with a
/// warning: no reader would load it, and the member it is addressed to needs a
/// wrap that loads.
///
/// Keeping an accepted wrap is the point: a wrap sealed earlier may hold the
/// only copy of an epoch key some member can open, and replacing it with a
/// wrap of another key would strand every note sealed under the first.
///
/// The cost: a member (the founder included) who re-joined with another
/// mnemonic keeps, for every epoch already wrapped to it, the wrap to its old
/// x25519 key, and cannot read those epochs' notes with the new mnemonic. A
/// wrap does not record the x25519 key it is sealed to, so a provisioner cannot
/// tell such a slot is stale; recording it would change the signed wrap
/// format. Epochs minted after the re-join are wrapped to the new key.
///
/// # Errors
///
/// Whatever a slot read or write reports, except a missing slot.
pub(crate) async fn provision_wraps(
    blob: &dyn BlobStore,
    team: &str,
    wraps: Vec<SealedWrap>,
    manifest: Option<&TeamManifest>,
    expected_founder: Option<&Ss58>,
) -> Result<Provisioned, MemError> {
    let mut progress = ProvisionProgress::default();
    provision_wraps_into(blob, team, wraps, manifest, expected_founder, &mut progress).await?;
    Ok(progress.provisioned)
}

/// Write `wraps` under [`provision_wraps`]'s rules, recording every written and
/// kept `(epoch, recipient)` slot into `progress` as each slot is confirmed so
/// partial progress survives an error on a later slot.
///
/// # Errors
///
/// Whatever a slot read or write reports, except a missing slot.
pub(crate) async fn provision_wraps_into(
    blob: &dyn BlobStore,
    team: &str,
    wraps: Vec<SealedWrap>,
    manifest: Option<&TeamManifest>,
    expected_founder: Option<&Ss58>,
    progress: &mut ProvisionProgress,
) -> Result<(), MemError> {
    for wrap in wraps {
        let new_wrap = serde_json::from_slice::<WrappedKey>(&wrap.bytes).ok();
        let accepted = |stored: &[u8]| {
            accepted_wrap(
                stored,
                team,
                wrap.epoch,
                &wrap.recipient,
                manifest,
                expected_founder,
            ) && !upgrades_to_hybrid_signature(stored, new_wrap.as_ref())
        };
        let mut stored = read_slot(blob, &wrap.object_key).await?;
        if matches!(stored, Slot::Missing) {
            match blob
                .put_if_absent(&wrap.object_key, wrap.bytes.clone())
                .await?
            {
                CreateOutcome::Created => {
                    progress
                        .provisioned
                        .written
                        .insert((wrap.epoch, wrap.recipient));
                    continue;
                }
                // Another writer, or a retry of this write, filled the slot
                // after the read above: judge what it holds.
                CreateOutcome::AlreadyExists => {
                    stored = read_slot(blob, &wrap.object_key).await?;
                }
            }
        }
        match stored {
            Slot::Bytes(bytes) if accepted(&bytes) => {
                progress.provisioned.kept += 1;
                let signer = serde_json::from_slice::<WrappedKey>(&bytes)
                    .ok()
                    .map(|kept| kept.provisioner);
                progress
                    .kept_slots
                    .insert((wrap.epoch, wrap.recipient), signer);
                continue;
            }
            Slot::Bytes(_) => {
                tracing::warn!(
                    key = %wrap.object_key,
                    "replacing an object in a wrap slot that no reader accepts (not a wrap the \
                     founder or the recovery key signed for this epoch)"
                );
            }
            Slot::Oversized { key, cap } => {
                tracing::warn!(
                    key = %key,
                    cap,
                    "replacing an oversized object in a wrap slot exceeding the read cap (no \
                     reader accepts it)"
                );
            }
            Slot::Missing => {}
        }
        blob.put(&wrap.object_key, wrap.bytes).await?;
        progress
            .provisioned
            .written
            .insert((wrap.epoch, wrap.recipient));
    }
    Ok(())
}

/// Whether `new` should replace the accepted wrap `stored` to add a hybrid
/// signature: `stored` has none, `new` has one, and both come from the same
/// provisioner. Only the same provisioner is known to seal the same key for
/// an epoch (on an open team two rotators can claim one epoch with different
/// keys), so a wrap by anyone else is kept, as every accepted wrap was before.
pub(crate) fn upgrades_to_hybrid_signature(stored: &[u8], new: Option<&WrappedKey>) -> bool {
    let Some(new) = new.filter(|new| new.pq_signature.is_some()) else {
        return false;
    };
    serde_json::from_slice::<WrappedKey>(stored)
        .is_ok_and(|stored| stored.pq_signature.is_none() && stored.provisioner == new.provisioner)
}

/// Whether `stored` is a wrap a reader accepts for `(team, epoch, recipient)`:
/// it decodes, binds `(team, epoch, recipient)`, comes from a provisioner
/// `manifest` authorizes and carries a valid signature. The rules
/// [`fetch_team_key`] applies, minus the decryption.
pub(crate) fn accepted_wrap(
    stored: &[u8],
    team: &str,
    epoch: u64,
    recipient: &Ss58,
    manifest: Option<&TeamManifest>,
    expected_founder: Option<&Ss58>,
) -> bool {
    accepted_wrap_pq(
        stored,
        team,
        epoch,
        recipient,
        manifest,
        expected_founder,
        false,
    )
}

/// [`accepted_wrap`] under [`provisioner_authorized_pq`]'s rule, for a reader
/// that pins the founder's ML-DSA key (`require_pq`).
pub(crate) fn accepted_wrap_pq(
    stored: &[u8],
    team: &str,
    epoch: u64,
    recipient: &Ss58,
    manifest: Option<&TeamManifest>,
    expected_founder: Option<&Ss58>,
    require_pq: bool,
) -> bool {
    serde_json::from_slice::<WrappedKey>(stored).is_ok_and(|stored| {
        stored.matches_slot(team, epoch, recipient)
            && provisioner_authorized_pq(&stored, manifest, expected_founder, require_pq)
            && stored.verify()
    })
}

/// What a wrap slot currently holds when read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Slot {
    /// No object exists at the slot.
    Missing,
    /// An object exists and fit within the read cap.
    Bytes(Vec<u8>),
    /// An object exists, but its body exceeded the read cap.
    Oversized {
        /// The object key whose body exceeded the cap.
        key: String,
        /// The byte cap that was exceeded.
        cap: usize,
    },
}

/// Read the wrap slot at `key`, distinguishing a missing object from one that
/// exists but exceeded the read cap.
///
/// # Errors
///
/// Whatever [`BlobStore::get`] reports other than [`MemError::NotFound`] and
/// [`MemError::BlobTooLarge`].
pub(crate) async fn read_slot(blob: &dyn BlobStore, key: &str) -> Result<Slot, MemError> {
    match blob.get(key).await {
        Ok(bytes) => Ok(Slot::Bytes(bytes)),
        Err(MemError::NotFound { .. }) => Ok(Slot::Missing),
        Err(MemError::BlobTooLarge { key, cap }) => Ok(Slot::Oversized { key, cap }),
        Err(err) => Err(err),
    }
}

/// Write `wraps` of `team`'s `epoch` create-only, and return the recipients.
/// The write [`rotate_team_key`] does.
///
/// A write that reports [`CreateOutcome::AlreadyExists`] or fails is followed
/// by a GET of its key, because a retried create can report either after its
/// first attempt stored the wrap: bytes equal to this wrap's mean this call
/// wrote it (sealing is randomized, so no other call produces those bytes).
///
/// # Errors
///
/// [`MemError::EpochTaken`] at the first wrap that already exists and is not
/// this call's, or whatever the store reports. Either way the wraps this call
/// stored are deleted first (best effort): they are founder-signed wraps of a
/// key the caller is about to discard, and left behind they would mark the
/// epoch provisioned and hand part of the team that key.
async fn create_wraps(
    blob: &dyn BlobStore,
    team: &str,
    epoch: u64,
    wraps: Vec<SealedWrap>,
) -> Result<BTreeSet<Ss58>, MemError> {
    let mut wrapped_to = BTreeSet::new();
    let mut created = Vec::new();
    for wrap in wraps {
        let written = match blob
            .put_if_absent(&wrap.object_key, wrap.bytes.clone())
            .await
        {
            Ok(CreateOutcome::Created) => Ok(()),
            Ok(CreateOutcome::AlreadyExists) if stores_wrap(blob, &wrap).await => Ok(()),
            Ok(CreateOutcome::AlreadyExists) => Err(MemError::EpochTaken {
                team: team.to_owned(),
                epoch,
            }),
            Err(err) => {
                if stores_wrap(blob, &wrap).await {
                    created.push(wrap.object_key.clone());
                }
                Err(err)
            }
        };
        let Err(failure) = written else {
            wrapped_to.insert(wrap.recipient);
            created.push(wrap.object_key);
            continue;
        };
        for key in &created {
            if let Err(err) = blob.delete(key).await {
                tracing::warn!(
                    key = %key,
                    error = %err,
                    "could not delete a wrap of an abandoned rotation; delete it by hand"
                );
            }
        }
        return Err(failure);
    }
    Ok(wrapped_to)
}

/// Whether the object at `wrap`'s key holds `wrap`'s bytes. A failed read
/// counts as not, with a warning naming the key: deleting an object this call
/// may not have written could remove another rotation's wrap.
async fn stores_wrap(blob: &dyn BlobStore, wrap: &SealedWrap) -> bool {
    match blob.get(&wrap.object_key).await {
        Ok(stored) => stored == wrap.bytes,
        Err(MemError::NotFound { .. }) => false,
        Err(err) => {
            tracing::warn!(
                key = %wrap.object_key,
                error = %err,
                "could not read back a wrap of a failed rotation write; if it holds this \
                 rotation's wrap, delete it by hand"
            );
            false
        }
    }
}

/// One sealed wrap, not yet written: its recipient, object key and bytes (a
/// ciphertext of the team key, never the key itself).
#[derive(Debug)]
pub(crate) struct SealedWrap {
    recipient: Ss58,
    epoch: u64,
    object_key: String,
    bytes: Vec<u8>,
}

impl SealedWrap {
    /// Construct a [`SealedWrap`] from already-verified parts produced inside
    /// the crate (for example by verified replacement wrap construction).
    pub(crate) fn from_verified_parts(
        recipient: Ss58,
        epoch: u64,
        object_key: String,
        bytes: Vec<u8>,
    ) -> Self {
        Self {
            recipient,
            epoch,
            object_key,
            bytes,
        }
    }

    /// The member this wrap is addressed to.
    pub(crate) fn recipient(&self) -> &Ss58 {
        &self.recipient
    }

    /// The canonical bucket object key for this wrap.
    pub(crate) fn object_key(&self) -> &str {
        &self.object_key
    }

    /// The serialized JSON bytes of this wrap.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consume this wrap into its recipient, object key, and serialized bytes.
    pub(crate) fn into_parts(self) -> (Ss58, String, Vec<u8>) {
        (self.recipient, self.object_key, self.bytes)
    }
}

/// The wraps of `team_key` at `epoch` for every member of `member_keys` that
/// verifies and that `manifest` authorizes. Reads and writes nothing: the
/// caller resolves the manifest (the store through its rollback watermark,
/// the free functions straight from the bucket) and picks the write
/// (`provision_wraps`, `provision_wraps_into`, or `create_wraps`).
///
/// With no `manifest`, every verified key is authorized when `expected_founder`
/// is `None` (an open team), and none when a founder is pinned (fail-closed).
/// Duplicate entries sharing one `ss58` are deduplicated so a caller can never
/// emit two wraps targeting the same recipient slot in one pass. A member whose
/// `x25519_public` is a low-order point is skipped with a warning so one bad
/// key cannot block provisioning or rotation for the rest of the team.
///
/// # Errors
///
/// Returns [`MemError::Crypto`] if sealing a wrap fails, or
/// [`MemError::Serialize`] if encoding a [`WrappedKey`] fails.
pub(crate) fn seal_wraps<S: Signer + ?Sized>(
    team: &str,
    team_key: &SecretKey,
    epoch: u64,
    member_keys: &[MemberKey],
    manifest: Option<&TeamManifest>,
    expected_founder: Option<&Ss58>,
    provisioner: &S,
) -> Result<Vec<SealedWrap>, MemError> {
    // One manifest for the whole loop: every member is checked against the SAME
    // snapshot, so a manifest published mid-loop cannot admit one member under
    // an old view and another under a new one.
    //
    // `expected_founder` must be the SAME operator pin `MemoryStore::sync` threads
    // into its own `load_manifest`. Provisioning grants READ access (a team-key
    // wrap), so gating it on trust-on-genesis (`None`) while the write path is
    // pinned would let a genesis-overwrite attacker — blocked from writing — still
    // be elected a member here and receive the key. Passing the pin closes that
    // read-seizure; `None` keeps the backward-compatible trust-on-genesis.
    let mut wraps = Vec::new();
    let mut seen_recipients = BTreeSet::new();
    for member in member_keys {
        // Re-verify each member key before wrapping the team key TO it: an
        // unverified record's `x25519_public` is not bound to its `ss58`, so
        // wrapping to it could hand the team key to an attacker's encryption key
        // published under a member's address. Skip-with-warn (not abort), matching
        // load_member_keys — one forged record must not deny provisioning to the
        // rest. (Callers that pass load_member_keys output already verified; this
        // is defense-in-depth for callers that assemble the list themselves.)
        if !member.verify() {
            tracing::warn!(
                ss58 = %member.ss58.as_str(),
                "skipping a member key that fails verification while provisioning the team key"
            );
            continue;
        }
        // Authorization gate: once a trusted manifest exists, only its signed
        // members may receive a wrap. A key that verifies but is absent is exactly
        // the "planted self-signed MemberKey" forgery this catches — the bucket
        // cannot forge manifest membership the way it can forge an unlisted
        // MemberKey. When NO trusted manifest is found the fallback depends on the
        // pin: an UNPINNED team is genuinely open (every verified key authorized,
        // backward-compatible), but a PINNED team with no founder-signed manifest
        // is fail-closed — an attacker who destroyed or replaced the pin's manifest
        // must not thereby downgrade the team to open and be wrapped the key.
        let authorized = match manifest {
            Some(manifest) => manifest.members.contains(&member.ss58),
            None => expected_founder.is_none(),
        };
        if !authorized {
            tracing::warn!(
                ss58 = %member.ss58.as_str(),
                team,
                "skipping a verified member key not present in the team manifest"
            );
            continue;
        }
        // The manifest's ML-DSA commitment for this member: the founder
        // vouched for that key when it listed the member, so a member key
        // signed with another one is a forgery and gets no wrap.
        if let Some(committed) = manifest.and_then(|m| m.member_pq_fingerprint(&member.ss58))
            && member
                .mldsa65_public()
                .map(super::pq_sig::pq_fingerprint)
                .as_deref()
                != Some(committed)
        {
            tracing::warn!(
                ss58 = %member.ss58.as_str(),
                team,
                "skipping a member key not signed with the ML-DSA key the team manifest \
                 commits to for this member"
            );
            continue;
        }
        if !seen_recipients.insert(member.ss58.clone()) {
            tracing::warn!(
                ss58 = %member.ss58.as_str(),
                team,
                "skipping duplicate member key for recipient while sealing wraps"
            );
            continue;
        }
        // Skip only a member whose published x25519 key is a low-order point, so
        // one bad member key cannot block rotation or provisioning for the rest
        // of the team. Any other error from `wrap_team_key` (including any other
        // `MemError::Crypto`) still aborts.
        if is_low_order_x25519(&member.x25519_public) {
            tracing::warn!(
                ss58 = %member.ss58.as_str(),
                team,
                "skipping a member key with a low-order x25519 public key while sealing wraps"
            );
            continue;
        }
        let wrapped = wrap_team_key(
            team,
            team_key,
            &member.ss58,
            &member.x25519_public,
            member.mlkem768_public(),
            epoch,
            provisioner,
        )?;
        wraps.push(SealedWrap {
            recipient: member.ss58.clone(),
            epoch,
            object_key: wrapped_key_key(team, epoch, member.ss58.as_str()),
            bytes: serde_json::to_vec(&wrapped)?,
        });
    }
    Ok(wraps)
}

/// Fetch and decode the raw [`WrappedKey`] record for `recipient_ss58` at
/// `epoch`, without unwrapping (decrypting) or authorizing it.
///
/// This is the shared read primitive underneath BOTH [`fetch_team_key`]
/// (which additionally decrypts with the recipient's secret and authorizes
/// the provisioner via [`crate::TeamManifest::authorizes_provisioner`]) and
/// `hippius-mem doctor`'s proactive wrap-integrity check (which checks
/// [`WrappedKey::verify`] and calls the same authorization method directly,
/// without ever needing the recipient's secret) — so the object-key format
/// and the get-then-decode sequence exist in exactly one place, never two
/// that could silently drift apart.
///
/// # Errors
///
/// Returns [`MemError::NotFound`] if no wrap exists for `recipient_ss58` at
/// `epoch` (e.g. a non-member, or a member removed before this epoch),
/// [`MemError::Serialize`] if the stored bytes do not decode as a
/// [`WrappedKey`], or [`MemError::Storage`] for other backend failures.
pub async fn read_wrapped_key(
    blob: &dyn BlobStore,
    team: &str,
    epoch: u64,
    recipient_ss58: &str,
) -> Result<WrappedKey, MemError> {
    let key = wrapped_key_key(team, epoch, recipient_ss58);
    let bytes = blob.get(&key).await?;
    let wrapped = match Ss58::new(recipient_ss58) {
        Ok(recipient) => decode_stored_wrap(&bytes, team, &recipient)?,
        Err(_) => serde_json::from_slice(&bytes)?,
    };
    Ok(wrapped)
}

/// Bootstrap a team key from the bucket: load this member's [`WrappedKey`] for
/// `epoch`, unwrap it, and check that whoever sealed it was AUTHORIZED to.
///
/// This is how a member who was never pre-shared the key obtains it — they only
/// need their own x25519 secret.
///
/// # Provisioner authorization
///
/// [`WrappedKey::verify`] (checked first, inside [`unwrap_team_key`]) proves
/// the wrap was signed by SOME key; it proves nothing about whether that key
/// was ever entitled to provision the team key. The untrusted bucket lets
/// anyone with write access plant a wrap that verifies under their OWN
/// self-consistent signature — every input `wrap_team_key` needs
/// (`recipient_ss58`'s public x25519 key, published under `_memberkeys/`; the
/// epoch; the team name) is public. So after a successful unwrap, this loads
/// the live [`crate::TeamManifest`] the same way [`provision_team_key`] does
/// ([`load_manifest`], honoring `expected_founder` exactly like every other
/// manifest-consuming call in this crate) and requires
/// [`TeamManifest::authorizes_provisioner`] to accept the wrap's
/// [`WrappedKey::provisioner`] — the manifest's `founder_key` or its
/// [`TeamManifest::trusted_recovery_key`], never the raw `recovery_key` field,
/// which is unvalidated and could name the Ristretto identity point. When no
/// trusted manifest exists yet the fallback depends on the pin, matching
/// [`provision_team_key`]: an UNPINNED team is genuinely open (every wrap
/// that unwraps is accepted, backward-compatible), but a PINNED team with no
/// founder-signed manifest is fail-closed — an attacker who destroyed or
/// replaced the pin's manifests must not thereby downgrade the team to open
/// and install a self-signed wrap via [`crate::store::MemoryStore`]'s
/// bootstrap path.
///
/// # Errors
///
/// Returns [`MemError::NotFound`] if no wrap exists for `recipient_ss58` at
/// `epoch` (e.g. a non-member, or a member removed before this epoch),
/// [`MemError::Serialize`] if the stored wrap cannot be decoded,
/// [`MemError::Storage`] for other backend failures, [`MemError::Crypto`] if
/// `recipient_secret` cannot unwrap it, or [`MemError::Unauthorized`] if the
/// wrap unwraps cleanly but its provisioner is neither the live manifest's
/// founder nor its named recovery key, or if `expected_founder` is set and
/// no founder-signed manifest exists (the pin must not downgrade to open).
pub async fn fetch_team_key(
    blob: &dyn BlobStore,
    team: &str,
    epoch: u64,
    recipient_ss58: &Ss58,
    recipient_secret: &RecipientSecret,
    expected_founder: Option<&Ss58>,
) -> Result<SecretKey, MemError> {
    let wrapped = read_wrapped_key(blob, team, epoch, recipient_ss58.as_str()).await?;
    if !wrapped.matches_slot(team, epoch, recipient_ss58) {
        return Err(MemError::Crypto);
    }
    let secret = unwrap_team_key(team, &wrapped, recipient_secret, epoch)?;

    // Loaded AFTER the unwrap succeeds: a wrap that fails to even decrypt is
    // rejected on the cheaper crypto check first, and the manifest fetch below
    // is spent only on a wrap that already proved SOME key sealed it.
    let manifest = load_manifest(blob, team, expected_founder).await?;
    if !provisioner_authorized(&wrapped, manifest.as_ref(), expected_founder) {
        return Err(unauthorized_wrap(team, epoch, recipient_ss58));
    }
    Ok(secret)
}

/// Whether `manifest` authorizes the provisioner of `wrapped`, by
/// [`fetch_team_key`]'s rules: the manifest's founder or trusted recovery key;
/// with no manifest, any provisioner on an open team (`expected_founder` is
/// `None`) and none on a pinned one. Checks no signature.
pub(crate) fn provisioner_authorized(
    wrapped: &WrappedKey,
    manifest: Option<&TeamManifest>,
    expected_founder: Option<&Ss58>,
) -> bool {
    provisioner_authorized_pq(wrapped, manifest, expected_founder, false)
}

/// [`provisioner_authorized`], plus the post-quantum rule: when `manifest`
/// names the ML-DSA key of the provisioner it authorizes (the founder's, from
/// its own hybrid signature, or the recovery key's), a wrap's hybrid
/// signature must carry that key, and with `require_pq` (a reader with a
/// pinned founder ML-DSA key) a wrap without one is refused.
pub(crate) fn provisioner_authorized_pq(
    wrapped: &WrappedKey,
    manifest: Option<&TeamManifest>,
    expected_founder: Option<&Ss58>,
    require_pq: bool,
) -> bool {
    match manifest {
        Some(manifest) => {
            manifest.authorizes_provisioner(&wrapped.provisioner)
                && wrap_pq_key_matches(wrapped, manifest, require_pq)
        }
        // Pinned + no founder-signed manifest is fail-closed, matching
        // `provision_team_key`. Unpinned + no manifest is the open-team
        // fallback: any wrap that already unwrapped is accepted.
        None => expected_founder.is_none(),
    }
}

/// See [`provisioner_authorized_pq`]. Call only for a provisioner `manifest`
/// authorizes.
fn wrap_pq_key_matches(wrapped: &WrappedKey, manifest: &TeamManifest, require_pq: bool) -> bool {
    let expected = if wrapped.provisioner == manifest.founder_key {
        manifest.signer_pq_key_digest()
    } else {
        manifest
            .recovery_mldsa65
            .as_deref()
            .map(super::pq_sig::pq_key_digest)
    };
    match (&wrapped.pq_signature, expected) {
        (Some(sig), Some(digest)) => sig.key_digest() == digest,
        // A hybrid signature with no key to check it against proves no more
        // than a classical one.
        (Some(_) | None, _) => !require_pq,
    }
}

/// The error for a wrap of `team`'s `epoch` to `recipient` that
/// [`provisioner_authorized`] refuses.
pub(crate) fn unauthorized_wrap(team: &str, epoch: u64, recipient: &Ss58) -> MemError {
    MemError::Unauthorized(format!(
        "wrap for team {team:?} epoch {epoch} recipient {:?} was sealed by a provisioner the \
         current manifest does not authorize (neither its founder nor its named recovery key)",
        recipient.as_str(),
    ))
}

/// Rotate the team key: provision `new_team_key` at `new_epoch` for the current
/// members only.
///
/// Removed members are simply absent from `current_member_keys`, so they get no
/// wrap of the new epoch and cannot read notes written under it. Their wraps
/// for older epochs remain, so previously shared notes stay readable — the
/// forward-readable model documented at the module level. Inherits
/// [`provision_team_key`]'s manifest-membership gate: a `current_member_keys`
/// entry not in the current [`crate::TeamManifest`] receives no wrap either, so a
/// caller cannot re-admit a removed member by omitting them from the
/// manifest update but still passing their key here.
///
/// Returns the addresses wrapped the new epoch's key, exactly as
/// [`provision_team_key`] does.
///
/// Prefer [`crate::MemoryStore::rotate_key`] over calling this primitive
/// directly: it layers founder authorization, safe new-epoch selection, and —
/// critically — the write-epoch advance on top, so post-rotation writes
/// actually seal under the new key.
///
/// `provisioner` is threaded straight through to [`provision_team_key`], which
/// signs every wrap of `new_team_key` with it — see that function's docs for
/// what the signature does and does not (yet) prove.
///
/// Unlike [`provision_team_key`], every wrap is a create-only write: a wrap
/// already at `new_epoch` means that epoch was minted before, with another key,
/// and overwriting it would strand the notes sealed under that key. On a
/// gateway that does not enforce create-only writes (`doctor` reports it) the
/// write replaces, and the caller's own check of the published epochs is the
/// only guard.
///
/// # Errors
///
/// [`MemError::EpochTaken`] when a wrap already exists at `new_epoch` (the
/// wraps written before it stay), otherwise the same as [`provision_team_key`].
pub async fn rotate_team_key<S: Signer + ?Sized>(
    blob: &dyn BlobStore,
    team: &str,
    new_team_key: &SecretKey,
    new_epoch: u64,
    current_member_keys: &[MemberKey],
    expected_founder: Option<&Ss58>,
    provisioner: &S,
) -> Result<BTreeSet<Ss58>, MemError> {
    let manifest = load_manifest(blob, team, expected_founder).await?;
    let wraps = seal_wraps(
        team,
        new_team_key,
        new_epoch,
        current_member_keys,
        manifest.as_ref(),
        expected_founder,
        provisioner,
    )?;
    create_wraps(blob, team, new_epoch, wraps).await
}

/// Publish a member's signed x25519 key, after verifying it.
///
/// Refusing to store an unverifiable record keeps the bucket from holding a
/// member key that does not bind to its claimed identity.
///
/// # Errors
///
/// Returns [`MemError::Unauthorized`] if `member_key` does not [`MemberKey::verify`],
/// [`MemError::Serialize`] if it cannot be encoded, or [`MemError::Storage`] if
/// the backend write fails.
pub async fn publish_member_key(
    blob: &dyn BlobStore,
    team: &str,
    member_key: &MemberKey,
) -> Result<(), MemError> {
    if !member_key.verify() {
        return Err(MemError::Unauthorized(format!(
            "refusing to publish an unverifiable member key for {:?}",
            member_key.ss58.as_str()
        )));
    }
    let key = member_key_key(team, member_key.ss58.as_str());
    blob.put(&key, serde_json::to_vec(member_key)?).await
}

/// Parse the trailing segment of `key` (after `prefix`) as a canonical Hippius
/// [`Ss58`] member-key slot, rejecting nested sub-paths, malformed SS58, and
/// foreign network prefixes before any backend `get` runs.
fn canonical_member_key_ss58(key: &str, prefix: &str) -> Result<Option<Ss58>, ()> {
    let Some(suffix) = key.strip_prefix(prefix) else {
        return Ok(None);
    };
    if suffix.contains('/') {
        return Err(());
    }
    let ss58 = Ss58::new(suffix).map_err(|_| ())?;
    let (_, net_prefix) = super::ss58_decode(&ss58).map_err(|_| ())?;
    if net_prefix != NetworkPrefix::HIPPIUS {
        return Err(());
    }
    Ok(Some(ss58))
}

/// Load every verified member key for `team`.
///
/// Trust is re-derived from storage: keys outside the canonical
/// `{team}/_memberkeys/{hippius_ss58}` shape are skipped before `get`; records
/// that disappear between `list` and `get`, exceed the read cap
/// ([`MemError::BlobTooLarge`]), do not deserialize, fail
/// [`MemberKey::verify`], disagree with their canonical object key, or
/// duplicate an already-seen `ss58` are skipped (logged, never fatal — one junk,
/// oversized, or copied upload must not blind or wedge the team), mirroring
/// [`crate::load_manifest`].
///
/// # Errors
///
/// Returns [`MemError::Storage`] / [`MemError::NotFound`] from the prefix
/// `list`, or a real transport/storage error from `get` on a canonical key.
pub async fn load_member_keys(
    blob: &dyn BlobStore,
    team: &str,
) -> Result<Vec<MemberKey>, MemError> {
    let prefix = member_keys_prefix(team);
    let keys = blob.list(&prefix).await?;
    let mut verified = Vec::with_capacity(keys.len());
    let mut seen_ss58 = BTreeSet::new();

    for key in &keys {
        let expected_ss58 = match canonical_member_key_ss58(key, &prefix) {
            Ok(Some(ss58)) => ss58,
            Ok(None) => continue,
            Err(()) => {
                tracing::warn!(key, "skipping non-canonical object key under _memberkeys/");
                continue;
            }
        };
        if seen_ss58.contains(&expected_ss58) {
            continue;
        }

        let bytes = match blob.get(key).await {
            Ok(bytes) => bytes,
            Err(MemError::NotFound { .. }) => {
                tracing::debug!(
                    object_key = %key,
                    "skipping a member-key object that disappeared between list and get"
                );
                continue;
            }
            Err(MemError::BlobTooLarge { cap, .. }) => {
                tracing::warn!(
                    object_key = %key,
                    cap,
                    "skipping an oversized member-key object exceeding the read cap"
                );
                continue;
            }
            Err(err) => return Err(err),
        };

        match serde_json::from_slice::<MemberKey>(&bytes) {
            Ok(member_key) if key != &member_key_key(team, member_key.ss58.as_str()) => {
                tracing::warn!(
                    object_key = %key,
                    canonical_key = %member_key_key(team, member_key.ss58.as_str()),
                    "skipping a member key stored under a non-canonical object key"
                );
            }
            Ok(member_key) if member_key.verify() => {
                if seen_ss58.insert(member_key.ss58.clone()) {
                    verified.push(member_key);
                } else {
                    tracing::warn!(
                        object_key = %key,
                        ss58 = %member_key.ss58.as_str(),
                        "skipping duplicate verified member key for address"
                    );
                }
            }
            Ok(_) => tracing::warn!(
                object_key = %key,
                "skipping a member key that fails signature/identity verification"
            ),
            Err(err) => tracing::warn!(
                object_key = %key,
                error = %err,
                "skipping object under the member-key prefix that does not deserialize as a MemberKey"
            ),
        }
    }

    Ok(verified)
}

/// Derive the 32-byte AEAD key for a wrap from the ECDH shared secret.
///
/// The shared secret is never used as the AEAD key directly: it is run through
/// a domain-separated Blake2b KDF and bound to both public keys, so the key is
/// unique to this exact transcript and carries the domain tag.
fn derive_aead_key(
    shared_secret: &[u8; 32],
    ephemeral_public: &[u8; 32],
    recipient_public: &[u8; 32],
) -> SecretKey {
    let mut hasher = Blake2b512::new();
    hasher.update(KDF_DOMAIN);
    hasher.update(shared_secret);
    hasher.update(ephemeral_public);
    hasher.update(recipient_public);
    let mut digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest[..32]);
    // Wipe the hasher output: its first 32 bytes are the AEAD key.
    digest.as_mut_slice().zeroize();
    let secret = SecretKey::from_bytes(key);
    // `key` is `Copy`, so `from_bytes` copied rather than moved it; wipe the
    // residual stack copy — the `SecretKey` owns a zeroize-on-drop one.
    key.zeroize();
    secret
}

/// The additional authenticated data binding a wrap to its team, epoch, and both
/// public keys, so none can be altered without failing authentication.
///
/// `team` is length-framed first: a member of two teams holds wraps to
/// the SAME x25519 key at the same epoch, so without the team bound an untrusted
/// bucket could serve teamA's wrap from teamB's slot and `unwrap_team_key` would
/// accept it — returning teamA's key for teamB and silently making teamB's writes
/// unreadable (cross-team key confusion). Binding the team makes that relocation
/// fail authentication, exactly as the epoch binding defeats cross-epoch reuse.
fn wrap_aad(
    domain: &[u8],
    team: &str,
    epoch: u64,
    ephemeral_public: &[u8; 32],
    recipient_public: &[u8; 32],
) -> Vec<u8> {
    let team_bytes = team.as_bytes();
    let mut aad = Vec::with_capacity(domain.len() + 8 + team_bytes.len() + 8 + 32 + 32);
    aad.extend_from_slice(domain);
    // Length-framed so a `team` containing the next field's bytes cannot be
    // confused with a different (team, epoch) split.
    push_framed(&mut aad, team_bytes);
    aad.extend_from_slice(&epoch.to_le_bytes());
    aad.extend_from_slice(ephemeral_public);
    aad.extend_from_slice(recipient_public);
    aad
}

/// The associated data of a box of `kind`: [`wrap_aad`] under the kind's
/// domain, and for a hybrid box the recipient's ML-KEM key digest and the
/// ML-KEM ciphertext appended (framed), so neither can be swapped without
/// failing authentication.
fn box_aad(
    kind: BoxKind,
    team: &str,
    epoch: u64,
    ephemeral_public: &[u8; 32],
    recipient_public: &[u8; 32],
    pq: Option<&HybridPart>,
) -> Vec<u8> {
    let mut aad = wrap_aad(
        kind.aad_domain(pq.is_some()),
        team,
        epoch,
        ephemeral_public,
        recipient_public,
    );
    if let Some(pq) = pq {
        push_framed(&mut aad, &pq.recipient_mlkem768_digest);
        push_framed(&mut aad, &pq.mlkem768_ciphertext);
    }
    aad
}

/// The X-Wing combiner (draft-connolly-cfrg-xwing-kem):
/// `SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label)`, where `ct_X` is the sender's
/// ephemeral x25519 public key and `pk_X` the recipient's x25519 public key.
/// The output is secret if either shared secret is.
///
/// Unlike X-Wing proper, the two key pairs are derived separately from the
/// identity seed (the x25519 key predates ML-KEM and must not change), so this
/// is the X-Wing combiner over independently generated keys.
fn xwing_combine(
    mlkem_shared: &[u8; 32],
    x25519_shared: &[u8; 32],
    ephemeral_public: &[u8; 32],
    recipient_public: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha3_256::new();
    sha3::Digest::update(&mut hasher, mlkem_shared);
    sha3::Digest::update(&mut hasher, x25519_shared);
    sha3::Digest::update(&mut hasher, ephemeral_public);
    sha3::Digest::update(&mut hasher, recipient_public);
    sha3::Digest::update(&mut hasher, XWING_LABEL);
    Zeroizing::new(sha3::Digest::finalize(hasher).into())
}

/// The AEAD key of a hybrid box: the X-Wing combined secret run through the
/// same Blake2b KDF shape as [`derive_aead_key`], under the hybrid domain.
fn derive_hybrid_aead_key(
    mlkem_shared: &[u8; 32],
    x25519_shared: &[u8; 32],
    ephemeral_public: &[u8; 32],
    recipient_public: &[u8; 32],
) -> SecretKey {
    let combined = xwing_combine(
        mlkem_shared,
        x25519_shared,
        ephemeral_public,
        recipient_public,
    );
    let mut hasher = Blake2b512::new();
    hasher.update(HYBRID_KDF_DOMAIN);
    hasher.update(&combined[..]);
    hasher.update(ephemeral_public);
    hasher.update(recipient_public);
    let mut digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest[..32]);
    digest.as_mut_slice().zeroize();
    let secret = SecretKey::from_bytes(key);
    key.zeroize();
    secret
}

use crate::framing::push_framed;

/// The object key a member's signed x25519 key is stored under.
pub(crate) fn member_key_key(team: &str, ss58: &str) -> String {
    format!("{team}/_memberkeys/{ss58}")
}

/// The object-key prefix under which `team`'s member keys live.
fn member_keys_prefix(team: &str) -> String {
    format!("{team}/_memberkeys/")
}

/// The object-key prefix under which `team`'s wrapped team keys live, one
/// path segment up from [`wrapped_key_key`]'s per-epoch/per-member leaf.
///
/// Shared by [`wrapped_key_key`] (writes) and the listings below so they can
/// never disagree about what a wrapped-key object key looks like.
pub(crate) fn wrapped_keys_prefix(team: &str) -> String {
    format!("{team}/_keys/")
}

/// The object key a member's wrapped team key is stored under.
///
/// `{team}/_keys/{epoch:020}/{ss58}`: the epoch is zero-padded to 20 digits
/// (the width of `u64::MAX`) so keys sort by epoch lexicographically.
///
/// `pub` so every consumer that needs this exact format — the writers
/// ([`provision_team_key`]/[`rotate_team_key`]), the reader
/// ([`read_wrapped_key`]), and `hippius-mem doctor`'s proactive
/// wrap-integrity check, which plants raw records at this exact path in its
/// tests — goes through the ONE function that defines it, rather than each
/// re-deriving the literal and risking silent drift if it ever changes.
#[must_use]
pub fn wrapped_key_key(team: &str, epoch: u64, ss58: &str) -> String {
    format!("{}{epoch:020}/{ss58}", wrapped_keys_prefix(team))
}

/// The wrap keys of `team` at epochs above `floor`, newest epoch first, from
/// one LIST. Only keys of exactly the shape [`wrapped_key_key`] writes count
/// (a 20-digit epoch, then one address segment).
///
/// The listing is unauthenticated: anyone with bucket write can add a key, so
/// a caller decides nothing from these keys without
/// [`first_provisioned_epoch`].
///
/// # Errors
///
/// Whatever [`BlobStore::list`] reports.
pub(crate) async fn wrap_keys_above(
    blob: &dyn BlobStore,
    team: &str,
    floor: u64,
) -> Result<Vec<(u64, String)>, MemError> {
    let prefix = wrapped_keys_prefix(team);
    let mut keys: Vec<(u64, String)> = blob
        .list(&prefix)
        .await?
        .into_iter()
        .filter_map(|key| {
            let (epoch, _) = parse_wrap_key(&prefix, &key)?;
            (epoch > floor).then_some((epoch, key))
        })
        .collect();
    keys.sort_by_key(|(epoch, _)| std::cmp::Reverse(*epoch));
    Ok(keys)
}

/// The epochs at which `team` holds a wrap key addressed to `recipient`,
/// ascending, from one LIST. Unauthenticated like [`wrap_keys_above`]: a
/// caller trusts a key only after [`fetch_team_key`]'s checks.
///
/// # Errors
///
/// Whatever [`BlobStore::list`] reports.
pub(crate) async fn wrap_epochs_addressed_to(
    blob: &dyn BlobStore,
    team: &str,
    recipient: &Ss58,
) -> Result<Vec<u64>, MemError> {
    let prefix = wrapped_keys_prefix(team);
    let mut epochs: Vec<u64> = blob
        .list(&prefix)
        .await?
        .iter()
        .filter_map(|key| {
            let (epoch, address) = parse_wrap_key(&prefix, key)?;
            (address == recipient.as_str()).then_some(epoch)
        })
        .collect();
    epochs.sort_unstable();
    epochs.dedup();
    Ok(epochs)
}

/// Every epoch present in a listing of `{team}/_keys/`, ascending, from one
/// LIST. Only keys of exactly the shape [`wrapped_key_key`] writes count.
///
/// The listing is unauthenticated and may lag behind recent writes; callers
/// must union it with locally held epochs and verify each fetched slot.
///
/// # Errors
///
/// Whatever [`BlobStore::list`] reports.
pub(crate) async fn listed_wrap_epochs(
    blob: &dyn BlobStore,
    team: &str,
) -> Result<BTreeSet<u64>, MemError> {
    let prefix = wrapped_keys_prefix(team);
    Ok(blob
        .list(&prefix)
        .await?
        .iter()
        .filter_map(|key| parse_wrap_key(&prefix, key).map(|(epoch, _)| epoch))
        .collect())
}

/// The epoch and address of `key` when it has exactly the shape
/// [`wrapped_key_key`] writes under `prefix` (a 20-digit epoch, then one
/// address segment).
fn parse_wrap_key<'k>(prefix: &str, key: &'k str) -> Option<(u64, &'k str)> {
    let (epoch, address) = key.strip_prefix(prefix)?.split_once('/')?;
    let minted = epoch.len() == 20
        && epoch.bytes().all(|byte| byte.is_ascii_digit())
        && !address.is_empty()
        && !address.contains('/');
    let epoch: u64 = epoch.parse().ok().filter(|_| minted)?;
    Some((epoch, address))
}

/// Parse a `{team}/_keys/{epoch:020}/{ss58}` object key into `(epoch, recipient)`
/// when the leaf is a valid, canonically encoded [`Ss58`] address.
pub(crate) fn parse_wrap_slot(team: &str, key: &str) -> Option<(u64, Ss58)> {
    let prefix = wrapped_keys_prefix(team);
    let (epoch, address) = parse_wrap_key(&prefix, key)?;
    let recipient = Ss58::new(address).ok()?;
    crate::identity::ss58_decode(&recipient).ok()?;
    Some((epoch, recipient))
}

/// The first epoch in `candidates` (from [`wrap_keys_above`]) with a wrap the
/// team's founder provisioned, or `None`.
///
/// A wrap counts when its provisioner signature verifies, its slot fields match
/// the `(team, epoch, recipient)` object key it was read from, and its
/// provisioner is one `manifest` authorizes (its founder or trusted recovery
/// key). With no manifest, any provisioner counts when `expected_founder` is
/// `None` (an open team) and none when a founder is pinned. These are the rules
/// [`fetch_team_key`] applies before installing a key, minus the decryption,
/// which needs the recipient's secret. A [`WrapFormat::LegacyV2`] wrap counts by
/// its signed epoch and provisioner alone, since it does not sign its team or
/// recipient; that format is read for a transition period only.
///
/// The candidates are fetched in order ([`get_in_order`]), stopping at the
/// first that counts: one GET when that is the first. A candidate that is
/// missing, exceeds the read cap ([`MemError::BlobTooLarge`]), or does not
/// decode is skipped.
///
/// # Errors
///
/// Whatever [`BlobStore::get`] reports, except a missing or oversized object.
pub(crate) async fn first_provisioned_epoch(
    blob: &dyn BlobStore,
    team: &str,
    candidates: Vec<(u64, String)>,
    manifest: Option<&TeamManifest>,
    expected_founder: Option<&Ss58>,
) -> Result<Option<u64>, MemError> {
    first_provisioned_epoch_pq(blob, team, candidates, manifest, expected_founder, false).await
}

/// [`first_provisioned_epoch`] under [`provisioner_authorized_pq`]'s rule,
/// for a reader that pins the founder's ML-DSA key (`require_pq`).
///
/// # Errors
///
/// As [`first_provisioned_epoch`].
pub(crate) async fn first_provisioned_epoch_pq(
    blob: &dyn BlobStore,
    team: &str,
    candidates: Vec<(u64, String)>,
    manifest: Option<&TeamManifest>,
    expected_founder: Option<&Ss58>,
    require_pq: bool,
) -> Result<Option<u64>, MemError> {
    let slot_candidates: Vec<((u64, Ss58), String)> = candidates
        .into_iter()
        .filter_map(|(epoch, key)| {
            let (parsed_epoch, recipient) = parse_wrap_slot(team, &key)?;
            (parsed_epoch == epoch).then_some(((epoch, recipient), key))
        })
        .collect();
    let mut wraps = std::pin::pin!(get_in_order(blob, slot_candidates));
    while let Some(((epoch, recipient), bytes)) = wraps.next().await {
        let bytes = match bytes {
            Ok(bytes) => bytes,
            Err(MemError::NotFound { .. }) => continue,
            Err(MemError::BlobTooLarge { key, cap }) => {
                tracing::warn!(
                    epoch,
                    object_key = %key,
                    cap,
                    "skipping an oversized wrap object exceeding the read cap"
                );
                continue;
            }
            Err(err) => return Err(err),
        };
        let Ok(wrapped) = decode_stored_wrap(&bytes, team, &recipient) else {
            continue;
        };
        if wrapped.matches_slot(team, epoch, &recipient)
            && provisioner_authorized_pq(&wrapped, manifest, expected_founder, require_pq)
            && wrapped.verify()
        {
            return Ok(Some(epoch));
        }
    }
    Ok(None)
}

/// The object-key prefix under which `team`'s wrapped keys for `epoch`
/// live — one path segment below [`wrapped_keys_prefix`], holding exactly the
/// SS58 leaves [`wrapped_key_key`] writes members under.
fn wrapped_key_epoch_prefix(team: &str, epoch: u64) -> String {
    format!("{}{epoch:020}/", wrapped_keys_prefix(team))
}

/// The SS58 addresses `team` has published a [`WrappedKey`] to at `epoch`, by
/// listing the epoch's `_keys/{epoch:020}/` prefix — the read-side
/// counterpart of what [`provision_team_key`]/[`rotate_team_key`] write under
/// [`wrapped_key_key`].
///
/// This is who can currently DECRYPT `epoch`'s team key, independent of the
/// membership manifest: a member the founder-signed roster no longer lists
/// but whose wrap for `epoch` was never rotated away still appears here — the
/// read-side symptom of the recorded `rotate --members` non-atomicity gotcha
/// (`publish_membership` can land while `rotate_key` then fails). Comparing this set against the live
/// [`crate::TeamManifest`]'s members at the CURRENT epoch (the one
/// [`crate::MemoryStore::newest_provisioned_epoch`] reports) is exactly the
/// check `hippius-mem doctor` runs to catch a half-completed removal that a
/// later run never finished.
///
/// # Errors
///
/// Returns [`MemError::Storage`] if the backend listing fails. An object
/// under the prefix whose leaf does not decode as an SS58 address is
/// skipped, not fatal (mirrors [`load_member_keys`]'s tolerance of a foreign
/// object under its own prefix).
pub async fn wrapped_key_recipients(
    blob: &dyn BlobStore,
    team: &str,
    epoch: u64,
) -> Result<BTreeSet<Ss58>, MemError> {
    let prefix = wrapped_key_epoch_prefix(team, epoch);
    let keys = blob.list(&prefix).await?;

    Ok(keys
        .iter()
        .filter_map(|key| key.strip_prefix(prefix.as_str()))
        .filter_map(|ss58| Ss58::new(ss58).ok())
        .collect())
}

/// The `(epoch, recipient)` slots of `team` whose wrap is still in the
/// [`WrapFormat::LegacyV2`] format, ascending, for `doctor`.
///
/// Fetches every wrap under the team's `_keys/` prefix. A slot that is
/// missing, over the read cap, or not a wrap in either format is skipped. The
/// signature is not checked: this reports what is left to rewrite, and
/// `hippius-mem provision` replaces any slot it provisions whose wrap is not
/// a current-format wrap a reader accepts.
///
/// # Errors
///
/// Whatever the listing or a GET reports, except a missing or oversized
/// object.
pub async fn legacy_format_wraps(
    blob: &dyn BlobStore,
    team: &str,
) -> Result<Vec<(u64, Ss58)>, MemError> {
    let slots: Vec<((u64, Ss58), String)> = blob
        .list(&wrapped_keys_prefix(team))
        .await?
        .into_iter()
        .filter_map(|key| parse_wrap_slot(team, &key).map(|slot| (slot, key)))
        .collect();
    let mut legacy = Vec::new();
    let mut fetched = std::pin::pin!(get_in_order(blob, slots));
    while let Some(((epoch, recipient), bytes)) = fetched.next().await {
        let bytes = match bytes {
            Ok(bytes) => bytes,
            Err(MemError::NotFound { .. } | MemError::BlobTooLarge { .. }) => continue,
            Err(err) => return Err(err),
        };
        if decode_stored_wrap(&bytes, team, &recipient)
            .is_ok_and(|wrapped| wrapped.format == WrapFormat::LegacyV2)
        {
            legacy.push((epoch, recipient));
        }
    }
    legacy.sort();
    Ok(legacy)
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test, not a crash to avoid"
    )]

    use super::*;
    use crate::TeamManifest;
    use crate::identity::manifest::publish_manifest;
    use crate::identity::{derive_identity, signer_from_mnemonic};
    use crate::oplog::Sr25519Signer;
    use crate::store::MemoryBlobStore;
    use proptest::prelude::*;
    use std::collections::BTreeSet;

    // Three distinct, valid 12-word BIP-39 mnemonics (Substrate dev phrase +
    // two canonical Trezor test vectors) standing in for three members.
    const PHRASE_A: &str = "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
    const PHRASE_B: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const PHRASE_C: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    const TEAM: &str = "team";

    /// Only the key shape `wrapped_key_key` writes parses: a 20-digit epoch,
    /// then one non-empty address segment. Each refused key below breaks one
    /// part of that shape and nothing else.
    #[test]
    fn a_wrap_key_parses_only_in_the_shape_it_is_written_in() {
        let prefix = wrapped_keys_prefix(TEAM);
        let written = wrapped_key_key(TEAM, 3, "5Addr");
        assert_eq!(parse_wrap_key(&prefix, &written), Some((3, "5Addr")));

        for refused in [
            format!("{prefix}3/5Addr"),
            format!("{prefix}00000000000000000003/"),
            format!("{prefix}00000000000000000003/5Addr/extra"),
            format!("{prefix}+0000000000000000003/5Addr"),
        ] {
            assert_eq!(parse_wrap_key(&prefix, &refused), None, "{refused}");
        }
    }

    /// A member's key share opens the founder-signed wrap it was made from,
    /// yielding the key the founder sealed.
    #[test]
    fn a_key_share_opens_the_founders_wrap_to_its_key() -> Result<(), MemError> {
        let founder = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let holder = derive_identity(PHRASE_C, NetworkPrefix::HIPPIUS)?;
        let founder_signer = test_provisioner();
        let team_key = SecretKey::from_bytes([3_u8; 32]);
        let holder_wrap = wrap_team_key(
            TEAM,
            &team_key,
            &holder.ss58,
            &holder.x25519_public(),
            None,
            4,
            &founder_signer,
        )?;

        let share = seal_key_share(
            TEAM,
            4,
            &holder_wrap,
            &holder.recipient_secret(),
            &founder.x25519_public(),
            None,
        )?;
        let opened = open_key_share(
            TEAM,
            4,
            &share,
            &founder.recipient_secret(),
            &holder_wrap,
            &holder.x25519_public(),
        )?;
        assert_eq!(opened.expose_bytes(), team_key.expose_bytes());
        Ok(())
    }

    /// A member cannot use a share to give the founder a key of its own
    /// choosing: whatever AEAD key a share carries, the founder opens the
    /// founder-signed ciphertext with it, and a key other than that wrap's own
    /// fails its tag. A share is also never a wrap of a team key: it has its
    /// own shape, and its additional data names another domain.
    #[test]
    fn a_share_carrying_another_key_opens_nothing() -> Result<(), MemError> {
        let founder = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let holder = derive_identity(PHRASE_C, NetworkPrefix::HIPPIUS)?;
        let holder_signer = signer_from_mnemonic(PHRASE_C, NetworkPrefix::HIPPIUS)?;
        let holder_wrap = wrap_team_key(
            TEAM,
            &SecretKey::from_bytes([3_u8; 32]),
            &holder.ss58,
            &holder.x25519_public(),
            None,
            4,
            &test_provisioner(),
        )?;

        let sealed = seal_box(
            BoxKind::Share,
            TEAM,
            &SecretKey::from_bytes([9_u8; 32]),
            &founder.x25519_public(),
            None,
            4,
        )?;
        let forged = KeyShare {
            ephemeral_public: sealed.ephemeral_public,
            ciphertext: sealed.ciphertext,
            pq: sealed.pq,
        };
        let opened = open_key_share(
            TEAM,
            4,
            &forged,
            &founder.recipient_secret(),
            &holder_wrap,
            &holder.x25519_public(),
        );
        assert!(matches!(opened, Err(MemError::Crypto)), "{opened:?}");

        let share = seal_key_share(
            TEAM,
            4,
            &holder_wrap,
            &holder.recipient_secret(),
            &founder.x25519_public(),
            None,
        )?;
        // A share and a wrap are not each other: neither parses as the other,
        // and a share's box signed into a wrap by its sender still does not
        // open as a wrap of a team key.
        let bytes = serde_json::to_vec(&share)?;
        assert!(serde_json::from_slice::<WrappedKey>(&bytes).is_err());
        let wrap_bytes = serde_json::to_vec(&holder_wrap)?;
        assert!(serde_json::from_slice::<KeyShare>(&wrap_bytes).is_err());
        let mut as_wrap = WrappedKey {
            team: TEAM.to_owned(),
            recipient: founder.ss58.clone(),
            recipient_x25519_public: founder.x25519_public(),
            epoch: 4,
            ephemeral_public: share.ephemeral_public,
            ciphertext: share.ciphertext.clone(),
            provisioner: holder_signer.verifying_key(),
            sig: Signature::new([0u8; 64]),
            pq: None,
            pq_signature: None,
            format: WrapFormat::Current,
        };
        as_wrap.sig = holder_signer.sign(&as_wrap.signing_bytes());
        let opened = unwrap_team_key(TEAM, &as_wrap, &founder.recipient_secret(), 4);
        assert!(matches!(opened, Err(MemError::Crypto)), "{opened:?}");
        Ok(())
    }

    fn member_key_for(phrase: &str) -> Result<MemberKey, MemError> {
        let identity = derive_identity(phrase, NetworkPrefix::HIPPIUS)?;
        let signer = signer_from_mnemonic(phrase, NetworkPrefix::HIPPIUS)?;
        Ok(MemberKey::create_signed(&signer, &identity))
    }

    /// A [`RecipientSecret`] around a bare x25519 secret, for tests that seal
    /// classical wraps to a raw key. Its ML-KEM key is a fixed test seed.
    fn classical(x25519: &StaticSecret) -> RecipientSecret {
        RecipientSecret::from_parts(x25519.clone(), &[0x5a; 64])
    }

    /// A cheap, deterministic signer standing in for "the provisioner" in tests
    /// that only need SOME valid signature over a [`WrappedKey`], not a specific
    /// member identity. Built directly from a fixed 32-byte seed (skips the
    /// mnemonic/BIP-39 derivation `signer_from_mnemonic` does), so it is cheap
    /// enough to call once per proptest case.
    #[expect(
        clippy::expect_used,
        reason = "a fixed 32-byte seed cannot fail to produce a valid sr25519 keypair; this \
                  is test-only setup, not a reachable panic path"
    )]
    fn test_provisioner() -> Sr25519Signer {
        Sr25519Signer::from_seed_with_prefix(&[7u8; 32], NetworkPrefix::HIPPIUS)
            .expect("a fixed 32-byte seed always yields a valid sr25519 keypair")
    }

    fn hex_array<const N: usize>(hex: &str) -> Result<[u8; N], Box<dyn std::error::Error>> {
        crate::hex::decode(hex)?
            .try_into()
            .map_err(|_| format!("fixture is not {N} bytes").into())
    }

    /// `PHRASE_A`'s x25519 public key as hippius-mem 0.5.0 derived it (Blake2b-512
    /// KDF over the sr25519 seed, then the x25519 base-point multiply). Members
    /// publish this key in their `MemberKey` and every wrap targets it, so a
    /// change here would orphan every wrap already in a bucket.
    const PHRASE_A_X25519_PUBLIC: &str =
        "41e3e5eb3b2b0e5530e944bfa0130e161ba12f9f8fa1975b97c7f30a922fb262";

    #[test]
    fn x25519_public_from_mnemonic_is_pinned() -> Result<(), Box<dyn std::error::Error>> {
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;

        assert_eq!(
            alice.x25519_public(),
            hex_array::<32>(PHRASE_A_X25519_PUBLIC)?
        );
        Ok(())
    }

    /// The Diffie-Hellman vector from RFC 7748 section 6.1
    /// (<https://www.rfc-editor.org/rfc/rfc7748#section-6.1>): Alice's private
    /// key, her public key, Bob's public key and their shared secret.
    #[test]
    fn x25519_matches_rfc_7748() -> Result<(), Box<dyn std::error::Error>> {
        let alice = StaticSecret::from(hex_array::<32>(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        )?);
        let bob_public =
            hex_array::<32>("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")?;

        assert_eq!(
            PublicKey::from(&alice).to_bytes(),
            hex_array::<32>("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")?
        );
        assert_eq!(
            alice
                .diffie_hellman(&PublicKey::from(bob_public))
                .to_bytes(),
            hex_array::<32>("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")?
        );
        Ok(())
    }

    /// A wrap hippius-mem 0.5.0 produced: team key `[9; 32]` wrapped at epoch 3 in
    /// team `TEAM` to `PHRASE_A`'s x25519 key by `test_provisioner`. Opening it
    /// runs every primitive a stored wrap depends on: x25519 ECDH, the Blake2b
    /// AEAD-key KDF, the AAD layout, XChaCha20-Poly1305 open and the sr25519
    /// provisioner signature.
    const RELEASE_0_5_0_WRAP_EPHEMERAL: &str =
        "fd870ae96f8f0551b823464bbcd2289913a1b841581042f6fef71df00c93eb3e";
    const RELEASE_0_5_0_WRAP_CIPHERTEXT: &str = "8f7cfa6e82344f840a6912d316cc8a841e7e73a737\
        2169ec60b06a923e6c816e8010b6e91c6d725a2752ea5fc67d98645fcdd8f6615ac3d321cf10f5af4d\
        78d180c4de408ff35323";
    const RELEASE_0_5_0_WRAP_SIG: &str = "f0b5499a01d69b358873893a50edefaa07035ad0bd46afd478e\
        5cec06a93601077f694eb83aa14dafba8af5f6a047f17afacdf972d6ed81aa849878de31d6d84";

    #[test]
    fn unwraps_a_wrap_made_by_release_0_5_0() -> Result<(), Box<dyn std::error::Error>> {
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let provisioner = test_provisioner();
        // A v2 signature over the 0.5.0 ciphertext must NOT verify under v3.
        let v2_wrapped = WrappedKey {
            team: TEAM.to_owned(),
            recipient: alice.ss58.clone(),
            recipient_x25519_public: alice.x25519_public(),
            epoch: 3,
            ephemeral_public: hex_array(RELEASE_0_5_0_WRAP_EPHEMERAL)?,
            ciphertext: crate::hex::decode(RELEASE_0_5_0_WRAP_CIPHERTEXT)?,
            provisioner: provisioner.verifying_key(),
            sig: Signature::new(hex_array(RELEASE_0_5_0_WRAP_SIG)?),
            pq: None,
            pq_signature: None,
            format: WrapFormat::Current,
        };
        assert!(!v2_wrapped.verify(), "v2 wrap sig must not verify under v3");

        // Re-signed under v3, the pinned 0.5.0 sealed-box ciphertext (x25519 ECDH,
        // Blake2b KDF, AAD, XChaCha20-Poly1305) still opens identically.
        let mut v3_wrapped = v2_wrapped;
        v3_wrapped.sig = provisioner.sign(&v3_wrapped.signing_bytes());
        let team_key = unwrap_team_key(TEAM, &v3_wrapped, &alice.recipient_secret(), 3)?;

        assert_eq!(team_key.expose_bytes(), &[9u8; 32]);
        Ok(())
    }

    /// The pinned 0.5.0 wrap, stored as releases up to 0.9.1 wrote it, reads
    /// through the transition decoder and opens to the same key.
    #[test]
    fn a_stored_v2_wrap_opens_through_the_transition_read() -> Result<(), Box<dyn std::error::Error>>
    {
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let provisioner = test_provisioner();
        let stored = serde_json::to_vec(&LegacyWrappedKeyV2 {
            epoch: 3,
            ephemeral_public: hex_array(RELEASE_0_5_0_WRAP_EPHEMERAL)?,
            ciphertext: crate::hex::decode(RELEASE_0_5_0_WRAP_CIPHERTEXT)?,
            provisioner: provisioner.verifying_key(),
            sig: Signature::new(hex_array(RELEASE_0_5_0_WRAP_SIG)?),
        })?;
        assert!(
            serde_json::from_slice::<WrappedKey>(&stored).is_err(),
            "plain decoding reads only the current format"
        );

        let wrapped = decode_stored_wrap(&stored, TEAM, &alice.ss58)?;
        assert_eq!(wrapped.format, WrapFormat::LegacyV2);
        assert!(wrapped.verify(), "the v2 signature verifies under /v2");
        assert!(wrapped.matches_slot(TEAM, 3, &alice.ss58));
        let team_key = unwrap_team_key(TEAM, &wrapped, &alice.recipient_secret(), 3)?;
        assert_eq!(team_key.expose_bytes(), &[9u8; 32]);
        Ok(())
    }

    /// A v2 wrap does not sign its team or recipient, but opening it is still
    /// bound to the slot: copied into another team's slot it does not open,
    /// and in another member's slot only the original recipient's key could
    /// open it, which is not who reads that slot.
    #[test]
    fn a_copied_v2_wrap_does_not_open_in_another_slot() -> Result<(), MemError> {
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let bob = derive_identity(PHRASE_B, NetworkPrefix::HIPPIUS)?;
        let provisioner = test_provisioner();
        let key = SecretKey::from_bytes([7u8; 32]);
        let stored = seal_legacy_v2_wrap(TEAM, &key, &alice.x25519_public(), 2, &provisioner)?;

        let in_other_team = decode_stored_wrap(&stored, "other-team", &alice.ss58)?;
        assert!(in_other_team.verify());
        assert!(matches!(
            unwrap_team_key("other-team", &in_other_team, &alice.recipient_secret(), 2),
            Err(MemError::Crypto)
        ));

        let in_bobs_slot = decode_stored_wrap(&stored, TEAM, &bob.ss58)?;
        assert!(matches!(
            unwrap_team_key(TEAM, &in_bobs_slot, &bob.recipient_secret(), 2),
            Err(MemError::Crypto)
        ));

        let at_other_epoch = decode_stored_wrap(&stored, TEAM, &alice.ss58)?;
        assert!(!at_other_epoch.matches_slot(TEAM, 5, &alice.ss58));
        assert!(matches!(
            unwrap_team_key(TEAM, &at_other_epoch, &alice.recipient_secret(), 5),
            Err(MemError::Crypto)
        ));
        Ok(())
    }

    /// A stored v2 wrap still names its epoch for the newest-epoch lookup, so
    /// a team that rotated before upgrading does not fall back to an older
    /// epoch, and `legacy_format_wraps` lists it until it is rewritten.
    #[tokio::test]
    async fn a_stored_v2_wrap_counts_for_the_epoch_and_is_listed() -> Result<(), MemError> {
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let provisioner = test_provisioner();
        let blob = MemoryBlobStore::default();
        let key = SecretKey::from_bytes([7u8; 32]);
        let slot = wrapped_key_key(TEAM, 4, alice.ss58.as_str());
        blob.put(
            &slot,
            seal_legacy_v2_wrap(TEAM, &key, &alice.x25519_public(), 4, &provisioner)?,
        )
        .await?;

        let candidates = wrap_keys_above(&blob, TEAM, 0).await?;
        assert_eq!(
            first_provisioned_epoch(&blob, TEAM, candidates, None, None).await?,
            Some(4)
        );
        assert_eq!(
            legacy_format_wraps(&blob, TEAM).await?,
            vec![(4, alice.ss58.clone())]
        );

        let current = wrap_team_key(
            TEAM,
            &key,
            &alice.ss58,
            &alice.x25519_public(),
            None,
            4,
            &provisioner,
        )?;
        blob.put(&slot, serde_json::to_vec(&current)?).await?;
        assert!(legacy_format_wraps(&blob, TEAM).await?.is_empty());
        Ok(())
    }

    proptest! {
        /// The correctness proof: any team key wrapped to a recipient's public
        /// key unwraps back to the identical bytes with that recipient's secret.
        #[test]
        fn wrap_unwrap_roundtrips(
            key_bytes in proptest::array::uniform32(any::<u8>()),
            secret_bytes in proptest::array::uniform32(any::<u8>()),
            epoch in any::<u64>(),
        ) {
            let team_key = SecretKey::from_bytes(key_bytes);
            let recipient_secret = StaticSecret::from(secret_bytes);
            let recipient_public = PublicKey::from(&recipient_secret).to_bytes();
            let provisioner = test_provisioner();
            let recipient_ss58 = provisioner.author_ss58().clone();
            let wrapped = wrap_team_key(
                TEAM,
                &team_key,
                &recipient_ss58,
                &recipient_public,
                None,
                epoch,
                &provisioner,
            )
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let unwrapped = unwrap_team_key(TEAM, &wrapped, &classical(&recipient_secret), epoch)
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert_eq!(unwrapped.expose_bytes(), &key_bytes);
        }
    }

    /// Every X25519 u-coordinate byte encoding that MUST be treated as low
    /// order by `wrap_team_key`/`unwrap_team_key`'s `was_contributory` check.
    ///
    /// # Source and completeness
    ///
    /// This is the industry-standard Curve25519 low-order blacklist shipped by
    /// libsodium (`crypto_scalarmult/curve25519/ref10/x25519_ref10.c`,
    /// `blacklist[]`) and reused by `WireGuard`, Signal, and `Monocypher`. It is
    /// mathematically the COMPLETE set, not just a commonly-cited one:
    /// Curve25519's cofactor is 8, so its order-dividing-8 torsion subgroup is
    /// cyclic of order 8; folding each point together with its negation (the
    /// Montgomery u-coordinate cannot distinguish P from -P) collapses those 8
    /// points to exactly 5 distinct canonical u-coordinates — 0, 1, two
    /// order-8 points, and `p-1` (the order-2 point) — entries 1-5 below.
    /// Because field elements are only required to fit in 255 bits, not to be
    /// `< p = 2^255-19`, values `0..=18` have a SECOND, non-canonical encoding
    /// as `p..=p+18`; of the 5 low-order values, only 0 and 1 are small enough
    /// (`<19`) to fall in that window, giving exactly two extra non-canonical
    /// encodings (`p`, `p+1` — entries 6-7). No other low-order value, and no
    /// non-low-order value, has room for a second in-range encoding, so 7 is
    /// exhaustive.
    ///
    /// Independently confirmed empirically against `x25519-dalek 2.0.1`: every
    /// entry below drives `SharedSecret::was_contributory()` to `false` (an
    /// all-zero ECDH output) against four different secret scalars, while a
    /// freshly generated key does not. On 3.0.0 the refusal test below
    /// re-checks every entry against one scalar.
    const LOW_ORDER_U_COORDINATES: &[(&str, [u8; 32])] = &[
        ("0 (canonical, order 1)", [0u8; 32]),
        ("1 (canonical, order 1 variant)", {
            let mut b = [0u8; 32];
            b[0] = 1;
            b
        }),
        (
            "order-8 point A",
            [
                0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
                0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
                0x5f, 0x49, 0xb8, 0x00,
            ],
        ),
        (
            "order-8 point B",
            [
                0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
                0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
                0xd0, 0x9f, 0x11, 0x57,
            ],
        ),
        (
            "p-1 (canonical, order 2)",
            [
                0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
        ),
        (
            "p (non-canonical encoding of 0)",
            [
                0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
        ),
        (
            "p+1 (non-canonical encoding of 1)",
            [
                0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff, 0xff, 0x7f,
            ],
        ),
    ];

    #[test]
    fn low_order_points_are_refused_on_wrap_and_unwrap() -> Result<(), MemError> {
        // Every low-order u-coordinate is a point x25519 collapses to an
        // all-zero shared secret against ANY clamped scalar, and every other
        // input to the AEAD key derivation is public — a wrap to (or from) one
        // would publish the team key to anyone. Both directions must refuse
        // (was_contributory), with the same detail-free Crypto error as every
        // other crypto refusal, for EVERY entry in the table above.
        let team_key = SecretKey::from_bytes([9u8; 32]);
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let alice_secret = alice.recipient_secret();
        let alice_public = alice.x25519_public();
        let provisioner = test_provisioner();

        for (label, low_order) in LOW_ORDER_U_COORDINATES {
            // Wrap side: a low-order RECIPIENT point must be refused.
            assert!(
                matches!(
                    wrap_team_key(
                        TEAM,
                        &team_key,
                        &alice.ss58,
                        low_order,
                        None,
                        0,
                        &provisioner
                    ),
                    Err(MemError::Crypto)
                ),
                "wrapping to low-order recipient point `{label}` must be refused"
            );

            // Unwrap side: a low-order EPHEMERAL point in a received wrap must
            // be refused. The ciphertext is a GENUINE seal under the exact AEAD
            // key this low-order ECDH produces (not a garbage placeholder), and
            // the forged wrap carries a GENUINE provisioner signature over its
            // own (low-order) fields, so `WrappedKey::verify` passes and
            // rejection is attributable to the `was_contributory` check itself
            // — an unsigned wrap, or a bogus ciphertext, would "pass" this
            // assertion for the wrong reason, exactly the unattributable-
            // rejection trap this table must not fall into.
            let shared = alice_secret
                .x25519()
                .diffie_hellman(&PublicKey::from(*low_order));
            let aead_key = derive_aead_key(shared.as_bytes(), low_order, &alice_public);
            let aad = wrap_aad(WRAP_AAD_DOMAIN, TEAM, 0, low_order, &alice_public);
            let ciphertext = crypto::seal(&aead_key, team_key.expose_bytes(), &aad)?;
            let mut forged = WrappedKey {
                team: TEAM.to_owned(),
                recipient: alice.ss58.clone(),
                recipient_x25519_public: alice_public,
                epoch: 0,
                ephemeral_public: *low_order,
                ciphertext,
                provisioner: provisioner.verifying_key(),
                // Placeholder: `signing_bytes` excludes `sig`, so this value does
                // not affect the message that gets signed below.
                sig: Signature::new([0u8; 64]),
                pq: None,
                pq_signature: None,
                format: WrapFormat::Current,
            };
            forged.sig = provisioner.sign(&forged.signing_bytes());
            assert!(
                forged.verify(),
                "the forged wrap must itself carry a genuine signature, or the \
                 rejection below would be attributable to `verify` instead of \
                 `was_contributory`"
            );
            assert!(
                matches!(
                    unwrap_team_key(TEAM, &forged, &alice_secret, 0),
                    Err(MemError::Crypto)
                ),
                "unwrapping against low-order ephemeral point `{label}` must be refused"
            );
        }

        // Positive control, same call shape as the loop above: a genuinely
        // valid recipient/ephemeral point must wrap and unwrap successfully.
        // Without this, "some rejection happened" for every table entry would
        // not distinguish the low-order check from a guard that rejects
        // everything.
        let wrapped = wrap_team_key(
            TEAM,
            &team_key,
            &alice.ss58,
            &alice_public,
            None,
            0,
            &provisioner,
        )?;
        assert_eq!(
            unwrap_team_key(TEAM, &wrapped, &alice_secret, 0)?.expose_bytes(),
            team_key.expose_bytes(),
            "a genuine recipient/ephemeral point must wrap and unwrap successfully"
        );

        Ok(())
    }

    #[test]
    fn non_recipient_cannot_unwrap() -> Result<(), MemError> {
        let team_key = SecretKey::from_bytes([7u8; 32]);
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let mallory = derive_identity(PHRASE_B, NetworkPrefix::HIPPIUS)?;
        let provisioner = test_provisioner();
        let wrapped = wrap_team_key(
            TEAM,
            &team_key,
            &alice.ss58,
            &alice.x25519_public(),
            None,
            0,
            &provisioner,
        )?;

        // The wrong secret yields a detail-free crypto error, never a panic.
        assert!(matches!(
            unwrap_team_key(TEAM, &wrapped, &mallory.recipient_secret(), 0),
            Err(MemError::Crypto)
        ));
        // Sanity: the intended recipient still recovers the exact key.
        assert_eq!(
            unwrap_team_key(TEAM, &wrapped, &alice.recipient_secret(), 0)?.expose_bytes(),
            &[7u8; 32]
        );
        Ok(())
    }

    #[test]
    fn tampered_wrapped_key_fails() -> Result<(), MemError> {
        let team_key = SecretKey::from_bytes([4u8; 32]);
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let provisioner = test_provisioner();
        let mut wrapped = wrap_team_key(
            TEAM,
            &team_key,
            &alice.ss58,
            &alice.x25519_public(),
            None,
            0,
            &provisioner,
        )?;
        let last = wrapped.ciphertext.len() - 1;
        wrapped.ciphertext[last] ^= 0x01;
        assert!(matches!(
            unwrap_team_key(TEAM, &wrapped, &alice.recipient_secret(), 0),
            Err(MemError::Crypto)
        ));
        Ok(())
    }

    #[test]
    fn signed_wrap_round_trips_and_rejects_a_forge() -> Result<(), MemError> {
        let team = "acme";
        let team_key = SecretKey::from_bytes([7u8; 32]);
        let provisioner = test_provisioner();
        let recipient = StaticSecret::from([9u8; 32]);
        let recipient_pub = PublicKey::from(&recipient).to_bytes();

        let recipient_ss58 = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?.ss58;

        let wrap = wrap_team_key(
            team,
            &team_key,
            &recipient_ss58,
            &recipient_pub,
            None,
            3,
            &provisioner,
        )?;
        assert!(wrap.verify(), "a freshly signed wrap verifies");
        let opened = unwrap_team_key(team, &wrap, &classical(&recipient), 3)?;
        assert_eq!(opened.expose_bytes(), team_key.expose_bytes());

        // The review's forge: an attacker who knows `recipient_pub` crafts a wrap
        // with an arbitrary key and NO valid provisioner signature.
        let mut forged = wrap.clone();
        forged.sig = Signature::new([0u8; 64]);
        assert!(
            !forged.verify(),
            "an unsigned/garbage-sig wrap fails verify"
        );
        assert!(
            unwrap_team_key(team, &forged, &classical(&recipient), 3).is_err(),
            "unwrap must reject a wrap that fails signature verification"
        );
        Ok(())
    }

    #[test]
    fn tampering_wrap_fields_breaks_the_signature() -> Result<(), MemError> {
        let team = "acme";
        let team_key = SecretKey::from_bytes([1u8; 32]);
        let provisioner = test_provisioner();
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let bob = derive_identity(PHRASE_B, NetworkPrefix::HIPPIUS)?;
        let recipient_pub = PublicKey::from(&StaticSecret::from([2u8; 32])).to_bytes();
        let wrap = wrap_team_key(
            team,
            &team_key,
            &alice.ss58,
            &recipient_pub,
            None,
            5,
            &provisioner,
        )?;
        let other_provisioner = signer_from_mnemonic(PHRASE_B, NetworkPrefix::HIPPIUS)?;

        let mut by_team = wrap.clone();
        by_team.team = "other-team".to_owned();
        let mut by_recipient = wrap.clone();
        by_recipient.recipient = bob.ss58;
        let mut by_recipient_key = wrap.clone();
        by_recipient_key.recipient_x25519_public[0] ^= 0x01;
        let mut by_epoch = wrap.clone();
        by_epoch.epoch = by_epoch.epoch.wrapping_add(1);
        let mut by_ephemeral = wrap.clone();
        by_ephemeral.ephemeral_public[0] ^= 0x01;
        let mut by_ciphertext = wrap.clone();
        by_ciphertext.ciphertext[0] ^= 0x01;
        let mut by_provisioner = wrap.clone();
        by_provisioner.provisioner = other_provisioner.verifying_key();

        for (field, tampered) in [
            ("team", by_team),
            ("recipient", by_recipient),
            ("recipient_x25519_public", by_recipient_key),
            ("epoch", by_epoch),
            ("ephemeral_public", by_ephemeral),
            ("ciphertext", by_ciphertext),
            ("provisioner", by_provisioner),
        ] {
            assert!(
                !tampered.verify(),
                "mutating signed field {field} must invalidate the wrap signature"
            );
        }
        Ok(())
    }

    #[test]
    fn wrap_signing_bytes_length_frames_epoch() -> Result<(), MemError> {
        // Pins the framed layout of v3 signing_bytes: every field after the
        // domain tag is u64-LE length-prefixed in order (team, recipient,
        // recipient_x25519_public, epoch, ephemeral_public, ciphertext,
        // provisioner).
        let team_key = SecretKey::from_bytes([2u8; 32]);
        let provisioner = test_provisioner();
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let recipient_pub = PublicKey::from(&StaticSecret::from([3u8; 32])).to_bytes();
        let epoch = 5_u64;
        let wrap = wrap_team_key(
            TEAM,
            &team_key,
            &alice.ss58,
            &recipient_pub,
            None,
            epoch,
            &provisioner,
        )?;
        let bytes = wrap.signing_bytes();
        assert!(
            bytes.starts_with(WRAP_SIGN_DOMAIN),
            "signing_bytes must start with the wrap-sign domain"
        );
        let mut rest = &bytes[WRAP_SIGN_DOMAIN.len()..];
        let mut take_frame = |label: &str| -> Vec<u8> {
            assert!(rest.len() >= 8, "missing length prefix for {label}");
            let len = usize::try_from(u64::from_le_bytes(rest[..8].try_into().unwrap_or_default()))
                .unwrap_or(usize::MAX);
            rest = &rest[8..];
            assert!(rest.len() >= len, "truncated payload for {label}");
            let out = rest[..len].to_vec();
            rest = &rest[len..];
            out
        };
        assert_eq!(take_frame("team"), TEAM.as_bytes());
        assert_eq!(take_frame("recipient"), alice.ss58.as_str().as_bytes());
        assert_eq!(take_frame("recipient_x25519_public"), recipient_pub);
        assert_eq!(take_frame("epoch"), epoch.to_le_bytes());
        assert_eq!(take_frame("ephemeral_public"), wrap.ephemeral_public);
        assert_eq!(take_frame("ciphertext"), wrap.ciphertext);
        assert_eq!(
            take_frame("provisioner"),
            provisioner.verifying_key().as_bytes()
        );
        assert!(rest.is_empty(), "no trailing unframed bytes");
        Ok(())
    }

    #[test]
    fn resigning_a_flipped_ciphertext_is_rejected_by_aead() -> Result<(), MemError> {
        // `tampering_wrap_fields` fails at `verify()`. To pin the AEAD open
        // itself, flip the ciphertext THEN re-sign so verify() passes and the
        // failure must be the tag check (mem_01KZP30A9R8NJFAW88G22T4R8W).
        let team_key = SecretKey::from_bytes([3u8; 32]);
        let provisioner = test_provisioner();
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let recipient = StaticSecret::from([4u8; 32]);
        let recipient_pub = PublicKey::from(&recipient).to_bytes();
        let mut wrap = wrap_team_key(
            TEAM,
            &team_key,
            &alice.ss58,
            &recipient_pub,
            None,
            1,
            &provisioner,
        )?;
        wrap.pq_signature = None;
        wrap.ciphertext[0] ^= 0x01;
        wrap.sig = provisioner.sign(&wrap.signing_bytes());
        assert!(
            wrap.verify(),
            "re-signing after a ciphertext flip must make verify() pass"
        );
        assert!(
            matches!(
                unwrap_team_key(TEAM, &wrap, &classical(&recipient), 1),
                Err(MemError::Crypto)
            ),
            "AEAD must still reject a flipped ciphertext after a fresh provisioner sig"
        );
        Ok(())
    }

    #[test]
    fn relocated_wrap_from_another_epoch_is_rejected() -> Result<(), MemError> {
        // An untrusted bucket copies a member's validly-sealed
        // epoch-0 wrap over their epoch-1 slot. Unwrapping it as epoch 1 must fail
        // — otherwise a member is silently downgraded to the epoch-0 key a removed
        // member still holds, defeating forward-readable rotation.
        let team_key = SecretKey::from_bytes([5u8; 32]);
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let provisioner = test_provisioner();
        let epoch0_wrap = wrap_team_key(
            TEAM,
            &team_key,
            &alice.ss58,
            &alice.x25519_public(),
            None,
            0,
            &provisioner,
        )?;

        // The wrap opens correctly at its true epoch...
        assert!(unwrap_team_key(TEAM, &epoch0_wrap, &alice.recipient_secret(), 0).is_ok());
        // ...but presented as epoch 1 (relocated slot) it is rejected.
        assert!(matches!(
            unwrap_team_key(TEAM, &epoch0_wrap, &alice.recipient_secret(), 1),
            Err(MemError::Crypto)
        ));
        Ok(())
    }

    #[test]
    fn relocated_wrap_from_another_team_is_rejected() -> Result<(), MemError> {
        // M2 regression: a member of two teams holds wraps to the SAME x25519 key
        // at the same epoch. An untrusted bucket serves team-a's wrap from team-b's
        // slot. Unwrapping it as team-b must fail — otherwise team-b silently adopts
        // team-a's key and every team-b write becomes unreadable (cross-team key
        // confusion). The team is bound into the AEAD AAD, so the open fails.
        let team_key = SecretKey::from_bytes([6u8; 32]);
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let provisioner = test_provisioner();
        let team_a_wrap = wrap_team_key(
            "team-a",
            &team_key,
            &alice.ss58,
            &alice.x25519_public(),
            None,
            0,
            &provisioner,
        )?;

        // Opens correctly for the team it was sealed for...
        assert!(unwrap_team_key("team-a", &team_a_wrap, &alice.recipient_secret(), 0).is_ok());
        // ...but presented as a different team's wrap it is rejected.
        assert!(matches!(
            unwrap_team_key("team-b", &team_a_wrap, &alice.recipient_secret(), 0),
            Err(MemError::Crypto)
        ));
        Ok(())
    }

    #[test]
    fn member_key_create_verify_roundtrip() -> Result<(), MemError> {
        let member_key = member_key_for(PHRASE_A)?;
        assert!(
            member_key.verify(),
            "a freshly created member key must verify"
        );
        Ok(())
    }

    #[test]
    fn member_key_identity_bound() -> Result<(), MemError> {
        // Build a record whose signature is valid under Alice's key, but whose
        // claimed ss58 is Bob's. The signature check passes; the ss58-binds-key
        // check must fail.
        let signer_alice = signer_from_mnemonic(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let bob = derive_identity(PHRASE_B, NetworkPrefix::HIPPIUS)?;
        let mut tampered = member_key_for(PHRASE_A)?;
        tampered.ss58 = bob.ss58.clone();
        tampered.sig = signer_alice.sign(&tampered.signing_bytes());

        assert!(
            !tampered.verify(),
            "ss58 that does not decode to key_owner must be rejected"
        );
        Ok(())
    }

    #[test]
    fn member_key_rejects_non_hippius_prefix() -> Result<(), Box<dyn std::error::Error>> {
        // Defense-in-depth, mirroring Op::verify_identity: a member key whose ss58
        // is under a non-Hippius prefix must fail verification even with a valid
        // signature and key binding — the ss58 string is the wrap lookup slot.
        let signer = signer_from_mnemonic(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let identity = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let mut member_key = MemberKey::create_signed(&signer, &identity);
        assert!(member_key.verify(), "the genuine member key verifies");

        // Re-encode the SAME key under prefix 0 and re-sign: the signature is sound
        // and the key still decodes, but the prefix is not Hippius.
        member_key.ss58 = super::super::ss58_encode(&member_key.key_owner, NetworkPrefix::new(0)?);
        member_key.sig = signer.sign(&member_key.signing_bytes());
        assert!(
            !member_key.verify(),
            "a member key under a non-Hippius prefix must be rejected"
        );
        Ok(())
    }

    #[test]
    fn memberkey_signature_does_not_verify_under_op_or_manifest_tag() -> Result<(), MemError> {
        // Mirrors oplog::op::cross_type_signature_does_not_verify, which
        // exercises the op tag against the manifest tag, extended so
        // MEMBERKEY_DOMAIN is verified against both siblings as well. All
        // three signed types share one sr25519 signing context
        // (SIGNING_CONTEXT in oplog/op.rs); cross-type non-interchangeability
        // rests entirely on each type prefixing a unique domain tag onto its
        // signed bytes, so a signature over member-key-tagged bytes must not
        // verify under the op or manifest tag for the identical payload.
        let signer = signer_from_mnemonic(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let payload = b"shared-body-bytes";
        let memberkey_tagged = [MEMBERKEY_DOMAIN, payload].concat();
        let op_tagged = [crate::oplog::SIGNING_DOMAIN, payload].concat();
        let manifest_tagged = [crate::identity::MANIFEST_DOMAIN, payload].concat();

        let sig = signer.sign(&memberkey_tagged);
        assert!(
            verify(&signer.verifying_key(), &memberkey_tagged, &sig),
            "the member-key-tagged message verifies under its own bytes"
        );
        assert!(
            !verify(&signer.verifying_key(), &op_tagged, &sig),
            "a member-key signature must not verify over an op-tagged message"
        );
        assert!(
            !verify(&signer.verifying_key(), &manifest_tagged, &sig),
            "a member-key signature must not verify over a manifest-tagged message"
        );
        Ok(())
    }

    #[test]
    fn wrap_sign_signature_does_not_verify_under_memberkey_op_or_manifest_tag()
    -> Result<(), MemError> {
        // Same defense-in-depth as
        // `memberkey_signature_does_not_verify_under_op_or_manifest_tag`, extended
        // to the newest signed type: `WRAP_SIGN_DOMAIN` must be just as exclusive
        // as every sibling domain tag, or a signature minted for one signed type
        // could be replayed as if it were another.
        let signer = signer_from_mnemonic(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let payload = b"shared-body-bytes";
        let wrap_tagged = [WRAP_SIGN_DOMAIN, payload].concat();
        let memberkey_tagged = [MEMBERKEY_DOMAIN, payload].concat();
        let op_tagged = [crate::oplog::SIGNING_DOMAIN, payload].concat();
        let manifest_tagged = [crate::identity::MANIFEST_DOMAIN, payload].concat();

        let sig = signer.sign(&wrap_tagged);
        assert!(
            verify(&signer.verifying_key(), &wrap_tagged, &sig),
            "the wrap-tagged message verifies under its own bytes"
        );
        assert!(
            !verify(&signer.verifying_key(), &memberkey_tagged, &sig),
            "a wrap signature must not verify over a member-key-tagged message"
        );
        assert!(
            !verify(&signer.verifying_key(), &op_tagged, &sig),
            "a wrap signature must not verify over an op-tagged message"
        );
        assert!(
            !verify(&signer.verifying_key(), &manifest_tagged, &sig),
            "a wrap signature must not verify over a manifest-tagged message"
        );
        Ok(())
    }

    #[tokio::test]
    async fn provision_skips_an_unverifiable_member_key() -> Result<(), MemError> {
        // The team key is wrapped only to verified members: a forged member key
        // (x25519 no longer bound to its ss58) is skipped, so no wrap is written
        // for it, while the verified member still receives one.
        let blob = MemoryBlobStore::new();
        let team_key = SecretKey::from_bytes([3u8; 32]);
        let provisioner = test_provisioner();
        let good = member_key_for(PHRASE_A)?;
        let mut forged = member_key_for(PHRASE_B)?;
        forged.x25519_public[0] ^= 0x01; // breaks the signature binding
        assert!(
            !forged.verify(),
            "the tampered member key fails verification"
        );

        provision_team_key(
            &blob,
            TEAM,
            &team_key,
            0,
            &[good.clone(), forged.clone()],
            None,
            &provisioner,
        )
        .await?;

        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        assert!(
            fetch_team_key(&blob, TEAM, 0, &good.ss58, &alice.recipient_secret(), None)
                .await
                .is_ok(),
            "the verified member received a wrap"
        );
        let bob_id = derive_identity(PHRASE_B, NetworkPrefix::HIPPIUS)?;
        assert!(
            matches!(
                fetch_team_key(
                    &blob,
                    TEAM,
                    0,
                    &forged.ss58,
                    &bob_id.recipient_secret(),
                    None
                )
                .await,
                Err(MemError::NotFound { .. })
            ),
            "no wrap was written for the unverifiable member"
        );
        Ok(())
    }

    #[tokio::test]
    async fn provision_skips_a_verified_member_not_in_the_manifest() -> Result<(), MemError> {
        // The auth-boundary regression this closes: `MemberKey::verify` proves
        // an x25519 key is bound to its claimed ss58, NOT that the ss58 is an
        // authorized team member — a bucket writer can plant a self-signed
        // MemberKey for any address under `{team}/_memberkeys/`. Once a
        // founder-signed manifest exists, a verified-but-unlisted key must get
        // no wrap, while a manifest member still does.
        let blob = MemoryBlobStore::new();
        let team_key = SecretKey::from_bytes([8u8; 32]);

        // Alice is the founder (create_signed always inserts the signer as a
        // member); the manifest names no one else, so Charlie is a verified
        // but unauthorized outsider despite a perfectly valid self-signed key.
        let founder_signer = signer_from_mnemonic(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let manifest =
            TeamManifest::create_signed(&founder_signer, TEAM.to_owned(), BTreeSet::new(), 0);
        publish_manifest(&blob, &manifest).await?;

        let key_alice = member_key_for(PHRASE_A)?;
        let key_charlie = member_key_for(PHRASE_C)?;
        assert!(key_charlie.verify(), "Charlie's self-signed key is valid");

        provision_team_key(
            &blob,
            TEAM,
            &team_key,
            0,
            &[key_alice.clone(), key_charlie.clone()],
            None,
            &founder_signer,
        )
        .await?;

        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        assert!(
            fetch_team_key(
                &blob,
                TEAM,
                0,
                &key_alice.ss58,
                &alice.recipient_secret(),
                None
            )
            .await
            .is_ok(),
            "the founder, a manifest member, received a wrap"
        );

        let charlie = derive_identity(PHRASE_C, NetworkPrefix::HIPPIUS)?;
        assert!(
            matches!(
                fetch_team_key(
                    &blob,
                    TEAM,
                    0,
                    &key_charlie.ss58,
                    &charlie.recipient_secret(),
                    None
                )
                .await,
                Err(MemError::NotFound { .. })
            ),
            "a verified key outside the manifest must not receive a wrap"
        );
        Ok(())
    }

    #[tokio::test]
    async fn provision_with_a_pinned_founder_fails_closed_without_that_founders_manifest()
    -> Result<(), MemError> {
        // Threading the operator's founder pin (the same one `MemoryStore::sync`
        // uses) makes provisioning a READ-authz gate. With a pin set but no manifest
        // signed by that founder — e.g. an attacker destroyed or replaced it — no
        // verified key is wrapped the team key, so a bucket writer cannot downgrade
        // the team to "open" and receive it. Unpinned, that same no-manifest state
        // is the genuinely-open team and every verified key is provisioned.
        let blob = MemoryBlobStore::new();
        let team_key = SecretKey::from_bytes([9u8; 32]);
        let provisioner = test_provisioner();
        let founder = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let key_alice = member_key_for(PHRASE_A)?;

        provision_team_key(
            &blob,
            TEAM,
            &team_key,
            0,
            std::slice::from_ref(&key_alice),
            Some(&founder.ss58),
            &provisioner,
        )
        .await?;
        assert!(
            matches!(
                fetch_team_key(
                    &blob,
                    TEAM,
                    0,
                    &key_alice.ss58,
                    &founder.recipient_secret(),
                    None
                )
                .await,
                Err(MemError::NotFound { .. })
            ),
            "a pinned founder with no trusted manifest wraps to no one (fail-closed)"
        );

        provision_team_key(
            &blob,
            TEAM,
            &team_key,
            0,
            std::slice::from_ref(&key_alice),
            None,
            &provisioner,
        )
        .await?;
        assert!(
            fetch_team_key(
                &blob,
                TEAM,
                0,
                &key_alice.ss58,
                &founder.recipient_secret(),
                None
            )
            .await
            .is_ok(),
            "unpinned, the open-team fallback still provisions a verified key"
        );
        Ok(())
    }

    #[tokio::test]
    async fn fetch_with_a_pinned_founder_fails_closed_without_that_founders_manifest()
    -> Result<(), MemError> {
        // Mirror of `provision_with_a_pinned_founder_fails_closed_without_that_founders_manifest`,
        // on the READ path. Provision already refuse-wraps when a pin is set and
        // no founder-signed manifest exists. Fetch used to skip
        // `authorizes_provisioner` in that same state, so a bucket writer who
        // destroyed the pin's manifests and planted a self-signed wrap could
        // still install an attacker team key via `bootstrap_epoch_keys`.
        //
        // Setup: no manifest at all. An attacker provisioner (not the pin) plants
        // a wrap using the open-team write path. Fetch under the pin must refuse
        // it. Unpinned, the same wrap is still accepted (open-team fallback).
        let blob = MemoryBlobStore::new();
        let attacker_key = SecretKey::from_bytes([11u8; 32]);
        let attacker = test_provisioner();
        let founder = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let victim = member_key_for(PHRASE_B)?;
        let victim_identity = derive_identity(PHRASE_B, NetworkPrefix::HIPPIUS)?;

        provision_team_key(
            &blob,
            TEAM,
            &attacker_key,
            0,
            std::slice::from_ref(&victim),
            None,
            &attacker,
        )
        .await?;

        let pinned = fetch_team_key(
            &blob,
            TEAM,
            0,
            &victim.ss58,
            &victim_identity.recipient_secret(),
            Some(&founder.ss58),
        )
        .await;
        assert!(
            matches!(pinned, Err(MemError::Unauthorized(_))),
            "a pinned founder with no trusted manifest must refuse every wrap, got {pinned:?}"
        );

        let open = fetch_team_key(
            &blob,
            TEAM,
            0,
            &victim.ss58,
            &victim_identity.recipient_secret(),
            None,
        )
        .await?;
        assert_eq!(
            open.expose_bytes(),
            attacker_key.expose_bytes(),
            "unpinned, the same planted wrap is still the open-team fallback"
        );
        Ok(())
    }

    #[tokio::test]
    async fn provision_then_fetch() -> Result<(), MemError> {
        let blob = MemoryBlobStore::new();
        let team_key = SecretKey::from_bytes([1u8; 32]);
        let provisioner = test_provisioner();
        let key_alice = member_key_for(PHRASE_A)?;
        let key_bob = member_key_for(PHRASE_B)?;
        provision_team_key(
            &blob,
            TEAM,
            &team_key,
            0,
            &[key_alice.clone(), key_bob.clone()],
            None,
            &provisioner,
        )
        .await?;

        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let fetched = fetch_team_key(
            &blob,
            TEAM,
            0,
            &key_alice.ss58,
            &alice.recipient_secret(),
            None,
        )
        .await?;
        assert_eq!(fetched.expose_bytes(), &[1u8; 32]);

        // Charlie was never provisioned: there is no wrap to fetch.
        let charlie = derive_identity(PHRASE_C, NetworkPrefix::HIPPIUS)?;
        let charlie_ss58 = charlie.ss58.clone();
        let missing = fetch_team_key(
            &blob,
            TEAM,
            0,
            &charlie_ss58,
            &charlie.recipient_secret(),
            None,
        )
        .await;
        assert!(matches!(missing, Err(MemError::NotFound { .. })));
        Ok(())
    }

    #[tokio::test]
    async fn fetch_rejects_a_wrap_from_an_unauthorized_provisioner() -> Result<(), MemError> {
        // Founder A publishes a manifest naming Victim as a member.
        // `WrappedKey::verify` proves SOME key signed a wrap — it says
        // nothing about whether that key was ever entitled to. An ATTACKER key
        // (`test_provisioner`, a self-consistent signer that is neither the
        // manifest's founder nor its named recovery key) wraps the team key to
        // Victim using only PUBLIC inputs (Victim's published x25519 key, the
        // team name, the epoch) — exactly what a bucket writer with write access
        // could reconstruct without ever holding the founder's key.
        // `provision_team_key` signs unconditionally and does not itself check
        // the provisioner's identity (see its "Provisioner signature" docs), so
        // this call is a faithful stand-in for a bucket-planted wrap, not a
        // shortcut around the attack. `fetch_team_key` must refuse the result.
        let blob = MemoryBlobStore::new();
        let team_key = SecretKey::from_bytes([4u8; 32]);
        let founder_signer = signer_from_mnemonic(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let victim = member_key_for(PHRASE_B)?;
        let victim_identity = derive_identity(PHRASE_B, NetworkPrefix::HIPPIUS)?;
        let attacker = test_provisioner();

        let manifest = TeamManifest::create_signed(
            &founder_signer,
            TEAM.to_owned(),
            BTreeSet::from([victim.ss58.clone()]),
            0,
        );
        publish_manifest(&blob, &manifest).await?;

        provision_team_key(
            &blob,
            TEAM,
            &team_key,
            0,
            std::slice::from_ref(&victim),
            None,
            &attacker,
        )
        .await?;

        let result = fetch_team_key(
            &blob,
            TEAM,
            0,
            &victim.ss58,
            &victim_identity.recipient_secret(),
            None,
        )
        .await;
        assert!(
            matches!(result, Err(MemError::Unauthorized(_))),
            "a wrap signed by a provisioner the manifest does not authorize must be refused, \
             got {result:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn fetch_accepts_a_wrap_from_the_recovery_key() -> Result<(), MemError> {
        // The manifest names recovery key R (v2). A wrap PROVISIONED BY R for
        // Victim both verifies AND is authorized by the manifest — the
        // check that keeps `recover` working: once a founder key is lost and a
        // recovery key takes over, wraps IT provisions must still be fetchable.
        let blob = MemoryBlobStore::new();
        let team_key = SecretKey::from_bytes([5u8; 32]);
        let founder_signer = signer_from_mnemonic(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let recovery_signer = signer_from_mnemonic(PHRASE_C, NetworkPrefix::HIPPIUS)?;
        let victim = member_key_for(PHRASE_B)?;
        let victim_identity = derive_identity(PHRASE_B, NetworkPrefix::HIPPIUS)?;

        let manifest = TeamManifest::create_signed_with_recovery(
            &founder_signer,
            TEAM.to_owned(),
            BTreeSet::from([victim.ss58.clone()]),
            0,
            Some(recovery_signer.verifying_key()),
        );
        publish_manifest(&blob, &manifest).await?;

        provision_team_key(
            &blob,
            TEAM,
            &team_key,
            0,
            std::slice::from_ref(&victim),
            None,
            &recovery_signer,
        )
        .await?;

        let fetched = fetch_team_key(
            &blob,
            TEAM,
            0,
            &victim.ss58,
            &victim_identity.recipient_secret(),
            None,
        )
        .await?;
        assert_eq!(fetched.expose_bytes(), &[5u8; 32]);
        Ok(())
    }

    /// A rotation never replaces a wrap: the second mint of one epoch is
    /// refused and the first key's wrap stays. With a plain put it overwrote
    /// the wrap, and the first key was lost to every member.
    #[tokio::test]
    async fn a_second_rotation_to_one_epoch_is_refused() -> Result<(), MemError> {
        let blob = MemoryBlobStore::new();
        let provisioner = test_provisioner();
        let key_alice = member_key_for(PHRASE_A)?;
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let members = std::slice::from_ref(&key_alice);
        let first = SecretKey::from_bytes([2u8; 32]);
        rotate_team_key(&blob, TEAM, &first, 1, members, None, &provisioner).await?;

        let second = SecretKey::from_bytes([3u8; 32]);
        let refused = rotate_team_key(&blob, TEAM, &second, 1, members, None, &provisioner).await;
        assert!(
            matches!(refused, Err(MemError::EpochTaken { epoch: 1, .. })),
            "{refused:?}"
        );
        let kept = fetch_team_key(
            &blob,
            TEAM,
            1,
            &key_alice.ss58,
            &alice.recipient_secret(),
            None,
        )
        .await?;
        assert_eq!(kept.expose_bytes(), first.expose_bytes());
        Ok(())
    }

    #[tokio::test]
    async fn rotate_excludes_removed_member() -> Result<(), MemError> {
        let blob = MemoryBlobStore::new();
        let key_epoch0 = SecretKey::from_bytes([1u8; 32]);
        let key_epoch1 = SecretKey::from_bytes([2u8; 32]);
        let provisioner = test_provisioner();
        let key_alice = member_key_for(PHRASE_A)?;
        let key_bob = member_key_for(PHRASE_B)?;
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let bob_id = derive_identity(PHRASE_B, NetworkPrefix::HIPPIUS)?;

        provision_team_key(
            &blob,
            TEAM,
            &key_epoch0,
            0,
            &[key_alice.clone(), key_bob.clone()],
            None,
            &provisioner,
        )
        .await?;
        // Rotate to epoch 1 for Alice only — Bob is removed.
        rotate_team_key(
            &blob,
            TEAM,
            &key_epoch1,
            1,
            std::slice::from_ref(&key_alice),
            None,
            &provisioner,
        )
        .await?;

        // Alice reads the new epoch.
        let alice_new = fetch_team_key(
            &blob,
            TEAM,
            1,
            &key_alice.ss58,
            &alice.recipient_secret(),
            None,
        )
        .await?;
        assert_eq!(alice_new.expose_bytes(), &[2u8; 32]);

        // Bob has no wrap for epoch 1...
        let bob_new = fetch_team_key(
            &blob,
            TEAM,
            1,
            &key_bob.ss58,
            &bob_id.recipient_secret(),
            None,
        )
        .await;
        assert!(matches!(bob_new, Err(MemError::NotFound { .. })));

        // ...but can still read epoch 0 (forward-readable).
        let bob_old = fetch_team_key(
            &blob,
            TEAM,
            0,
            &key_bob.ss58,
            &bob_id.recipient_secret(),
            None,
        )
        .await?;
        assert_eq!(bob_old.expose_bytes(), &[1u8; 32]);
        Ok(())
    }

    #[test]
    fn x25519_public_is_deterministic() -> Result<(), MemError> {
        let first = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let again = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        assert_eq!(
            first.x25519_public(),
            again.x25519_public(),
            "same mnemonic must yield the same x25519 public key"
        );

        // A different member derives a different encryption key.
        let other = derive_identity(PHRASE_B, NetworkPrefix::HIPPIUS)?;
        assert_ne!(first.x25519_public(), other.x25519_public());
        Ok(())
    }

    #[test]
    fn derive_cache_key_does_not_collide_with_derive_aead_key_on_the_same_input() {
        // The load-bearing half of derive_cache_key's domain-separation claim
        // (crypto.rs: "cryptographically independent of every other use of the
        // team key"); the trivial half (differs from its own input,
        // deterministic) is pinned separately in crypto.rs purely as
        // documentation and cannot fail for an interesting reason.
        //
        // This is the actual claim under test: feed the IDENTICAL 32 bytes
        // into derive_cache_key and into derive_aead_key -- grep-verified to
        // be the only OTHER function in this crate that takes a bare 32-byte
        // secret plus a domain tag and produces a new 32-byte secret (`fn
        // .*SecretKey` across hippius-mem-core/hippius-mem finds exactly one
        // `&SecretKey -> SecretKey` function, derive_cache_key itself; `fn
        // .*-> SecretKey` more broadly finds only derive_aead_key alongside
        // it) -- and confirm they do not collide even on a shared input.
        let shared_bytes = [77u8; 32];
        let cache_key = crypto::derive_cache_key(&SecretKey::from_bytes(shared_bytes));
        let aead_key = derive_aead_key(&shared_bytes, &[1u8; 32], &[2u8; 32]);

        assert_ne!(cache_key.expose_bytes(), aead_key.expose_bytes());
    }

    #[test]
    fn x25519_secret_is_not_a_trivial_transform_of_the_sr25519_seed() -> Result<(), MemError> {
        // What this establishes, and what it explicitly does NOT: non-derivability
        // of one secret from another is not a property any finite test can
        // prove, so this does NOT establish that x25519_secret is
        // cryptographically independent of the sr25519 seed -- that headline
        // claim (module docs: "cryptographically independent -- compromising
        // one does not yield the other") rests on the KDF's domain separation
        // and Blake2b512's preimage resistance, neither of which a test can
        // exercise directly. What this DOES establish: the derived secret does
        // not equal four specific, nameable relations to the seed that a
        // reviewer might plausibly suspect from a copy-paste or off-by-one
        // bug -- the seed verbatim (identity), the seed byte-reversed, the
        // seed XORed with a fixed constant, and the seed's first half
        // zero-padded back to 32 bytes (standing in for "someone truncated the
        // seed instead of hashing it").
        let identity = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let seed = *identity.sr25519_seed;
        let x25519_bytes = identity.x25519_secret().to_bytes();

        assert_ne!(
            x25519_bytes, seed,
            "identity: must not equal the sr25519 seed verbatim"
        );

        let mut reversed = seed;
        reversed.reverse();
        assert_ne!(
            x25519_bytes, reversed,
            "reversal: must not equal the byte-reversed seed"
        );

        let mut xored = seed;
        for byte in &mut xored {
            *byte ^= 0xFF;
        }
        assert_ne!(
            x25519_bytes, xored,
            "XOR: must not equal the seed XORed with the constant 0xFF"
        );

        let mut truncated = [0u8; 32];
        truncated[..16].copy_from_slice(&seed[..16]);
        assert_ne!(
            x25519_bytes, truncated,
            "truncation: must not equal the seed's first half, zero-padded to 32 bytes"
        );

        Ok(())
    }

    /// Build an [`Identity`] carrying an arbitrary 32-byte sr25519 seed, for
    /// probing [`Identity::x25519_secret`]'s dependence on that seed directly
    /// rather than through a mnemonic. `ss58`/`verifying_key` are filled from
    /// a cheap, non-cryptographic encoding and are irrelevant to the property
    /// under test: `x25519_secret` reads only `sr25519_seed`.
    fn identity_with_seed(seed: [u8; 32]) -> Identity {
        let verifying_key = VerifyingKey::new([0u8; 32]);
        let ss58 = super::super::ss58_encode(&verifying_key, NetworkPrefix::HIPPIUS);
        Identity {
            ss58,
            verifying_key,
            sr25519_seed: Zeroizing::new(seed),
        }
    }

    proptest! {
        /// x25519_secret's dependence on the sr25519 seed does not degenerate
        /// into a near-identity or otherwise localized relationship: flipping
        /// a single seed bit changes a large fraction of the derived x25519
        /// secret's bits.
        ///
        /// This is NOT an avalanche/PRF proof and does NOT establish
        /// cryptographic independence: it is one bit-difference measurement
        /// per sampled seed pair against a KDF this crate did not design
        /// (Blake2b512), not a statistical claim over the whole 2^256 input
        /// space. What a large observed difference rules out is a derivation
        /// that is linear, a fixed permutation, or otherwise leaves most bits
        /// fixed or correlated for a single flipped input bit.
        ///
        /// The threshold: 80 of 256 bits (31.25%) against the Binomial(256, 0.5)
        /// an input-INDEPENDENT output would follow by chance (mean 128, sd 8).
        ///
        /// The bound is chosen from the probability of a spurious failure across
        /// the WHOLE test, not across one sampled pair -- proptest draws 256 cases
        /// per run, so the per-draw tail has to be multiplied out. It previously
        /// sat at 96, whose per-draw tail is 3.8e-5; over 256 draws that is a
        /// 9.7e-3 chance of a red run, i.e. a spurious failure roughly every 103
        /// runs, and one duly occurred. Reasoning about a single draw and then
        /// sampling 256 times is the mistake, not the arithmetic.
        ///
        /// At 80 the exact tail is P(X <= 80) = 9.4e-10, so the union over 256
        /// draws is 2.4e-7 -- about one spurious failure per four million runs.
        ///
        /// What that costs, stated rather than waved at. The measured control --
        /// bypassing the KDF so the secret IS the seed, giving 1 differing bit of
        /// 256 -- is one EXTREME point, not the boundary, so it says nothing about
        /// where discrimination actually ends. Model a PARTIALLY degenerate
        /// derivation as one leaving k of the 32 secret bytes constant, which makes
        /// the difference Binomial(256 - 8k, 0.5). At k = 4 (mean 112) the old
        /// bound caught it on ~99.3% of runs and this one catches it on ~0.3%; at
        /// k = 8 (a QUARTER of the output fixed, mean 96) this bound is back to
        /// ~96%. So the 96-128 band is out of reach for THIS test, and the claim it
        /// supports is exactly the one its scope sentence above makes and no more:
        /// it rules out a derivation leaving MOST bits fixed or correlated. A
        /// derivation freezing an eighth of the output would pass here.
        ///
        /// That band is NARROWED -- not closed -- by
        /// `adjacent_seed_avalanche_averages_near_half_over_many_pairs` below,
        /// which asserts on the MEAN across a fixed sample instead of on each pair,
        /// because the mean's spread shrinks with the sample size while a per-pair
        /// bound must widen to keep the union tail small. See that test for what it
        /// reaches and what it still does not.
        #[test]
        fn adjacent_seeds_do_not_yield_near_identical_x25519_keys(
            seed in proptest::array::uniform32(any::<u8>()),
            bit_index in 0u32..256,
        ) {
            let mut flipped = seed;
            flipped[(bit_index / 8) as usize] ^= 1u8 << (bit_index % 8);

            let secret_a = identity_with_seed(seed).x25519_secret().to_bytes();
            let secret_b = identity_with_seed(flipped).x25519_secret().to_bytes();

            let differing_bits: u32 = secret_a
                .iter()
                .zip(secret_b.iter())
                .map(|(a, b)| (a ^ b).count_ones())
                .sum();

            prop_assert!(
                differing_bits > 80,
                "seeds one bit apart produced x25519 secrets differing in only {differing_bits}/256 bits"
            );
        }
    }

    /// The band the per-pair bound above cannot reach, NARROWED by averaging.
    ///
    /// Narrowed, not closed, and the residual is named below. A per-PAIR bound has
    /// to sit far enough out that 256 draws essentially never trip it, which is what
    /// forces it down to 80 and leaves a partially degenerate derivation (mean
    /// anywhere in 96..128) passing. Averaging does not have that problem: the
    /// spread of a mean SHRINKS with the sample size instead of the tail widening.
    ///
    /// # The null model is a DESIGN-TIME argument, not a run-time probability
    ///
    /// State this plainly, because the previous bound was mis-derived by blurring
    /// the two. This test is DETERMINISTIC: fixed seeds (`content_hash(i)`), a fixed
    /// flipped-bit walk, one fixed sample. There is no run-to-run chance at all, and
    /// that is precisely what removes the flake the proptest above had. "Unreachable
    /// by chance" below describes a HYPOTHETICAL resample under the
    /// input-independent null -- it is how the bound was chosen, not a claim about
    /// what this test does when it runs. What it does when it runs is recompute the
    /// same number and compare it.
    ///
    /// # Choosing the bound, and what it reaches
    ///
    /// Under that null the total over 256 pairs is Binomial(65536, 0.5): mean 32768,
    /// sd 128 (equivalently a per-pair mean of 128 with sample-mean sd 0.5). A floor
    /// of 126 puts the threshold at 32256, four sd below that null mean. Model a
    /// partially degenerate derivation as one freezing k of the 32 secret bytes,
    /// giving a per-pair mean of 128 - 4k: k = 1 (mean 124) has a total mean of
    /// 31744 with sd 126, so the same threshold sits 4.1 sd ABOVE it and catches it.
    /// The measured total for the real derivation is 32863 (mean 128.371, per-pair
    /// range 109..149), clearing the threshold by 607 -- 4.8 sd of natural spread.
    ///
    /// # The residual, named
    ///
    /// A previous floor of 120 did NOT catch k = 1: its mean of 124 passed both this
    /// test and the proptest, so a derivation freezing a whole secret byte was
    /// invisible to the entire suite. At 126 it is caught. What remains out of reach
    /// is a mean in roughly 125..128 -- a derivation freezing fewer than about eight
    /// bits of the output. That band is not closable by moving this floor further
    /// up: it would run into the natural spread of the real sample (already only 4.8
    /// sd away) and start failing on an honest KDF. Closing it needs more pairs, not
    /// a higher bound.
    ///
    /// Deliberately NOT a proptest: the point is a fixed, adequately sized sample
    /// whose statistics are known, so it takes deterministic seeds rather than a
    /// generator, and needs no shrinking. It is still not a PRF proof -- see the
    /// scope sentence on the proptest above, which applies here unchanged.
    #[test]
    fn adjacent_seed_avalanche_averages_near_half_over_many_pairs() {
        const PAIRS: u32 = 256;
        /// The per-pair mean the sample must exceed. Compared against the TOTAL
        /// below, never against `total / PAIRS`: that division truncates, so the
        /// previous `mean > 120` form actually enforced a true mean of 121 or more.
        /// A bound whose effective value is one higher than the constant naming it
        /// is exactly the kind of quiet discrepancy this test exists to avoid.
        const MEAN_FLOOR: u32 = 126;

        let mut total_differing = 0u32;

        for i in 0..PAIRS {
            let seed: [u8; 32] = *crate::crypto::content_hash(&i.to_le_bytes()).as_bytes();

            // Walk the flipped bit across the whole 256-bit input as i advances, so
            // the sample is not concentrated on one byte of the seed.
            let bit = (i % 256) as usize;
            let mut flipped = seed;
            flipped[bit / 8] ^= 1u8 << (bit % 8);

            let secret_a = identity_with_seed(seed).x25519_secret().to_bytes();
            let secret_b = identity_with_seed(flipped).x25519_secret().to_bytes();

            total_differing += secret_a
                .iter()
                .zip(secret_b.iter())
                .map(|(a, b)| (a ^ b).count_ones())
                .sum::<u32>();
        }

        let mean = f64::from(total_differing) / f64::from(PAIRS);
        assert!(
            total_differing > MEAN_FLOOR * PAIRS,
            "over {PAIRS} adjacent-seed pairs the x25519 secrets differed in a mean of \
             {mean:.3}/256 bits ({total_differing} total, floor {floor}); an \
             input-independent derivation totals 32768 with sd 128, so a total at or below \
             the floor means the derivation leaves a large fraction of the output \
             correlated with its input",
            floor = MEAN_FLOOR * PAIRS,
        );
    }

    #[tokio::test]
    async fn wrapped_key_recipients_reads_the_epoch_objects() -> Result<(), MemError> {
        let blob = MemoryBlobStore::new();

        // No wraps at all: the epoch has no recipients.
        assert!(
            wrapped_key_recipients(&blob, TEAM, 0).await?.is_empty(),
            "an empty store reports no recipients"
        );

        let alice = member_key_for(PHRASE_A)?;
        let bob_key = member_key_for(PHRASE_B)?;
        let team_key_0 = SecretKey::from_bytes([1u8; 32]);
        let team_key_1 = SecretKey::from_bytes([2u8; 32]);
        let provisioner = test_provisioner();
        provision_team_key(
            &blob,
            TEAM,
            &team_key_0,
            0,
            &[alice.clone(), bob_key.clone()],
            None,
            &provisioner,
        )
        .await?;
        // Epoch 1 is rotated to Alice only — Bob is excluded from it.
        provision_team_key(
            &blob,
            TEAM,
            &team_key_1,
            1,
            std::slice::from_ref(&alice),
            None,
            &provisioner,
        )
        .await?;

        let epoch0 = wrapped_key_recipients(&blob, TEAM, 0).await?;
        assert_eq!(
            epoch0,
            BTreeSet::from([alice.ss58.clone(), bob_key.ss58.clone()]),
            "epoch 0 was wrapped to both members"
        );

        let epoch1 = wrapped_key_recipients(&blob, TEAM, 1).await?;
        assert_eq!(
            epoch1,
            BTreeSet::from([alice.ss58.clone()]),
            "epoch 1 was wrapped to Alice only; Bob's epoch-0 wrap must not leak in"
        );
        Ok(())
    }

    #[tokio::test]
    async fn copied_off_key_member_key_is_ignored_and_does_not_wedge_rotation()
    -> Result<(), MemError> {
        struct VanishingKeyStore {
            inner: MemoryBlobStore,
            vanishing_key: String,
        }

        #[async_trait::async_trait]
        impl BlobStore for VanishingKeyStore {
            async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
                self.inner.put(key, bytes).await
            }
            async fn put_if_absent(
                &self,
                key: &str,
                bytes: Vec<u8>,
            ) -> Result<CreateOutcome, MemError> {
                self.inner.put_if_absent(key, bytes).await
            }
            async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
                if key == self.vanishing_key {
                    return Err(MemError::NotFound { id: key.to_owned() });
                }
                self.inner.get(key).await
            }
            async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
                let mut keys = self.inner.list(prefix).await?;
                if self.vanishing_key.starts_with(prefix) && !keys.contains(&self.vanishing_key) {
                    keys.push(self.vanishing_key.clone());
                }
                Ok(keys)
            }
            async fn delete(&self, key: &str) -> Result<(), MemError> {
                self.inner.delete(key).await
            }
        }

        let blob = VanishingKeyStore {
            inner: MemoryBlobStore::new(),
            vanishing_key: format!("{TEAM}/_memberkeys/vanished"),
        };
        let key_alice = member_key_for(PHRASE_A)?;
        let key_bob = member_key_for(PHRASE_B)?;
        publish_member_key(&blob, TEAM, &key_alice).await?;
        publish_member_key(&blob, TEAM, &key_bob).await?;

        // An attacker with bucket write access copies Alice's validly-signed
        // MemberKey to a non-canonical `_memberkeys/dup` object to try to trigger
        // a second `put_if_absent` to Alice's wrap slot (`MemError::EpochTaken`).
        blob.put(
            &format!("{TEAM}/_memberkeys/dup"),
            serde_json::to_vec(&key_alice)?,
        )
        .await?;

        let loaded = load_member_keys(&blob, TEAM).await?;
        assert_eq!(
            loaded.len(),
            2,
            "off-key duplicate and vanishing key must be ignored, leaving one entry per member"
        );

        let provisioner = test_provisioner();
        let rotated_key = SecretKey::from_bytes([0x42; 32]);
        let recipients =
            rotate_team_key(&blob, TEAM, &rotated_key, 1, &loaded, None, &provisioner).await?;
        assert_eq!(
            recipients,
            BTreeSet::from([key_alice.ss58.clone(), key_bob.ss58.clone()]),
            "rotation succeeds cleanly without EpochTaken"
        );
        Ok(())
    }

    #[tokio::test]
    async fn duplicate_member_keys_passed_directly_succeed_on_provision_and_rotate()
    -> Result<(), MemError> {
        let blob = MemoryBlobStore::new();
        let provisioner = test_provisioner();
        let key_alice = member_key_for(PHRASE_A)?;
        let key_bob = member_key_for(PHRASE_B)?;
        let dup_slice = [key_alice.clone(), key_bob.clone(), key_alice.clone()];

        let outcome = provision_team_key(
            &blob,
            TEAM,
            &SecretKey::from_bytes([0x11; 32]),
            0,
            &dup_slice,
            None,
            &provisioner,
        )
        .await?;
        assert_eq!(
            outcome.written,
            BTreeSet::from([(0, key_alice.ss58.clone()), (0, key_bob.ss58.clone())]),
            "provision deduplicates recipients cleanly"
        );
        assert_eq!(outcome.kept, 0);

        let rotated = rotate_team_key(
            &blob,
            TEAM,
            &SecretKey::from_bytes([0x22; 32]),
            1,
            &dup_slice,
            None,
            &provisioner,
        )
        .await?;
        assert_eq!(
            rotated,
            BTreeSet::from([key_alice.ss58, key_bob.ss58]),
            "rotate deduplicates recipients instead of failing with EpochTaken"
        );
        Ok(())
    }

    struct PoisonedMemberKeyStore {
        inner: MemoryBlobStore,
        non_canonical_keys: Vec<String>,
        oversized_canonical_key: String,
        gets_of_non_canonical: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl BlobStore for PoisonedMemberKeyStore {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.inner.put(key, bytes).await
        }
        async fn put_if_absent(
            &self,
            key: &str,
            bytes: Vec<u8>,
        ) -> Result<CreateOutcome, MemError> {
            self.inner.put_if_absent(key, bytes).await
        }
        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            if self.non_canonical_keys.iter().any(|bad| bad == key) {
                self.gets_of_non_canonical
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return Err(MemError::Storage(format!(
                    "load_member_keys must not GET non-canonical key {key}"
                )));
            }
            if key == self.oversized_canonical_key {
                return Err(MemError::BlobTooLarge {
                    key: key.to_owned(),
                    cap: 64 * 1024,
                });
            }
            self.inner.get(key).await
        }
        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            let mut keys = self.inner.list(prefix).await?;
            for extra in &self.non_canonical_keys {
                if extra.starts_with(prefix) && !keys.contains(extra) {
                    keys.push(extra.clone());
                }
            }
            if self.oversized_canonical_key.starts_with(prefix)
                && !keys.contains(&self.oversized_canonical_key)
            {
                keys.push(self.oversized_canonical_key.clone());
            }
            keys.sort();
            Ok(keys)
        }
        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.inner.delete(key).await
        }
    }

    #[tokio::test]
    async fn off_key_and_oversized_member_keys_skip_get_and_do_not_wedge_rotation()
    -> Result<(), MemError> {
        let key_alice = member_key_for(PHRASE_A)?;
        let key_bob = member_key_for(PHRASE_B)?;
        // Derive a distinct canonical Hippius SS58 whose slot returns `BlobTooLarge`.
        let charlie_id = Identity::from_seed(Zeroizing::new([0x77; 32]), NetworkPrefix::HIPPIUS)?;
        let foreign_prefix_ss58 = super::super::ss58_encode(
            &charlie_id.verifying_key,
            NetworkPrefix::new(0).map_err(|_| MemError::Identity("valid prefix 0"))?,
        );

        let blob = PoisonedMemberKeyStore {
            inner: MemoryBlobStore::new(),
            non_canonical_keys: vec![
                format!("{TEAM}/_memberkeys/poison"),
                format!("{TEAM}/_memberkeys/{}/subpath", key_alice.ss58.as_str()),
                format!("{TEAM}/_memberkeys/{}", foreign_prefix_ss58.as_str()),
            ],
            oversized_canonical_key: member_key_key(TEAM, charlie_id.ss58.as_str()),
            gets_of_non_canonical: std::sync::atomic::AtomicUsize::new(0),
        };
        publish_member_key(&blob, TEAM, &key_alice).await?;
        publish_member_key(&blob, TEAM, &key_bob).await?;

        let loaded = load_member_keys(&blob, TEAM).await?;
        assert_eq!(
            blob.gets_of_non_canonical
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "non-canonical keys under _memberkeys/ must be skipped without issuing a GET"
        );
        assert_eq!(
            loaded.len(),
            2,
            "oversized canonical key and non-canonical keys must be skipped cleanly"
        );

        let provisioner = test_provisioner();
        let rotated = rotate_team_key(
            &blob,
            TEAM,
            &SecretKey::from_bytes([0x33; 32]),
            1,
            &loaded,
            None,
            &provisioner,
        )
        .await?;
        assert_eq!(
            rotated,
            BTreeSet::from([key_alice.ss58, key_bob.ss58]),
            "rotation succeeds cleanly despite off-key and BlobTooLarge objects"
        );
        Ok(())
    }

    /// A [`BlobStore`] whose `get` returns a configured error for selected keys
    /// until those keys are overwritten via `put`, so tests can exercise both
    /// `BlobTooLarge` recovery and ordinary `Storage` error propagation.
    struct FaultyGetBlob {
        inner: MemoryBlobStore,
        faults: std::sync::Mutex<std::collections::BTreeMap<String, FaultKind>>,
        put_if_absent_calls: std::sync::atomic::AtomicUsize,
    }

    #[derive(Clone, Copy)]
    enum FaultKind {
        Oversized,
        Storage,
    }

    impl FaultyGetBlob {
        fn new() -> Self {
            Self {
                inner: MemoryBlobStore::new(),
                faults: std::sync::Mutex::new(std::collections::BTreeMap::new()),
                put_if_absent_calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn set_fault(&self, key: &str, kind: FaultKind) {
            self.faults
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key.to_owned(), kind);
        }
    }

    #[async_trait::async_trait]
    impl BlobStore for FaultyGetBlob {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.faults
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(key);
            self.inner.put(key, bytes).await
        }

        async fn put_if_absent(
            &self,
            key: &str,
            bytes: Vec<u8>,
        ) -> Result<CreateOutcome, MemError> {
            self.put_if_absent_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.put_if_absent(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            let fault = self
                .faults
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(key)
                .copied();
            match fault {
                Some(FaultKind::Oversized) => Err(MemError::BlobTooLarge {
                    key: key.to_owned(),
                    cap: 64 * 1024,
                }),
                Some(FaultKind::Storage) => Err(MemError::Storage(format!(
                    "injected storage failure for {key}"
                ))),
                None => self.inner.get(key).await,
            }
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            let mut keys = self.inner.list(prefix).await?;
            for key in self
                .faults
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .keys()
            {
                if key.starts_with(prefix) && !keys.contains(key) {
                    keys.push(key.clone());
                }
            }
            keys.sort();
            Ok(keys)
        }

        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.faults
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(key);
            self.inner.delete(key).await
        }
    }

    /// `first_provisioned_epoch` skips an oversized wrap candidate (so one
    /// oversized object at a higher epoch cannot block rotation or writes)
    /// while still returning an ordinary storage error.
    #[tokio::test]
    async fn first_provisioned_epoch_skips_oversized_and_returns_storage_error()
    -> Result<(), MemError> {
        let blob = FaultyGetBlob::new();
        let provisioner = test_provisioner();
        let alice = member_key_for(PHRASE_A)?;
        let team_key = SecretKey::from_bytes([0x41; 32]);
        let wrap1 = wrap_team_key(
            TEAM,
            &team_key,
            &alice.ss58,
            &alice.x25519_public,
            None,
            1,
            &provisioner,
        )?;
        let key1 = wrapped_key_key(TEAM, 1, alice.ss58.as_str());
        blob.put(&key1, serde_json::to_vec(&wrap1)?).await?;

        let key2 = wrapped_key_key(TEAM, 2, alice.ss58.as_str());
        blob.set_fault(&key2, FaultKind::Oversized);

        let candidates = wrap_keys_above(&blob, TEAM, 0).await?;
        assert_eq!(
            first_provisioned_epoch(&blob, TEAM, candidates, None, None).await?,
            Some(1),
            "oversized epoch 2 must be skipped so valid epoch 1 is found"
        );

        let key3 = wrapped_key_key(TEAM, 3, alice.ss58.as_str());
        blob.set_fault(&key3, FaultKind::Storage);
        let candidates = wrap_keys_above(&blob, TEAM, 0).await?;
        let err = first_provisioned_epoch(&blob, TEAM, candidates, None, None).await;
        assert!(
            matches!(err, Err(MemError::Storage(_))),
            "ordinary storage errors must still be returned: {err:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn wrap_copied_to_another_member_slot_is_not_accepted_and_provision_repairs_it()
    -> Result<(), MemError> {
        let store = MemoryBlobStore::new();
        let founder_signer = signer_from_mnemonic(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let alice = member_key_for(PHRASE_A)?;
        let bob = member_key_for(PHRASE_B)?;
        let alice_id = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let members = BTreeSet::from([alice.ss58.clone(), bob.ss58.clone()]);
        let manifest = TeamManifest::create_signed(&founder_signer, TEAM.to_owned(), members, 1);
        publish_manifest(&store, &manifest).await?;

        let team_key = SecretKey::from_bytes([0x61; 32]);
        // Seal a valid founder-signed wrap for Bob and plant it in Alice's slot.
        let bobs_wrap = wrap_team_key(
            TEAM,
            &team_key,
            &bob.ss58,
            &bob.x25519_public,
            None,
            1,
            &founder_signer,
        )?;
        let bobs_bytes = serde_json::to_vec(&bobs_wrap)?;
        assert!(
            !accepted_wrap(
                &bobs_bytes,
                TEAM,
                1,
                &alice.ss58,
                Some(&manifest),
                Some(&manifest.founder),
            ),
            "a wrap bound to Bob must not be accepted in Alice's slot"
        );
        store
            .put(&wrapped_key_key(TEAM, 1, alice.ss58.as_str()), bobs_bytes)
            .await?;

        // Re-provisioning must replace Alice's mismatched slot so Alice can fetch the key.
        let outcome = provision_team_key(
            &store,
            TEAM,
            &team_key,
            1,
            &[alice.clone(), bob.clone()],
            Some(&manifest.founder),
            &founder_signer,
        )
        .await?;
        assert!(
            outcome.written.contains(&(1, alice.ss58.clone())),
            "provision must repair Alice's mismatched slot"
        );
        let fetched = fetch_team_key(
            &store,
            TEAM,
            1,
            &alice.ss58,
            &alice_id.recipient_secret(),
            Some(&manifest.founder),
        )
        .await?;
        assert_eq!(fetched.expose_bytes(), team_key.expose_bytes());
        Ok(())
    }

    #[tokio::test]
    async fn cross_team_wrap_does_not_advance_first_provisioned_epoch() -> Result<(), MemError> {
        let blob = MemoryBlobStore::new();
        let founder_signer = signer_from_mnemonic(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let alice = member_key_for(PHRASE_A)?;
        let members = BTreeSet::from([alice.ss58.clone()]);
        let manifest_b =
            TeamManifest::create_signed(&founder_signer, "team-b".to_owned(), members, 1);

        // A valid wrap signed by the same founder for team-a epoch 5, copied
        // into team-b's _keys/ (both under Alice's SS58 and a non-SS58 leaf).
        let team_a_wrap = wrap_team_key(
            "team-a",
            &SecretKey::from_bytes([0x71; 32]),
            &alice.ss58,
            &alice.x25519_public,
            None,
            5,
            &founder_signer,
        )?;
        let raw = serde_json::to_vec(&team_a_wrap)?;
        blob.put(
            &wrapped_key_key("team-b", 5, alice.ss58.as_str()),
            raw.clone(),
        )
        .await?;
        blob.put(&wrapped_key_key("team-b", 5, "non-ss58-leaf"), raw)
            .await?;

        let candidates = wrap_keys_above(&blob, "team-b", 0).await?;
        assert_eq!(
            first_provisioned_epoch(
                &blob,
                "team-b",
                candidates,
                Some(&manifest_b),
                Some(&manifest_b.founder),
            )
            .await?,
            None,
            "a wrap signed for team-a must never advance team-b's provisioned epoch"
        );
        Ok(())
    }

    /// `provision_wraps` distinguishes an oversized slot from a missing one:
    /// it replaces the oversized slot directly with `put` (never treating it as
    /// missing), and still returns an ordinary storage error.
    #[tokio::test]
    async fn provision_wraps_replaces_oversized_slot_and_returns_storage_error()
    -> Result<(), MemError> {
        let blob = FaultyGetBlob::new();
        let provisioner = test_provisioner();
        let alice = member_key_for(PHRASE_A)?;
        let slot = wrapped_key_key(TEAM, 0, alice.ss58.as_str());
        blob.set_fault(&slot, FaultKind::Oversized);

        let outcome = provision_team_key(
            &blob,
            TEAM,
            &SecretKey::from_bytes([0x51; 32]),
            0,
            std::slice::from_ref(&alice),
            None,
            &provisioner,
        )
        .await?;
        assert!(
            outcome.written.contains(&(0, alice.ss58.clone())),
            "oversized slot must be replaced: {outcome:?}"
        );
        assert_eq!(
            blob.put_if_absent_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "an oversized slot is present, so provision_wraps replaces via put rather than put_if_absent"
        );
        let stored = read_wrapped_key(&blob, TEAM, 0, alice.ss58.as_str()).await?;
        assert!(stored.verify(), "replacement wrap must be valid");

        blob.set_fault(&slot, FaultKind::Storage);
        let err = provision_team_key(
            &blob,
            TEAM,
            &SecretKey::from_bytes([0x51; 32]),
            0,
            &[alice],
            None,
            &provisioner,
        )
        .await;
        assert!(
            matches!(err, Err(MemError::Storage(_))),
            "ordinary storage errors must still be returned: {err:?}"
        );
        Ok(())
    }

    /// Build a genuinely signed [`MemberKey`] carrying a chosen `x25519_public`
    /// (such as a low-order point), so `MemberKey::verify()` succeeds and only
    /// the low-order check in `seal_wraps` skips it.
    fn signed_member_key_with_x25519(signer: &Sr25519Signer, x25519_public: [u8; 32]) -> MemberKey {
        let mut key = MemberKey {
            ss58: signer.author_ss58(),
            x25519_public,
            key_owner: signer.verifying_key(),
            sig: Signature::new([0u8; 64]),
            mlkem768_public: None,
            pq_sig: None,
            pq_signature: None,
        };
        let msg = key.signing_bytes();
        key.sig = signer.sign(&msg);
        key
    }

    /// Every entry in `LOW_ORDER_U_COORDINATES` is skipped by `seal_wraps`
    /// without blocking provisioning or rotation for the remaining members,
    /// while `MemberKey::verify` still accepts the signed record.
    #[tokio::test]
    async fn seal_wraps_skips_every_low_order_point_and_continues_with_other_members()
    -> Result<(), MemError> {
        let alice = member_key_for(PHRASE_A)?;
        assert!(
            !is_low_order_x25519(&alice.x25519_public),
            "a genuine x25519 public key must not be flagged as low-order"
        );
        let bob_signer = signer_from_mnemonic(PHRASE_B, NetworkPrefix::HIPPIUS)?;
        let provisioner = test_provisioner();
        let team_key = SecretKey::from_bytes([0x61; 32]);

        for (idx, (label, low_order)) in LOW_ORDER_U_COORDINATES.iter().enumerate() {
            assert!(
                is_low_order_x25519(low_order),
                "`{label}` must be detected as low-order"
            );
            let bad_bob = signed_member_key_with_x25519(&bob_signer, *low_order);
            assert!(
                bad_bob.verify(),
                "MemberKey::verify must still accept `{label}`"
            );

            let blob = MemoryBlobStore::new();
            let epoch = u64::try_from(idx).unwrap_or(0);
            let outcome = provision_team_key(
                &blob,
                TEAM,
                &team_key,
                epoch,
                &[bad_bob.clone(), alice.clone()],
                None,
                &provisioner,
            )
            .await?;
            assert_eq!(
                outcome.written,
                BTreeSet::from([(epoch, alice.ss58.clone())]),
                "provision must skip `{label}` and wrap Alice"
            );

            let rotated = rotate_team_key(
                &blob,
                TEAM,
                &team_key,
                epoch + 100,
                &[bad_bob, alice.clone()],
                None,
                &provisioner,
            )
            .await?;
            assert_eq!(
                rotated,
                BTreeSet::from([alice.ss58.clone()]),
                "rotate must skip `{label}` and wrap Alice"
            );
        }
        Ok(())
    }

    // ---- Hybrid (X25519 + ML-KEM-768) wraps, issue #173 phase 3 ----

    /// The ML-KEM-768 key is a pure function of the identity seed, pinned to a
    /// golden digest: a change to `MLKEM768_KDF_INFO`, the KDF or the `ml-kem`
    /// key generation would make every published ML-KEM key unrecoverable from
    /// its mnemonic, and must fail here first.
    #[test]
    fn mlkem768_key_is_derived_from_the_seed_and_pinned() -> Result<(), MemError> {
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let again = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let bob = derive_identity(PHRASE_B, NetworkPrefix::HIPPIUS)?;
        let public = alice.mlkem768_public();
        assert_eq!(public.len(), MLKEM768_PUBLIC_LEN);
        assert_eq!(public, again.mlkem768_public(), "same mnemonic, same key");
        assert_ne!(
            public,
            bob.mlkem768_public(),
            "another mnemonic, another key"
        );
        assert_eq!(
            crate::hex::encode(mlkem768_digest(&public)),
            GOLDEN_MLKEM768_DIGEST_PHRASE_A,
        );
        assert_eq!(
            alice.recipient_secret().mlkem768_public_digest(),
            mlkem768_digest(&public)
        );
        Ok(())
    }

    const GOLDEN_MLKEM768_DIGEST_PHRASE_A: &str =
        "b09c09d9cd471cb6a1ec1da46da2e1786c45a90dd8c3e5a31d7f358130dcab3b";

    /// The ML-KEM seed is independent of the x25519 key: flipping one seed bit
    /// changes both, and neither key's derivation reuses the other's output.
    #[test]
    fn mlkem768_key_is_independent_of_the_x25519_key() {
        let seed = [0x11; 32];
        let mut flipped = seed;
        flipped[0] ^= 1;
        let a = identity_with_seed(seed);
        let b = identity_with_seed(flipped);
        assert_ne!(a.mlkem768_public(), b.mlkem768_public());
        assert_ne!(
            mlkem768_digest(&a.mlkem768_public()),
            a.x25519_public(),
            "the two keys come from separate KDF domains"
        );
    }

    /// The X-Wing combiner and the hybrid KDF, pinned on fixed inputs: a change
    /// to either makes every stored hybrid wrap unopenable.
    #[test]
    fn hybrid_kdf_is_pinned() {
        let combined = xwing_combine(&[1; 32], &[2; 32], &[3; 32], &[4; 32]);
        let mut expected = Sha3_256::new();
        for part in [&[1u8; 32][..], &[2; 32], &[3; 32], &[4; 32], b"\\.//^\\"] {
            sha3::Digest::update(&mut expected, part);
        }
        let expected: [u8; 32] = sha3::Digest::finalize(expected).into();
        assert_eq!(
            *combined, expected,
            "X-Wing: SHA3-256(ss_M | ss_X | ct_X | pk_X | label)"
        );
        let key = derive_hybrid_aead_key(&[1; 32], &[2; 32], &[3; 32], &[4; 32]);
        assert_eq!(
            crate::hex::encode(key.expose_bytes()),
            GOLDEN_HYBRID_AEAD_KEY
        );
    }

    const GOLDEN_HYBRID_AEAD_KEY: &str =
        "dda9a6bc5c0e01d054b96eac59dc2602770ddbae97fa31c30f84b81657f8f594";

    #[test]
    fn a_hybrid_wrap_round_trips_and_names_its_keys() -> Result<(), MemError> {
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let team_key = SecretKey::from_bytes([0x42; 32]);
        let public = alice.mlkem768_public();
        let wrapped = wrap_team_key(
            TEAM,
            &team_key,
            &alice.ss58,
            &alice.x25519_public(),
            Some(&public),
            7,
            &test_provisioner(),
        )?;
        assert!(wrapped.is_hybrid());
        let pq = wrapped.pq.as_ref().ok_or(MemError::Crypto)?;
        assert_eq!(pq.mlkem768_ciphertext.len(), MLKEM768_CIPHERTEXT_LEN);
        assert_eq!(pq.recipient_mlkem768_digest, mlkem768_digest(&public));
        assert!(RecipientKeys::of_identity(&alice).sealed_by(&wrapped));

        // Through JSON, as the bucket stores it.
        let stored: WrappedKey = serde_json::from_slice(&serde_json::to_vec(&wrapped)?)?;
        let opened = unwrap_team_key(TEAM, &stored, &alice.recipient_secret(), 7)?;
        assert_eq!(opened.expose_bytes(), team_key.expose_bytes());
        Ok(())
    }

    /// The point of the hybrid: the x25519 secret alone opens nothing. A
    /// recipient that holds the right x25519 secret but another ML-KEM key (an
    /// attacker who broke X25519 and nothing else) is refused, both by the
    /// digest check and, with the digest forged, by the AEAD tag.
    #[test]
    fn a_hybrid_wrap_does_not_open_with_the_x25519_secret_alone() -> Result<(), MemError> {
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let team_key = SecretKey::from_bytes([0x42; 32]);
        let provisioner = test_provisioner();
        let wrapped = wrap_team_key(
            TEAM,
            &team_key,
            &alice.ss58,
            &alice.x25519_public(),
            Some(&alice.mlkem768_public()),
            1,
            &provisioner,
        )?;
        let x25519_only = RecipientSecret::from_parts(alice.x25519_secret(), &[0x77; 64]);
        assert!(matches!(
            unwrap_team_key(TEAM, &wrapped, &x25519_only, 1),
            Err(MemError::Crypto)
        ));

        // Forge the digest to name the attacker's ML-KEM key and re-sign, so
        // the signature and digest checks pass and only the AEAD tag decides.
        let mut forged = wrapped.clone();
        if let Some(pq) = forged.pq.as_mut() {
            pq.recipient_mlkem768_digest = x25519_only.mlkem768_public_digest();
        }
        forged.pq_signature = None;
        forged.sig = provisioner.sign(&forged.signing_bytes());
        assert!(forged.verify());
        assert!(matches!(
            unwrap_team_key(TEAM, &forged, &x25519_only, 1),
            Err(MemError::Crypto)
        ));
        Ok(())
    }

    /// A bucket writer cannot downgrade a hybrid wrap: dropping or altering its
    /// ML-KEM half breaks the provisioner signature, which covers it under its
    /// own domain.
    #[test]
    fn stripping_or_altering_the_mlkem_half_breaks_the_signature() -> Result<(), MemError> {
        let alice = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let wrapped = wrap_team_key(
            TEAM,
            &SecretKey::from_bytes([5; 32]),
            &alice.ss58,
            &alice.x25519_public(),
            Some(&alice.mlkem768_public()),
            2,
            &test_provisioner(),
        )?;
        assert!(wrapped.verify());

        let mut stripped = wrapped.clone();
        stripped.pq = None;
        assert!(
            !stripped.verify(),
            "a hybrid wrap read as classical must not verify"
        );

        let mut altered = wrapped.clone();
        if let Some(pq) = altered.pq.as_mut() {
            pq.mlkem768_ciphertext[0] ^= 1;
        }
        assert!(!altered.verify());

        let mut renamed = wrapped;
        if let Some(pq) = renamed.pq.as_mut() {
            pq.recipient_mlkem768_digest[0] ^= 1;
        }
        assert!(!renamed.verify());
        Ok(())
    }

    /// Every box kind and signature names its own domain, so a hybrid box never
    /// opens as a classical one, nor a share as a wrap.
    #[test]
    fn hybrid_and_classical_boxes_use_distinct_domains() {
        let domains = [
            BoxKind::Wrap.aad_domain(false),
            BoxKind::Wrap.aad_domain(true),
            BoxKind::Share.aad_domain(false),
            BoxKind::Share.aad_domain(true),
        ];
        let unique: BTreeSet<&[u8]> = domains.iter().copied().collect();
        assert_eq!(unique.len(), domains.len());
        assert_ne!(HYBRID_WRAP_SIGN_DOMAIN, WRAP_SIGN_DOMAIN);
        assert_ne!(MEMBERKEY_PQ_DOMAIN, MEMBERKEY_DOMAIN);
    }

    #[test]
    fn a_member_key_publishes_a_signed_mlkem_key() -> Result<(), MemError> {
        let signer = signer_from_mnemonic(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let identity = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let key = MemberKey::create_signed(&signer, &identity);
        assert!(key.verify());
        assert_eq!(
            key.mlkem768_public(),
            Some(identity.mlkem768_public().as_slice())
        );
        assert!(key.matches_identity(&identity));

        // What a release before hybrid wraps reads: the same record without
        // the two optional fields still verifies under `sig`.
        let mut as_old_reader_sees = key.clone();
        as_old_reader_sees.mlkem768_public = None;
        as_old_reader_sees.pq_sig = None;
        as_old_reader_sees.pq_signature = None;
        assert!(as_old_reader_sees.verify());
        assert!(
            !as_old_reader_sees.matches_identity(&identity),
            "a record without the ML-KEM key is republished on upgrade"
        );

        // Half a PQ record, or a substituted ML-KEM key, does not verify.
        let mut no_sig = key.clone();
        no_sig.pq_sig = None;
        assert!(!no_sig.verify());
        let mut no_key = key.clone();
        no_key.mlkem768_public = None;
        assert!(!no_key.verify());
        let mut swapped = key.clone();
        swapped.mlkem768_public =
            Some(derive_identity(PHRASE_B, NetworkPrefix::HIPPIUS)?.mlkem768_public());
        assert!(!swapped.verify());
        let mut short = key;
        if let Some(public) = short.mlkem768_public.as_mut() {
            public.pop();
        }
        assert!(!short.verify());
        Ok(())
    }

    /// The JSON a pre-hybrid release writes (no optional fields) still parses,
    /// and the JSON this release writes for a classical record omits them, so
    /// an older reader sees exactly the shape it always has.
    #[test]
    fn member_key_json_stays_compatible() -> Result<(), MemError> {
        let signer = signer_from_mnemonic(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let identity = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let mut classical = MemberKey::create_signed(&signer, &identity);
        classical.mlkem768_public = None;
        classical.pq_sig = None;
        classical.pq_signature = None;
        let json = serde_json::to_value(&classical)?;
        assert!(json.get("mlkem768_public").is_none());
        assert!(json.get("pq_sig").is_none());
        let parsed: MemberKey = serde_json::from_value(json)?;
        assert!(parsed.verify());
        Ok(())
    }

    /// `seal_wraps` seals a hybrid wrap to a member that published an ML-KEM
    /// key and a classical one to a member on an older release, in one pass.
    #[test]
    fn seal_wraps_picks_hybrid_per_member() -> Result<(), MemError> {
        let pq_signer = signer_from_mnemonic(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let pq_identity = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let old_signer = signer_from_mnemonic(PHRASE_B, NetworkPrefix::HIPPIUS)?;
        let old_identity = derive_identity(PHRASE_B, NetworkPrefix::HIPPIUS)?;
        let pq_member = MemberKey::create_signed(&pq_signer, &pq_identity);
        let mut old_member = MemberKey::create_signed(&old_signer, &old_identity);
        old_member.mlkem768_public = None;
        old_member.pq_sig = None;
        old_member.pq_signature = None;

        let team_key = SecretKey::from_bytes([8; 32]);
        let wraps = seal_wraps(
            TEAM,
            &team_key,
            3,
            &[pq_member.clone(), old_member],
            None,
            None,
            &test_provisioner(),
        )?;
        assert_eq!(wraps.len(), 2);
        for wrap in &wraps {
            let parsed: WrappedKey = serde_json::from_slice(wrap.bytes())?;
            let (identity, hybrid) = if wrap.recipient() == &pq_member.ss58 {
                (&pq_identity, true)
            } else {
                (&old_identity, false)
            };
            assert_eq!(parsed.is_hybrid(), hybrid);
            let opened = unwrap_team_key(TEAM, &parsed, &identity.recipient_secret(), 3)?;
            assert_eq!(opened.expose_bytes(), team_key.expose_bytes());
        }
        Ok(())
    }

    /// A key share of a hybrid wrap to a founder with an ML-KEM key is itself
    /// hybrid and opens the holder's wrap; the founder's x25519 secret alone
    /// does not open it.
    #[test]
    fn a_hybrid_key_share_round_trips() -> Result<(), MemError> {
        let founder = derive_identity(PHRASE_A, NetworkPrefix::HIPPIUS)?;
        let holder = derive_identity(PHRASE_C, NetworkPrefix::HIPPIUS)?;
        let team_key = SecretKey::from_bytes([6; 32]);
        let holder_wrap = wrap_team_key(
            TEAM,
            &team_key,
            &holder.ss58,
            &holder.x25519_public(),
            Some(&holder.mlkem768_public()),
            4,
            &test_provisioner(),
        )?;
        let founder_mlkem = founder.mlkem768_public();
        let share = seal_key_share(
            TEAM,
            4,
            &holder_wrap,
            &holder.recipient_secret(),
            &founder.x25519_public(),
            Some(&founder_mlkem),
        )?;
        assert!(share.pq.is_some());
        let share: KeyShare = serde_json::from_slice(&serde_json::to_vec(&share)?)?;
        let opened = open_key_share(
            TEAM,
            4,
            &share,
            &founder.recipient_secret(),
            &holder_wrap,
            &holder.x25519_public(),
        )?;
        assert_eq!(opened.expose_bytes(), team_key.expose_bytes());

        let x25519_only = RecipientSecret::from_parts(founder.x25519_secret(), &[0x77; 64]);
        assert!(matches!(
            open_key_share(
                TEAM,
                4,
                &share,
                &x25519_only,
                &holder_wrap,
                &holder.x25519_public()
            ),
            Err(MemError::Crypto)
        ));
        Ok(())
    }
}
