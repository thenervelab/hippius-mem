//! The founder-signed [`TeamManifest`]: who may write to a team's op-log.
//!
//! # Why this exists
//!
//! A "team" is a shared namespace, and without a manifest *any* signer could
//! append ops to a team's op-log and have them converge (the open-team default).
//! The manifest closes that: a
//! team's **founder** signs a list of member SS58 addresses, and
//! [`crate::store::MemoryStore::sync`] only converges ops whose author is a
//! current member. The manifest is the single source of truth for membership,
//! re-derived from storage (never trusted from local cache) on every sync.
//!
//! # Trust model and its limits
//!
//! Like the op-log, the manifest store lives in an untrusted bucket. Trust is
//! re-derived from the signatures on read: [`load_manifest`] keeps only
//! manifests that [`TeamManifest::verify`] AND name the team they are loaded
//! under (the team-binding check, mirroring the op-log's `verify_team_binding`),
//! then elects the live one by walking a **chain of custody**: it anchors on the
//! trusted founder's lowest-version manifest and advances only to a
//! higher-versioned manifest that the manifest live at that moment authorized —
//! signed either by the live founder's own key, or by the recovery key that
//! manifest NAMES. Anything else is skipped, not fatal. So a non-member can
//! neither seize the team (an unauthorized manifest never wins, however high its
//! version) nor deny service to it (an inconsistency never errors a member's
//! `sync`), while a team whose founder key is lost can still move on through the
//! recovery key its founder committed to in advance.
//!
//! A signature proving a manifest is *authentic* is therefore never enough to
//! make it *authoritative*: the election asks who authorized this key, and
//! answers only from the chain. That distinction is what keeps a self-signed
//! manifest from governing a team, however high a version it claims.
//!
//! One corollary shapes the code below: object keys are attacker-chosen, so
//! nothing about the election may depend on them. Three rules enforce that, and
//! each defeats the replay takeover on its own:
//!
//! 1. **A manifest is valid only at the object key its own signed `version`
//!    designates** ([`load_manifest`]). An object planted at `!a` to list first
//!    is not a low-ranked candidate, it is not a candidate. This is the
//!    storage-layer sibling of the team binding: the untrusted bucket may not
//!    say where a manifest lives any more than it may say which team it governs.
//! 2. **Ties between authority classes go to the founder** (`elect_from_group`).
//! 3. **Ties within one authority class are broken by CONTENT**
//!    (`content_rank`) — a hash of the signed bytes, so two rivals order the
//!    same way for every reader in every listing order, and no attacker can win
//!    a tie by choosing where to put an object.
//!
//! Ordering across versions comes from the signed `version` field throughout.
//!
//! What it deliberately does NOT defend against (same shape as the op-log's
//! documented gaps): an attacker who *overwrites the genesis object itself* can
//! reset the trusted founder, because nothing pins the genesis. Defending that
//! is on-chain anchoring's job (future work), not this layer's.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::identity::pq_sig::PqSignature;

use crate::domain::{NetworkPrefix, Ss58};
use crate::error::MemError;
use crate::oplog::{Signature, Signer, VerifyingKey, verify};
use crate::store::BlobStore;

/// The domain-separation tag prefixed onto [`TeamManifest::signing_bytes`].
///
/// Distinct from the op-log's tag, so a manifest signature can never be replayed
/// as an op signature even though both run through the same schnorrkel signing
/// context — the signed message shapes differ from their first bytes.
pub(crate) const MANIFEST_DOMAIN: &[u8] = b"hippius-memory-manifest/v1";

/// v2 domain tag: manifests that NAME a recovery key sign under this tag,
/// with the recovery key bytes appended to the v1 layout. A manifest with no
/// recovery key keeps the v1 tag and byte layout exactly, so every existing
/// manifest and signature stays valid without migration.
pub(crate) const MANIFEST_DOMAIN_V2: &[u8] = b"hippius-memory-manifest/v2";

/// v3 domain tag: the layout of [`MANIFEST_FORMAT_V3`]. Same length as the v1
/// and v2 tags and different in its last byte, so the three layouts diverge at
/// one fixed offset before any variable-length field (see
/// [`TeamManifest::signing_bytes`]).
pub(crate) const MANIFEST_DOMAIN_V3: &[u8] = b"hippius-memory-manifest/v3";

/// v4 domain tag: the v3 layout, in a manifest that also retires classical-only
/// signatures ([`MANIFEST_FORMAT_V4`]). Same length as the tags above.
pub(crate) const MANIFEST_DOMAIN_V4: &[u8] = b"hippius-memory-manifest/v4";

/// Domain tag and ML-DSA context of a manifest's hybrid signature (see
/// [`TeamManifest::pq_signature`]).
const MANIFEST_HYBRID_SIG_DOMAIN: &[u8] = b"hippius-memory-manifest-hybrid-sig/v1";

/// A founder-signed statement of a team's membership at a given version.
///
/// Fields are public because a manifest is a data record consumed by later
/// layers (the membership filter in `sync`) and by deserialization; its
/// integrity is guaranteed by [`TeamManifest::verify`], not by private fields —
/// exactly the discipline [`crate::oplog::Op`] follows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamManifest {
    /// The team (shared namespace) this manifest governs.
    pub team: String,
    /// The current member set, by SS58 address.
    ///
    /// A [`BTreeSet`] so iteration is sorted (the signed bytes are a
    /// deterministic function of the *set*, not an insertion order) and
    /// membership tests in `sync` are `O(log n)`.
    pub members: BTreeSet<Ss58>,
    /// Monotonic version; the highest valid version is the live membership.
    pub version: u64,
    /// The founder's SS58 address — the only identity permitted to change
    /// membership. Bound to `founder_key` exactly like [`crate::oplog::Op`]'s
    /// `author`/`author_key`: [`TeamManifest::verify`] requires it to decode to
    /// `founder_key`.
    pub founder: Ss58,
    /// The sr25519 public key the signature is verified against.
    pub founder_key: VerifyingKey,
    /// Founder-named recovery verifying key, if any. Part of the signed
    /// bytes (v2 domain): naming it is a founder-authorized act, and the
    /// chain rule (`load_manifest`) lets this key advance the manifest chain
    /// if the founder key is lost.
    ///
    /// SECURITY: this field is UNVALIDATED at both construction and
    /// deserialization — nothing here rejects the Ristretto identity point
    /// (32 all-zero bytes), which trivially "verifies" a forged sr25519
    /// signature over ANY message. [`crate::oplog::verify`] now rejects that
    /// key outright, before schnorrkel is even consulted, so any manifest that
    /// tries to use it as an authorization root — a candidate "signed by the
    /// recovery key," which becomes that candidate's own `founder_key` — fails
    /// [`TeamManifest::verify`] and never reaches this module's election at
    /// all. The screens here ([`TeamManifest::trusted_recovery_key`],
    /// `authority_of`, `elect_live`'s anchor check) are kept anyway, as
    /// defense in depth: this field is an authorization ROOT, and a trust root
    /// should not depend solely on a guard living in another module to stay
    /// safe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_key: Option<VerifyingKey>,
    /// sr25519 signature over [`TeamManifest::signing_bytes`].
    pub sig: Signature,
    /// The ML-DSA-65 public key of the named recovery key, so a reader can
    /// require the takeover manifest that recovery key signs to carry it.
    /// Covered by [`TeamManifest::pq_signature`] only.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::serde_compact::opt_bytes"
    )]
    pub recovery_mldsa65: Option<Vec<u8>>,
    /// For each member, the [`crate::pq_fingerprint`] of the ML-DSA-65 key
    /// its published [`crate::MemberKey`] was signed with when the founder
    /// listed it. A team key is wrapped only to a member key signed by that
    /// key. Covered by [`TeamManifest::pq_signature`] only.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub member_pq_keys: BTreeMap<Ss58, String>,
    /// The hybrid sr25519 + ML-DSA-65 signature by the signer (whose ML-DSA
    /// key it carries) over [`TeamManifest::signing_bytes`] and the two
    /// fields above. `None` for a manifest from a release that predates it.
    /// Once a chain carries one, every later link must too, with the same key
    /// (see `authority_of`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<PqSignature>,
    /// The signed layout this manifest uses: `None` for the two layouts every
    /// earlier release wrote (`MANIFEST_DOMAIN`, `MANIFEST_DOMAIN_V2`), or
    /// [`MANIFEST_FORMAT_V3`] for the one this release writes, or
    /// [`MANIFEST_FORMAT_V4`] once classical-only signatures are retired (see
    /// [`TeamManifest::signing_bytes`]). Any other value is a layout this
    /// build does not know: such a manifest never verifies. For a value above
    /// the known one the loader's warning says that, if the founder runs a
    /// newer release, this machine needs one too; it never claims the
    /// unverifiable manifest is genuine.
    ///
    /// Not itself signed, and it need not be: it only chooses which bytes the
    /// signature is checked against, and the layouts' domain tags differ, so a
    /// changed value makes the signature fail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<u32>,
    /// For each member, the encryption keys (x25519 and ML-KEM-768) of the
    /// [`crate::MemberKey`] the founder vouched for when it listed the member,
    /// with the counter of the re-key statement they came from (see
    /// [`MemberEncCommitment`]). A team key is wrapped only to a member key
    /// whose keys are these, so an older genuine record restored into the
    /// bucket gets no wrap. Only a [`MANIFEST_FORMAT_V3`] manifest carries it,
    /// inside its signed bytes.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub member_enc_keys: BTreeMap<Ss58, MemberEncCommitment>,
    /// Whether the founder retired the `/v2` key-wrap format for this team
    /// (`hippius-mem provision --retire-v2`): once set, no reader opens a
    /// `/v2` wrap. Only that command sets it, after proving no reader still
    /// needs one, and every later manifest keeps it (a successor that clears
    /// it is refused as a rollback). Only a [`MANIFEST_FORMAT_V3`] manifest
    /// carries it, inside its signed bytes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retires_v2_wraps: bool,
    /// For each team-key epoch, the version of the manifest that introduced
    /// it: `Some(version)`, or `None` when the epoch existed before the team's
    /// first format-3 manifest and the true version is not known. A founder
    /// publish records an epoch it sees for the first time; the record then
    /// travels unchanged (a successor that changes or drops an entry is
    /// refused as a rollback). Read it through
    /// [`TeamManifest::epoch_introduced_version`]. Only a
    /// [`MANIFEST_FORMAT_V3`] manifest carries it, inside its signed bytes.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        with = "epoch_record_json"
    )]
    pub epoch_versions: BTreeMap<u64, Option<u64>>,
}

/// The JSON form of [`TeamManifest::epoch_versions`]: a list of
/// `[epoch, version]` pairs (`version` `null` when unknown) in ascending
/// epoch order. A list, not a JSON object: an object's keys are strings, and
/// a manifest stored inside a tagged record (the confirmed roster) could not
/// read them back as numbers. A repeated epoch is refused, not merged.
mod epoch_record_json {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        record: &BTreeMap<u64, Option<u64>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(record.iter())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<u64, Option<u64>>, D::Error> {
        let pairs = Vec::<(u64, Option<u64>)>::deserialize(deserializer)?;
        let mut record = BTreeMap::new();
        for (epoch, version) in pairs {
            if record.insert(epoch, version).is_some() {
                return Err(serde::de::Error::custom(format!(
                    "epoch {epoch} is recorded twice"
                )));
            }
        }
        Ok(record)
    }
}

/// When a team-key epoch was introduced, as the verified manifest records it
/// (see [`TeamManifest::epoch_introduced_version`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochIntroduced {
    /// Introduced by the manifest of this version: the rotation, recovery or
    /// team creation that minted the epoch published that link, with that
    /// link's member list, before any wrap of the epoch was written.
    At(u64),
    /// The epoch may exist, but when it was introduced is not known: it
    /// predates the team's first format-3 manifest, or the manifest is not in
    /// format 3. Never read this as "the epoch does not exist".
    Unknown,
    /// No link up to this one records the epoch: it is above every epoch
    /// this format-3 manifest records. It may still exist (an epoch carried
    /// only by `/v2` wraps the first record could not authenticate), so never
    /// read this as a "no" either.
    NoSuchEpoch,
}

/// A team manifest's commitment to one member's encryption keys.
///
/// `keys` is the [`crate::member_encryption_key_digest`] of the keys, and
/// `rekey` the counter of the member's signed re-key statement those keys
/// came from (`0` for keys committed on first use). A later manifest moves the
/// commitment only to a record whose statement names exactly `keys` as the
/// keys it replaces and carries a counter above `rekey`, so a statement once
/// superseded can never be replayed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberEncCommitment {
    /// The digest of the committed keys (64 lowercase hex characters).
    pub keys: String,
    /// The counter of the re-key statement the keys came from.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub rekey: u64,
}

impl MemberEncCommitment {
    /// A commitment to `keys` on first use, outside any re-key statement.
    #[must_use]
    pub fn first_use(keys: String) -> Self {
        Self { keys, rekey: 0 }
    }

    /// A short, printable fingerprint of the committed keys: the first 16
    /// hex characters of the digest, for an operator comparing two machines.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        self.keys.get(..16).unwrap_or(&self.keys)
    }
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes the field by reference"
)]
const fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// The [`TeamManifest::format`] this release writes: the classical signature
/// covers `hippius-memory-manifest/v3`, whether the manifest carries a hybrid
/// signature, and the members' encryption-key commitments.
pub const MANIFEST_FORMAT_V3: u32 = 3;

/// The [`TeamManifest::format`] of a manifest that retires classical-only
/// signatures (`hippius-mem provision --retire-classical`): the
/// [`MANIFEST_FORMAT_V3`] layout under its own domain tag, always with a hybrid
/// signature. A format of its own, and not one more field, so that a release
/// that would not enforce the retirement says it needs an upgrade.
pub const MANIFEST_FORMAT_V4: u32 = 4;

/// A recovery key as a manifest names it: the sr25519 key that may sign a
/// takeover, and, when known, its ML-DSA-65 public key, which that takeover
/// must then carry too. Built from a bare [`VerifyingKey`] (no ML-DSA key) or
/// from the recovery signer itself ([`RecoveryPublicKey::of_signer`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPublicKey {
    /// The recovery key's sr25519 verifying key.
    pub sr25519: VerifyingKey,
    /// The recovery key's ML-DSA-65 public key, if known.
    pub mldsa65: Option<Vec<u8>>,
}

impl RecoveryPublicKey {
    /// Refuse to name this key in the successor of `live` when `live` retires
    /// classical-only signatures and this key's ML-DSA key is not known: no
    /// reader would accept a wrap it signs, so it could not recover the team.
    ///
    /// # Errors
    ///
    /// [`MemError::Malformed`](crate::MemError::Malformed) in that case.
    pub(crate) fn require_usable_after(&self, live: &TeamManifest) -> Result<(), crate::MemError> {
        if live.retires_classical_signatures() && self.mldsa65.is_none() {
            return Err(crate::MemError::Malformed(format!(
                "team {} retired classical-only signatures, so a recovery key can be named only \
                 together with its ML-DSA key",
                live.team
            )));
        }
        Ok(())
    }

    /// Both public keys of `signer`.
    #[must_use]
    pub fn of_signer<S: Signer + ?Sized>(signer: &S) -> Self {
        Self {
            sr25519: signer.verifying_key(),
            mldsa65: signer.pq_signing_key().map(crate::PqSigningKey::public),
        }
    }
}

impl From<VerifyingKey> for RecoveryPublicKey {
    fn from(sr25519: VerifyingKey) -> Self {
        Self {
            sr25519,
            mldsa65: None,
        }
    }
}

/// What a manifest adds when its signer has an ML-DSA key: the named recovery
/// key's ML-DSA key and the members' ML-DSA key fingerprints (see
/// [`TeamManifest::create_signed_hybrid`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ManifestPqFields {
    /// See [`TeamManifest::recovery_mldsa65`].
    pub recovery_mldsa65: Option<Vec<u8>>,
    /// See [`TeamManifest::member_pq_keys`].
    pub member_pq_keys: BTreeMap<Ss58, String>,
    /// See [`TeamManifest::member_enc_keys`]. Signed classically too, so a
    /// founder without an ML-DSA key keeps it.
    pub member_enc_keys: BTreeMap<Ss58, MemberEncCommitment>,
    /// See [`TeamManifest::retires_v2_wraps`]. Signed classically too.
    pub retires_v2_wraps: bool,
    /// See [`TeamManifest::epoch_versions`]. Signed classically too.
    pub epoch_versions: BTreeMap<u64, Option<u64>>,
    /// See [`TeamManifest::retires_classical_signatures`]. Ignored when the
    /// signer has no ML-DSA key.
    pub retires_classical_signatures: bool,
}

impl TeamManifest {
    /// The exact bytes that are signed and verified.
    ///
    /// A domain-tagged, length-framed concatenation of every field **except**
    /// `sig`. Hand-built (not `serde_json`) so it is total and host-independent:
    /// each variable-length field carries a fixed 8-byte little-endian length
    /// prefix and fixed-width fields are emitted verbatim, so the bytes — and
    /// thus the signature — agree across 32- and 64-bit machines. The member
    /// count is framed explicitly so the encoding is injective: without it the
    /// raw `version` bytes could be mistaken for an extra framed member.
    ///
    /// The domain tag branches on `recovery_key`: `None` emits `MANIFEST_DOMAIN`
    /// (the v1 tag) and stops at `founder_key`, byte-for-byte what a pre-recovery
    /// manifest always signed, so every existing manifest and signature stays
    /// valid with no migration. `Some(key)` emits `MANIFEST_DOMAIN_V2` instead
    /// and appends the recovery key's raw bytes after the v1 layout.
    ///
    /// Cross-version replay is impossible, and the precise reason matters: it is
    /// NOT that the two tags differ at their first byte (they do not — they
    /// share the 25-byte prefix `b"hippius-memory-manifest/v"`). What actually
    /// rules out a collision is that `MANIFEST_DOMAIN` and
    /// `MANIFEST_DOMAIN_V2` are the SAME length (26 bytes each) and differ at
    /// a FIXED byte offset (index 25, their last byte) that is written before
    /// any variable-length framed field follows — so for any `team`/`members`/
    /// `founder` content, a v1 message and a v2 message diverge at that fixed
    /// offset and can never be byte-identical. Equal length is the load-bearing
    /// half of that argument: it is what pins the divergence to a FIXED offset
    /// rather than letting one tag become a variable-length prefix of the
    /// other. A future domain tag of a *different* length (e.g. a hypothetical
    /// `b"hippius-memory-manifest/v10"`, 27 bytes) would make the shorter tag a
    /// strict byte-prefix of the longer one, and this disjointness argument
    /// would have to be re-derived for that pair before it could be trusted —
    /// equal length cannot simply be assumed of the next domain tag added here.
    ///
    /// Naming a recovery key this way makes it a founder-authorized act: it
    /// rides inside the signed bytes, so tampering with it after signing breaks
    /// [`TeamManifest::verify`] like tampering with any other field.
    ///
    /// # The v3 layout ([`MANIFEST_FORMAT_V3`])
    ///
    /// `MANIFEST_DOMAIN_V3`, then the v1 fields in the v1 encoding, then:
    /// the recovery key as a presence byte (`0`, or `1` followed by its 32
    /// bytes); a hybrid byte (`1` when the manifest carries
    /// [`pq_signature`](Self::pq_signature), else `0`); and the
    /// encryption-key commitments as an 8-byte little-endian count followed by
    /// each member's length-framed address, length-framed key digest and
    /// 8-byte little-endian re-key counter, in sorted member order; and a
    /// retire byte (`1` when [`retires_v2_wraps`](Self::retires_v2_wraps)
    /// is set, else `0`); and the epoch record
    /// ([`epoch_versions`](Self::epoch_versions)) as an 8-byte little-endian
    /// count followed, in ascending epoch order, by each epoch as 8
    /// little-endian bytes and a tag byte: `0` for an unknown version, or `1`
    /// followed by the version as 8 little-endian bytes. Every field is
    /// fixed-width, a one-byte tag or length-framed, every repeated group is
    /// counted, and the retire byte and the epoch count sit at the one
    /// position the counted list before them ends at, so no two field
    /// assignments produce the same bytes; the v3 tag has the length of the v1 and v2 tags and differs
    /// from both at its last byte, so no v3 message equals a v1 or v2 message.
    ///
    /// The hybrid byte is why the layout exists: the classical signature then
    /// commits to "this manifest is hybrid", so a copy with the post-quantum
    /// fields stripped no longer verifies, where a stripped v1 or v2 manifest
    /// still does.
    ///
    /// A [`MANIFEST_FORMAT_V4`] manifest has this layout under
    /// `MANIFEST_DOMAIN_V4`, which differs from the other tags the same way.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        self.signing_bytes_as(self.pq_signature.is_some())
    }

    /// [`Self::signing_bytes`] with the v3 hybrid byte given explicitly, so a
    /// constructor can sign before the hybrid signature exists.
    fn signing_bytes_as(&self, hybrid: bool) -> Vec<u8> {
        let mut buf = Vec::new();
        let v3 = self.has_v3_layout();
        match (&self.recovery_key, v3) {
            (_, true) if self.retires_classical_signatures() => {
                buf.extend_from_slice(MANIFEST_DOMAIN_V4);
            }
            (_, true) => buf.extend_from_slice(MANIFEST_DOMAIN_V3),
            (None, false) => buf.extend_from_slice(MANIFEST_DOMAIN),
            (Some(_), false) => buf.extend_from_slice(MANIFEST_DOMAIN_V2),
        }
        self.push_v1_fields(&mut buf);
        if v3 {
            match &self.recovery_key {
                None => buf.push(0),
                Some(recovery_key) => {
                    buf.push(1);
                    buf.extend_from_slice(recovery_key.as_bytes());
                }
            }
            buf.push(u8::from(hybrid));
            let count = u64::try_from(self.member_enc_keys.len()).unwrap_or(u64::MAX);
            buf.extend_from_slice(&count.to_le_bytes());
            for (member, commitment) in &self.member_enc_keys {
                push_framed(&mut buf, member.as_str().as_bytes());
                push_framed(&mut buf, commitment.keys.as_bytes());
                buf.extend_from_slice(&commitment.rekey.to_le_bytes());
            }
            buf.push(u8::from(self.retires_v2_wraps));
            let epochs = u64::try_from(self.epoch_versions.len()).unwrap_or(u64::MAX);
            buf.extend_from_slice(&epochs.to_le_bytes());
            for (epoch, version) in &self.epoch_versions {
                buf.extend_from_slice(&epoch.to_le_bytes());
                match version {
                    None => buf.push(0),
                    Some(version) => {
                        buf.push(1);
                        buf.extend_from_slice(&version.to_le_bytes());
                    }
                }
            }
        } else if let Some(recovery_key) = &self.recovery_key {
            buf.extend_from_slice(recovery_key.as_bytes());
        }
        buf
    }

    /// The fields every layout shares, in the v1 encoding.
    fn push_v1_fields(&self, buf: &mut Vec<u8>) {
        push_framed(buf, self.team.as_bytes());
        // Length-prefix the member count, then each member in sorted order, so
        // the encoding commits to the whole set unambiguously.
        let count = u64::try_from(self.members.len()).unwrap_or(u64::MAX);
        buf.extend_from_slice(&count.to_le_bytes());
        for member in &self.members {
            push_framed(buf, member.as_str().as_bytes());
        }
        buf.extend_from_slice(&self.version.to_le_bytes());
        push_framed(buf, self.founder.as_str().as_bytes());
        buf.extend_from_slice(self.founder_key.as_bytes());
    }

    /// Build a manifest signed by `signer`, who becomes the `founder`, with no
    /// recovery key named.
    ///
    /// Delegates to [`Self::create_signed_with_recovery`] with `recovery_key:
    /// None`, so the v1 and v2 signing paths share one implementation and can
    /// never drift apart into two competing encodings of the same layout.
    #[must_use]
    pub fn create_signed<S: Signer + ?Sized>(
        signer: &S,
        team: String,
        members: BTreeSet<Ss58>,
        version: u64,
    ) -> Self {
        Self::create_signed_with_recovery(signer, team, members, version, None)
    }

    /// Build a manifest signed by `signer`, who becomes the `founder`,
    /// optionally naming `recovery_key` as a second identity the chain-of-custody
    /// election in [`load_manifest`] may let advance the manifest chain if the
    /// founder key is ever lost.
    ///
    /// `founder`/`founder_key` are filled from the signer, and the founder is
    /// always inserted into `members` (a founder who is not a member of their
    /// own team is a nonsensical state, so it is made unrepresentable here).
    /// A `Some` `recovery_key` moves signing onto the `MANIFEST_DOMAIN_V2`
    /// tag (see [`Self::signing_bytes`]): naming a recovery key is a
    /// founder-authorized act, so it must ride inside the signed bytes rather
    /// than being a field an attacker could bolt on after the fact without
    /// invalidating the signature. `None` signs under the unchanged v1 layout.
    ///
    /// SECURITY: `recovery_key` is accepted here WITHOUT validation — this
    /// constructor will happily sign a manifest naming the Ristretto identity
    /// point (all-zero public key), which trivially "verifies" a forged
    /// signature over any message (see [`TeamManifest::recovery_key`]'s doc).
    /// It is deliberately not validated HERE: a bucket-crafted manifest
    /// bypasses this constructor entirely, so validating at construction would
    /// not close the hole anyway. [`crate::oplog::verify`] now rejects the
    /// identity point globally, so a manifest that tries to use it as an
    /// authorization root fails [`TeamManifest::verify`] outright; this
    /// module's load-side screens ([`TeamManifest::trusted_recovery_key`],
    /// `authority_of`, [`load_manifest`]'s chain-of-custody election) are
    /// kept regardless, as defense in depth — a trust root must not depend
    /// solely on a guard living in another module to stay safe.
    ///
    /// `S: ?Sized` so a `&dyn Signer` is accepted as readily as a concrete
    /// signer, mirroring [`crate::oplog::Op::create_signed`].
    #[must_use]
    pub fn create_signed_with_recovery<S: Signer + ?Sized>(
        signer: &S,
        team: String,
        members: BTreeSet<Ss58>,
        version: u64,
        recovery_key: Option<VerifyingKey>,
    ) -> Self {
        Self::create_signed_hybrid(
            signer,
            team,
            members,
            version,
            recovery_key,
            super::ManifestPqFields::default(),
        )
    }

    /// As [`Self::create_signed_with_recovery`], plus the post-quantum fields.
    /// When `signer` has an ML-DSA key the manifest also carries a hybrid
    /// signature over the classical bytes and `pq`'s ML-DSA fields; otherwise
    /// those are dropped (unsigned, they would mean nothing) and the manifest
    /// is classical. Commitments of addresses that are not members are
    /// dropped too.
    ///
    /// The manifest is always written in the [`MANIFEST_FORMAT_V3`] layout, so
    /// its classical signature commits to whether it is hybrid and to `pq`'s
    /// encryption-key commitments. A release before this one does not verify
    /// that layout and skips the manifest (see `docs/TEAMS.md` on upgrade
    /// order).
    #[must_use]
    pub fn create_signed_hybrid<S: Signer + ?Sized>(
        signer: &S,
        team: String,
        mut members: BTreeSet<Ss58>,
        version: u64,
        recovery_key: Option<VerifyingKey>,
        pq: ManifestPqFields,
    ) -> Self {
        let founder = signer.author_ss58();
        let founder_key = signer.verifying_key();
        members.insert(founder.clone());
        let member_enc_keys = pq
            .member_enc_keys
            .into_iter()
            .filter(|(member, _)| members.contains(member))
            .collect();
        let mut manifest = Self {
            team,
            members,
            version,
            founder,
            founder_key,
            recovery_key,
            // Placeholder: `signing_bytes` excludes `sig`, so its value here does
            // not affect the message that gets signed.
            sig: Signature::new([0u8; 64]),
            recovery_mldsa65: None,
            member_pq_keys: BTreeMap::new(),
            pq_signature: None,
            format: Some(MANIFEST_FORMAT_V3),
            member_enc_keys,
            retires_v2_wraps: pq.retires_v2_wraps,
            epoch_versions: pq.epoch_versions,
        };
        if signer.pq_signing_key().is_some() {
            if pq.retires_classical_signatures {
                manifest.format = Some(MANIFEST_FORMAT_V4);
            }
            manifest.recovery_mldsa65 = pq
                .recovery_mldsa65
                .filter(|_| manifest.recovery_key.is_some());
            manifest.member_pq_keys = pq
                .member_pq_keys
                .into_iter()
                .filter(|(member, _)| manifest.members.contains(member))
                .collect();
            let msg = manifest.signing_bytes_as(true);
            manifest.pq_signature = PqSignature::create(
                signer,
                MANIFEST_HYBRID_SIG_DOMAIN,
                &msg,
                &manifest.pq_extra_bytes(),
            );
        }
        if manifest.pq_signature.is_none() {
            // No hybrid signature after all: the ML-DSA fields mean nothing
            // unsigned, and the classical signature must say "not hybrid".
            manifest.recovery_mldsa65 = None;
            manifest.member_pq_keys.clear();
            manifest.format = Some(MANIFEST_FORMAT_V3);
        }
        manifest.sig = signer.sign(&manifest.signing_bytes());
        manifest
    }

    /// A manifest exactly as a release before [`MANIFEST_FORMAT_V3`] signed
    /// it (v1 or v2 layout, the hybrid signature over those bytes), for tests
    /// of how existing objects read.
    #[cfg(test)]
    pub(crate) fn create_signed_legacy<S: Signer + ?Sized>(
        signer: &S,
        team: String,
        members: BTreeSet<Ss58>,
        version: u64,
        recovery_key: Option<VerifyingKey>,
        pq: ManifestPqFields,
    ) -> Self {
        let mut manifest = Self::create_signed_hybrid(
            signer,
            team,
            members,
            version,
            recovery_key,
            ManifestPqFields {
                member_enc_keys: BTreeMap::new(),
                retires_v2_wraps: false,
                epoch_versions: BTreeMap::new(),
                retires_classical_signatures: false,
                ..pq
            },
        );
        manifest.format = None;
        let msg = manifest.signing_bytes_as(false);
        manifest.sig = signer.sign(&msg);
        if manifest.pq_signature.is_some() {
            manifest.pq_signature = PqSignature::create(
                signer,
                MANIFEST_HYBRID_SIG_DOMAIN,
                &msg,
                &manifest.pq_extra_bytes(),
            );
        }
        manifest
    }

    /// Whether `self` and `other` carry the same classical signature over the
    /// same signed bytes: the same manifest, possibly one with its
    /// post-quantum fields stripped. Only a manifest in a layout before
    /// [`MANIFEST_FORMAT_V3`] can be stripped and still verify, so this is how
    /// restore and reconcile recognise such a copy of a manifest they hold.
    #[must_use]
    pub fn same_signed_content(&self, other: &Self) -> bool {
        self.sig == other.sig && self.signing_bytes() == other.signing_bytes()
    }

    /// The bytes the hybrid signature covers beyond
    /// [`signing_bytes`](Self::signing_bytes): the recovery key's ML-DSA key
    /// and each member's ML-DSA fingerprint, length-framed.
    pub(crate) fn pq_extra_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        match &self.recovery_mldsa65 {
            None => buf.push(0),
            Some(key) => {
                buf.push(1);
                push_framed(&mut buf, key);
            }
        }
        let count = u64::try_from(self.member_pq_keys.len()).unwrap_or(u64::MAX);
        buf.extend_from_slice(&count.to_le_bytes());
        for (member, fingerprint) in &self.member_pq_keys {
            push_framed(&mut buf, member.as_str().as_bytes());
            push_framed(&mut buf, fingerprint.as_bytes());
        }
        buf
    }

    /// The commitments to carry into the next manifest the same founder
    /// signs: the recovery key's ML-DSA key, every member's ML-DSA
    /// fingerprint, every member's encryption-key commitment and both
    /// retirements.
    #[must_use]
    pub fn pq_fields(&self) -> ManifestPqFields {
        ManifestPqFields {
            recovery_mldsa65: self.recovery_mldsa65.clone(),
            member_pq_keys: self.member_pq_keys.clone(),
            member_enc_keys: self.member_enc_keys.clone(),
            retires_v2_wraps: self.retires_legacy_wraps(),
            epoch_versions: self.epoch_versions.clone(),
            retires_classical_signatures: self.retires_classical_signatures(),
        }
    }

    /// When `epoch` was introduced, as this manifest records it: the one
    /// function other code asks.
    ///
    /// - [`EpochIntroduced::At`] the version recorded for it.
    /// - [`EpochIntroduced::Unknown`] when the record says unknown, when this
    ///   manifest is not in format 3 or its record is empty (it records
    ///   nothing, so it cannot say an epoch is absent), or when the epoch
    ///   is below an epoch the record holds but is not itself recorded (it may
    ///   have existed unseen when the first format-3 manifest was built).
    /// - [`EpochIntroduced::NoSuchEpoch`] only for a format-3 manifest and an
    ///   epoch above every epoch its record holds: an epoch the record does
    ///   not know, which may still exist, so it is never a "no" either.
    ///
    /// Call it on a manifest that verified and was elected (the live
    /// manifest, or a link of the verified chain); the answer is what that
    /// version's founder signed, and it never changes in a later link.
    ///
    /// **Contract for a delegate re-seal of a removed author's notes:** count
    /// the re-seal only when this returns `At(v)` for its target epoch and the
    /// author is absent from the members of link `v`. Never count it on
    /// [`EpochIntroduced::Unknown`] or [`EpochIntroduced::NoSuchEpoch`]. `At(v)`
    /// bounds who was given the key when it was minted (link `v`'s members);
    /// a member added after `v` is wrapped the current epoch by `provision`,
    /// so "absent from `v`" alone does not prove an author never held it.
    ///
    /// Resolve `v` only to link `v` of the caller's own verified, elected
    /// chain, and refuse when `v` is not a link there: a reader that skipped
    /// an unreadable link accepts the entry that link added, so `v` can be a
    /// version this reader never verified, and the members of a raw or
    /// non-elected object at that version prove nothing. Recommended
    /// stronger rule: count the re-seal only when the author is absent from
    /// every link from `v` through the re-seal's `under_manifest`.
    #[must_use]
    pub fn epoch_introduced_version(&self, epoch: u64) -> EpochIntroduced {
        if !self.has_v3_layout() || self.epoch_versions.is_empty() {
            return EpochIntroduced::Unknown;
        }
        match self.epoch_versions.get(&epoch) {
            Some(Some(version)) => EpochIntroduced::At(*version),
            Some(None) => EpochIntroduced::Unknown,
            None if self
                .epoch_versions
                .last_key_value()
                .is_some_and(|(highest, _)| epoch < *highest) =>
            {
                EpochIntroduced::Unknown
            }
            None => EpochIntroduced::NoSuchEpoch,
        }
    }

    /// The highest key epoch this manifest's signed record lists (recorded
    /// or unknown), or `None` when it records none (it is older than format 3,
    /// or its record is empty). Every epoch a team in format 3 or later introduces is
    /// recorded by its own link, so this is a floor no later epoch choice may
    /// reuse.
    #[must_use]
    pub fn highest_recorded_epoch(&self) -> Option<u64> {
        if !self.has_v3_layout() {
            return None;
        }
        self.epoch_versions
            .last_key_value()
            .map(|(epoch, _)| *epoch)
    }

    /// The [`crate::pq_key_digest`] of the signer's ML-DSA key when this
    /// manifest carries a hybrid signature.
    #[must_use]
    pub fn signer_pq_key_digest(&self) -> Option<[u8; 32]> {
        self.pq_signature.as_ref().map(PqSignature::key_digest)
    }

    /// The ML-DSA fingerprint this manifest commits to for `member`, if any.
    #[must_use]
    pub fn member_pq_fingerprint(&self, member: &Ss58) -> Option<&str> {
        self.member_pq_keys.get(member).map(String::as_str)
    }

    /// The encryption-key commitment this manifest holds for `member`, if
    /// any (see [`TeamManifest::member_enc_keys`]).
    #[must_use]
    pub fn member_enc_commitment(&self, member: &Ss58) -> Option<&MemberEncCommitment> {
        self.member_enc_keys.get(member)
    }

    /// Whether this manifest retires wraps in the transitional `/v2` format:
    /// a [`MANIFEST_FORMAT_V3`] manifest with
    /// [`retires_v2_wraps`](Self::retires_v2_wraps) set. The layout alone
    /// retires nothing: only the founder's explicit `provision --retire-v2`
    /// sets the marker, after proving that no reader still needs a `/v2`
    /// wrap. A bucket writer cannot forge it, and a later manifest that
    /// clears it does not chain (see `successor_regression`).
    #[must_use]
    pub fn retires_legacy_wraps(&self) -> bool {
        self.has_v3_layout() && self.retires_v2_wraps
    }

    /// Whether this manifest is in the [`MANIFEST_FORMAT_V3`] layout, under
    /// either of the formats that use it.
    #[must_use]
    pub fn has_v3_layout(&self) -> bool {
        matches!(self.format, Some(MANIFEST_FORMAT_V3 | MANIFEST_FORMAT_V4))
    }

    /// Whether this manifest retires classical-only signatures: from it on, no
    /// reader accepts a key wrap or an admin-rekey record without a valid
    /// ML-DSA signature by a key this manifest names. Only the founder's
    /// `provision --retire-classical` sets it, after checking that every member
    /// can still read without them, and a later manifest that clears it does
    /// not chain (see `successor_regression`).
    #[must_use]
    pub fn retires_classical_signatures(&self) -> bool {
        self.format == Some(MANIFEST_FORMAT_V4)
    }

    /// The [`crate::pq_key_digest`] of the ML-DSA key this manifest names for
    /// `signer`, one of the keys it [authorizes](Self::authorizes_provisioner):
    /// the founder's own, or the recovery key's.
    fn pq_key_digest_of(&self, signer: &VerifyingKey) -> Option<[u8; 32]> {
        if *signer == self.founder_key {
            self.signer_pq_key_digest()
        } else {
            self.recovery_mldsa65
                .as_deref()
                .map(crate::identity::pq_sig::pq_key_digest)
        }
    }

    /// Whether the hybrid signature `sig`, or its absence, is acceptable on an
    /// object signed by `signer`, a key this manifest authorizes. A hybrid
    /// signature must carry the ML-DSA key this manifest names for `signer`.
    /// Having none, or one this manifest names no key for, is accepted unless
    /// `require_pq` is set or this manifest
    /// [retires classical-only signatures](Self::retires_classical_signatures).
    /// Checks no signature.
    pub(crate) fn accepts_pq_signature(
        &self,
        signer: &VerifyingKey,
        sig: Option<&PqSignature>,
        require_pq: bool,
    ) -> bool {
        match (sig, self.pq_key_digest_of(signer)) {
            (Some(sig), Some(digest)) => sig.key_digest() == digest,
            // A hybrid signature with no key to check it against proves no more
            // than a classical one.
            (Some(_) | None, _) => !require_pq && !self.retires_classical_signatures(),
        }
    }

    /// Whether `sig` carries the ML-DSA key this manifest names for `signer`. A
    /// signature by any other key, or one this manifest names no key for, proves
    /// no more than a classical one: whoever forges sr25519 can add their own.
    /// Checks no signature.
    pub(crate) fn vouches_for_pq_key(
        &self,
        signer: &VerifyingKey,
        sig: Option<&PqSignature>,
    ) -> bool {
        sig.is_some_and(|sig| self.pq_key_digest_of(signer) == Some(sig.key_digest()))
    }

    /// Whether readers under this manifest refuse `wrapped` for its form or its
    /// hybrid signature: a retired `/v2` wrap, one without a hybrid signature
    /// once those are retired, or one by an authorized provisioner whose ML-DSA
    /// key is not the one named here. A provisioner this manifest does not
    /// authorize (an earlier founder) has no key named here to compare.
    pub(crate) fn refuses_wrap(&self, wrapped: &crate::identity::WrappedKey) -> bool {
        (self.retires_legacy_wraps() && wrapped.format == crate::identity::WrapFormat::LegacyV2)
            || if self.authorizes_provisioner(&wrapped.provisioner) {
                !self.accepts_pq_signature(
                    &wrapped.provisioner,
                    wrapped.pq_signature.as_ref(),
                    false,
                )
            } else {
                self.retires_classical_signatures() && wrapped.pq_signature.is_none()
            }
    }

    /// The recovery key this manifest names, but only if it is one that could
    /// authorize anything.
    ///
    /// A named [identity point](VerifyingKey::is_identity_point) is reported as
    /// NO recovery key: honouring it would mean any passer-by could mint the
    /// takeover manifest it "authorizes". `recovery_key` is unvalidated at both
    /// construction and deserialization (see [`TeamManifest::recovery_key`]), and
    /// a bucket-crafted manifest bypasses this crate's constructors entirely, so
    /// screening at every point of USE is the only guard an attacker cannot route
    /// around.
    ///
    /// Every consumer that carries a recovery key forward or acts on one should
    /// go through this accessor rather than reading the field, so a degenerate
    /// key is dropped rather than propagated.
    #[must_use]
    pub fn trusted_recovery_key(&self) -> Option<&VerifyingKey> {
        self.recovery_key
            .as_ref()
            .filter(|key| !key.is_identity_point())
    }

    /// Whether `key` is authorized to provision this team's key: either this
    /// manifest's `founder_key`, or its [`TeamManifest::trusted_recovery_key`]
    /// — never the raw `recovery_key` field, which [`Self::trusted_recovery_key`]
    /// screens for the Ristretto identity point.
    ///
    /// The single source of truth for this rule: `hippius_mem_core::identity::teamkey::fetch_team_key`
    /// calls this to decide whether to accept a [`crate::WrappedKey`] on the READ
    /// path, and `hippius-mem doctor`'s proactive wrap-integrity check calls the
    /// SAME method to decide whether to warn about one — so the two enforcement
    /// points can never silently diverge on what "authorized" means.
    #[must_use]
    pub fn authorizes_provisioner(&self, key: &VerifyingKey) -> bool {
        *key == self.founder_key || self.trusted_recovery_key() == Some(key)
    }

    /// Whether this manifest is authentic: the signature verifies under
    /// `founder_key`, AND `founder` decodes to exactly `founder_key`.
    ///
    /// The second check binds the human SS58 label to the signing key (same
    /// guarantee as [`crate::oplog::Op::verify_identity`]) so a writer cannot
    /// sign with one key while claiming another's founder address.
    ///
    /// A hybrid signature, when present, must verify too, by `founder_key`
    /// and the ML-DSA key it carries. The post-quantum fields are only
    /// meaningful under it, so a manifest that carries them without one fails.
    ///
    /// A [`MANIFEST_FORMAT_V3`] manifest's classical signature covers whether
    /// it is hybrid, so removing its hybrid signature fails here. A manifest
    /// in an earlier layout cannot carry encryption-key commitments (its
    /// signature would not cover them), and one in a layout this build does
    /// not know never verifies.
    #[must_use]
    pub fn verify(&self) -> bool {
        let layout_ok = match self.format {
            None => {
                self.member_enc_keys.is_empty()
                    && !self.retires_v2_wraps
                    && self.epoch_versions.is_empty()
            }
            // No epoch can be recorded as introduced by a later version.
            Some(format) => {
                (format == MANIFEST_FORMAT_V3
                    || (format == MANIFEST_FORMAT_V4 && self.pq_signature.is_some()))
                    && self
                        .epoch_versions
                        .values()
                        .flatten()
                        .all(|introduced| *introduced <= self.version)
            }
        };
        if !layout_ok {
            return false;
        }
        let msg = self.signing_bytes();
        let hybrid_ok = match &self.pq_signature {
            Some(sig) => sig.verify(
                &self.founder_key,
                MANIFEST_HYBRID_SIG_DOMAIN,
                &msg,
                &self.pq_extra_bytes(),
            ),
            None => self.recovery_mldsa65.is_none() && self.member_pq_keys.is_empty(),
        };
        hybrid_ok
            && verify(&self.founder_key, &msg, &self.sig)
            && crate::identity::ss58_decode(&self.founder).is_ok_and(|(key, prefix)| {
                // Bind the network prefix to Hippius, as Op::verify_identity does:
                // membership is matched on the founder's ss58 string, so the same
                // key under a different prefix is a different (foreign) identity.
                key == self.founder_key && prefix == NetworkPrefix::HIPPIUS
            })
    }
}

use crate::framing::push_framed;

/// The object key a manifest at `version` is stored under.
///
/// `{team}/_manifest/{version:020}`: zero-padded to 20 digits (the width of
/// `u64::MAX`) so the key is fixed-width and one object exists per version — a
/// re-published version overwrites rather than forks.
pub(crate) fn manifest_key(team: &str, version: u64) -> String {
    format!("{team}/_manifest/{version:020}")
}

/// Most bytes one manifest object may hold; every manifest read stops there.
///
/// A founder action refuses a chain that does not fit the confirmed-roster
/// file ([`MAX_CONFIRMED_ROSTER_BYTES`](crate::MAX_CONFIRMED_ROSTER_BYTES)),
/// so no manifest this code publishes is larger. A hybrid member (address,
/// ML-DSA fingerprint and encryption-key digest) costs under 384 bytes of
/// JSON, so the cap holds over 80 000 members, where the general blob ceiling
/// let any member make every reader buffer 512 MiB per planted manifest key.
pub(crate) const MAX_MANIFEST_OBJECT_BYTES: usize = 32 * 1024 * 1024;

/// The object-key prefix under which `team`'s manifests live.
pub(crate) fn manifest_prefix(team: &str) -> String {
    format!("{team}/_manifest/")
}

/// The version a listed key under `prefix` names, when the key has the exact
/// shape [`manifest_key`] writes: the prefix and twenty ASCII digits.
///
/// Listing is bucket-controlled, so any other key (unpadded, signed, nested,
/// suffixed) is junk: it is never fetched, and it never occupies a version, or
/// a planted `7` could push the founder's next publish past version 7.
fn canonical_manifest_version(prefix: &str, key: &str) -> Option<u64> {
    let digits = key.strip_prefix(prefix)?;
    if digits.len() != 20 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The listed keys under `prefix` that [`canonical_manifest_version`] accepts.
fn canonical_manifest_keys(prefix: &str, listed: Vec<String>) -> Vec<String> {
    listed
        .into_iter()
        .filter(|key| canonical_manifest_version(prefix, key).is_some())
        .collect()
}

/// Publish `manifest` to `blob`, after verifying it.
///
/// Refusing to store an unverifiable manifest keeps the bucket from ever holding
/// a manifest the founder did not sign through this path.
///
/// # Errors
///
/// [`MemError::Unauthorized`] if `manifest` does not [`TeamManifest::verify`]
/// (the founder did not sign it through this path — a permission failure, not a
/// backend one), [`MemError::Serialize`] if it cannot be encoded, or
/// [`MemError::Storage`] if the backend write fails.
pub async fn publish_manifest(
    blob: &dyn BlobStore,
    manifest: &TeamManifest,
) -> Result<(), MemError> {
    if !manifest.verify() {
        return Err(MemError::Unauthorized(format!(
            "refusing to publish an unverifiable manifest for team {:?} version {}",
            manifest.team, manifest.version
        )));
    }
    let key = manifest_key(&manifest.team, manifest.version);
    let bytes = serde_json::to_vec(manifest)?;
    blob.put(&key, bytes).await
}

/// As [`publish_manifest`], but create-only: nothing is written when an object
/// already occupies the manifest's slot, which the outcome reports.
///
/// For a backend known to enforce `If-None-Match` (see
/// [`crate::probe_create_only`]); on one that ignores it this is a plain
/// write, so a caller still reads the slot back.
///
/// # Errors
///
/// As [`publish_manifest`].
pub(crate) async fn publish_manifest_create_only(
    blob: &dyn BlobStore,
    manifest: &TeamManifest,
) -> Result<crate::store::CreateOutcome, MemError> {
    if !manifest.verify() {
        return Err(MemError::Unauthorized(format!(
            "refusing to publish an unverifiable manifest for team {:?} version {}",
            manifest.team, manifest.version
        )));
    }
    let key = manifest_key(&manifest.team, manifest.version);
    let bytes = serde_json::to_vec(manifest)?;
    blob.put_if_absent(&key, bytes).await
}

/// The first manifest version of `team` above `current` (from 0 when `None`)
/// that no object under the manifest prefix occupies, from one LIST.
///
/// A garbled or unreadable object still occupies its version: publishing over
/// it would hand a reader that never applied it a second, different manifest
/// at the same version, and one that did apply it would refuse the new one.
///
/// # Errors
///
/// Whatever the listing reports, and [`MemError::Malformed`] when no version
/// above `current` is free.
pub(crate) async fn next_free_manifest_version(
    blob: &dyn BlobStore,
    team: &str,
    current: Option<u64>,
) -> Result<u64, MemError> {
    let prefix = manifest_prefix(team);
    let taken: BTreeSet<u64> = blob
        .list(&prefix)
        .await?
        .iter()
        .filter_map(|key| canonical_manifest_version(&prefix, key))
        .collect();
    let exhausted = || MemError::Malformed(format!("team {team} has no manifest version left"));
    let mut version = match current {
        None => 0,
        Some(current) => current.checked_add(1).ok_or_else(exhausted)?,
    };
    while taken.contains(&version) {
        version = version.checked_add(1).ok_or_else(exhausted)?;
    }
    Ok(version)
}

/// Load the current (highest valid version) manifest for `team`, or `None` if
/// none exists.
///
/// Trust is re-derived from storage: every object under the manifest prefix
/// whose key has the shape `manifest_key` writes is fetched (any other key is
/// skipped unfetched), and a manifest is kept only if it (a) deserializes, (b) passes
/// [`TeamManifest::verify`], (c) names *this* `team` in its signed `team` field,
/// (d) does not name the [identity point](VerifyingKey::is_identity_point) as
/// its `founder_key`, and (e) is stored under the object key its own signed
/// `version` designates (`manifest_key`).
///
/// Check (c) is the manifest analogue of the op-log's `verify_team_binding`: the
/// bucket is untrusted, so a validly-signed manifest copied out of *another*
/// team's storage must not be allowed to govern this one. Check (d) is subsumed
/// by (b) — [`crate::oplog::verify`] screens that key for every caller — and is
/// kept anyway, because this function's election treats `founder_key` as an
/// authorization root and says so where it is read. Check (e) is (c)'s
/// storage-layer sibling: the bucket may not decide WHERE a manifest lives any
/// more than it may decide which team it governs, and it collapses "plant a
/// replayed manifest under any key you like" into "overwrite the one canonical
/// key for that version" — an access level that is already a documented
/// residual (see `elect_live`) rather than a fresh write-only primitive.
/// Anything failing (a)–(e) is skipped (logged, never fatal — one junk, foreign,
/// or off-key upload must not blind the team).
///
/// The survivors are then handed to `elect_live`, which walks the chain of
/// custody from an anchor. Only the ANCHOR depends on `expected_founder`; the
/// walk itself is identical in both trust modes:
///
/// - `Some(founder)` — the founder is PINNED out of band (operator config, which
///   the untrusted bucket cannot rewrite). The chain starts at that address's
///   LOWEST-version manifest. A bucket that overwrites the genesis (version-0)
///   object with a self-signed manifest naming a different founder can no longer
///   seize the team — that manifest anchors nothing, and neither does any
///   recovery key it names. If no manifest is signed by the pinned founder yet,
///   the team reads as open (`None`), never as the attacker's.
/// - `None` — trust-on-genesis (backward compatible): the genesis
///   (lowest-version) survivor fixes the trusted founder. This is the documented
///   residual gap — a bucket with write access CAN overwrite the genesis object
///   to elect itself — closed only by pinning a founder.
///
/// In both modes a manifest the live one did not authorize is dropped (skipped +
/// warned), never honoured and never fatal — a single `?`-propagated error here
/// would otherwise break every member's `sync`. A pin fixes only where the chain
/// STARTS, so a pinned team that later recovers through its recovery key elects a
/// manifest whose `founder` is the recovery identity, not the pin; the operator's
/// pin should be updated to the new founder after a recovery.
///
/// # Errors
///
/// [`MemError::Storage`] / [`MemError::NotFound`] only from the prefix `list`. A
/// per-object fetch failure is skipped + warned (not returned), and manifest
/// inconsistencies are filtered out, so neither aborts a member's sync.
pub async fn load_manifest(
    blob: &dyn BlobStore,
    team: &str,
    expected_founder: Option<&Ss58>,
) -> Result<Option<TeamManifest>, MemError> {
    load_manifest_pinned(blob, team, expected_founder, None).await
}

/// [`load_manifest`] under a pinned founder ML-DSA key digest as well (see
/// `screen_founder_pq_pin`).
///
/// # Errors
///
/// As [`load_manifest`].
pub async fn load_manifest_pinned(
    blob: &dyn BlobStore,
    team: &str,
    expected_founder: Option<&Ss58>,
    founder_pq_pin: Option<&[u8; 32]>,
) -> Result<Option<TeamManifest>, MemError> {
    let mut valid = load_valid_manifests(blob, team, None).await?;
    screen_founder_pq_pin(&mut valid, expected_founder, founder_pq_pin);
    let Some(trusted_founder) = resolve_anchor_founder(&valid, expected_founder) else {
        return Ok(None);
    };
    Ok(elect_live(valid, &trusted_founder))
}

/// Result of strictly scanning `{team}/_manifest/` for founder/admin actions.
#[derive(Debug, Clone)]
pub(crate) struct StrictManifestScan {
    /// Every valid manifest candidate at its canonical object key.
    pub(crate) valid: Vec<TeamManifest>,
    /// Whether any object existed under `{team}/_manifest/` (valid or not).
    pub(crate) any_manifest_objects: bool,
}

/// Validate one fetched manifest object against decode, identity-point,
/// canonical-key, team-binding, and signature rules. Returns `None` (logging a
/// warning) when the object is not a valid candidate.
fn validate_manifest_bytes(team: &str, key: &str, bytes: &[u8]) -> Option<TeamManifest> {
    match serde_json::from_slice::<TeamManifest>(bytes) {
        // The identity-point key validates a signature anyone can forge.
        // `crate::oplog::verify` rejects it outright, so `verify()` below
        // already refuses this manifest; the explicit screen stays because
        // this module's election treats `founder_key` as an authorization
        // root and logs the real cause.
        Ok(manifest) if manifest.founder_key.is_identity_point() => {
            tracing::warn!(
                object_key = %key,
                manifest_version = manifest.version,
                "skipping a team manifest whose founder key is the identity point (it authenticates no one)"
            );
            None
        }
        // Object-key binding: `manifest_key` is a total function of the signed
        // `team` and `version` fields, so a manifest is valid only at the key
        // its own signed fields designate.
        Ok(manifest) if key != manifest_key(team, manifest.version) => {
            tracing::warn!(
                object_key = %key,
                canonical_key = %manifest_key(team, manifest.version),
                manifest_version = manifest.version,
                "skipping a team manifest stored under a key its own signed version does not designate"
            );
            None
        }
        Ok(manifest)
            if manifest.format.is_some_and(|format| {
                format != MANIFEST_FORMAT_V3 && format != MANIFEST_FORMAT_V4
            }) =>
        {
            // The signature cannot be checked, so the message may not claim
            // the team upgraded: it says what would explain a genuine one.
            if manifest
                .format
                .is_some_and(|format| format > MANIFEST_FORMAT_V4)
            {
                tracing::warn!(
                    object_key = %key,
                    manifest_version = manifest.version,
                    manifest_format = ?manifest.format,
                    "skipping a team manifest in a newer layout than this release knows; its \
                     signature cannot be checked here, so who wrote it is unknown. If your team's \
                     founder runs a newer hippius-mem, this machine needs a newer hippius-mem too"
                );
            } else {
                tracing::warn!(
                    object_key = %key,
                    manifest_version = manifest.version,
                    manifest_format = ?manifest.format,
                    "skipping a team manifest in a layout this release does not know (its \
                     signature cannot be checked, so who wrote it is unknown)"
                );
            }
            None
        }
        Ok(manifest) if manifest.verify() && manifest.team == team => Some(manifest),
        Ok(manifest) if manifest.verify() => {
            tracing::warn!(
                object_key = %key,
                manifest_team = %manifest.team,
                loading_team = %team,
                "skipping a team manifest bound to a different team"
            );
            None
        }
        Ok(_) => {
            tracing::warn!(
                object_key = %key,
                "skipping a team manifest that fails signature/identity verification"
            );
            None
        }
        Err(err) => {
            tracing::warn!(
                object_key = %key,
                error = %err,
                "skipping object under the manifest prefix that does not deserialize as a TeamManifest"
            );
            None
        }
    }
}

/// Canonical manifest keys this process fetched in full, under
/// [`MAX_MANIFEST_OBJECT_BYTES`], and judged not a valid manifest of the team
/// (bytes that do not decode or verify, a manifest bound elsewhere, or more
/// bytes than the cap), so the lenient scan ([`load_valid_manifests`]) does not
/// fetch them again for [`JUNK_VERDICT_TTL`](crate::oplog::JUNK_VERDICT_TTL).
///
/// The founder publishes only at a version no listed object occupies
/// ([`next_free_manifest_version`]), so a key that held junk normally never
/// comes to hold a manifest. A valid manifest written over a junk key in place
/// is read once the verdict expires, or at once by this process, which clears
/// its verdicts before every founder or admin action. That happens on a roster
/// restore, and in one narrow race: someone who can write the bucket puts junk
/// at the next version just before the founder publishes there, the founder's
/// listing does not show it yet, and the founder's PUT replaces it. A reader
/// that judged the junk in between then skips that manifest (a removal,
/// say) for up to [`JUNK_VERDICT_TTL`](crate::oplog::JUNK_VERDICT_TTL). The
/// same bucket writer could already hide a manifest by overwriting it with
/// junk, so this adds a bounded delay, not a new power. A key that leaves the
/// listing loses its verdict.
/// Local and never trusted input: losing a verdict costs only a fetch.
/// Bounded by [`MAX_JUNK_VERDICTS`](crate::oplog::MAX_JUNK_VERDICTS).
#[derive(Debug, Default)]
pub(crate) struct ManifestVerdicts {
    judged: std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
}

impl ManifestVerdicts {
    /// Drop expired verdicts and those under `prefix` whose key `listed` no
    /// longer holds.
    fn retain_listed(&self, prefix: &str, listed: &[String]) {
        let listed: BTreeSet<&str> = listed.iter().map(String::as_str).collect();
        let now = std::time::Instant::now();
        self.judged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|key, at| {
                now.duration_since(*at) < crate::oplog::JUNK_VERDICT_TTL
                    && (!key.starts_with(prefix) || listed.contains(key.as_str()))
            });
    }

    /// Whether `key` has a live verdict.
    fn is_judged(&self, key: &str) -> bool {
        self.judged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(key)
    }

    /// Record that `key`'s object, fetched in full, is not a valid manifest.
    fn record(&self, key: &str) {
        let mut judged = self
            .judged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if judged.len() < crate::oplog::MAX_JUNK_VERDICTS || judged.contains_key(key) {
            judged.insert(key.to_owned(), std::time::Instant::now());
        }
    }

    /// Forget every verdict, before an action that may write a manifest.
    pub(crate) fn clear(&self) {
        self.judged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Test-only: move every verdict `by` into the past.
    #[cfg(test)]
    pub(crate) fn age_for_test(&self, by: std::time::Duration) {
        for at in self
            .judged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values_mut()
        {
            if let Some(earlier) = at.checked_sub(by) {
                *at = earlier;
            }
        }
    }
}

/// Fetch and validate every canonical manifest object currently stored under
/// `team`'s manifest prefix, skipping any object that fails fetch, decode,
/// identity-point, object-key, team-binding, or signature checks.
///
/// Shared by [`load_manifest`] and `MemoryStore::current_manifest`, which also
/// feeds these bucket survivors into [`elect_live`] alongside its local durable
/// marker.
///
/// # Errors
///
/// [`MemError::Storage`] / [`MemError::NotFound`] from the prefix `list`.
pub(crate) async fn load_valid_manifests(
    blob: &dyn BlobStore,
    team: &str,
    verdicts: Option<&ManifestVerdicts>,
) -> Result<Vec<TeamManifest>, MemError> {
    let prefix = manifest_prefix(team);
    let keys = canonical_manifest_keys(&prefix, blob.list(&prefix).await?);
    if let Some(verdicts) = verdicts {
        verdicts.retain_listed(&prefix, &keys);
    }

    let mut valid: Vec<TeamManifest> = Vec::with_capacity(keys.len());
    for key in &keys {
        if verdicts.is_some_and(|verdicts| verdicts.is_judged(key)) {
            continue;
        }
        // A per-object fetch fault — a transient NotFound/Storage on one of the
        // many manifest versions a team accumulates — must not abort the whole
        // team's sync. The `list` succeeded, so skip this object and keep the
        // rest, mirroring the skip-and-continue every other failure in this loop
        // already uses and honoring this function's "never fatal" contract.
        let bytes = match blob.get_capped(key, MAX_MANIFEST_OBJECT_BYTES).await {
            Ok(bytes) => bytes,
            Err(err) => {
                tracing::warn!(
                    object_key = %key,
                    error = %err,
                    "skipping a manifest object that could not be fetched"
                );
                if let (Some(verdicts), MemError::BlobTooLarge { .. }) = (verdicts, &err) {
                    verdicts.record(key);
                }
                continue;
            }
        };
        match validate_manifest_bytes(team, key, &bytes) {
            Some(manifest) => valid.push(manifest),
            None => {
                if let Some(verdicts) = verdicts {
                    verdicts.record(key);
                }
            }
        }
    }

    Ok(valid)
}

/// Strictly fetch and validate every canonical manifest object currently stored
/// under `team`'s manifest prefix, for founder and admin actions.
///
/// Unlike [`load_valid_manifests`], any listing or fetch error — including an
/// object that was listed but is missing (`MemError::NotFound`) — stops the
/// action and returns `Err`. Oversized (`MemError::BlobTooLarge`), malformed,
/// or invalid objects are not candidates and are skipped with a warning, as in
/// [`load_valid_manifests`].
///
/// # Errors
///
/// Any listing or fetch error except [`MemError::BlobTooLarge`].
pub(crate) async fn load_valid_manifests_strict(
    blob: &dyn BlobStore,
    team: &str,
) -> Result<StrictManifestScan, MemError> {
    let prefix = manifest_prefix(team);
    let listed = blob.list(&prefix).await?;
    let any_manifest_objects = !listed.is_empty();
    let keys = canonical_manifest_keys(&prefix, listed);

    let mut valid = Vec::with_capacity(keys.len());
    for key in &keys {
        let bytes = match blob.get_capped(key, MAX_MANIFEST_OBJECT_BYTES).await {
            Ok(bytes) => bytes,
            Err(MemError::BlobTooLarge { key, cap }) => {
                tracing::warn!(
                    object_key = %key,
                    cap,
                    "skipping an oversized object under the manifest prefix exceeding the read cap"
                );
                continue;
            }
            Err(err) => return Err(err),
        };
        if let Some(manifest) = validate_manifest_bytes(team, key, &bytes) {
            valid.push(manifest);
        }
    }

    Ok(StrictManifestScan {
        valid,
        any_manifest_objects,
    })
}

/// Check that every manifest object listed for `team` can be fetched.
///
/// [`load_manifest`] skips one that can't, so a sync goes on without it; an audit
/// that relies on the manifest needs to know that it may have read an older one,
/// or none.
///
/// # Errors
///
/// Any listing or fetch error; an oversized or invalid object is not one.
pub async fn check_manifests_readable(blob: &dyn BlobStore, team: &str) -> Result<(), MemError> {
    load_valid_manifests_strict(blob, team).await.map(drop)
}

/// Fix the founder the chain ANCHORS on: the pinned founder when set, else the
/// genesis (lowest-version) survivor in `valid`, or `None` when neither exists.
///
/// The canonical-key check in [`load_valid_manifests`] makes versions unique
/// among bucket survivors; ranking by [`content_rank`] as well means no step of
/// this module decides anything by bucket listing order.
pub(crate) fn resolve_anchor_founder(
    valid: &[TeamManifest],
    expected_founder: Option<&Ss58>,
) -> Option<Ss58> {
    if let Some(pinned) = expected_founder {
        return Some(pinned.clone());
    }
    valid
        .iter()
        .min_by_key(|manifest| (manifest.version, election_key(manifest)))
        .map(|genesis| genesis.founder.clone())
}

/// Every member any stored manifest of `team` signed by `live`'s founder key
/// ever listed, `live`'s own members included.
///
/// For a diagnosis (`doctor`) that asks whether someone was removed from the
/// roster: the live manifest names only who is a member now. A manifest counts
/// when it verifies, is bound to `team` and sits at the key its version
/// designates (the checks [`load_manifest`] applies), and `live.founder_key`
/// signed it. Manifests a former founder signed before a recovery do not
/// count. One LIST and a GET per stored manifest; an object that is gone by
/// the time of its GET, or does not decode, is skipped.
///
/// # Errors
///
/// Whatever the LIST or a GET reports, except a missing object.
pub async fn members_ever_listed(
    blob: &dyn BlobStore,
    team: &str,
    live: &TeamManifest,
) -> Result<BTreeSet<Ss58>, MemError> {
    Ok(members_ever_listed_with_status(blob, team, live)
        .await?
        .members)
}

/// Result of [`members_ever_listed_with_status`]: the members found across
/// readable manifests signed by `live.founder_key`, plus whether any canonical
/// manifest object was unreadable/malformed and the verified version numbers
/// seen so callers can tell when history is incomplete.
pub(crate) struct MembersEverListed {
    pub(crate) members: BTreeSet<Ss58>,
    pub(crate) verified_versions: BTreeSet<u64>,
    pub(crate) any_skipped: bool,
}

pub(crate) async fn members_ever_listed_with_status(
    blob: &dyn BlobStore,
    team: &str,
    live: &TeamManifest,
) -> Result<MembersEverListed, MemError> {
    let mut members = live.members.clone();
    let mut verified_versions = BTreeSet::from([live.version]);
    let mut any_skipped = false;
    let prefix = manifest_prefix(team);
    for key in canonical_manifest_keys(&prefix, blob.list(&prefix).await?) {
        let bytes = match blob.get_capped(&key, MAX_MANIFEST_OBJECT_BYTES).await {
            Ok(bytes) => bytes,
            Err(MemError::NotFound { .. }) => {
                any_skipped = true;
                continue;
            }
            Err(MemError::BlobTooLarge { cap, .. }) => {
                tracing::warn!(
                    object_key = %key,
                    cap,
                    "skipping oversized manifest object exceeding the read cap"
                );
                any_skipped = true;
                continue;
            }
            Err(err) => return Err(err),
        };
        let Ok(manifest) = serde_json::from_slice::<TeamManifest>(&bytes) else {
            any_skipped = true;
            continue;
        };
        if manifest.founder_key == live.founder_key
            && manifest.team == team
            && key == manifest_key(team, manifest.version)
            && manifest.verify()
        {
            verified_versions.insert(manifest.version);
            members.extend(manifest.members);
        }
    }
    Ok(MembersEverListed {
        members,
        verified_versions,
        any_skipped,
    })
}

/// Which of the live manifest's two authorities permits a candidate to become
/// the next link in the chain.
///
/// Founder outranking Recovery is NOT encoded by declaration order — no `Ord`
/// is derived here, and nothing compares variants by discriminant. Precedence
/// lives entirely in [`elect_from_group`]'s two passes: it looks for an
/// [`Authority::Founder`] match first and only falls back to
/// [`Authority::Recovery`] if none exists. Reordering these variants has no
/// effect on the election.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Authority {
    /// The candidate is signed by the live founder's own key: a re-publish —
    /// a membership change, or naming a different recovery key.
    Founder,
    /// The candidate is signed by the recovery key the live manifest NAMES: a
    /// takeover after the founder key is lost.
    Recovery,
}

/// Which authority in `live` permits `candidate` to become the next link, or
/// `None` if neither does.
///
/// Exactly two authorities exist, and no others. Both compare keys rather than
/// SS58 strings — [`TeamManifest::verify`] has already bound each manifest's
/// `founder` to its `founder_key`, so the two tests are equivalent and the key
/// is the tighter one to state.
///
/// The candidate's own key is screened against the
/// [identity point](VerifyingKey::is_identity_point) FIRST, before either
/// comparison. [`crate::oplog::verify`] now rejects that key outright, so a
/// manifest carrying it cannot reach this function through [`load_manifest`] at
/// all; the screen is kept because this file treats `founder_key` and
/// `recovery_key` as authorization ROOTS, and a trust root should not depend on
/// a guard living in another module to be safe.
pub(crate) fn authority_of(live: &TeamManifest, candidate: &TeamManifest) -> Option<Authority> {
    if candidate.founder_key.is_identity_point() {
        return None;
    }

    // A successor that undoes what a format-3 link signed is what a machine
    // still on an older release publishes: refused whoever signed it.
    if successor_regression(live, candidate).is_some() {
        return None;
    }

    if candidate.founder_key == live.founder_key {
        // Once the chain is hybrid, the founder keeps signing with the same
        // ML-DSA key: a classical successor, or one with another ML-DSA key,
        // is what a forged sr25519 signature would produce.
        return pq_key_continues(live.signer_pq_key_digest(), candidate)
            .then_some(Authority::Founder);
    }

    if live.trusted_recovery_key() == Some(&candidate.founder_key) {
        // A recovery takeover must be signed with the ML-DSA key the live
        // manifest named for that recovery key, when it named one.
        let named = live
            .recovery_mldsa65
            .as_deref()
            .map(crate::identity::pq_sig::pq_key_digest);
        return pq_key_continues(named, candidate).then_some(Authority::Recovery);
    }

    None
}

/// What a link would undo of the format-3 manifest before it, when it would
/// (see [`successor_regression`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Regression {
    /// The link is in a layout before [`MANIFEST_FORMAT_V3`].
    LegacyLayout,
    /// The link lists a member without the encryption-key commitment its
    /// predecessor held for that member.
    DroppedCommitment,
    /// The link commits a member to other keys without a higher re-key
    /// counter, or to a lower counter.
    CommitmentRolledBack,
    /// The link clears the `/v2` retirement its predecessor set.
    ClearedRetirement,
    /// The link clears the retirement of classical-only signatures its
    /// predecessor set.
    ClearedClassicalRetirement,
    /// The link changes or drops the introducing version its predecessor
    /// recorded for an epoch (unknown included).
    EpochRecordChanged,
    /// The link adds an entry it may not: a version that is not a link
    /// after its predecessor (for the direct successor: not its own), two
    /// entries at one version, an epoch not above every recorded one, or an
    /// unknown entry after the record has started.
    EpochRecordInvalid,
}

impl std::fmt::Display for Regression {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::LegacyLayout => "it is in the manifest layout of releases before format 3",
            Self::DroppedCommitment => {
                "it drops a member's encryption-key commitment the manifest before it holds"
            }
            Self::CommitmentRolledBack => {
                "it moves a member's encryption-key commitment back to an earlier re-key"
            }
            Self::ClearedRetirement => "it clears the `/v2` wrap retirement",
            Self::ClearedClassicalRetirement => {
                "it clears the retirement of classical-only signatures"
            }
            Self::EpochRecordChanged => {
                "it changes or drops the version the manifest before it records as introducing a \
                 key epoch"
            }
            Self::EpochRecordInvalid => {
                "it records a key epoch it did not introduce itself, or at a version other than \
                 its own"
            }
        })
    }
}

/// Whether `candidate`, as the next link after `live`, undoes what `live`
/// signed as a [`MANIFEST_FORMAT_V3`] manifest: a legacy layout, a member
/// still listed without the commitment `live` held for it, a commitment moved
/// without a higher re-key counter, or a cleared retirement. Such a
/// link is what a machine with the founder or recovery seed publishes while
/// it still runs a release before format 3: it builds on the last legacy
/// manifest it can verify. [`authority_of`] refuses it, so the format-3 tip
/// stays live; nothing a reader holds is lost by that, and the signer of the
/// refused link can publish again once upgraded.
///
/// A removed member's commitment may go (the member is no longer listed),
/// and a member never committed may gain one (trusted on first use).
pub(crate) fn successor_regression(
    live: &TeamManifest,
    candidate: &TeamManifest,
) -> Option<Regression> {
    if candidate.has_v3_layout()
        && let Some(regression) = epoch_record_regression(live, candidate)
    {
        return Some(regression);
    }
    if !live.has_v3_layout() {
        return None;
    }
    if !candidate.has_v3_layout() {
        return Some(Regression::LegacyLayout);
    }
    if live.retires_v2_wraps && !candidate.retires_v2_wraps {
        return Some(Regression::ClearedRetirement);
    }
    if live.retires_classical_signatures() && !candidate.retires_classical_signatures() {
        return Some(Regression::ClearedClassicalRetirement);
    }
    // Per-member commitment monotonicity applies only to direct successors
    // (`live.version + 1`). When an intermediate manifest removed a member and
    // a later manifest re-added them with new keys (resetting `rekey` to 0),
    // deleting the historical removal object in the bucket must not freeze
    // readers at `live` or defeat subsequent removals.
    if candidate.version == live.version.saturating_add(1) {
        for (member, committed) in &live.member_enc_keys {
            if !candidate.members.contains(member) {
                continue;
            }
            match candidate.member_enc_keys.get(member) {
                None => return Some(Regression::DroppedCommitment),
                Some(next)
                    if next.rekey < committed.rekey
                        || (next.rekey == committed.rekey && next.keys != committed.keys) =>
                {
                    return Some(Regression::CommitmentRolledBack);
                }
                Some(_) => {}
            }
        }
    }
    None
}

/// The epoch record a founder or recovery publish at `next_version` signs,
/// following `current` (`None`: the team's first manifest), given the epochs
/// the publisher can authenticate (`known`) and the epoch this publish
/// introduces itself (`minted`: a rotation's or a recovery's). It satisfies
/// the rules [`epoch_record_regression`] enforces:
///
/// - `current`'s format-3 record is carried unchanged;
/// - once a record exists, the only entry a publish adds is `minted`, at
///   `next_version`; every other publish adds nothing, so an epoch is
///   recorded only by the link that introduced it;
/// - when this publish starts the record (`current` is legacy or records
///   nothing), every `known` epoch existed before it and is recorded
///   unknown, never as introduced by the upgrade; `minted`, when it is above
///   them all, is recorded at `next_version`;
/// - the team's first manifest records epoch 0 at `next_version` when no
///   other epoch is known (team creation); otherwise every known epoch
///   predates it and is unknown.
///
/// Returns `None` when `minted` cannot be recorded (it is not above every
/// recorded epoch): the caller must not introduce it under this link.
pub(crate) fn next_epoch_record(
    current: Option<&TeamManifest>,
    known: &BTreeSet<u64>,
    minted: Option<u64>,
    next_version: u64,
) -> Option<BTreeMap<u64, Option<u64>>> {
    let mut record = current
        .filter(|manifest| manifest.has_v3_layout())
        .map(|manifest| manifest.epoch_versions.clone())
        .unwrap_or_default();
    if record.is_empty() {
        let creation = current.is_none() && minted.is_none() && known.iter().all(|e| *e == 0);
        for epoch in known {
            let introduced_here = creation && *epoch == 0;
            record.insert(*epoch, introduced_here.then_some(next_version));
        }
    }
    if let Some(minted) = minted {
        if record
            .last_key_value()
            .is_some_and(|(highest, _)| minted <= *highest)
        {
            return None;
        }
        record.insert(minted, Some(next_version));
    }
    Some(record)
}

/// The epoch-record rules for a format-3 `candidate` following `live`:
///
/// - every epoch `live` records (when `live` is format 3) keeps exactly its
///   entry, unknown included;
/// - each recorded version `candidate` adds names a link after `live`, up to
///   and including `candidate` itself, each at most once, above every epoch
///   `live` records, with epochs and versions rising together. For the
///   direct successor (`candidate.version == live.version + 1`) that is at
///   most one entry: the epoch it introduces itself, at its own version. A
///   reader whose view skips a link it could not read (a garbled or missing
///   object) still accepts the entry that link added;
/// - a link adds unknown entries only when it starts the record (`live` is
///   not format 3, or records nothing): the epochs that existed before.
///
/// So on a format-3 team no link can record an epoch another link
/// introduced, or record one later than the link that introduced it.
fn epoch_record_regression(live: &TeamManifest, candidate: &TeamManifest) -> Option<Regression> {
    let recorded = if live.has_v3_layout() {
        &live.epoch_versions
    } else {
        &BTreeMap::new()
    };
    // A format-3 link with an empty record carries nothing to keep, so its
    // successor starts the record the way the first format-3 link does.
    let first_record = recorded.is_empty();
    for (epoch, introduced) in recorded {
        if candidate.epoch_versions.get(epoch) != Some(introduced) {
            return Some(Regression::EpochRecordChanged);
        }
    }
    let highest_recorded = recorded.last_key_value().map(|(epoch, _)| *epoch);
    // The last version a new entry named; the next must be above it.
    let mut last_added = live.version;
    for (epoch, introduced) in &candidate.epoch_versions {
        if recorded.contains_key(epoch) {
            continue;
        }
        let valid = match introduced {
            Some(version) => {
                let ok = *version > last_added
                    && *version <= candidate.version
                    && highest_recorded.is_none_or(|highest| *epoch > highest);
                last_added = *version;
                ok
            }
            None => first_record && last_added == live.version,
        };
        if !valid {
            return Some(Regression::EpochRecordInvalid);
        }
    }
    None
}

/// Whether `candidate` carries the ML-DSA key `expected` names (`None`: no
/// key is expected yet, so a classical or hybrid candidate both continue).
fn pq_key_continues(expected: Option<[u8; 32]>, candidate: &TeamManifest) -> bool {
    expected.is_none_or(|digest| candidate.signer_pq_key_digest() == Some(digest))
}

/// Under a pinned founder ML-DSA fingerprint (`founder_pq_fingerprint`), drop
/// every manifest signed by `founder` that does not carry that key at or above
/// the version of the founder's first manifest that does. From that version
/// on, a classical manifest by the founder is exactly what a forged sr25519
/// signature would be, and [`authority_of`] holds every later founder link to
/// the same key. The classical history below it stays, so a chain confirmed
/// before the upgrade still reconciles. With no manifest carrying the key,
/// every manifest by `founder` is dropped (the pin was set too early, or the
/// hybrid manifests were removed): fail closed. Without a pin (or a founder)
/// nothing is dropped.
pub(crate) fn screen_founder_pq_pin(
    valid: &mut Vec<TeamManifest>,
    founder: Option<&Ss58>,
    pq_pin: Option<&[u8; 32]>,
) {
    let (Some(founder), Some(pin)) = (founder, pq_pin) else {
        return;
    };
    let carries_pin =
        |manifest: &TeamManifest| manifest.signer_pq_key_digest().as_ref() == Some(pin);
    let floor = valid
        .iter()
        .filter(|manifest| &manifest.founder == founder && carries_pin(manifest))
        .map(|manifest| manifest.version)
        .min();
    valid.retain(|manifest| {
        let keep = &manifest.founder != founder
            || carries_pin(manifest)
            || floor.is_some_and(|floor| manifest.version < floor);
        if !keep {
            tracing::warn!(
                manifest_version = manifest.version,
                founder = %founder.as_str(),
                "skipping a manifest by the pinned founder that does not carry the pinned ML-DSA key"
            );
        }
        keep
    });
}

/// The tie-break rank of a manifest among same-version rivals of the SAME
/// authority class: a BLAKE3 digest of its [signing bytes](TeamManifest::signing_bytes).
///
/// # Why content, and not the order the candidates arrived in
///
/// Object keys are attacker-chosen. A manifest planted under a non-canonical key
/// (`{team}/_manifest/!a` rather than the canonical zero-padded version) sorts
/// BEFORE every legitimate object, so whoever writes to the bucket would pick
/// which same-version candidate is examined first. Where the two rivals were
/// signed by DIFFERENT authorities, [`elect_from_group`]'s founder-beats-recovery
/// rank already settles it; where they were signed by the SAME authority — the
/// state a manifest version that was ever rewritten IN PLACE leaves behind, so
/// that a saved copy of the superseded object and its replacement both claim one
/// version — that rank is silent, and only content can separate them.
///
/// So the rank is a pure function of the SIGNED bytes. Every reader computes the
/// same order for the same set, in any listing order, and an attacker cannot
/// improve their standing by choosing where to write: the only way to change a
/// rank is to change a manifest, which breaks its signature.
///
/// It ranks, it does not adjudicate. Two rivals of one authority at one version
/// are BOTH signed by a key the chain trusts, so no rule can tell which the
/// founder meant; determinism is the whole guarantee, and it is what makes the
/// choice unbuyable rather than merely arbitrary. `load_manifest` keeps that
/// situation out of reach anyway — it accepts a manifest only at the canonical
/// key for its own signed version, so the bucket holds at most one candidate per
/// version — and the honest protocol no longer creates it either: every publish
/// path takes a FRESH version (see `MemoryStore::publish_recovery_key`, which
/// used to rewrite the live version in place). This is the third, innermost of
/// those three layers.
///
/// The digest is [`crate::crypto::content_hash`], whose preimage here is a
/// `hippius-memory-manifest/*`-tagged message: disjoint from that function's
/// other two domains (raw ciphertext, op-log signing bytes), and never compared
/// against them — these ranks are only ever compared with each other.
fn content_rank(manifest: &TeamManifest) -> [u8; 32] {
    *crate::crypto::content_hash(&manifest.signing_bytes()).as_bytes()
}

/// A digest of what a manifest carries beyond its signed bytes: the classical
/// signature, the post-quantum fields and the hybrid signature, each
/// length-framed, with a presence byte for the optional signature.
///
/// Two copies of one manifest share their signed bytes and so their
/// [`content_rank`] when one is a stripped twin of the other (written before
/// [`MANIFEST_FORMAT_V3`]), or when the founder signed the same content twice:
/// sr25519 signatures are randomized, so a retried publish carries a different
/// `sig`. This tells all of them apart, so no step of the election falls back
/// to the order the candidates arrived in. Which of stripped twins wins is not
/// left to it: [`election_key`] puts the hybrid one first.
fn pq_rank(manifest: &TeamManifest) -> [u8; 32] {
    let mut preimage = Vec::new();
    push_framed(&mut preimage, manifest.sig.as_bytes());
    push_framed(&mut preimage, &manifest.pq_extra_bytes());
    match &manifest.pq_signature {
        None => preimage.push(0),
        Some(sig) => {
            preimage.push(1);
            push_framed(&mut preimage, &sig.mldsa65_public);
            push_framed(&mut preimage, sig.sr25519.as_bytes());
            push_framed(&mut preimage, &sig.mldsa65);
        }
    }
    *crate::crypto::content_hash(&preimage).as_bytes()
}

/// The order among same-version rivals of one authority: a manifest with a
/// hybrid signature before one without, then [`content_rank`], then
/// [`pq_rank`].
///
/// Two such rivals are, in an honest bucket, a manifest and its stripped twin
/// (same classical signature over the same bytes): both say the same thing,
/// and the hybrid one is the one its founder published. Preferring it means a
/// bucket writer who strips a manifest cannot change which copy any reader
/// elects. Nobody without the signer's ML-DSA key can add a hybrid signature,
/// so the preference gives a forger nothing.
fn election_key(manifest: &TeamManifest) -> (bool, [u8; 32], [u8; 32]) {
    (
        manifest.pq_signature.is_none(),
        content_rank(manifest),
        pq_rank(manifest),
    )
}

/// Elect the next link from `group` — candidates that all carry the SAME
/// version — or `None` if `live` authorizes none of them.
///
/// Precedence is fixed by AUTHORITY: a candidate the live manifest's own founder
/// key signs beats one authorized only by its recovery key, every time. A
/// founder re-publishing at version N therefore always defeats a recovery-key
/// holder racing for the same N, which is the revoke-before-use semantics the
/// retirement rule needs to actually mean something. Within one authority class
/// [`content_rank`] settles it — never the order `group` happens to be in, which
/// an attacker with bucket write access would otherwise choose.
fn elect_from_group<'a>(
    live: &TeamManifest,
    group: &'a [TeamManifest],
) -> Option<&'a TeamManifest> {
    let lowest_ranked = |wanted: Authority| {
        group
            .iter()
            .filter(|candidate| authority_of(live, candidate) == Some(wanted))
            .min_by_key(|candidate| election_key(candidate))
    };
    let elected =
        lowest_ranked(Authority::Founder).or_else(|| lowest_ranked(Authority::Recovery))?;

    // One object exists per version under the canonical key layout, and
    // `load_manifest` enforces that layout, so a version with rivals means this
    // function was called with a set assembled some other way. Worth an
    // operator's attention even though the election itself is not fooled by it.
    if group.len() > 1 {
        tracing::warn!(
            manifest_version = elected.version,
            candidates = group.len(),
            elected_founder = %elected.founder.as_str(),
            "multiple team manifests share one version; electing the one the live manifest authorizes most directly"
        );
    }

    Some(elected)
}

/// Whether `manifest` may serve as the chain's anchor for `anchor_founder`.
///
/// The anchor governs like every other link, so it is screened for the
/// [identity point](VerifyingKey::is_identity_point) exactly like every
/// candidate: [`load_manifest`] already refuses such manifests, but [`elect_live`]
/// must be safe on any input it is handed.
fn can_anchor(manifest: &TeamManifest, anchor_founder: &Ss58) -> bool {
    &manifest.founder == anchor_founder && !manifest.founder_key.is_identity_point()
}

/// The chain's anchor within `group` — candidates that all carry the SAME
/// version — or `None` if `anchor_founder` signed none of them.
///
/// The anchor decides which manifest's `founder_key` and `recovery_key` govern
/// the first hop, so an attacker who can choose it can choose the whole chain.
/// It therefore gets the same content-ordered tie-break every later link gets
/// ([`content_rank`]), rather than the listing-order `position()` scan it once
/// used.
fn elect_anchor<'a>(group: &'a [TeamManifest], anchor_founder: &Ss58) -> Option<&'a TeamManifest> {
    let anchor = group
        .iter()
        .filter(|manifest| can_anchor(manifest, anchor_founder))
        .min_by_key(|manifest| election_key(manifest))?;

    let rivals = group
        .iter()
        .filter(|manifest| can_anchor(manifest, anchor_founder))
        .count();
    if rivals > 1 {
        tracing::warn!(
            manifest_version = anchor.version,
            candidates = rivals,
            anchor_founder = %anchor_founder.as_str(),
            "multiple team manifests claim the chain's anchor version; anchoring on the one the content order fixes"
        );
    }

    Some(anchor)
}

/// Elect the live manifest out of `valid` by walking the team's chain of
/// custody, or `None` if no chain starts at `anchor_founder`.
///
/// # The rule
///
/// ANCHOR on `anchor_founder`'s lowest-version manifest — the pinned founder's
/// first manifest when a founder is pinned, else the genesis survivor's, the two
/// trust modes [`load_manifest`] documents (it derives `anchor_founder` for
/// both, so this walk is identical in either). Then WALK, in ascending version
/// order, one VERSION at a time: among all candidates sharing the next version,
/// [`elect_from_group`] picks the one the currently live manifest authorizes most
/// directly. The elected candidate becomes live, and its own recovery key — not
/// its predecessor's — governs the next hop. Everything else is skipped and
/// warned, never fatal, preserving [`load_manifest`]'s contract.
///
/// # Why a walk replaced a filter
///
/// Filtering to a single founder can never let a team survive a lost founder
/// key: the only identity permitted to publish is the one that disappeared. The
/// walk lets authority MOVE, but one hop at a time and only where the manifest
/// live at that moment authorized the move. Three consequences worth stating
/// plainly, because each is load-bearing:
///
/// - **A recovery key is only as live as the manifest naming it.** A recovery
///   key named by a manifest the walk never reached — an attacker's genesis
///   under a pin, or a version already superseded — authorizes nothing. Naming a
///   different recovery key (or none) in a later manifest retires the old one,
///   PROVIDED the retiring manifest is reached: see the residual below.
/// - **Versions come from the SIGNED `version` field**, never from the object
///   key, so copying a manifest object to a higher-numbered key cannot promote
///   it; `version` is inside the signature and a re-publish would have to be
///   signed by an authorized key anyway.
/// - **Nothing here reads the order the candidates arrived in.** Object keys
///   are attacker-chosen, hence so is listing order. Across authority classes
///   the tie goes to the founder ([`elect_from_group`]); within one class — and
///   at the anchor, where it matters most — it goes to the lower
///   [`content_rank`]. Feed this function the same set in any two orders and it
///   elects the same manifest.
///
/// # The residual: retirement is only as durable as the objects
///
/// Retirement is expressed by a later manifest, and the bucket is untrusted, so
/// an attacker who holds a compromised recovery key AND has DELETE access can
/// delete the manifests that retired it, rewinding the chain's anchor to a
/// version that still names their key, and re-chain from there. Nothing in this
/// walk can detect that: the remaining objects are genuine and mutually
/// consistent.
///
/// [`crate::MemoryStore`]'s monotonic version watermark does NOT blunt this — the
/// attacker re-chains to a HIGHER version, and the watermark only refuses LOWER
/// ones. The real mitigations are operational: bucket object retention or
/// versioning so the retiring manifest cannot be deleted, plus pin hygiene.
/// Without delete access this attack does not exist: each publish takes the
/// lowest version above the live one that no canonical key (the prefix and
/// twenty digits) occupies, and every reader and writer ignores any other key,
/// so an attacker who can only WRITE finds no unused genuine version to insert
/// at. A version they pushed the founder past holds only their own object,
/// which they could have overwritten anyway; at a genuine one the
/// canonical-key binding means writing at all requires overwriting the
/// genuine object, and the founder's own signature wins the tie regardless.
/// Elect the full chain of custody out of `valid` starting at `anchor_founder`,
/// in ascending version order from anchor to tip, or an empty `Vec` if no chain
/// starts at `anchor_founder`.
///
/// This is the single authority-walk implementation in the crate; [`elect_live`]
/// returns the tip of this chain.
pub(crate) fn elect_chain(
    mut valid: Vec<TeamManifest>,
    anchor_founder: &Ss58,
) -> Vec<TeamManifest> {
    // Order by the SIGNED version, then by content. Ascending version lets the
    // walk consider one version group at a time, in order, so the next link is
    // always ahead of the cursor; `content_rank` fixes the order WITHIN a group
    // as a function of the manifests themselves, so no part of this election can
    // inherit the order `valid` arrived in. `sort_by_cached_key` hashes each
    // manifest once rather than once per comparison.
    valid.sort_by_cached_key(|manifest| (manifest.version, election_key(manifest)));

    // Version groups in ascending order. The search below CONSUMES the anchor's
    // own group, so the walk that follows only ever sees strictly higher
    // versions: "the next link must out-version the live one" is structural
    // here, and a rival sharing the anchor's version cannot displace it.
    let mut groups = valid.chunk_by(|a, b| a.version == b.version);

    let mut anchor = None;
    for group in groups.by_ref() {
        anchor = elect_anchor(group, anchor_founder);
        if anchor.is_some() {
            break;
        }
        for skipped in group {
            tracing::warn!(
                manifest_version = skipped.version,
                founder = %skipped.founder.as_str(),
                anchor_founder = %anchor_founder.as_str(),
                "skipping a team manifest that predates the trusted founder's chain anchor"
            );
        }
    }
    let Some(mut live) = anchor else {
        return Vec::new();
    };
    let mut chain = vec![live.clone()];

    for group in groups {
        match elect_from_group(live, group) {
            Some(next) => {
                live = next;
                chain.push(next.clone());
            }
            None => {
                for candidate in group {
                    warn_unchained(live, candidate);
                }
            }
        }
    }

    chain
}

/// Say why `candidate` (signature-verified) does not chain from `live`. A
/// candidate signed by one of `live`'s two authorities that only fails
/// [`successor_regression`] gets the cause and the fix; anything else, whose
/// signer `live` does not trust, the generic line.
fn warn_unchained(live: &TeamManifest, candidate: &TeamManifest) {
    let trusted_signer = candidate.founder_key == live.founder_key
        || live.trusted_recovery_key() == Some(&candidate.founder_key);
    if let Some(regression) = successor_regression(live, candidate).filter(|_| trusted_signer) {
        tracing::warn!(
            manifest_version = candidate.version,
            live_version = live.version,
            founder = %candidate.founder.as_str(),
            "refusing team manifest version {} as a rollback: {regression}. It was published \
             by an older hippius-mem release: upgrade that machine (the one holding the founder \
             or recovery seed), run `hippius-mem admin roster show` on it (a `pending` manifest \
             that `admin roster restore --yes` refuses as a conflict is cleared with `admin \
             roster reset --yes` and `admin roster confirm <code>` for the current roster), \
             then publish again from it",
            candidate.version
        );
    } else {
        tracing::warn!(
            manifest_version = candidate.version,
            live_version = live.version,
            founder = %candidate.founder.as_str(),
            "skipping a team manifest that does not chain from the live manifest"
        );
    }
}

/// Elect the live manifest out of `valid` by walking the team's chain of
/// custody, or `None` if no chain starts at `anchor_founder`.
///
/// Delegates to [`elect_chain`] and returns its tip so the crate keeps one
/// authority-walk implementation.
pub(crate) fn elect_live(valid: Vec<TeamManifest>, anchor_founder: &Ss58) -> Option<TeamManifest> {
    elect_chain(valid, anchor_founder).pop()
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for fallible fixtures but still assert on outcomes; the assertions are the test"
    )]

    use super::{TeamManifest, elect_live, load_manifest, manifest_key, publish_manifest};
    use crate::NetworkPrefix;
    use crate::error::MemError;
    use crate::oplog::{Signature, Signer, VerifyingKey};
    use crate::store::{BlobStore, MemoryBlobStore};
    use crate::{Sr25519Signer, Ss58};
    use proptest::prelude::*;
    use proptest::test_runner::TestCaseError;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Arc;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// A [`BlobStore`] that errors `get` for one key, delegating everything else —
    /// drives the per-object fetch-fault path so a test can prove one unfetchable
    /// manifest version does not abort the whole load.
    struct GetFailing {
        inner: Arc<MemoryBlobStore>,
        fail_key: String,
    }

    #[async_trait::async_trait]
    impl BlobStore for GetFailing {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.inner.put(key, bytes).await
        }
        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            if key == self.fail_key {
                return Err(MemError::Storage("injected get failure".to_owned()));
            }
            self.inner.get(key).await
        }
        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            self.inner.list(prefix).await
        }
        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.inner.delete(key).await
        }
    }

    fn tce(e: impl std::fmt::Display) -> TestCaseError {
        TestCaseError::fail(e.to_string())
    }

    /// A signer whose author SS58 is derived from its seed (so it is bound to
    /// its key) — `seed` selects a distinct identity.
    fn signer(seed: u8) -> Result<Sr25519Signer, Box<dyn std::error::Error>> {
        Ok(Sr25519Signer::from_seed_with_prefix(
            &[seed; 32],
            NetworkPrefix::HIPPIUS,
        )?)
    }

    fn ss58_of(seed: u8) -> Result<Ss58, Box<dyn std::error::Error>> {
        Ok(signer(seed)?.author_ss58())
    }

    fn members(seeds: &[u8]) -> Result<BTreeSet<Ss58>, Box<dyn std::error::Error>> {
        seeds.iter().map(|&s| ss58_of(s)).collect()
    }

    /// Recovered fields of a `TeamManifest::signing_bytes`, compared field-by-field
    /// by the injectivity proptest below.
    struct ParsedManifest {
        team: Vec<u8>,
        members: Vec<Vec<u8>>,
        version: u64,
        founder: Vec<u8>,
        founder_key: Vec<u8>,
        /// `Some` only when the buffer carried [`super::MANIFEST_DOMAIN_V2`]
        /// (in which case it is exactly the trailing 32 raw bytes), or
        /// [`super::MANIFEST_DOMAIN_V3`] with presence byte 1; `None` under
        /// [`super::MANIFEST_DOMAIN`] or v3 with presence byte 0.
        recovery_key: Option<Vec<u8>>,
        /// `Some` only under [`super::MANIFEST_DOMAIN_V3`]: the hybrid flag.
        hybrid: Option<bool>,
        /// The v3 member encryption-key commitments (member, digest, re-key
        /// counter), in order; empty for the legacy layouts.
        enc_keys: Vec<(Vec<u8>, Vec<u8>, u64)>,
        /// `Some` only under [`super::MANIFEST_DOMAIN_V3`]: the retire byte.
        retires_v2: Option<bool>,
        /// Under [`super::MANIFEST_DOMAIN_V3`]: the epoch record, as (epoch,
        /// introducing version or `None` for unknown) pairs.
        epochs: Vec<(u64, Option<u64>)>,
        /// Whether the tag was [`super::MANIFEST_DOMAIN_V4`], which has the
        /// v3 layout.
        retires_classical: bool,
    }

    fn read_u64(buf: &[u8]) -> Option<(u64, &[u8])> {
        let head = buf.get(..8)?;
        let arr = <[u8; 8]>::try_from(head).ok()?;
        Some((u64::from_le_bytes(arr), &buf[8..]))
    }

    fn read_framed(buf: &[u8]) -> Option<(Vec<u8>, &[u8])> {
        let (len, buf) = read_u64(buf)?;
        let len = usize::try_from(len).ok()?;
        let field = buf.get(..len)?;
        Some((field.to_vec(), &buf[len..]))
    }

    /// Inverse of [`TeamManifest::signing_bytes`], reading the exact layout it
    /// writes under each domain tag ([`super::MANIFEST_DOMAIN`],
    /// [`super::MANIFEST_DOMAIN_V2`] or [`super::MANIFEST_DOMAIN_V3`], all the
    /// same length, so stripping any uses `MANIFEST_DOMAIN.len()`): framed
    /// team, an 8-byte member count, that many framed members, an 8-byte
    /// version, the framed founder and a raw 32-byte founder key; then, under
    /// v2, exactly a raw 32-byte recovery key; under v3, a recovery-key
    /// presence byte (and the key), the hybrid byte, an 8-byte commitment
    /// count and that many (framed member, framed digest, 8-byte counter)
    /// triples, then the retire byte, an 8-byte epoch count and that many
    /// (8-byte epoch, tag byte 0, or tag byte 1 and an 8-byte version)
    /// entries; under v1, nothing. Bytes left over, or a presence, hybrid,
    /// retire or epoch tag byte other than 0 or 1, are rejected. That this inverse exists IS the proof the composite encoding
    /// is injective across the three layouts. Returns `None` on any
    /// truncation, trailing garbage, or an unrecognized tag rather than
    /// panicking (the crate denies `unwrap`/`panic`).
    ///
    /// TEST-ONLY, and that is exactly why accepting either tag here is safe:
    /// this function is never linked into the production binary (it lives in
    /// `mod tests`, `#[cfg(test)]`), and production [`TeamManifest::verify`]
    /// never calls it or anything like it — `verify` always RECOMPUTES
    /// `signing_bytes()` from `self`, whose domain branch reads
    /// `self.recovery_key`'s CURRENT state, never a tag sniffed from
    /// attacker-supplied bytes. So there is no path by which this parser
    /// accepting both tags could let a stripped-recovery-key manifest launder
    /// its v2 signature back into v1-shaped acceptance; see
    /// `a_downgraded_v2_manifest_does_not_verify` for the production-side
    /// proof of that.
    /// The format-3 epoch record at the end of the signing bytes: an 8-byte
    /// count, then (8-byte epoch, tag 0 | tag 1 and an 8-byte version)
    /// entries, and nothing after them.
    fn parse_epoch_record(buf: &[u8]) -> Option<Vec<(u64, Option<u64>)>> {
        let (count, mut buf) = read_u64(buf)?;
        let mut epochs = Vec::new();
        for _ in 0..count {
            let (epoch, rest) = read_u64(buf)?;
            let (introduced, rest) = match rest.first()? {
                0 => (None, rest.get(1..)?),
                1 => {
                    let (version, rest) = read_u64(rest.get(1..)?)?;
                    (Some(version), rest)
                }
                _ => return None,
            };
            epochs.push((epoch, introduced));
            buf = rest;
        }
        buf.is_empty().then_some(epochs)
    }

    fn parse_manifest(buf: &[u8]) -> Option<ParsedManifest> {
        #[derive(PartialEq)]
        enum Tag {
            V1,
            V2,
            V3,
        }
        let retires_classical = buf.starts_with(super::MANIFEST_DOMAIN_V4);
        let tag = if retires_classical || buf.starts_with(super::MANIFEST_DOMAIN_V3) {
            Tag::V3
        } else if buf.starts_with(super::MANIFEST_DOMAIN_V2) {
            Tag::V2
        } else if buf.starts_with(super::MANIFEST_DOMAIN) {
            Tag::V1
        } else {
            return None;
        };
        let buf = buf.get(super::MANIFEST_DOMAIN.len()..)?;
        let (team, buf) = read_framed(buf)?;
        let (count, mut buf) = read_u64(buf)?;
        let mut members = Vec::new();
        for _ in 0..count {
            let (member, rest) = read_framed(buf)?;
            members.push(member);
            buf = rest;
        }
        let (version, buf) = read_u64(buf)?;
        let (founder, buf) = read_framed(buf)?;
        let founder_key = buf.get(..32)?.to_vec();
        let buf = buf.get(32..)?;
        let (recovery_key, hybrid, enc_keys, retires_v2, epochs) = match tag {
            Tag::V2 => (
                Some(<[u8; 32]>::try_from(buf).ok()?.to_vec()),
                None,
                Vec::new(),
                None,
                Vec::new(),
            ),
            // Trailing bytes after the founder key under the v1 tag: not a
            // layout this encoding ever produces.
            Tag::V1 if !buf.is_empty() => return None,
            Tag::V1 => (None, None, Vec::new(), None, Vec::new()),
            Tag::V3 => {
                let (recovery_key, buf) = match buf.first()? {
                    0 => (None, buf.get(1..)?),
                    1 => (Some(buf.get(1..33)?.to_vec()), buf.get(33..)?),
                    _ => return None,
                };
                let hybrid = match buf.first()? {
                    0 => false,
                    1 => true,
                    _ => return None,
                };
                let (count, mut buf) = read_u64(buf.get(1..)?)?;
                let mut enc_keys = Vec::new();
                for _ in 0..count {
                    let (member, rest) = read_framed(buf)?;
                    let (digest, rest) = read_framed(rest)?;
                    let (counter, rest) = read_u64(rest)?;
                    enc_keys.push((member, digest, counter));
                    buf = rest;
                }
                let retires_v2 = match buf.first()? {
                    0 => false,
                    1 => true,
                    _ => return None,
                };
                let epochs = parse_epoch_record(buf.get(1..)?)?;
                (
                    recovery_key,
                    Some(hybrid),
                    enc_keys,
                    Some(retires_v2),
                    epochs,
                )
            }
        };
        Some(ParsedManifest {
            team,
            members,
            version,
            founder,
            founder_key,
            recovery_key,
            hybrid,
            enc_keys,
            retires_v2,
            epochs,
            retires_classical,
        })
    }

    proptest! {
        // Each case signs about 40 manifests with ML-DSA, and what tells them apart is
        // built into every case, so more cases mostly repeat it.
        #![proptest_config(ProptestConfig::with_cases(48))]

        /// The composite manifest encoding is injective across the v1, v2 and
        /// v3 layouts, checked two ways:
        ///
        /// 1. **Round trip** (per candidate): parsing `signing_bytes` back
        ///    recovers every field — team, member set, version, founder,
        ///    founder key, `recovery_key`, and under v3 the hybrid flag and the
        ///    encryption-key commitments, the retire byte and the epoch record — so no field can be mistaken for
        ///    another, even where `signing_bytes` interleaves framed fields
        ///    with raw fixed-width ones.
        /// 2. **Pairwise biconditional** (across a mixed set): `a.signing_bytes()
        ///    == b.signing_bytes() <=> a == b`. The reverse half is the real
        ///    property: equal bytes force equal manifests. Every candidate
        ///    below shares one (team, members, version, founder) and differs
        ///    only in layout, `recovery_key`, the hybrid flag, a commitment or the epoch record,
        ///    so the collision cases between layouts are reached on every run,
        ///    not by chance.
        #[test]
        fn manifest_signing_bytes_is_injective(
            member_seeds in proptest::collection::btree_set(1u8..=8u8, 0..6),
            version in any::<u64>(),
        ) {
            let founder = signer(1).map_err(tce)?;
            let recovery_a = signer(9).map_err(tce)?.verifying_key();
            let recovery_b = signer(10).map_err(tce)?.verifying_key();
            let member_set = member_seeds
                .iter()
                .copied()
                .map(ss58_of)
                .collect::<Result<BTreeSet<Ss58>, _>>()
                .map_err(tce)?;

            // Same team/members/version/founder throughout; only the layout,
            // recovery_key, the hybrid flag and the encryption-key
            // commitments vary, so `signing_bytes` has nothing else to tell
            // the candidates apart by.
            let committed = founder.author_ss58();
            let mut candidates: Vec<(TeamManifest, Option<VerifyingKey>)> = Vec::new();
            for recovery in [None, Some(recovery_a), Some(recovery_b)] {
                candidates.push((
                    TeamManifest::create_signed_legacy(
                        &ClassicalOnly(&founder),
                        "team".to_owned(),
                        member_set.clone(),
                        version,
                        recovery,
                        super::ManifestPqFields::default(),
                    ),
                    recovery,
                ));
                candidates.push((
                    TeamManifest::create_signed_with_recovery(
                        &founder,
                        "team".to_owned(),
                        member_set.clone(),
                        version,
                        recovery,
                    ),
                    recovery,
                ));
                candidates.push((
                    TeamManifest::create_signed_with_recovery(
                        &ClassicalOnly(&founder),
                        "team".to_owned(),
                        member_set.clone(),
                        version,
                        recovery,
                    ),
                    recovery,
                ));
                for (digest, rekey, retires_v2_wraps) in
                    [("aa", 0, false), ("ab", 0, false), ("aa", 1, false), ("aa", 0, true)]
                {
                    candidates.push((
                        TeamManifest::create_signed_hybrid(
                            &founder,
                            "team".to_owned(),
                            member_set.clone(),
                            version,
                            recovery,
                            super::ManifestPqFields {
                                member_enc_keys: [(
                                    committed.clone(),
                                    super::MemberEncCommitment {
                                        keys: digest.to_owned(),
                                        rekey,
                                    },
                                )]
                                .into_iter()
                                .collect(),
                                retires_v2_wraps,
                                ..super::ManifestPqFields::default()
                            },
                        ),
                        recovery,
                    ));
                }
                candidates.push((
                    TeamManifest::create_signed_hybrid(
                        &founder,
                        "team".to_owned(),
                        member_set.clone(),
                        version,
                        recovery,
                        super::ManifestPqFields {
                            retires_classical_signatures: true,
                            ..super::ManifestPqFields::default()
                        },
                    ),
                    recovery,
                ));
                // The epoch record: empty, unknown against a version, the
                // same entry under another epoch or version, two entries.
                for record in [
                    vec![(0, None)],
                    vec![(0, Some(0))],
                    vec![(0, Some(1))],
                    vec![(1, None)],
                    vec![(0, None), (1, Some(version))],
                    vec![(0, Some(version)), (1, None)],
                ] {
                    candidates.push((
                        TeamManifest::create_signed_hybrid(
                            &founder,
                            "team".to_owned(),
                            member_set.clone(),
                            version,
                            recovery,
                            super::ManifestPqFields {
                                epoch_versions: record.into_iter().collect(),
                                ..super::ManifestPqFields::default()
                            },
                        ),
                        recovery,
                    ));
                }
            }

            // Check 1: round trip, for every candidate (every layout).
            for (manifest, recovery_key) in &candidates {
                let bytes = manifest.signing_bytes();
                let parsed = parse_manifest(&bytes)
                    .ok_or_else(|| tce("manifest signing bytes did not parse back"))?;

                prop_assert_eq!(&parsed.team, b"team");
                let expected_members: Vec<Vec<u8>> = manifest
                    .members
                    .iter()
                    .map(|m| m.as_str().as_bytes().to_vec())
                    .collect();
                prop_assert_eq!(&parsed.members, &expected_members);
                prop_assert_eq!(parsed.version, version);
                prop_assert_eq!(&parsed.founder, &manifest.founder.as_str().as_bytes().to_vec());
                prop_assert_eq!(&parsed.founder_key, &manifest.founder_key.as_bytes().to_vec());
                prop_assert_eq!(
                    parsed.recovery_key,
                    recovery_key.map(|k| k.as_bytes().to_vec())
                );
                let v3 = manifest.format.is_some();
                prop_assert_eq!(parsed.hybrid, v3.then_some(manifest.pq_signature.is_some()));
                let expected_enc: Vec<(Vec<u8>, Vec<u8>, u64)> = manifest
                    .member_enc_keys
                    .iter()
                    .map(|(m, c)| {
                        (m.as_str().as_bytes().to_vec(), c.keys.as_bytes().to_vec(), c.rekey)
                    })
                    .collect();
                prop_assert_eq!(&parsed.enc_keys, &expected_enc);
                prop_assert_eq!(parsed.retires_v2, v3.then_some(manifest.retires_v2_wraps));
                let expected_epochs: Vec<(u64, Option<u64>)> = manifest
                    .epoch_versions
                    .iter()
                    .map(|(epoch, introduced)| (*epoch, *introduced))
                    .collect();
                prop_assert_eq!(&parsed.epochs, &expected_epochs);
                prop_assert_eq!(
                    parsed.retires_classical,
                    manifest.retires_classical_signatures()
                );
            }

            // Check 2: the pairwise biconditional, over every ordered pair
            // drawn from the mixed set (including each candidate against
            // itself, which is the trivial true<=>true cell).
            for i in 0..candidates.len() {
                for j in 0..candidates.len() {
                    let a = &candidates[i].0;
                    let b = &candidates[j].0;
                    let bytes_eq = a.signing_bytes() == b.signing_bytes();
                    let struct_eq = a == b;
                    prop_assert_eq!(
                        bytes_eq,
                        struct_eq,
                        "signing_bytes equality must exactly track manifest equality \
                         (candidates {} and {})",
                        i,
                        j
                    );
                }
            }
        }
    }

    #[test]
    fn manifest_create_verify_roundtrip() -> TestResult {
        let founder = signer(1)?;
        let manifest =
            TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 2])?, 0);
        assert!(manifest.verify(), "a founder-signed manifest must verify");

        // Tamper: add a member without re-signing — `signing_bytes` change, the
        // old signature no longer matches.
        let mut tampered = manifest.clone();
        tampered.members.insert(ss58_of(3)?);
        assert!(
            !tampered.verify(),
            "an added member with a stale signature must fail verification"
        );
        Ok(())
    }

    #[test]
    fn manifest_founder_identity_bound() -> TestResult {
        // Sign as A (so the signature is sound), then relabel `founder` to B's
        // address and re-sign with A's key. The signature verifies under A's
        // key, but B's SS58 does not decode to A's key, so the identity binding
        // must reject it — exactly the op-log's mismatched-author case.
        let a = signer(1)?;
        let b_ss58 = ss58_of(2)?;
        let mut manifest = TeamManifest::create_signed(&a, "team".to_owned(), members(&[1])?, 0);
        manifest.founder = b_ss58;
        manifest.sig = a.sign(&manifest.signing_bytes());

        assert!(
            crate::verify(
                &manifest.founder_key,
                &manifest.signing_bytes(),
                &manifest.sig
            ),
            "the re-signed manifest still carries a valid signature under founder_key"
        );
        assert!(
            !manifest.verify(),
            "a founder SS58 that does not decode to founder_key must fail verification"
        );
        Ok(())
    }

    #[test]
    fn manifest_rejects_non_hippius_founder_prefix() -> TestResult {
        // Defense-in-depth, mirroring Op::verify_identity / MemberKey::verify: a
        // manifest whose founder ss58 is under a non-Hippius prefix must fail
        // verification even with a valid signature — membership is matched on the
        // founder's ss58 string, so a foreign prefix is a different identity.
        let founder = signer(1)?;
        let mut manifest =
            TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1])?, 0);
        assert!(manifest.verify(), "the genuine manifest verifies");

        // Re-encode the SAME founder key under prefix 0 and re-sign: the signature
        // is sound and the key still decodes, but the prefix is not Hippius.
        manifest.founder =
            crate::identity::ss58_encode(&manifest.founder_key, NetworkPrefix::new(0)?);
        manifest.sig = founder.sign(&manifest.signing_bytes());
        assert!(
            !manifest.verify(),
            "a manifest under a non-Hippius founder prefix must be rejected"
        );
        Ok(())
    }

    #[tokio::test]
    async fn load_returns_highest_valid_version() -> TestResult {
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
        let founder = signer(1)?;
        let v0 = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 2])?, 0);
        let v1 = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 2, 3])?, 1);
        publish_manifest(blob.as_ref(), &v0).await?;
        publish_manifest(blob.as_ref(), &v1).await?;

        let loaded = load_manifest(blob.as_ref(), "team", None)
            .await?
            .ok_or("expected a manifest to load")?;
        assert_eq!(loaded.version, 1, "the highest version wins");
        assert!(
            loaded.members.contains(&ss58_of(3)?),
            "the loaded manifest is v1, which added member 3"
        );
        Ok(())
    }

    #[tokio::test]
    async fn non_founder_higher_version_is_ignored_not_fatal() -> TestResult {
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
        let a = signer(1)?;
        let b = signer(2)?;
        // A founds at v0; B (not the founder) self-signs a v1 naming themselves
        // founder. Each manifest verifies in isolation, but founder consistency
        // must IGNORE B's seizure WITHOUT erroring: an error here would propagate
        // through `sync` (`?`) and DoS every member of the team.
        let v0 = TeamManifest::create_signed(&a, "team".to_owned(), members(&[1, 2])?, 0);
        let v1 = TeamManifest::create_signed(&b, "team".to_owned(), members(&[1, 2])?, 1);
        publish_manifest(blob.as_ref(), &v0).await?;
        publish_manifest(blob.as_ref(), &v1).await?;

        let loaded = load_manifest(blob.as_ref(), "team", None)
            .await?
            .ok_or("the genesis founder's manifest must still load (not error)")?;
        assert_eq!(
            loaded.version, 0,
            "the live manifest is the genesis founder's highest version (v0), not B's v1"
        );
        assert_eq!(
            loaded.founder,
            a.author_ss58(),
            "the founder remains A; B's higher-version seizure is filtered out"
        );
        Ok(())
    }

    #[tokio::test]
    async fn load_manifest_skips_an_unfetchable_object() -> TestResult {
        // Regression: load_manifest re-fetches every manifest version on each
        // sync. A transient get failure on ONE version must be skipped, not abort
        // the whole load — the function's documented "never fatal" contract, and
        // the same skip-and-continue every other per-object failure already uses.
        let inner = Arc::new(MemoryBlobStore::new());
        let founder = signer(1)?;
        let v0 = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 2])?, 0);
        let v1 = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 2, 3])?, 1);
        publish_manifest(inner.as_ref(), &v0).await?;
        publish_manifest(inner.as_ref(), &v1).await?;

        // Make v1's object unfetchable; the readable v0 must still load.
        let blob: Arc<dyn BlobStore> = Arc::new(GetFailing {
            inner: inner.clone(),
            fail_key: manifest_key("team", 1),
        });
        let loaded = load_manifest(blob.as_ref(), "team", None)
            .await?
            .ok_or("the readable manifest must still load despite a sibling fetch failure")?;
        assert_eq!(
            loaded.version, 0,
            "v0 survives; v1's fetch failure is skipped, not propagated"
        );
        Ok(())
    }

    #[tokio::test]
    async fn pinned_founder_survives_genesis_overwrite() -> TestResult {
        // The HIGH-severity takeover: a malicious bucket overwrites the genesis
        // (version-0) object with a self-signed manifest naming the attacker as
        // founder. With trust-on-genesis the attacker would be elected founder and
        // the real founder's higher versions filtered out (seizure + DoS). A PINNED
        // founder anchors trust locally, so the attacker's v0 is ignored and the
        // real founder's manifest still governs.
        let real = signer(1)?;
        let attacker = signer(2)?;
        // The attacker controls the single v0 key; the real founder published v1.
        let attacker_v0 =
            TeamManifest::create_signed(&attacker, "team".to_owned(), members(&[2])?, 0);
        let real_v1 = TeamManifest::create_signed(&real, "team".to_owned(), members(&[1, 3])?, 1);

        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
        publish_manifest(blob.as_ref(), &attacker_v0).await?;
        publish_manifest(blob.as_ref(), &real_v1).await?;

        let real_ss58 = real.author_ss58();

        // Unpinned: trust-on-genesis elects the attacker's v0 — the vulnerability.
        let unpinned = load_manifest(blob.as_ref(), "team", None)
            .await?
            .ok_or("a manifest loads")?;
        assert_eq!(
            unpinned.founder,
            attacker.author_ss58(),
            "unpinned, the genesis overwrite seizes the team (the bug being fixed)"
        );

        // Pinned to the real founder: the attacker's v0 is filtered out and the
        // real founder's v1 governs — the seizure is defeated.
        let pinned = load_manifest(blob.as_ref(), "team", Some(&real_ss58))
            .await?
            .ok_or("the real founder's manifest must still load under the pin")?;
        assert_eq!(
            pinned.version, 1,
            "the real founder's v1 wins under the pin"
        );
        assert_eq!(
            pinned.founder, real_ss58,
            "the pinned founder governs; the attacker's genesis overwrite is ignored"
        );
        Ok(())
    }

    #[tokio::test]
    async fn pinned_founder_with_only_attacker_manifests_reads_open_not_seized() -> TestResult {
        // If the bucket holds ONLY attacker-founded manifests (no manifest by the
        // pinned founder yet), the team must read as open (None) — never as the
        // attacker's. Open degrades availability under a write-capable bucket (a
        // conceded gap) but does NOT hand the attacker the founder role.
        let attacker = signer(2)?;
        let real = signer(1)?;
        let real_ss58 = real.author_ss58();
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
        let attacker_v0 =
            TeamManifest::create_signed(&attacker, "team".to_owned(), members(&[2])?, 0);
        publish_manifest(blob.as_ref(), &attacker_v0).await?;

        assert!(
            load_manifest(blob.as_ref(), "team", Some(&real_ss58))
                .await?
                .is_none(),
            "with no manifest by the pinned founder, the team reads open, not seized"
        );
        Ok(())
    }

    #[tokio::test]
    async fn manifest_for_wrong_team_is_ignored() -> TestResult {
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
        let founder = signer(1)?;
        // A perfectly valid manifest — but it names team "other". Planted directly
        // under team "t"'s prefix, the way an attacker copies their own signed
        // manifest into an open team's bucket to hijack it.
        let foreign = TeamManifest::create_signed(&founder, "other".to_owned(), members(&[1])?, 0);
        assert!(foreign.verify(), "the foreign manifest is itself valid");
        blob.put(&manifest_key("t", 0), serde_json::to_vec(&foreign)?)
            .await?;
        assert!(
            load_manifest(blob.as_ref(), "t", None).await?.is_none(),
            "a manifest naming a different team must not govern team t"
        );
        Ok(())
    }

    #[test]
    fn founder_is_always_a_member() -> TestResult {
        let founder = signer(1)?;
        // Members deliberately exclude the founder (seed 1); create_signed must
        // still insert them.
        let manifest = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[2])?, 0);
        assert!(
            manifest.members.contains(&founder.author_ss58()),
            "the founder is always a member of their own team"
        );
        Ok(())
    }

    #[tokio::test]
    async fn no_manifest_loads_none() -> TestResult {
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
        assert!(
            load_manifest(blob.as_ref(), "team", None).await?.is_none(),
            "an empty manifest prefix loads as None (open team)"
        );
        Ok(())
    }

    #[tokio::test]
    async fn unverifiable_manifest_is_not_published() -> TestResult {
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
        let founder = signer(1)?;
        let mut manifest =
            TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1])?, 0);
        manifest.version = 99; // mutate after signing: signature no longer matches
        let err = publish_manifest(blob.as_ref(), &manifest)
            .await
            .err()
            .ok_or("expected publish to refuse an unverifiable manifest")?;
        assert!(format!("{err}").contains("unverifiable"), "got: {err}");
        // Nothing was written under the (tampered) key.
        assert!(
            blob.get(&manifest_key("team", 99)).await.is_err(),
            "a refused manifest must not be stored"
        );
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]

        /// The core contract under fuzzing: every freshly created manifest
        /// verifies, and the founder is always a member — regardless of version
        /// or the supplied member set.
        #[test]
        fn created_manifest_verifies_and_includes_founder(
            version in any::<u64>(),
            member_seeds in prop::collection::vec(any::<u8>(), 0..5),
        ) {
            let founder = signer(200).map_err(tce)?;
            let member_set: BTreeSet<Ss58> = member_seeds
                .iter()
                .map(|&s| signer(s).map(|sg| sg.author_ss58()))
                .collect::<Result<_, _>>()
                .map_err(tce)?;
            let manifest =
                TeamManifest::create_signed(&founder, "team".to_owned(), member_set, version);
            prop_assert!(manifest.verify());
            prop_assert!(manifest.members.contains(&founder.author_ss58()));
        }
    }

    /// A PINNED v1 [`TeamManifest`] fixture — the exact bytes `serde_json`
    /// produced for `TeamManifest::create_signed(&signer(9), "acme".to_owned(),
    /// members(&[9, 7])?, 5)` under today's `signing_bytes` layout (team "acme",
    /// members from seeds 9 and 7, version 5).
    ///
    /// MUST NEVER BE REGENERATED. Its entire value is that it was produced
    /// ONCE, by hand, from the v1 code, and then inlined here as a literal — it
    /// does not get re-derived from `create_signed` at test time. If a future
    /// change alters `signing_bytes` or the wire shape, re-running `create_signed`
    /// would silently sign under the NEW bytes and this test would keep passing for
    /// the wrong reason — exactly the trap this fixture exists to avoid. If a
    /// new compatible fixture is ever needed, add a SECOND const beside this
    /// one; never overwrite it.
    const V1_MANIFEST_JSON: &str = concat!(
        r#"{"team":"acme","#,
        r#""members":["5ETmuXSyBiDHwabzdAxmbyj1A25asAmNXm5gtzf7edxxQYaq","#,
        r#""5EsNLFaGe9XK5LzWH3i6eC2Wqv6YqZS1442N1C4yeSdP6uxy"],"#,
        r#""version":5,"#,
        r#""founder":"5ETmuXSyBiDHwabzdAxmbyj1A25asAmNXm5gtzf7edxxQYaq","#,
        r#""founder_key":"6a10be029d1ed283446587145a4f885225489b490424a0328dcce2a48ae6fe61","#,
        r#""sig":"588a69374e8696edd394629044918c6b89bd401cc79fd11d15d77f00a871a95ab8b815afb9352e3a4b0a3e37828e3e3ec8197fc65987ef8b1e524b871ea73186"}"#,
    );

    #[test]
    fn v1_fixture_still_verifies() -> TestResult {
        // Pins today's compatibility contract: a v1 manifest byte-for-byte
        // preserved from `create_signed` must still deserialize AND verify under
        // the current code. If `signing_bytes` ever changes for
        // recovery-key-free manifests (it must not), this fixture breaks loudly
        // instead of silently re-signing under new bytes.
        let manifest: TeamManifest = serde_json::from_str(V1_MANIFEST_JSON)?;
        assert!(
            manifest.verify(),
            "the pinned v1 fixture must still verify under today's signing_bytes"
        );
        assert_eq!(
            manifest.team, "acme",
            "the fixture's team field is unchanged"
        );
        assert_eq!(
            manifest.version, 5,
            "the fixture's version field is unchanged"
        );
        assert_eq!(
            manifest.members.len(),
            2,
            "the fixture's member set is unchanged"
        );
        Ok(())
    }

    #[tokio::test]
    async fn load_manifest_skips_unknown_field_objects_rather_than_failing() -> TestResult {
        // Two distinct forward-compat properties, each needing its own planted
        // object, both landing on the same "skipped, not fatal" outcome via
        // different code paths:
        //
        // (1) A field this binary has genuinely never heard of (`future_field`,
        //     standing in for whatever a LATER format adds) must not choke
        //     deserialize: serde has no `deny_unknown_fields` on `TeamManifest`,
        //     so the field is silently ignored, and the object is only skipped
        //     afterward because its garbage signature fails `verify()`.
        // (2) `recovery_key` is, as of this format version, a field this binary
        //     DOES know about. A well-formed `recovery_key` paired with a
        //     signature that does not match it must ALSO be skipped, not
        //     fatal — the v2-shaped analogue of (1), exercising the same
        //     `verify()`-fails skip path but via the `Ok(manifest)` branch
        //     rather than the deserialize-error branch a malformed hex value
        //     would take (a malformed `recovery_key` fails to deserialize at
        //     all, which is a different — already-covered — code path, not
        //     this "unknown/forward-compat field" property).
        //
        // Both must leave the valid v0 manifest loadable: an OLD binary fails
        // CLOSED (skip the object it cannot trust or does not recognize)
        // rather than crashing `sync` for every member.
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
        let founder = signer(1)?;
        let valid = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 2])?, 0);
        publish_manifest(blob.as_ref(), &valid).await?;

        // (1) Planted directly (not through `publish_manifest`, which would
        // refuse an unverifiable manifest): a well-formed JSON object under the
        // same prefix, shaped like a manifest but carrying a field NO version of
        // `TeamManifest` defines, plus a garbage signature that cannot possibly
        // verify.
        let unknown_field_object = serde_json::json!({
            "team": "team",
            "members": [founder.author_ss58().as_str()],
            "version": 1,
            "founder": founder.author_ss58().as_str(),
            "founder_key": founder.verifying_key().to_hex(),
            "sig": "00".repeat(64),
            "future_field": "a field this binary has never heard of",
        });
        blob.put(
            &manifest_key("team", 1),
            serde_json::to_vec(&unknown_field_object)?,
        )
        .await?;

        // (2) A second planted object: a WELL-FORMED (valid hex, correct
        // length) `recovery_key` — a real v2 field — but still a garbage
        // signature. Deserializes cleanly into `Some(recovery_key)`, then is
        // skipped for failing `verify()`, exercising the v2-shaped case of the
        // same "skipped, not fatal" contract.
        let v2_shaped_object = serde_json::json!({
            "team": "team",
            "members": [founder.author_ss58().as_str()],
            "version": 2,
            "founder": founder.author_ss58().as_str(),
            "founder_key": founder.verifying_key().to_hex(),
            "recovery_key": signer(9)?.verifying_key().to_hex(),
            "sig": "00".repeat(64),
        });
        blob.put(
            &manifest_key("team", 2),
            serde_json::to_vec(&v2_shaped_object)?,
        )
        .await?;

        let loaded = load_manifest(blob.as_ref(), "team", None).await?.ok_or(
            "the valid v0 manifest must still load despite the sibling unrecognized-field and unverifiable-v2-shaped objects",
        )?;
        assert_eq!(
            loaded.version, 0,
            "both the unknown-field object and the well-formed-but-unverifiable v2-shaped object are skipped, not fatal"
        );
        Ok(())
    }

    #[test]
    fn recovery_manifest_signs_under_v2_domain() -> TestResult {
        let founder = signer(1)?;
        let recovery_key = signer(9)?.verifying_key();
        // The legacy (format-less) layout an older writer produced, which
        // every reader must keep verifying.
        let manifest = TeamManifest::create_signed_legacy(
            &founder,
            "team".to_owned(),
            members(&[1, 2])?,
            0,
            Some(recovery_key),
            super::ManifestPqFields::default(),
        );
        assert!(
            manifest.verify(),
            "a manifest naming a recovery key still verifies under founder_key"
        );

        let bytes = manifest.signing_bytes();
        assert!(
            bytes.starts_with(super::MANIFEST_DOMAIN_V2),
            "a manifest naming a recovery key signs under the v2 domain tag"
        );

        // Stripping the recovery key (without re-signing) must change the
        // signed bytes: the key is part of the message, not a decoration.
        let mut stripped = manifest.clone();
        stripped.recovery_key = None;
        assert_ne!(
            bytes,
            stripped.signing_bytes(),
            "signing bytes must differ once the recovery key is stripped"
        );
        Ok(())
    }

    /// A v2 manifest with its `recovery_key` stripped must FAIL verification —
    /// not merely produce different bytes. `recovery_manifest_signs_under_v2_domain`
    /// (above) asserts only that the bytes changed, which a downgrade attacker
    /// does not care about: they strip the field from a genuinely-signed v2
    /// manifest and hope the ORIGINAL signature still validates. It must not,
    /// because `verify()` always RECOMPUTES `signing_bytes()` from `self` —
    /// after stripping, `self.recovery_key` is `None`, so it recomputes under
    /// the v1 domain tag and layout, which is not the message the v2 signature
    /// was ever computed over. This test cannot detect a downgrade path that
    /// bypasses `verify()` entirely (e.g. a caller that trusts a manifest
    /// without calling it); it only proves `verify()` itself rejects the
    /// stripped manifest.
    #[test]
    fn a_downgraded_v2_manifest_does_not_verify() -> TestResult {
        let founder = signer(1)?;
        let recovery_key = signer(9)?.verifying_key();
        let manifest = TeamManifest::create_signed_with_recovery(
            &founder,
            "team".to_owned(),
            members(&[1, 2])?,
            0,
            Some(recovery_key),
        );
        assert!(
            manifest.verify(),
            "the genuine v2 manifest verifies before any tampering"
        );

        let mut downgraded = manifest.clone();
        downgraded.recovery_key = None;
        assert!(
            !downgraded.verify(),
            "a v2 manifest with its recovery_key stripped, but the ORIGINAL v2 \
             signature kept, must fail verification — accepting it would let \
             anyone who can only DELETE a field (no forgery needed) silently \
             discard the authorization root a founder committed to"
        );
        Ok(())
    }

    /// Hand-assembled expected v1 `signing_bytes` layout, built WITHOUT calling
    /// `push_framed` or `signing_bytes` — an independent re-derivation of the
    /// layout `signing_bytes`'s doc comment describes (domain tag, framed team,
    /// framed member count + members, raw LE version, framed founder, raw
    /// founder key), so a regression in the real implementation cannot pass by
    /// silently agreeing with itself. Comparing two calls into the SAME
    /// production code path (as a prior version of this test did) can never
    /// fail on any implementation; this can.
    fn expected_v1_signing_bytes(
        team: &str,
        member_set: &BTreeSet<Ss58>,
        version: u64,
        founder: &Ss58,
        founder_key: &crate::oplog::VerifyingKey,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(super::MANIFEST_DOMAIN);

        let team_bytes = team.as_bytes();
        buf.extend_from_slice(
            &u64::try_from(team_bytes.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        buf.extend_from_slice(team_bytes);

        buf.extend_from_slice(
            &u64::try_from(member_set.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        for member in member_set {
            let bytes = member.as_str().as_bytes();
            buf.extend_from_slice(&u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());
            buf.extend_from_slice(bytes);
        }

        buf.extend_from_slice(&version.to_le_bytes());

        let founder_bytes = founder.as_str().as_bytes();
        buf.extend_from_slice(
            &u64::try_from(founder_bytes.len())
                .unwrap_or(u64::MAX)
                .to_le_bytes(),
        );
        buf.extend_from_slice(founder_bytes);

        buf.extend_from_slice(founder_key.as_bytes());
        buf
    }

    #[test]
    fn recovery_free_manifest_is_bitwise_v1() -> TestResult {
        let founder = signer(1)?;
        let team = "team".to_owned();
        let member_set = members(&[1, 2])?;

        let manifest = TeamManifest::create_signed_legacy(
            &founder,
            team.clone(),
            member_set,
            0,
            None,
            super::ManifestPqFields::default(),
        );
        assert!(manifest.verify(), "the legacy v1 layout still verifies");

        assert!(
            manifest.recovery_key.is_none(),
            "a None recovery key is stored as None"
        );

        // The discriminating check: an independently reassembled v1 layout,
        // not a comparison against `create_signed`'s own delegated call into
        // the identical code path (which cannot detect a v1 layout change).
        let expected = expected_v1_signing_bytes(
            &team,
            &manifest.members,
            0,
            &manifest.founder,
            &manifest.founder_key,
        );
        assert_eq!(
            manifest.signing_bytes(),
            expected,
            "a None recovery key must sign under the exact v1 byte layout, independently reassembled"
        );
        assert!(
            manifest.signing_bytes().starts_with(super::MANIFEST_DOMAIN),
            "a None recovery key keeps the v1 domain tag"
        );

        let json = serde_json::to_string(&manifest)?;
        assert!(
            !json.contains("recovery_key"),
            "a None recovery key must not serialize a recovery_key field at all: {json}"
        );
        Ok(())
    }

    #[test]
    fn tampered_recovery_key_breaks_the_signature() -> TestResult {
        let founder = signer(1)?;
        let recovery_key = signer(9)?.verifying_key();
        let other_recovery_key = signer(10)?.verifying_key();
        let manifest = TeamManifest::create_signed_with_recovery(
            &founder,
            "team".to_owned(),
            members(&[1, 2])?,
            0,
            Some(recovery_key),
        );
        assert!(manifest.verify(), "the genuine recovery manifest verifies");

        let mut tampered = manifest.clone();
        tampered.recovery_key = Some(other_recovery_key);
        assert!(
            !tampered.verify(),
            "swapping the named recovery key without re-signing must break verification, \
             because the recovery key rides inside the signed bytes"
        );
        Ok(())
    }

    #[test]
    fn recovery_key_round_trips_through_json() -> TestResult {
        // The brief's three tests exercise the None direction's JSON shape
        // (field absent) but not a full serialize/deserialize round trip on
        // the Some side. Close that gap directly: a named recovery key must
        // survive a JSON round trip byte-for-byte and the reloaded manifest
        // must still verify, exactly like every other signed field.
        let founder = signer(1)?;
        let recovery_key = signer(9)?.verifying_key();
        let manifest = TeamManifest::create_signed_with_recovery(
            &founder,
            "team".to_owned(),
            members(&[1, 2])?,
            0,
            Some(recovery_key),
        );

        let json = serde_json::to_string(&manifest)?;
        assert!(
            json.contains("\"recovery_key\""),
            "a Some recovery key must be present in the JSON: {json}"
        );
        let reloaded: TeamManifest = serde_json::from_str(&json)?;
        assert_eq!(
            reloaded, manifest,
            "a recovery-key manifest round-trips through JSON unchanged"
        );
        assert_eq!(
            reloaded.recovery_key,
            Some(recovery_key),
            "the recovery key itself survives the round trip"
        );
        assert!(
            reloaded.verify(),
            "the reloaded recovery-key manifest still verifies"
        );
        Ok(())
    }

    /// A manifest whose `founder_key` is the Ristretto identity point (32 zero
    /// bytes), carrying the signature anyone can forge under it: 64 zero bytes
    /// with schnorrkel's marker bit (byte 63 = `0x80`) set. The marker bit is
    /// cleared before the scalar is parsed, so `s` reads as zero and the Schnorr
    /// verification equation degenerates to `R == s*G` — satisfied for ANY
    /// message. No private key exists or was used.
    ///
    /// [`crate::oplog::verify`] now screens this key out, so
    /// [`TeamManifest::verify`] REJECTS these — the tests below assert that, since
    /// it is the outermost line of defence. They still drive the election with
    /// them (planted objects, and `elect_live` inputs that bypass verification
    /// entirely) because the election treats `founder_key` and `recovery_key` as
    /// authorization roots and must be safe on its own.
    fn forged_identity_point_manifest(
        team: &str,
        version: u64,
    ) -> Result<TeamManifest, Box<dyn std::error::Error>> {
        let founder_key = VerifyingKey::new([0u8; 32]);
        let mut sig = [0u8; 64];
        sig[63] = 0x80;

        Ok(TeamManifest {
            team: team.to_owned(),
            members: members(&[1, 2])?,
            version,
            founder: crate::identity::ss58_encode(&founder_key, NetworkPrefix::HIPPIUS),
            founder_key,
            recovery_key: None,
            sig: Signature::new(sig),
            recovery_mldsa65: None,
            member_pq_keys: std::collections::BTreeMap::new(),
            pq_signature: None,
            format: None,
            member_enc_keys: std::collections::BTreeMap::new(),
            retires_v2_wraps: false,
            epoch_versions: std::collections::BTreeMap::new(),
        })
    }

    #[tokio::test]
    async fn recovery_key_can_advance_the_chain_to_a_new_founder() -> TestResult {
        // What a recovery key is FOR: the founder's signing key is lost, and the
        // team must move on without abandoning its namespace. Version 1 (signed
        // by the founder) NAMES the recovery key; version 2 is signed BY that
        // key, which becomes the new founder and names a fresh recovery key of
        // its own so the escape hatch stays open.
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
        let founder = signer(1)?;
        let recovery = signer(9)?;
        let next_recovery = signer(10)?;

        let v1 = TeamManifest::create_signed_with_recovery(
            &founder,
            "team".to_owned(),
            members(&[1, 2])?,
            1,
            Some(recovery.verifying_key()),
        );
        let v2 = TeamManifest::create_signed_with_recovery(
            &recovery,
            "team".to_owned(),
            members(&[2])?,
            2,
            Some(next_recovery.verifying_key()),
        );
        publish_manifest(blob.as_ref(), &v1).await?;
        publish_manifest(blob.as_ref(), &v2).await?;

        let loaded = load_manifest(blob.as_ref(), "team", None)
            .await?
            .ok_or("expected the recovered manifest to load")?;
        assert_eq!(
            loaded.version, 2,
            "the recovery key's manifest advances the chain past the lost founder's"
        );
        assert_eq!(
            loaded.founder,
            recovery.author_ss58(),
            "the recovery identity becomes the new founder"
        );
        assert!(
            !loaded.members.contains(&founder.author_ss58()),
            "recovery may evict the lost identity: the old founder is no longer a member"
        );
        Ok(())
    }

    #[tokio::test]
    async fn unauthorized_key_cannot_advance_the_chain() -> TestResult {
        // The seizure the chain rule exists to stop: a random keypair publishes a
        // HIGHER version that is perfectly self-consistent — it verifies, and it
        // names this team. It is neither the live founder's key nor the recovery
        // key the live manifest names, so it is skipped (and never fatal).
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
        let founder = signer(1)?;
        let recovery = signer(9)?;
        let attacker = signer(3)?;

        let v1 = TeamManifest::create_signed_with_recovery(
            &founder,
            "team".to_owned(),
            members(&[1, 2])?,
            1,
            Some(recovery.verifying_key()),
        );
        let v2 = TeamManifest::create_signed(&attacker, "team".to_owned(), members(&[3])?, 2);
        assert!(v2.verify(), "the attacker's manifest verifies in isolation");
        publish_manifest(blob.as_ref(), &v1).await?;
        publish_manifest(blob.as_ref(), &v2).await?;

        let loaded = load_manifest(blob.as_ref(), "team", None)
            .await?
            .ok_or("the founder's manifest must still load (a seizure attempt is never fatal)")?;
        assert_eq!(
            loaded.version, 1,
            "an unauthorized higher version does not advance the chain"
        );
        assert_eq!(
            loaded.founder,
            founder.author_ss58(),
            "the founder is unchanged; the attacker's key was authorized by nothing"
        );
        Ok(())
    }

    #[tokio::test]
    async fn chain_rule_without_recovery_matches_today() -> TestResult {
        // Every manifest here names NO recovery key, so the chain walk must be
        // indistinguishable from the pre-chain rule: the genesis founder's
        // highest version wins and a foreign founder's manifest is skipped.
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
        let founder = signer(1)?;
        let stranger = signer(2)?;

        for version in 0..=2 {
            let manifest =
                TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1])?, version);
            publish_manifest(blob.as_ref(), &manifest).await?;
        }
        let foreign = TeamManifest::create_signed(&stranger, "team".to_owned(), members(&[2])?, 3);
        publish_manifest(blob.as_ref(), &foreign).await?;

        let loaded = load_manifest(blob.as_ref(), "team", None)
            .await?
            .ok_or("expected the genesis founder's manifest to load")?;
        assert_eq!(
            loaded.version, 2,
            "the genesis founder's highest version is live, exactly as before the chain rule"
        );
        assert_eq!(
            loaded.founder,
            founder.author_ss58(),
            "the foreign founder's higher version is skipped, exactly as before"
        );
        Ok(())
    }

    #[tokio::test]
    async fn pinned_founder_anchors_the_chain_start() -> TestResult {
        // The pin guarantee, restated over the chain walk. The attacker owns the
        // genesis object (version 0) and names THEIR OWN recovery key in it, then
        // publishes a later version signed by that recovery key. Pinned to the
        // real founder, the chain anchors on the real founder's LOWEST manifest,
        // so neither the attacker's genesis nor the recovery key it names is ever
        // in the chain — a recovery key confers authority only from a manifest
        // that is actually live.
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
        let real = signer(1)?;
        let attacker = signer(2)?;
        let attacker_recovery = signer(4)?;
        let real_ss58 = real.author_ss58();

        let attacker_v0 = TeamManifest::create_signed_with_recovery(
            &attacker,
            "team".to_owned(),
            members(&[2])?,
            0,
            Some(attacker_recovery.verifying_key()),
        );
        let real_v1 = TeamManifest::create_signed(&real, "team".to_owned(), members(&[1])?, 1);
        let real_v2 = TeamManifest::create_signed(&real, "team".to_owned(), members(&[1, 3])?, 2);
        let attacker_v3 =
            TeamManifest::create_signed(&attacker_recovery, "team".to_owned(), members(&[4])?, 3);

        publish_manifest(blob.as_ref(), &attacker_v0).await?;
        publish_manifest(blob.as_ref(), &real_v1).await?;
        publish_manifest(blob.as_ref(), &real_v2).await?;
        publish_manifest(blob.as_ref(), &attacker_v3).await?;

        let pinned = load_manifest(blob.as_ref(), "team", Some(&real_ss58))
            .await?
            .ok_or("the pinned founder's manifest must load")?;
        assert_eq!(
            pinned.version, 2,
            "the chain anchors on the pinned founder's lowest version and walks to their highest"
        );
        assert_eq!(
            pinned.founder, real_ss58,
            "the attacker's genesis never anchors the chain"
        );
        Ok(())
    }

    #[tokio::test]
    async fn identity_point_founder_is_never_a_valid_manifest() -> TestResult {
        // A manifest that needs NO key material at all: the Ristretto identity
        // point as founder_key plus a hand-typed signature. It passes
        // `verify()`, so signature verification alone cannot keep it out of the
        // bucket's trusted set — the load rule must reject the key by value or
        // an attacker seizes a team without owning a keypair.
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
        let forged = forged_identity_point_manifest("team", 0)?;
        assert!(
            !forged.verify(),
            "oplog::verify screens the identity point, so the forgery no longer even verifies"
        );
        blob.put(&manifest_key("team", 0), serde_json::to_vec(&forged)?)
            .await?;

        assert!(
            load_manifest(blob.as_ref(), "team", None).await?.is_none(),
            "an identity-point founder key must never anchor a chain: the team reads open, not seized"
        );
        Ok(())
    }

    #[tokio::test]
    async fn identity_point_recovery_key_cannot_advance_the_chain() -> TestResult {
        // The foot-gun the recovery-key guard exists for: a founder names the
        // identity point as their recovery key (by accident, or because an
        // attacker supplied the "key"). ANYONE can then mint a manifest signed by
        // "that key", so honouring it would hand the team to the first passer-by.
        // The election rule must treat a named identity-point recovery key as no
        // recovery key at all.
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
        let founder = signer(1)?;
        let v0 = TeamManifest::create_signed_with_recovery(
            &founder,
            "team".to_owned(),
            members(&[1, 2])?,
            0,
            Some(VerifyingKey::new([0u8; 32])),
        );
        publish_manifest(blob.as_ref(), &v0).await?;

        let forged = forged_identity_point_manifest("team", 1)?;
        assert!(
            !forged.verify(),
            "the forged takeover manifest is refused at the signature layer too"
        );
        blob.put(&manifest_key("team", 1), serde_json::to_vec(&forged)?)
            .await?;

        let loaded = load_manifest(blob.as_ref(), "team", None)
            .await?
            .ok_or("the founder's manifest must still load")?;
        assert_eq!(
            loaded.version, 0,
            "an identity-point recovery key authorizes nothing; the forged takeover is skipped"
        );
        assert_eq!(
            loaded.founder,
            founder.author_ss58(),
            "the founder is unchanged"
        );
        Ok(())
    }

    #[test]
    fn trusted_recovery_key_refuses_the_identity_point() -> TestResult {
        // The braces half of the identity-point guard, unit-tested where it can
        // be OBSERVED. Through `load_manifest` this check is masked: the only
        // candidate that could ever match an identity-point recovery key is one
        // whose own founder_key is the identity point, which two earlier screens
        // already reject. Testing the helper directly is the only way to prove
        // this layer works rather than merely being unreachable today.
        let founder = signer(1)?;
        let named = TeamManifest::create_signed_with_recovery(
            &founder,
            "team".to_owned(),
            members(&[1])?,
            0,
            Some(signer(9)?.verifying_key()),
        );
        assert_eq!(
            named.trusted_recovery_key(),
            Some(&signer(9)?.verifying_key()),
            "a genuine recovery key is reported as-is"
        );

        let degenerate = TeamManifest::create_signed_with_recovery(
            &founder,
            "team".to_owned(),
            members(&[1])?,
            0,
            Some(VerifyingKey::new([0u8; 32])),
        );
        assert!(
            degenerate.trusted_recovery_key().is_none(),
            "a named identity point must be reported as NO recovery key"
        );
        Ok(())
    }

    #[test]
    fn authorizes_provisioner_is_founder_or_trusted_recovery_only() -> TestResult {
        let founder = signer(1)?;
        let recovery = signer(2)?;
        let stranger = signer(3)?;
        let manifest = TeamManifest::create_signed_with_recovery(
            &founder,
            "team".to_owned(),
            members(&[1])?,
            0,
            Some(recovery.verifying_key()),
        );
        assert!(
            manifest.authorizes_provisioner(&founder.verifying_key()),
            "the founder is an authorized provisioner"
        );
        assert!(
            manifest.authorizes_provisioner(&recovery.verifying_key()),
            "the named trusted recovery key is an authorized provisioner"
        );
        assert!(
            !manifest.authorizes_provisioner(&stranger.verifying_key()),
            "a stranger is not an authorized provisioner"
        );

        let identity_point = TeamManifest::create_signed_with_recovery(
            &founder,
            "team".to_owned(),
            members(&[1])?,
            0,
            Some(VerifyingKey::new([0u8; 32])),
        );
        assert!(
            !identity_point.authorizes_provisioner(&VerifyingKey::new([0u8; 32])),
            "the Ristretto identity point is never an authorized provisioner"
        );
        Ok(())
    }

    #[test]
    fn elect_live_rejects_an_identity_point_candidate() -> TestResult {
        // `elect_live`'s own screen, proven without `load_manifest`'s help: hand
        // the walk a candidate whose founder_key is the identity point AND whose
        // key matches the recovery key the live manifest names — the strongest
        // input an attacker could construct — and it must still not be elected.
        let founder = signer(1)?;
        let live = TeamManifest::create_signed_with_recovery(
            &founder,
            "team".to_owned(),
            members(&[1])?,
            0,
            Some(VerifyingKey::new([0u8; 32])),
        );
        let forged = forged_identity_point_manifest("team", 1)?;

        let elected = elect_live(vec![live, forged], &founder.author_ss58())
            .ok_or("the founder's own manifest must still be elected")?;
        assert_eq!(
            elected.version, 0,
            "a candidate whose founder key is the identity point is never elected"
        );
        Ok(())
    }

    #[test]
    fn elect_live_ignores_a_recovery_key_the_live_manifest_no_longer_names() -> TestResult {
        // Recovery authority is held by the LIVE manifest, not inherited down the
        // chain: the founder names R at v0, then republishes at v1 WITHOUT naming
        // it. R's v2 must no longer chain — this is how a compromised recovery
        // key gets retired.
        let founder = signer(1)?;
        let recovery = signer(9)?;
        let v0 = TeamManifest::create_signed_with_recovery(
            &founder,
            "team".to_owned(),
            members(&[1])?,
            0,
            Some(recovery.verifying_key()),
        );
        let v1 = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1])?, 1);
        let v2 = TeamManifest::create_signed(&recovery, "team".to_owned(), members(&[9])?, 2);

        let elected = elect_live(vec![v0, v1, v2], &founder.author_ss58())
            .ok_or("the founder's chain must still elect")?;
        assert_eq!(
            elected.version, 1,
            "a recovery key retired by the live manifest authorizes nothing"
        );
        Ok(())
    }

    #[test]
    fn elect_live_needs_a_strictly_higher_version_to_advance() -> TestResult {
        // Versions are unique per object KEY, but the bucket may hold an off-key
        // object carrying a duplicate signed version. The link already accepted
        // must not be displaced by a same-version rival, even one the live
        // manifest would otherwise authorize (here: the founder's own key).
        let founder = signer(1)?;
        let one = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1])?, 0);
        let two = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 3])?, 0);
        // Which of the two anchors is fixed by content alone; the other is
        // never a successor of it, in either input order.
        let (anchor, rival) = if super::election_key(&one) < super::election_key(&two) {
            (one, two)
        } else {
            (two, one)
        };

        for valid in [
            vec![anchor.clone(), rival.clone()],
            vec![rival.clone(), anchor.clone()],
        ] {
            let elected =
                elect_live(valid, &founder.author_ss58()).ok_or("the anchor must be elected")?;
            assert_eq!(
                elected, anchor,
                "a same-version rival does not displace the link already accepted"
            );
        }
        Ok(())
    }

    /// `signer` without its ML-DSA key: what a release before hybrid
    /// signatures, or an attacker holding only a forged sr25519 key, signs.
    struct ClassicalOnly<'a>(&'a Sr25519Signer);

    impl Signer for ClassicalOnly<'_> {
        fn sign(&self, msg: &[u8]) -> crate::oplog::Signature {
            self.0.sign(msg)
        }
        fn verifying_key(&self) -> crate::oplog::VerifyingKey {
            self.0.verifying_key()
        }
        fn author_ss58(&self) -> Ss58 {
            self.0.author_ss58()
        }
    }

    /// A manifest as a release before hybrid signatures wrote it: the legacy
    /// layout, classical signature only. Such a manifest still verifies, so
    /// it is what a forged sr25519 signature can produce.
    fn classical_signed(
        signer: &Sr25519Signer,
        team: String,
        members: BTreeSet<Ss58>,
        version: u64,
    ) -> TeamManifest {
        TeamManifest::create_signed_legacy(
            &ClassicalOnly(signer),
            team,
            members,
            version,
            None,
            super::ManifestPqFields::default(),
        )
    }

    /// `manifest` with its post-quantum fields and hybrid signature stripped,
    /// keeping the classical signature.
    fn stripped(mut manifest: TeamManifest) -> TeamManifest {
        manifest.pq_signature = None;
        manifest.recovery_mldsa65 = None;
        manifest.member_pq_keys.clear();
        manifest
    }

    fn pq_fields_for(
        recovery: Option<&Sr25519Signer>,
        member_fps: &[(u8, &str)],
    ) -> Result<super::ManifestPqFields, Box<dyn std::error::Error>> {
        Ok(super::ManifestPqFields {
            recovery_mldsa65: recovery
                .and_then(|r| r.pq_signing_key().map(crate::PqSigningKey::public)),
            member_pq_keys: member_fps
                .iter()
                .map(|(seed, fp)| Ok((ss58_of(*seed)?, (*fp).to_owned())))
                .collect::<Result<_, Box<dyn std::error::Error>>>()?,
            ..super::ManifestPqFields::default()
        })
    }

    #[test]
    fn a_hybrid_manifest_verifies_and_its_pq_fields_are_signed() -> TestResult {
        let founder = signer(1)?;
        let recovery = signer(9)?;
        let manifest = TeamManifest::create_signed_hybrid(
            &founder,
            "team".to_owned(),
            members(&[1, 2])?,
            0,
            Some(recovery.verifying_key()),
            pq_fields_for(Some(&recovery), &[(2, "aa"), (3, "not a member")])?,
        );
        assert!(manifest.verify());
        assert!(manifest.pq_signature.is_some());
        assert!(manifest.recovery_mldsa65.is_some());
        assert_eq!(
            manifest.member_pq_keys.len(),
            1,
            "a fingerprint for a non-member is dropped"
        );
        assert!(
            !stripped(manifest.clone()).verify(),
            "a new-format manifest with its post-quantum fields stripped does not \
             verify: the classical signature commits to it being hybrid"
        );

        let mut tampered = manifest.clone();
        tampered.member_pq_keys.insert(ss58_of(2)?, "bb".to_owned());
        assert!(!tampered.verify(), "a member fingerprint is covered");
        let mut tampered = manifest.clone();
        tampered.recovery_mldsa65 = signer(8)?.pq_signing_key().map(crate::PqSigningKey::public);
        assert!(!tampered.verify(), "the recovery ML-DSA key is covered");
        let mut unsigned_fields = manifest.clone();
        unsigned_fields.pq_signature = None;
        assert!(
            !unsigned_fields.verify(),
            "post-quantum fields without the hybrid signature are refused"
        );
        let json = serde_json::to_string(&manifest)?;
        let back: TeamManifest = serde_json::from_str(&json)?;
        assert_eq!(back, manifest);
        Ok(())
    }

    #[test]
    fn a_hybrid_chain_needs_the_same_founder_ml_dsa_key() -> TestResult {
        let founder = signer(1)?;
        let anchor = founder.author_ss58();
        let v0 = classical_signed(&founder, "team".to_owned(), members(&[1])?, 0);
        let v1 = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 2])?, 1);
        // A classical founder-signed v2 after the chain went hybrid: what a
        // forged sr25519 signature produces.
        let forged_v2 = classical_signed(&founder, "team".to_owned(), members(&[1, 3])?, 2);
        let live =
            elect_live(vec![v0.clone(), v1.clone(), forged_v2], &anchor).ok_or("a chain elects")?;
        assert_eq!(live.version, 1, "the classical successor does not chain");

        // A classical chain may turn hybrid: v0 classical, v1 hybrid elects v1.
        let live = elect_live(vec![v0, v1.clone()], &anchor).ok_or("a chain elects")?;
        assert_eq!(live, v1);

        // Another ML-DSA key under the same sr25519 key does not continue it.
        let mut swapped =
            TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1])?, 2);
        let other = TeamManifest::create_signed(&signer(7)?, "team".to_owned(), members(&[1])?, 2);
        if let (Some(ours), Some(theirs)) = (swapped.pq_signature.as_mut(), other.pq_signature) {
            ours.mldsa65_public = theirs.mldsa65_public;
            ours.mldsa65 = theirs.mldsa65;
        }
        assert!(!super::pq_key_continues(
            v1.signer_pq_key_digest(),
            &swapped
        ));
        Ok(())
    }

    #[test]
    fn a_recovery_takeover_needs_the_named_recovery_ml_dsa_key() -> TestResult {
        let founder = signer(1)?;
        let recovery = signer(9)?;
        let anchor = founder.author_ss58();
        let v0 = TeamManifest::create_signed_hybrid(
            &founder,
            "team".to_owned(),
            members(&[1])?,
            0,
            Some(recovery.verifying_key()),
            pq_fields_for(Some(&recovery), &[])?,
        );
        let takeover = TeamManifest::create_signed(&recovery, "team".to_owned(), members(&[9])?, 1);
        let live = elect_live(vec![v0.clone(), takeover.clone()], &anchor).ok_or("elects")?;
        assert_eq!(live, takeover, "the named recovery key takes over");

        let forged = classical_signed(&recovery, "team".to_owned(), members(&[9])?, 1);
        let live = elect_live(vec![v0, forged], &anchor).ok_or("elects")?;
        assert_eq!(
            live.version, 0,
            "a classical takeover does not chain once a key is named"
        );
        Ok(())
    }

    #[test]
    fn a_pinned_founder_ml_dsa_key_drops_the_founders_other_manifests() -> TestResult {
        let founder = signer(1)?;
        let anchor = founder.author_ss58();
        let pin = founder
            .pq_signing_key()
            .map(|key| crate::pq_key_digest(&key.public()))
            .ok_or("the signer has an ML-DSA key")?;
        let v0 = classical_signed(&founder, "team".to_owned(), members(&[1])?, 0);
        let v1 = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 2])?, 1);
        // What a forged sr25519 signature produces: a classical manifest by
        // the founder above its first hybrid one.
        let forged_v2 = classical_signed(&founder, "team".to_owned(), members(&[1, 3])?, 2);
        let mut valid = vec![v0.clone(), v1.clone(), forged_v2];
        super::screen_founder_pq_pin(&mut valid, Some(&anchor), Some(&pin));
        assert_eq!(
            valid,
            vec![v0.clone(), v1.clone()],
            "the classical history below the first pinned manifest stays; above it, a \
             classical manifest is dropped"
        );
        assert_eq!(elect_live(valid, &anchor), Some(v1));

        let mut other_pin = pin;
        other_pin[0] ^= 1;
        let mut valid = vec![v0];
        super::screen_founder_pq_pin(&mut valid, Some(&anchor), Some(&other_pin));
        assert!(valid.is_empty(), "nothing anchors on the wrong key");
        Ok(())
    }

    #[test]
    fn founder_signed_beats_recovery_signed_at_the_same_version() -> TestResult {
        // The takeover a listing-order tie-break would have allowed, with NO
        // delete access and against a PINNED founder.
        //
        // The genesis names recovery key R0. R0 is later compromised, but the
        // founder retires it at v2. The attacker cannot delete anything — so
        // instead they sign their OWN version 1 with R0 and plant it under a
        // non-canonical object key that lists BEFORE every real one. If
        // first-examined won, the walk would take the attacker's v1 at live=v0,
        // and the genuine v1 (and with it v2's retirement, and everything after)
        // would fail to chain: permanent seizure.
        //
        // Authority-ordered election defeats it: at version 1 the founder's own
        // signature outranks anything the recovery key signs, whatever the order.
        let founder = signer(1)?;
        let compromised = signer(9)?;
        let anchor = TeamManifest::create_signed_with_recovery(
            &founder,
            "team".to_owned(),
            members(&[1])?,
            0,
            Some(compromised.verifying_key()),
        );
        let genuine_v1 = TeamManifest::create_signed_with_recovery(
            &founder,
            "team".to_owned(),
            members(&[1, 2])?,
            1,
            Some(compromised.verifying_key()),
        );
        // The retirement: v2 names a different recovery key.
        let retiring_v2 = TeamManifest::create_signed_with_recovery(
            &founder,
            "team".to_owned(),
            members(&[1, 2])?,
            2,
            Some(signer(10)?.verifying_key()),
        );
        let attacker_v1 =
            TeamManifest::create_signed(&compromised, "team".to_owned(), members(&[9])?, 1);

        // Both orders: the attacker controls listing order, so neither may decide
        // the outcome.
        let orders = [
            vec![
                anchor.clone(),
                attacker_v1.clone(),
                genuine_v1.clone(),
                retiring_v2.clone(),
            ],
            vec![
                anchor.clone(),
                genuine_v1.clone(),
                attacker_v1.clone(),
                retiring_v2.clone(),
            ],
        ];
        for valid in orders {
            let elected = elect_live(valid, &founder.author_ss58())
                .ok_or("the founder's chain must still elect")?;
            assert_eq!(
                elected.version, 2,
                "the chain must reach the retiring manifest regardless of listing order"
            );
            assert_eq!(
                elected.founder,
                founder.author_ss58(),
                "a recovery-signed rival must never outrank the founder's own manifest at one version"
            );
            assert_eq!(
                elected.trusted_recovery_key(),
                Some(&signer(10)?.verifying_key()),
                "the retirement took effect: the compromised key is no longer named"
            );
        }
        Ok(())
    }

    /// The residual the authority tie-break did NOT cover, exercised as the
    /// full attack it enables: a same-version tie WITHIN one authority class.
    ///
    /// The founder names recovery key R1, then later retires it by naming R2.
    /// While that retirement was published AT THE SAME VERSION (the old
    /// `publish_recovery_key` behaviour), the bucket briefly held — and any
    /// bucket reader could save — the pre-retirement manifest object naming
    /// R1. Both manifests are signed by the SAME founder key at the SAME
    /// version, so the authority tie-break cannot separate them.
    ///
    /// A write-only attacker replays the saved object under a non-canonical
    /// key that lists FIRST (`!` sorts below `0`), then publishes their own
    /// manifest signed by the leaked R1 at the next version. If listing order
    /// decided the tie, the replayed object would anchor the chain, the
    /// retirement would be discarded, and R1 would be elected: permanent
    /// takeover from write access alone, against a PINNED founder.
    #[tokio::test]
    async fn a_replayed_pre_retirement_manifest_cannot_resurrect_a_retired_key() -> TestResult {
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
        let founder = signer(1)?;
        let leaked = signer(9)?;
        let fresh = signer(10)?;

        // What the bucket held before the retirement, and what the attacker saved.
        let pre_retirement = TeamManifest::create_signed_with_recovery(
            &founder,
            "team".to_owned(),
            members(&[1, 2])?,
            0,
            Some(leaked.verifying_key()),
        );
        // The retirement itself, at the canonical key for version 0.
        let retirement = TeamManifest::create_signed_with_recovery(
            &founder,
            "team".to_owned(),
            members(&[1, 2])?,
            0,
            Some(fresh.verifying_key()),
        );
        publish_manifest(blob.as_ref(), &retirement).await?;

        // The replay: the saved object, under an attacker-chosen key that sorts
        // ahead of every canonical zero-padded one.
        blob.put("team/_manifest/!a", serde_json::to_vec(&pre_retirement)?)
            .await?;
        // The takeover manifest, signed by the leaked key the replay re-names.
        let takeover = TeamManifest::create_signed(&leaked, "team".to_owned(), members(&[9])?, 1);
        publish_manifest(blob.as_ref(), &takeover).await?;

        let founder_ss58 = founder.author_ss58();
        for pin in [None, Some(&founder_ss58)] {
            let live = load_manifest(blob.as_ref(), "team", pin)
                .await?
                .ok_or("the founder's chain must still elect")?;
            assert_eq!(
                live.founder, founder_ss58,
                "a replayed manifest must never hand the team to the leaked recovery key"
            );
            assert_eq!(
                live.trusted_recovery_key(),
                Some(&fresh.verifying_key()),
                "the retirement governs: the leaked key is no longer named"
            );
            assert!(
                !live.members.contains(&ss58_of(9)?),
                "the takeover manifest's membership must never take effect"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_manifest_off_its_canonical_key_is_not_a_candidate_at_all() -> TestResult {
        // The object-key binding on its own, isolated from any tie: a
        // perfectly genuine, founder-signed, higher-version manifest that
        // simply is not stored where its own signed `version` says it belongs.
        //
        // The bucket does not get to decide where a manifest lives. Honouring
        // an off-key object is what lets a write-only attacker re-present any
        // manifest they ever saw, at any moment they choose, and that primitive
        // has to be gone entirely rather than merely out-ranked.
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
        let founder = signer(1)?;
        let v0 = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1])?, 0);
        let v1 = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 2])?, 1);
        publish_manifest(blob.as_ref(), &v0).await?;

        // Same bytes `publish_manifest` would have written, at a key it never
        // would have chosen.
        blob.put("team/_manifest/zzz", serde_json::to_vec(&v1)?)
            .await?;

        let live = load_manifest(blob.as_ref(), "team", None)
            .await?
            .ok_or("the genesis must still elect")?;
        assert_eq!(
            live.version, 0,
            "an off-key manifest never enters the election, however valid it is"
        );
        assert!(
            !live.members.contains(&ss58_of(2)?),
            "and its contents never take effect"
        );
        Ok(())
    }

    #[test]
    fn elect_live_breaks_a_same_authority_tie_by_content_not_by_listing_order() -> TestResult {
        // Object keys are attacker-chosen, so listing order is attacker-chosen,
        // so no election may read it — including WITHIN one authority class,
        // where the founder-beats-recovery rank has nothing to say. Feed the
        // walk the same four manifests in two orders (rivals at the ANCHOR
        // version and at a WALKED version, all signed by the same founder key)
        // and demand one identical answer.
        let founder = signer(1)?;
        let anchor_a = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1])?, 0);
        let anchor_b =
            TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 2])?, 0);
        let next_a = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 3])?, 1);
        let next_b = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 4])?, 1);

        let forward = vec![
            anchor_a.clone(),
            anchor_b.clone(),
            next_a.clone(),
            next_b.clone(),
        ];
        let reversed = vec![next_b, next_a, anchor_b, anchor_a];

        let from_forward =
            elect_live(forward, &founder.author_ss58()).ok_or("the chain must elect")?;
        let from_reversed =
            elect_live(reversed, &founder.author_ss58()).ok_or("the chain must elect")?;
        assert_eq!(
            from_forward, from_reversed,
            "the election must be a function of the manifests, not of the order they arrived in"
        );
        Ok(())
    }

    #[test]
    fn elect_live_rejection_does_not_consume_the_version_slot() -> TestResult {
        // Denial-of-service resistance in the walk: an attacker cannot SQUAT the
        // version the founder's next manifest will use. A rejected candidate does
        // not advance the live cursor, so the legitimate manifest at that same
        // version is still strictly greater and is still accepted — examined
        // second here, because a stable sort preserves the attacker-first order.
        let founder = signer(1)?;
        let attacker = signer(3)?;
        let anchor = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1])?, 0);
        let squatter = TeamManifest::create_signed(&attacker, "team".to_owned(), members(&[3])?, 1);
        let genuine =
            TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 2])?, 1);

        let elected = elect_live(vec![anchor, squatter, genuine], &founder.author_ss58())
            .ok_or("the founder's chain must still elect")?;
        assert_eq!(
            elected.version, 1,
            "the founder's manifest is still accepted at the squatted version"
        );
        assert_eq!(
            elected.founder,
            founder.author_ss58(),
            "the squatter is rejected without blocking the genuine link"
        );
        Ok(())
    }

    #[test]
    fn elect_live_without_an_anchor_is_none() -> TestResult {
        // No manifest by the anchor founder means no chain to walk: the team
        // reads open rather than electing whoever else happens to be present.
        let founder = signer(1)?;
        let stranger = ss58_of(2)?;
        let manifest = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1])?, 0);

        assert!(
            elect_live(vec![manifest], &stranger).is_none(),
            "a chain that never starts elects nobody"
        );
        Ok(())
    }

    /// Every member a manifest the live founder key signed for this team ever
    /// listed is counted, and nothing else: a manifest another key signed
    /// lists nobody, however well-formed. The epoch-0 removal warning in
    /// `doctor` reads this set, so a missed member hides an unrotated removal
    /// and an extra one names a removal that never happened.
    #[tokio::test]
    async fn members_ever_listed_counts_only_the_founder_keys_manifests() -> TestResult {
        const TEAM: &str = "clientx";
        let founder = Sr25519Signer::from_seed_with_prefix(&[31_u8; 32], NetworkPrefix::HIPPIUS)?;
        let rogue = Sr25519Signer::from_seed_with_prefix(&[32_u8; 32], NetworkPrefix::HIPPIUS)?;
        let removed = Sr25519Signer::from_seed_with_prefix(&[33_u8; 32], NetworkPrefix::HIPPIUS)?;
        let planted = Sr25519Signer::from_seed_with_prefix(&[34_u8; 32], NetworkPrefix::HIPPIUS)?;
        let blob = MemoryBlobStore::default();

        let before = BTreeSet::from([removed.author_ss58()]);
        let v0 = TeamManifest::create_signed(&founder, TEAM.to_owned(), before, 0);
        let live = TeamManifest::create_signed(&founder, TEAM.to_owned(), BTreeSet::new(), 1);
        let not_the_founders = BTreeSet::from([planted.author_ss58()]);
        let forged = TeamManifest::create_signed(&rogue, TEAM.to_owned(), not_the_founders, 2);
        for manifest in [&v0, &live, &forged] {
            publish_manifest(&blob, manifest).await?;
        }

        let ever = super::members_ever_listed(&blob, TEAM, &live).await?;
        assert_eq!(ever, live.members.union(&v0.members).cloned().collect());
        Ok(())
    }

    /// Only a key `publish_manifest` could have written (the prefix and exactly
    /// twenty ASCII digits) is a manifest candidate: anything else under the
    /// prefix is never fetched, and never occupies a version.
    #[tokio::test]
    async fn a_non_canonical_manifest_key_is_never_fetched_and_occupies_no_version() -> TestResult {
        let blob = crate::store::FetchRecordingBlob::default();
        let founder = signer(1)?;
        let v0 = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1])?, 0);
        publish_manifest(&blob, &v0).await?;
        let junk = [
            "team/_manifest/1",
            "team/_manifest/+0000000000000000001",
            "team/_manifest/00000000000000000002.bak",
            "team/_manifest/nested/00000000000000000003",
        ];
        for key in junk {
            blob.put(key, b"junk".to_vec()).await?;
        }

        let live = load_manifest(&blob, "team", None)
            .await?
            .ok_or("the genesis must still elect")?;
        assert_eq!(live.version, 0);
        super::load_valid_manifests_strict(&blob, "team").await?;
        super::members_ever_listed(&blob, "team", &live).await?;
        let fetched = blob.fetched();
        for key in junk {
            assert!(!fetched.iter().any(|got| got == key), "{key} was fetched");
        }
        assert!(fetched.iter().any(|got| *got == manifest_key("team", 0)));

        assert_eq!(
            super::next_free_manifest_version(&blob, "team", Some(0)).await?,
            1,
            "an unpadded `1` is not version 1's key, so version 1 is free"
        );
        Ok(())
    }

    /// The manifest read cap admits the largest manifest a founder can
    /// publish: a founder action refuses a chain that does not fit the
    /// confirmed-roster file, so no single published manifest is larger than
    /// [`crate::MAX_CONFIRMED_ROSTER_BYTES`]. Measured, a hybrid member with
    /// both commitments costs under 384 bytes, so the cap holds over 80 000
    /// members.
    #[test]
    fn the_manifest_read_cap_admits_every_publishable_manifest() -> TestResult {
        const { assert!(super::MAX_MANIFEST_OBJECT_BYTES >= crate::MAX_CONFIRMED_ROSTER_BYTES) };

        let founder = signer(1)?;
        let recovery = signer(2)?;
        let count: u16 = 2_000;
        let mut roster = BTreeSet::new();
        let mut member_pq_keys = std::collections::BTreeMap::new();
        let mut member_enc_keys = std::collections::BTreeMap::new();
        for n in 0..count {
            let mut seed = [7u8; 32];
            seed[..2].copy_from_slice(&n.to_le_bytes());
            let member =
                Sr25519Signer::from_seed_with_prefix(&seed, NetworkPrefix::HIPPIUS)?.author_ss58();
            member_pq_keys.insert(member.clone(), "f".repeat(64));
            member_enc_keys.insert(
                member.clone(),
                super::MemberEncCommitment {
                    keys: "e".repeat(64),
                    rekey: u64::MAX,
                },
            );
            roster.insert(member);
        }
        let manifest = TeamManifest::create_signed_hybrid(
            &founder,
            "team".to_owned(),
            roster,
            u64::MAX - 1,
            Some(recovery.verifying_key()),
            super::ManifestPqFields {
                recovery_mldsa65: recovery.pq_signing_key().map(crate::PqSigningKey::public),
                member_pq_keys,
                member_enc_keys,
                retires_v2_wraps: true,
                epoch_versions: std::collections::BTreeMap::new(),
                retires_classical_signatures: true,
            },
        );
        assert!(manifest.verify());
        assert!(
            manifest.pq_signature.is_some(),
            "the measured manifest is hybrid"
        );
        let bytes = serde_json::to_vec(&manifest)?.len();
        let per_member = bytes / usize::from(count);
        assert!(per_member < 384, "a hybrid member costs {per_member} bytes");
        assert!(
            per_member * 80_000 + 64 * 1024 < super::MAX_MANIFEST_OBJECT_BYTES,
            "80 000 hybrid members fit the read cap"
        );
        Ok(())
    }

    #[tokio::test]
    async fn every_manifest_read_is_capped_and_an_oversized_object_is_skipped() -> TestResult {
        let blob = crate::store::FetchRecordingBlob::default();
        let founder = signer(1)?;
        let v0 = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 2])?, 0);
        let v1 = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 3])?, 1);
        publish_manifest(&blob, &v0).await?;
        publish_manifest(&blob, &v1).await?;
        blob.oversized
            .lock()
            .map_err(|_| "poisoned")?
            .push(manifest_key("team", 1));

        let live = load_manifest(&blob, "team", None)
            .await?
            .ok_or("the readable genesis still elects")?;
        assert_eq!(live.version, 0, "the oversized v1 is skipped");
        let strict = super::load_valid_manifests_strict(&blob, "team").await?;
        assert_eq!(strict.valid.len(), 1, "the strict scan skips it too");
        let ever = super::members_ever_listed(&blob, "team", &live).await?;
        assert!(!ever.contains(&ss58_of(3)?), "nothing is read from it");

        assert!(
            blob.plain_gets.lock().map_err(|_| "poisoned")?.is_empty(),
            "no manifest read used the 512 MiB ceiling"
        );
        let capped = blob.capped_gets.lock().map_err(|_| "poisoned")?.clone();
        assert_eq!(capped.len(), 6, "three readers, two objects each");
        assert!(
            capped
                .iter()
                .all(|(_, cap)| *cap == super::MAX_MANIFEST_OBJECT_BYTES)
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_manifest_junk_verdict_spares_refetches_and_never_hides_a_valid_manifest()
    -> TestResult {
        let blob = crate::store::FetchRecordingBlob::default();
        let verdicts = super::ManifestVerdicts::default();
        let founder = signer(1)?;
        let v0 = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 2])?, 0);
        publish_manifest(&blob, &v0).await?;
        let junk_key = manifest_key("team", 1);
        blob.put(&junk_key, b"not a manifest".to_vec()).await?;
        let gets_of = |key: &str| {
            blob.capped_gets
                .lock()
                .map(|gets| gets.iter().filter(|(got, _)| got == key).count())
        };

        for _ in 0..3 {
            let valid = super::load_valid_manifests(&blob, "team", Some(&verdicts)).await?;
            assert_eq!(valid.len(), 1);
        }
        assert_eq!(
            gets_of(&junk_key).map_err(|_| "poisoned")?,
            1,
            "junk is fetched once"
        );

        // The founder's next publish skips the occupied version, so a key
        // holding junk never comes to hold an honest publish.
        let next = super::next_free_manifest_version(&blob, "team", Some(0)).await?;
        assert_eq!(next, 2);
        let v2 = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 3])?, 2);
        publish_manifest(&blob, &v2).await?;
        let valid = super::load_valid_manifests(&blob, "team", Some(&verdicts)).await?;
        assert!(
            valid.iter().any(|m| m.version == 2),
            "a new version is read at once"
        );

        // A valid manifest written over the junk key in place (a restore) is
        // read once the verdict expires, or at once after a clear.
        let v1 = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 4])?, 1);
        blob.put(&junk_key, serde_json::to_vec(&v1)?).await?;
        verdicts.age_for_test(crate::oplog::JUNK_VERDICT_TTL);
        let valid = super::load_valid_manifests(&blob, "team", Some(&verdicts)).await?;
        assert!(
            valid.iter().any(|m| m.version == 1),
            "an expired verdict is fetched again"
        );

        blob.put(&junk_key, b"junk again".to_vec()).await?;
        let _ = super::load_valid_manifests(&blob, "team", Some(&verdicts)).await?;
        blob.put(&junk_key, serde_json::to_vec(&v1)?).await?;
        verdicts.clear();
        let valid = super::load_valid_manifests(&blob, "team", Some(&verdicts)).await?;
        assert!(
            valid.iter().any(|m| m.version == 1),
            "a cleared verdict is fetched again"
        );
        Ok(())
    }

    /// The classical signature of a format-3 manifest commits to whether the
    /// manifest is hybrid, so stripping the post-quantum fields breaks it. A
    /// manifest in the older layout still verifies stripped (that signature
    /// was made before the commitment existed), and election prefers its
    /// hybrid twin whichever order the two are listed in.
    #[test]
    fn stripping_the_hybrid_signature_fails_format_3_and_loses_the_election() -> TestResult {
        let founder = signer(1)?;
        let anchor = founder.author_ss58();
        let current =
            TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1, 2])?, 0);
        assert_eq!(current.format, Some(super::MANIFEST_FORMAT_V3));
        assert!(current.verify() && !stripped(current).verify());

        let legacy = TeamManifest::create_signed_legacy(
            &founder,
            "team".to_owned(),
            members(&[1, 2])?,
            0,
            None,
            super::ManifestPqFields::default(),
        );
        let twin = stripped(legacy.clone());
        assert!(legacy.verify() && twin.verify());
        assert!(twin.same_signed_content(&legacy) && twin != legacy);
        for valid in [
            vec![twin.clone(), legacy.clone()],
            vec![legacy.clone(), twin.clone()],
        ] {
            assert_eq!(elect_live(valid, &anchor).as_ref(), Some(&legacy));
        }
        Ok(())
    }

    /// Two classical copies of one manifest that differ only in their
    /// (randomized) sr25519 signature still have a fixed order: the election
    /// never depends on the order the bucket lists them in.
    #[test]
    fn classical_twins_differing_only_in_signature_elect_the_same_copy() -> TestResult {
        let founder = signer(1)?;
        let anchor = founder.author_ss58();
        let first = classical_signed(&founder, "team".to_owned(), members(&[1, 2])?, 0);
        let second = classical_signed(&founder, "team".to_owned(), members(&[1, 2])?, 0);
        assert!(first.verify() && second.verify());
        assert_eq!(first.signing_bytes(), second.signing_bytes());
        assert_ne!(first.sig, second.sig, "sr25519 signatures are randomized");
        assert_ne!(super::election_key(&first), super::election_key(&second));

        let forward = elect_live(vec![first.clone(), second.clone()], &anchor);
        let backward = elect_live(vec![second, first], &anchor);
        assert!(forward.is_some());
        assert_eq!(forward, backward);
        Ok(())
    }

    /// A manifest naming a format this release does not know is skipped,
    /// never read under a layout it was not signed in; so is a format-less
    /// manifest carrying encryption-key commitments, which only format 3
    /// signs.
    #[test]
    fn an_unknown_format_or_an_unsigned_commitment_is_refused() -> TestResult {
        let founder = signer(1)?;
        let manifest = TeamManifest::create_signed(&founder, "team".to_owned(), members(&[1])?, 0);
        let key = manifest_key("team", 0);

        let mut newer = manifest.clone();
        newer.format = Some(super::MANIFEST_FORMAT_V4 + 1);
        assert!(!newer.verify());
        let bytes = serde_json::to_vec(&newer)?;
        assert!(super::validate_manifest_bytes("team", &key, &bytes).is_none());
        let bytes = serde_json::to_vec(&manifest)?;
        assert!(super::validate_manifest_bytes("team", &key, &bytes).is_some());

        let legacy = TeamManifest::create_signed_legacy(
            &founder,
            "team".to_owned(),
            members(&[1])?,
            0,
            None,
            super::ManifestPqFields::default(),
        );
        assert!(legacy.verify());
        let mut committing = legacy.clone();
        committing
            .member_enc_keys
            .insert(founder.author_ss58(), commit("aa", 0));
        assert!(
            !committing.verify(),
            "commitments outside format 3 are unsigned"
        );
        let mut retiring = legacy;
        retiring.retires_v2_wraps = true;
        assert!(
            !retiring.verify(),
            "a retire marker outside format 3 is unsigned"
        );
        Ok(())
    }

    fn commit(keys: &str, rekey: u64) -> super::MemberEncCommitment {
        super::MemberEncCommitment {
            keys: keys.to_owned(),
            rekey,
        }
    }

    /// A format-3 manifest committing member 2 to `keys` at `rekey`.
    fn committing(
        founder: &Sr25519Signer,
        version: u64,
        keys: &str,
        rekey: u64,
        retires_v2_wraps: bool,
    ) -> Result<TeamManifest, Box<dyn std::error::Error>> {
        Ok(TeamManifest::create_signed_hybrid(
            founder,
            "team".to_owned(),
            members(&[1, 2])?,
            version,
            None,
            super::ManifestPqFields {
                member_enc_keys: [(ss58_of(2)?, commit(keys, rekey))].into_iter().collect(),
                retires_v2_wraps,
                ..super::ManifestPqFields::default()
            },
        ))
    }

    /// The encryption-key commitments, their re-key counters and the retire
    /// marker are signed: changing, adding or dropping one breaks the
    /// manifest.
    #[test]
    fn the_member_encryption_key_commitments_are_signed() -> TestResult {
        let founder = signer(1)?;
        let member = ss58_of(2)?;
        let manifest = committing(&founder, 0, "aa", 0, false)?;
        assert!(manifest.verify());
        assert_eq!(
            manifest.member_enc_commitment(&member),
            Some(&commit("aa", 0))
        );

        let mut changed = manifest.clone();
        changed
            .member_enc_keys
            .insert(member.clone(), commit("ab", 0));
        assert!(!changed.verify());
        let mut bumped = manifest.clone();
        bumped.member_enc_keys.insert(member, commit("aa", 1));
        assert!(!bumped.verify());
        let mut dropped = manifest.clone();
        dropped.member_enc_keys.clear();
        assert!(!dropped.verify());
        let mut retired = manifest.clone();
        retired.retires_v2_wraps = true;
        assert!(!retired.verify());
        let mut added = manifest;
        added
            .member_enc_keys
            .insert(founder.author_ss58(), commit("aa", 0));
        assert!(!added.verify());
        Ok(())
    }

    /// Once a format-3 manifest is live, a founder-signed successor that
    /// undoes it does not chain: a legacy layout (what an older release on
    /// another founder machine publishes), a dropped commitment, a commitment
    /// moved without a higher counter, or a cleared retire marker. The
    /// format-3 tip stays live, and a later genuine link chains from it.
    #[test]
    fn a_retirement_of_classical_signatures_is_signed_and_cannot_be_undone() -> TestResult {
        let founder = signer(1)?;
        let retiring = |version, retires_classical_signatures| {
            Ok::<_, Box<dyn std::error::Error>>(TeamManifest::create_signed_hybrid(
                &founder,
                "team".to_owned(),
                members(&[1])?,
                version,
                None,
                super::ManifestPqFields {
                    retires_classical_signatures,
                    ..super::ManifestPqFields::default()
                },
            ))
        };
        let v4 = retiring(1, true)?;
        assert_eq!(v4.format, Some(super::MANIFEST_FORMAT_V4));
        assert!(v4.verify() && v4.pq_fields().retires_classical_signatures);
        let mut relabelled = v4.clone();
        relabelled.format = Some(super::MANIFEST_FORMAT_V3);
        assert!(!relabelled.verify(), "the retirement is signed");
        let mut stripped = v4.clone();
        stripped.pq_signature = None;
        assert!(!stripped.verify());

        let undone = retiring(2, false)?;
        assert!(undone.verify());
        assert_eq!(
            super::successor_regression(&v4, &undone),
            Some(super::Regression::ClearedClassicalRetirement)
        );
        let anchor = founder.author_ss58();
        assert_eq!(
            elect_live(vec![v4.clone(), undone.clone()], &anchor),
            Some(v4.clone())
        );
        let kept = retiring(2, true)?;
        assert_eq!(elect_live(vec![v4, kept.clone()], &anchor), Some(kept));
        let v4_after_v3 = retiring(3, true)?;
        assert_eq!(super::successor_regression(&undone, &v4_after_v3), None);

        // A signer with no ML-DSA key could not meet its own rule.
        let classical = TeamManifest::create_signed_hybrid(
            &ClassicalOnly(&founder),
            "team".to_owned(),
            members(&[1])?,
            1,
            None,
            super::ManifestPqFields {
                retires_classical_signatures: true,
                ..super::ManifestPqFields::default()
            },
        );
        assert!(classical.verify() && !classical.retires_classical_signatures());
        Ok(())
    }

    #[test]
    fn a_successor_that_undoes_format_3_is_refused_as_a_rollback() -> TestResult {
        let founder = signer(1)?;
        let anchor = founder.author_ss58();
        let v3 = committing(&founder, 1, "aa", 3, true)?;
        let legacy = TeamManifest::create_signed_legacy(
            &founder,
            "team".to_owned(),
            members(&[1])?,
            2,
            None,
            super::ManifestPqFields::default(),
        );
        let dropped = TeamManifest::create_signed_hybrid(
            &founder,
            "team".to_owned(),
            members(&[1, 2])?,
            2,
            None,
            super::ManifestPqFields {
                retires_v2_wraps: true,
                ..super::ManifestPqFields::default()
            },
        );
        let same_counter = committing(&founder, 2, "ab", 3, true)?;
        let lower_counter = committing(&founder, 2, "aa", 2, true)?;
        let unretired = committing(&founder, 2, "aa", 3, false)?;
        for (rollback, expected) in [
            (&legacy, super::Regression::LegacyLayout),
            (&dropped, super::Regression::DroppedCommitment),
            (&same_counter, super::Regression::CommitmentRolledBack),
            (&lower_counter, super::Regression::CommitmentRolledBack),
            (&unretired, super::Regression::ClearedRetirement),
        ] {
            assert!(rollback.verify());
            assert_eq!(super::successor_regression(&v3, rollback), Some(expected));
            assert_eq!(super::authority_of(&v3, rollback), None);
            let tip = elect_live(vec![v3.clone(), rollback.clone()], &anchor);
            assert_eq!(tip.as_ref(), Some(&v3), "{expected:?}");
        }

        // A genuine move (higher counter) and a removal chain; so does a
        // later genuine link after a refused one.
        let moved = committing(&founder, 2, "ab", 4, true)?;
        assert_eq!(super::successor_regression(&v3, &moved), None);
        let removed = TeamManifest::create_signed_hybrid(
            &founder,
            "team".to_owned(),
            members(&[1])?,
            2,
            None,
            super::ManifestPqFields {
                retires_v2_wraps: true,
                ..super::ManifestPqFields::default()
            },
        );
        assert_eq!(super::successor_regression(&v3, &removed), None);
        let later = committing(&founder, 3, "aa", 3, true)?;
        let tip = elect_live(vec![v3, legacy, later.clone()], &anchor);
        assert_eq!(tip, Some(later));

        // Before format 3 nothing is enforced: a legacy chain stays legacy.
        let old = TeamManifest::create_signed_legacy(
            &founder,
            "team".to_owned(),
            members(&[1])?,
            1,
            None,
            super::ManifestPqFields::default(),
        );
        let next = TeamManifest::create_signed_legacy(
            &founder,
            "team".to_owned(),
            members(&[1, 2])?,
            2,
            None,
            super::ManifestPqFields::default(),
        );
        assert_eq!(super::successor_regression(&old, &next), None);
        Ok(())
    }

    /// A format-3 manifest recording `record` (epoch -> introducing version,
    /// `None` unknown), signed by `founder` at `version`.
    fn recording(
        founder: &Sr25519Signer,
        version: u64,
        record: &[(u64, Option<u64>)],
    ) -> TeamManifest {
        TeamManifest::create_signed_hybrid(
            founder,
            "team".to_owned(),
            BTreeSet::new(),
            version,
            None,
            super::ManifestPqFields {
                epoch_versions: record.iter().copied().collect(),
                ..super::ManifestPqFields::default()
            },
        )
    }

    /// The epoch record is signed, and no entry may name a version above the
    /// manifest's own.
    #[test]
    fn the_epoch_record_is_signed_and_bounded_by_the_version() -> TestResult {
        let founder = signer(1)?;
        let manifest = recording(&founder, 3, &[(0, None), (2, Some(3))]);
        assert!(manifest.verify());
        let tampers: [fn(&mut TeamManifest); 4] = [
            |m: &mut TeamManifest| {
                m.epoch_versions.insert(2, Some(2));
            },
            |m: &mut TeamManifest| {
                m.epoch_versions.insert(0, Some(0));
            },
            |m: &mut TeamManifest| {
                m.epoch_versions.remove(&0);
            },
            |m: &mut TeamManifest| {
                m.epoch_versions.insert(4, None);
            },
        ];
        for tamper in tampers {
            let mut changed = manifest.clone();
            tamper(&mut changed);
            assert!(!changed.verify());
        }
        assert!(!recording(&founder, 3, &[(1, Some(4))]).verify());
        let legacy = TeamManifest::create_signed_legacy(
            &founder,
            "team".to_owned(),
            BTreeSet::new(),
            0,
            None,
            super::ManifestPqFields {
                epoch_versions: [(0, Some(0))].into_iter().collect(),
                ..super::ManifestPqFields::default()
            },
        );
        assert!(
            legacy.epoch_versions.is_empty(),
            "a legacy layout records nothing"
        );
        let mut smuggled = legacy;
        smuggled.epoch_versions.insert(0, Some(0));
        assert!(!smuggled.verify());
        Ok(())
    }

    /// The JSON form round-trips (also inside a tagged record), and a
    /// repeated epoch is refused rather than merged.
    #[test]
    fn the_epoch_record_round_trips_through_json() -> TestResult {
        let founder = signer(1)?;
        let manifest = recording(&founder, 3, &[(0, None), (2, Some(3))]);
        let json = serde_json::to_value(&manifest)?;
        assert_eq!(
            json["epoch_versions"],
            serde_json::json!([[0, null], [2, 3]])
        );
        let back: TeamManifest = serde_json::from_value(json.clone())?;
        assert_eq!(back, manifest);
        let mut repeated = json;
        repeated["epoch_versions"] = serde_json::json!([[0, null], [0, 3]]);
        assert!(serde_json::from_value::<TeamManifest>(repeated).is_err());
        Ok(())
    }

    /// The one accessor: a recorded version, unknown (recorded so, below a
    /// recorded epoch, or no record at all), and no such epoch only above
    /// every recorded epoch of a format-3 record.
    #[test]
    fn epoch_introduced_version_reads_the_record() -> TestResult {
        use super::EpochIntroduced;
        let founder = signer(1)?;
        let manifest = recording(&founder, 5, &[(0, None), (2, Some(3)), (4, Some(5))]);
        assert_eq!(
            manifest.epoch_introduced_version(0),
            EpochIntroduced::Unknown
        );
        assert_eq!(
            manifest.epoch_introduced_version(1),
            EpochIntroduced::Unknown
        );
        assert_eq!(manifest.epoch_introduced_version(2), EpochIntroduced::At(3));
        assert_eq!(manifest.epoch_introduced_version(4), EpochIntroduced::At(5));
        assert_eq!(
            manifest.epoch_introduced_version(5),
            EpochIntroduced::NoSuchEpoch
        );
        let empty = recording(&founder, 5, &[]);
        assert_eq!(empty.epoch_introduced_version(9), EpochIntroduced::Unknown);
        let legacy = TeamManifest::create_signed_legacy(
            &founder,
            "team".to_owned(),
            BTreeSet::new(),
            0,
            None,
            super::ManifestPqFields::default(),
        );
        assert_eq!(legacy.epoch_introduced_version(0), EpochIntroduced::Unknown);
        Ok(())
    }

    /// Once a link records an epoch, a successor (founder- or
    /// recovery-signed) that changes, drops, or flips the entry between
    /// unknown and a version is refused. A link adds at most the one epoch it
    /// introduces itself, at its own version, above every epoch it records:
    /// a new entry at another version, a new entry below the record, two new
    /// versions, or a new unknown after the record started are all refused.
    /// Carrying the record, or adding the link's own new top epoch, chains.
    #[test]
    fn a_successor_that_rewrites_the_epoch_record_is_refused() -> TestResult {
        use super::Regression::{EpochRecordChanged, EpochRecordInvalid};
        let founder = signer(1)?;
        let anchor = founder.author_ss58();
        let live = recording(&founder, 3, &[(0, None), (2, Some(3))]);
        for (record, expected) in [
            (vec![(0, None), (2, Some(4))], EpochRecordChanged),
            (vec![(0, None)], EpochRecordChanged),
            (vec![(2, Some(3))], EpochRecordChanged),
            (vec![(0, Some(4)), (2, Some(3))], EpochRecordChanged),
            (vec![(0, None), (2, None)], EpochRecordChanged),
            (
                vec![(0, None), (2, Some(3)), (3, Some(3))],
                EpochRecordInvalid,
            ),
            (
                vec![(0, None), (2, Some(3)), (3, Some(2))],
                EpochRecordInvalid,
            ),
            (vec![(0, None), (2, Some(3)), (3, None)], EpochRecordInvalid),
            (vec![(0, None), (1, None), (2, Some(3))], EpochRecordInvalid),
            (
                vec![(0, None), (1, Some(4)), (2, Some(3))],
                EpochRecordInvalid,
            ),
            (
                vec![(0, None), (2, Some(3)), (3, Some(4)), (4, Some(4))],
                EpochRecordInvalid,
            ),
            (
                vec![(0, None), (2, Some(3)), (3, Some(4)), (4, None)],
                EpochRecordInvalid,
            ),
        ] {
            let candidate = recording(&founder, 4, &record);
            assert!(candidate.verify(), "{record:?}");
            assert_eq!(
                super::successor_regression(&live, &candidate),
                Some(expected),
                "{record:?}"
            );
            assert_eq!(super::authority_of(&live, &candidate), None);
            let tip = elect_live(vec![live.clone(), candidate], &anchor);
            assert_eq!(tip.as_ref(), Some(&live), "{record:?}");
        }
        for record in [
            vec![(0, None), (2, Some(3))],
            vec![(0, None), (2, Some(3)), (3, Some(4))],
            vec![(0, None), (2, Some(3)), (7, Some(4))],
        ] {
            let candidate = recording(&founder, 4, &record);
            assert_eq!(
                super::successor_regression(&live, &candidate),
                None,
                "{record:?}"
            );
        }

        // A reader whose view skips versions 4 and 5 (garbled objects) still
        // accepts the entries those links added, one per link, rising; never
        // two at one version, a version past the candidate's own, or one
        // that is not above the version before it.
        for (record, accepted) in [
            (
                vec![(0, None), (2, Some(3)), (3, Some(4)), (5, Some(6))],
                true,
            ),
            (vec![(0, None), (2, Some(3)), (3, Some(5))], true),
            (
                vec![(0, None), (2, Some(3)), (3, Some(5)), (4, Some(5))],
                false,
            ),
            (
                vec![(0, None), (2, Some(3)), (3, Some(5)), (4, Some(4))],
                false,
            ),
            (vec![(0, None), (2, Some(3)), (3, Some(7))], false),
            (vec![(0, None), (2, Some(3)), (3, Some(3))], false),
        ] {
            let candidate = recording(&founder, 6, &record);
            assert_eq!(
                super::successor_regression(&live, &candidate).is_none(),
                accepted,
                "{record:?}"
            );
        }

        // The recovery key's takeover is held to the same record.
        let recovery = signer(9)?;
        let named = TeamManifest::create_signed_hybrid(
            &founder,
            "team".to_owned(),
            BTreeSet::new(),
            3,
            Some(recovery.verifying_key()),
            super::ManifestPqFields {
                epoch_versions: live.epoch_versions.clone(),
                ..super::ManifestPqFields::default()
            },
        );
        let dropping = recording(&recovery, 4, &[(2, Some(3))]);
        assert_eq!(super::authority_of(&named, &dropping), None);
        let keeping = recording(&recovery, 4, &[(0, None), (2, Some(3)), (3, Some(4))]);
        assert_eq!(
            super::authority_of(&named, &keeping),
            Some(super::Authority::Recovery)
        );
        Ok(())
    }

    /// The first record (after a legacy or an empty-record link) may hold
    /// unknown entries, and a version only for the one top epoch the link
    /// introduces. The publish-side builder carries the record, adds only the
    /// epoch a link introduces, records pre-existing epochs as unknown when it
    /// starts the record (never as introduced by the upgrade), and refuses an
    /// introduced epoch that is not above the record.
    #[test]
    fn the_first_epoch_record_marks_older_epochs_unknown() -> TestResult {
        let founder = signer(1)?;
        let legacy = TeamManifest::create_signed_legacy(
            &founder,
            "team".to_owned(),
            BTreeSet::new(),
            2,
            None,
            super::ManifestPqFields::default(),
        );
        let first = recording(&founder, 3, &[(0, None), (1, None)]);
        assert_eq!(super::successor_regression(&legacy, &first), None);
        let minting = recording(&founder, 3, &[(0, None), (1, None), (2, Some(3))]);
        assert_eq!(super::successor_regression(&legacy, &minting), None);
        for wrong in [
            recording(&founder, 3, &[(0, None), (1, Some(2))]),
            recording(&founder, 3, &[(0, None), (1, Some(3)), (2, None)]),
        ] {
            assert_eq!(
                super::successor_regression(&legacy, &wrong),
                Some(super::Regression::EpochRecordInvalid)
            );
        }

        let record = |entries: &[(u64, Option<u64>)]| -> BTreeMap<u64, Option<u64>> {
            entries.iter().copied().collect()
        };
        let known = BTreeSet::from([0, 1]);
        assert_eq!(
            super::next_epoch_record(Some(&legacy), &known, None, 3),
            Some(record(&[(0, None), (1, None)]))
        );
        assert_eq!(
            super::next_epoch_record(Some(&legacy), &known, Some(2), 3),
            Some(record(&[(0, None), (1, None), (2, Some(3))]))
        );
        assert_eq!(
            super::next_epoch_record(Some(&legacy), &known, Some(1), 3),
            None
        );
        assert_eq!(
            super::next_epoch_record(None, &BTreeSet::from([0]), None, 0),
            Some(record(&[(0, Some(0))]))
        );
        assert_eq!(
            super::next_epoch_record(None, &BTreeSet::from([0, 1]), None, 0),
            Some(record(&[(0, None), (1, None)]))
        );

        let live = recording(&founder, 3, &[(1, Some(3))]);
        let everything = BTreeSet::from([0, 1, 4]);
        assert_eq!(
            super::next_epoch_record(Some(&live), &everything, None, 5),
            Some(record(&[(1, Some(3))])),
            "a publish that introduces nothing adds nothing"
        );
        assert_eq!(
            super::next_epoch_record(Some(&live), &everything, Some(6), 5),
            Some(record(&[(1, Some(3)), (6, Some(5))]))
        );
        assert_eq!(
            super::next_epoch_record(Some(&live), &everything, Some(1), 5),
            None
        );
        assert_eq!(live.highest_recorded_epoch(), Some(1));
        assert_eq!(legacy.highest_recorded_epoch(), None);
        Ok(())
    }
}
