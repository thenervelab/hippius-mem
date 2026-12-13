//! Deterministic, human-comparable fingerprint of a single [`TeamManifest`].
//!
//! A [`RosterCode`] identifies one exact manifest (team, membership, version,
//! founder, recovery key, and signature) so an operator can compare the tip
//! roster across machines before confirming it locally.
//!
//! **Not secret:** a roster code is derived from public signed manifest fields
//! and may be printed, logged, or passed on a command line.

use core::fmt;

use crate::error::MemError;
use crate::framing::push_framed;
use crate::identity::TeamManifest;

/// BLAKE3 `derive_key` context string for [`RosterCode`].
///
/// Distinct from every other BLAKE3 derivation context in this crate.
pub const ROSTER_CODE_CONTEXT: &str = "hippius-mem roster code v1";

/// Number of raw digest bytes in a [`RosterCode`] (128 bits = 32 hex chars).
const ROSTER_CODE_BYTES: usize = 16;

/// Canonical grouped string length: 32 hex characters plus 7 `-` separators.
const GROUPED_LEN: usize = 39;

/// Ungrouped string length: 32 hex characters with no separators.
const UNGROUPED_LEN: usize = 32;

/// 128-bit fingerprint identifying exactly one [`TeamManifest`].
///
/// Computed as the first 128 bits of BLAKE3 in `derive_key` mode under
/// [`ROSTER_CODE_CONTEXT`] over the length-framed team name, the length-framed
/// canonical [`TeamManifest::signing_bytes`], and the 64-byte signature. JSON
/// bytes are never hashed.
///
/// Rendered as 32 lowercase hex characters in groups of 4 separated by `-`
/// (e.g. `0123-4567-89ab-cdef-fedc-ba98-7654-3210`).
///
/// **Not secret:** safe to print, log, compare out of band, or pass as a CLI
/// argument.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RosterCode([u8; ROSTER_CODE_BYTES]);

impl RosterCode {
    /// Construct a [`RosterCode`] from its raw 16 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; ROSTER_CODE_BYTES]) -> Self {
        Self(bytes)
    }

    /// The raw 16-byte (128-bit) digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; ROSTER_CODE_BYTES] {
        &self.0
    }

    /// Compute the [`RosterCode`] of `manifest`.
    #[must_use]
    pub fn for_manifest(manifest: &TeamManifest) -> Self {
        let preimage = roster_code_preimage(manifest);
        let derived = blake3::derive_key(ROSTER_CODE_CONTEXT, &preimage);
        let mut bytes = [0u8; ROSTER_CODE_BYTES];
        bytes.copy_from_slice(&derived[..ROSTER_CODE_BYTES]);
        Self(bytes)
    }

    /// Parse a roster code in either canonical grouped form
    /// (`xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xxxx`) or ungrouped 32-hex-char
    /// form, in any ASCII letter case. Rejects whitespace, partial separators,
    /// wrong lengths, and non-hex characters.
    ///
    /// # Errors
    ///
    /// Returns [`MemError::Malformed`] if `input` is not a valid roster code.
    pub fn parse(input: &str) -> Result<Self, MemError> {
        let raw = input.as_bytes();
        let hex_bytes = match raw.len() {
            UNGROUPED_LEN => {
                if !raw.iter().all(u8::is_ascii_hexdigit) {
                    return Err(invalid_code_error());
                }
                raw.to_vec()
            }
            GROUPED_LEN => {
                let mut collected = Vec::with_capacity(UNGROUPED_LEN);
                for (idx, &byte) in raw.iter().enumerate() {
                    if idx % 5 == 4 {
                        if byte != b'-' {
                            return Err(invalid_code_error());
                        }
                    } else if byte.is_ascii_hexdigit() {
                        collected.push(byte);
                    } else {
                        return Err(invalid_code_error());
                    }
                }
                collected
            }
            _ => return Err(invalid_code_error()),
        };

        let mut out = [0u8; ROSTER_CODE_BYTES];
        let (pairs, _) = hex_bytes.as_chunks::<2>();
        for (slot, pair) in out.iter_mut().zip(pairs) {
            let hi = decode_nibble(pair[0]).ok_or_else(invalid_code_error)?;
            let lo = decode_nibble(pair[1]).ok_or_else(invalid_code_error)?;
            *slot = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

impl fmt::Display for RosterCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (pairs, _) = self.0.as_chunks::<2>();
        for (idx, pair) in pairs.iter().enumerate() {
            if idx > 0 {
                f.write_str("-")?;
            }
            write!(f, "{:02x}{:02x}", pair[0], pair[1])?;
        }
        Ok(())
    }
}

impl fmt::Debug for RosterCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RosterCode({self})")
    }
}

impl core::str::FromStr for RosterCode {
    type Err = MemError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Operator-supplied confirmation value: either a manifest [`RosterCode`] or
/// the literal `none` (for a team with no valid manifest that is not a fresh
/// bucket).
///
/// **Not secret:** safe to log or pass on a command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RosterCodeInput {
    /// Matches one exact [`TeamManifest`].
    Manifest(RosterCode),
    /// The literal `none`, confirming that no valid manifest is in force.
    None,
}

impl RosterCodeInput {
    /// Parse either the exact literal `"none"` or a [`RosterCode`].
    ///
    /// # Errors
    ///
    /// Returns [`MemError::Malformed`] for any other input.
    pub fn parse(input: &str) -> Result<Self, MemError> {
        if input == "none" {
            return Ok(Self::None);
        }
        RosterCode::parse(input).map(Self::Manifest)
    }
}

impl fmt::Display for RosterCodeInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Manifest(code) => fmt::Display::fmt(code, f),
            Self::None => f.write_str("none"),
        }
    }
}

impl core::str::FromStr for RosterCodeInput {
    type Err = MemError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Canonical preimage fed to BLAKE3 `derive_key` for [`RosterCode::for_manifest`]:
/// length-framed team name, length-framed [`TeamManifest::signing_bytes`], and
/// the 64-byte signature. A hybrid manifest appends a tag, its framed
/// post-quantum fields and its framed hybrid signature (ML-DSA key, sr25519
/// and ML-DSA halves), so a code also confirms the ML-DSA key the chain adopts
/// and the member keys it commits to; a classical manifest's code is unchanged.
pub(crate) fn roster_code_preimage(manifest: &TeamManifest) -> Vec<u8> {
    let signing = manifest.signing_bytes();
    let mut buf = Vec::with_capacity(8 + manifest.team.len() + 8 + signing.len() + 64);
    push_framed(&mut buf, manifest.team.as_bytes());
    push_framed(&mut buf, &signing);
    buf.extend_from_slice(manifest.sig.as_bytes());
    if let Some(pq) = &manifest.pq_signature {
        push_framed(&mut buf, b"hybrid-v1");
        push_framed(&mut buf, &manifest.pq_extra_bytes());
        push_framed(&mut buf, &pq.mldsa65_public);
        push_framed(&mut buf, pq.sr25519.as_bytes());
        push_framed(&mut buf, &pq.mldsa65);
    }
    buf
}

fn invalid_code_error() -> MemError {
    MemError::Malformed(
        "invalid roster code: expected 32 hex characters (grouped as \
         xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xxxx or without hyphens) or the literal `none`"
            .to_owned(),
    )
}

fn decode_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup while asserting on outcomes"
    )]

    use std::collections::BTreeSet;

    use super::{ROSTER_CODE_CONTEXT, RosterCode, RosterCodeInput, roster_code_preimage};
    use crate::domain::{NetworkPrefix, Ss58};
    use crate::identity::TeamManifest;
    use crate::oplog::{Signature, Signer, Sr25519Signer};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn signer(seed: u8) -> Result<Sr25519Signer, Box<dyn std::error::Error>> {
        Ok(Sr25519Signer::from_seed_with_prefix(
            &[seed; 32],
            NetworkPrefix::HIPPIUS,
        )?)
    }

    /// A hybrid manifest's code covers its post-quantum fields and hybrid
    /// signature.
    #[test]
    fn a_hybrid_manifests_code_covers_its_post_quantum_fields() -> TestResult {
        let founder = signer(1)?;
        let member = signer(2)?.author_ss58();
        let hybrid = TeamManifest::create_signed_hybrid(
            &founder,
            "team".to_owned(),
            BTreeSet::from([member.clone()]),
            1,
            None,
            crate::identity::ManifestPqFields {
                recovery_mldsa65: None,
                member_pq_keys: std::collections::BTreeMap::from([(
                    member.clone(),
                    "a".repeat(64),
                )]),
                ..crate::identity::ManifestPqFields::default()
            },
        );
        let mut other_commitment = hybrid.clone();
        other_commitment
            .member_pq_keys
            .insert(member, "b".repeat(64));
        assert_ne!(
            RosterCode::for_manifest(&hybrid),
            RosterCode::for_manifest(&other_commitment)
        );
        let mut classical = hybrid.clone();
        classical.pq_signature = None;
        classical.member_pq_keys.clear();
        assert_ne!(
            RosterCode::for_manifest(&hybrid),
            RosterCode::for_manifest(&classical)
        );
        Ok(())
    }

    #[test]
    fn roster_code_formatting_and_parsing_fixed_values() -> TestResult {
        let fixed = RosterCode::from_bytes([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ]);
        assert_eq!(fixed.to_string(), "0123-4567-89ab-cdef-fedc-ba98-7654-3210");
        assert_eq!(
            RosterCode::parse("0123-4567-89ab-cdef-fedc-ba98-7654-3210")?,
            fixed
        );
        assert_eq!(
            RosterCode::parse("0123-4567-89AB-CDEF-FEDC-BA98-7654-3210")?,
            fixed
        );
        assert_eq!(
            RosterCode::parse("0123456789abcdeffedcba9876543210")?,
            fixed
        );
        assert_eq!(
            RosterCode::parse("0123456789ABCDEFFEDCBA9876543210")?,
            fixed
        );

        assert_eq!(RosterCodeInput::parse("none")?, RosterCodeInput::None);
        assert_eq!(
            RosterCodeInput::parse("0123-4567-89ab-cdef-fedc-ba98-7654-3210")?,
            RosterCodeInput::Manifest(fixed)
        );
        assert_eq!(RosterCodeInput::None.to_string(), "none");

        for bad in [
            "",
            "NONE",
            " none",
            "none ",
            " 0123-4567-89ab-cdef-fedc-ba98-7654-3210",
            "0123-4567-89ab-cdef-fedc-ba98-7654-3210 ",
            "0123-456789ab-cdef-fedc-ba98-7654-3210",
            "0123_4567_89ab_cdef_fedc_ba98_7654_3210",
            "0123-4567-89ab-cdef-fedc-ba98-7654-321",
            "0123-4567-89ab-cdef-fedc-ba98-7654-32100",
            "0123456789abcdeffedcba987654321g",
            "0123-4567-89ab-cdef-fedc-ba98-7654-321g",
        ] {
            assert!(
                RosterCodeInput::parse(bad).is_err(),
                "input {bad:?} must be rejected"
            );
        }
        Ok(())
    }

    /// The roster code of the fixed `acme` v7 manifest in
    /// `roster_code_matches_pinned_literal_vector`, also computed from the same
    /// preimage with a separate BLAKE3 implementation.
    const PINNED_ACME_V7_ROSTER_CODE: &str = "7479-8775-a803-c31c-5f81-8131-f670-adbe";

    #[test]
    fn roster_code_matches_pinned_literal_vector() -> TestResult {
        let founder = signer(1)?;
        let member = signer(2)?.author_ss58();
        let manifest = TeamManifest {
            team: "acme".to_owned(),
            members: BTreeSet::from([founder.author_ss58(), member]),
            version: 7,
            founder: founder.author_ss58(),
            founder_key: founder.verifying_key(),
            recovery_key: None,
            sig: Signature::new([0x5a; 64]),
            recovery_mldsa65: None,
            member_pq_keys: std::collections::BTreeMap::new(),
            pq_signature: None,
            format: None,
            member_enc_keys: std::collections::BTreeMap::new(),
            retires_v2_wraps: false,
            epoch_versions: std::collections::BTreeMap::new(),
        };

        assert_eq!(
            RosterCode::for_manifest(&manifest).to_string(),
            PINNED_ACME_V7_ROSTER_CODE
        );
        Ok(())
    }

    #[test]
    fn roster_code_matches_fixed_preimage_derivation() -> TestResult {
        let founder = signer(1)?;
        let member = signer(2)?.author_ss58();
        let mut manifest = TeamManifest {
            team: "acme".to_owned(),
            members: BTreeSet::from([founder.author_ss58(), member]),
            version: 7,
            founder: founder.author_ss58(),
            founder_key: founder.verifying_key(),
            recovery_key: None,
            sig: Signature::new([0x5a; 64]),
            recovery_mldsa65: None,
            member_pq_keys: std::collections::BTreeMap::new(),
            pq_signature: None,
            format: None,
            member_enc_keys: std::collections::BTreeMap::new(),
            retires_v2_wraps: false,
            epoch_versions: std::collections::BTreeMap::new(),
        };

        // Independently assemble the exact length-framed preimage without
        // calling `roster_code_preimage` or `push_framed`.
        let mut expected_preimage = Vec::new();
        expected_preimage.extend_from_slice(&4_u64.to_le_bytes());
        expected_preimage.extend_from_slice(b"acme");
        let signing = manifest.signing_bytes();
        expected_preimage.extend_from_slice(&u64::try_from(signing.len())?.to_le_bytes());
        expected_preimage.extend_from_slice(&signing);
        expected_preimage.extend_from_slice(&[0x5a; 64]);

        assert_eq!(roster_code_preimage(&manifest), expected_preimage);

        let expected_hash = blake3::derive_key("hippius-mem roster code v1", &expected_preimage);
        let mut expected_16 = [0u8; 16];
        expected_16.copy_from_slice(&expected_hash[..16]);
        let expected_code = RosterCode::from_bytes(expected_16);

        assert_eq!(ROSTER_CODE_CONTEXT, "hippius-mem roster code v1");
        assert_eq!(RosterCode::for_manifest(&manifest), expected_code);

        // JSON formatting differences never affect the roster code.
        let pretty = serde_json::to_vec_pretty(&manifest)?;
        let reparsed: TeamManifest = serde_json::from_slice(&pretty)?;
        assert_eq!(RosterCode::for_manifest(&reparsed), expected_code);

        // Ensure mutating `team` alone changes the code even if nothing else moves.
        manifest.team = "beta".to_owned();
        assert_ne!(RosterCode::for_manifest(&manifest), expected_code);
        Ok(())
    }

    #[test]
    fn roster_code_changes_when_any_manifest_field_or_signature_changes() -> TestResult {
        let founder = signer(1)?;
        let other_founder = signer(2)?;
        let member_a: Ss58 = signer(3)?.author_ss58();
        let member_b: Ss58 = signer(4)?.author_ss58();
        let rec_a = signer(5)?.verifying_key();
        let rec_b = signer(6)?.verifying_key();

        let base = TeamManifest::create_signed_with_recovery(
            &founder,
            "team-a".to_owned(),
            BTreeSet::from([member_a.clone()]),
            1,
            Some(rec_a),
        );
        let base_code = RosterCode::for_manifest(&base);

        // Different team.
        let diff_team = TeamManifest::create_signed_with_recovery(
            &founder,
            "team-b".to_owned(),
            BTreeSet::from([member_a.clone()]),
            1,
            Some(rec_a),
        );
        assert_ne!(RosterCode::for_manifest(&diff_team), base_code);

        // Different members.
        let diff_members = TeamManifest::create_signed_with_recovery(
            &founder,
            "team-a".to_owned(),
            BTreeSet::from([member_a.clone(), member_b]),
            1,
            Some(rec_a),
        );
        assert_ne!(RosterCode::for_manifest(&diff_members), base_code);

        // Different version.
        let diff_version = TeamManifest::create_signed_with_recovery(
            &founder,
            "team-a".to_owned(),
            BTreeSet::from([member_a.clone()]),
            2,
            Some(rec_a),
        );
        assert_ne!(RosterCode::for_manifest(&diff_version), base_code);

        // Different founder.
        let diff_founder = TeamManifest::create_signed_with_recovery(
            &other_founder,
            "team-a".to_owned(),
            BTreeSet::from([member_a.clone()]),
            1,
            Some(rec_a),
        );
        assert_ne!(RosterCode::for_manifest(&diff_founder), base_code);

        // Different recovery key (and None).
        let diff_rec = TeamManifest::create_signed_with_recovery(
            &founder,
            "team-a".to_owned(),
            BTreeSet::from([member_a.clone()]),
            1,
            Some(rec_b),
        );
        assert_ne!(RosterCode::for_manifest(&diff_rec), base_code);

        let no_rec = TeamManifest::create_signed_with_recovery(
            &founder,
            "team-a".to_owned(),
            BTreeSet::from([member_a]),
            1,
            None,
        );
        assert_ne!(RosterCode::for_manifest(&no_rec), base_code);

        // Different signature over the same fields.
        let mut diff_sig = base.clone();
        let mut sig_bytes = *base.sig.as_bytes();
        sig_bytes[0] ^= 0x01;
        diff_sig.sig = Signature::new(sig_bytes);
        assert_ne!(RosterCode::for_manifest(&diff_sig), base_code);

        Ok(())
    }
}
