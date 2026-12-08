//! Signed release checksums.
//!
//! Every release publishes `checksums.txt`, the SHA-256 of each archive in
//! `sha256sum` format, and `checksums.txt.sig`, an ML-DSA-87 (NIST FIPS 204)
//! signature over the file's exact bytes under the context string
//! [`CONTEXT`]. The release workflow signs with OpenSSL 3.5:
//!
//! ```text
//! openssl pkeyutl -sign -rawin -inkey <key> -in checksums.txt \
//!   -out checksums.txt.sig -pkeyopt "context-string:hippius-mem release checksums v1"
//! ```
//!
//! A download is trusted only after [`verified_checksums`] accepts the
//! signature under one of [`RELEASE_KEYS`] and [`Checksums::check`] matches
//! the archive's hash. The `.sha256` file next to each archive comes from the
//! same place as the archive, so it shows a download is intact but not who
//! published it.
//!
//! The context string keeps a signature made for this purpose from being
//! accepted anywhere else, and the reverse.

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87};
use sha2::{Digest as _, Sha256};

/// The ML-DSA context string every release checksum signature is made under.
pub const CONTEXT: &[u8] = b"hippius-mem release checksums v1";

/// Name of the signed checksum list in a release.
pub const CHECKSUMS_FILE: &str = "checksums.txt";

/// Name of the checksum list's signature in a release.
pub const SIGNATURE_FILE: &str = "checksums.txt.sig";

/// Bytes of an encoded ML-DSA-87 public key.
pub const MLDSA87_PUBLIC_LEN: usize = 2592;

/// Bytes of an encoded ML-DSA-87 signature.
pub const MLDSA87_SIGNATURE_LEN: usize = 4627;

/// Largest checksum list accepted, far above a real release's few lines.
const MAX_CHECKSUMS_LEN: usize = 64 * 1024;

/// DER header of an ML-DSA-87 `SubjectPublicKeyInfo` (RFC 9881): the
/// algorithm identifier with OID 2.16.840.1.101.3.4.3.19 and no parameters,
/// then a bit string holding the 2592-byte key.
pub const SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x13, 0x03, 0x82, 0x0a, 0x21, 0x00,
];

/// The release signing keys this build trusts, as DER `SubjectPublicKeyInfo`
/// (`openssl pkey -pubout -outform DER`), kept in `hippius-mem-core/release-keys/`.
/// A signature from any one of them is
/// accepted, so a new key can be added a release before the old one is
/// retired. `docs/RELEASING.md` prints their fingerprints.
pub const RELEASE_KEYS: &[&[u8]] = &[include_bytes!(
    "../release-keys/hippius-mem-release-1.pub.der"
)];

/// Why a release's checksums or an archive were refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ReleaseSigError {
    /// This build trusts no release key.
    #[error("this build has no release signing key to verify against")]
    NoTrustedKey,
    /// A pinned key is not an ML-DSA-87 `SubjectPublicKeyInfo`.
    #[error("a release key is not an ML-DSA-87 public key")]
    BadKey,
    /// The signature is not the size of an ML-DSA-87 signature.
    #[error("the release signature is {0} bytes; an ML-DSA-87 signature is 4627")]
    BadSignatureLength(usize),
    /// No trusted key produced this signature over these bytes.
    #[error("the release checksums are not signed by a trusted release key")]
    SignatureMismatch,
    /// The checksum list is too large to be a real one.
    #[error("the release checksum list is {0} bytes, over the 64 KiB limit")]
    TooLarge(usize),
    /// A line of the signed checksum list is not `<sha256>  <file name>`.
    #[error("line {0} of the release checksum list is malformed")]
    Malformed(usize),
    /// The signed checksum list names the same file twice.
    #[error("the release checksum list names `{0}` twice")]
    Duplicate(String),
    /// The signed checksum list has no entry for this file.
    #[error("`{0}` is not in the signed release checksum list")]
    NotListed(String),
    /// The file's SHA-256 differs from the signed one.
    #[error("`{0}` does not match its signed SHA-256")]
    HashMismatch(String),
}

/// The archive hashes from a checksum list whose signature has been verified.
/// Only [`verified_checksums`] builds one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checksums {
    entries: Vec<(String, [u8; 32])>,
}

impl Checksums {
    /// The signed SHA-256 of `name`, if the list has it.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&[u8; 32]> {
        self.entries.iter().find(|(n, _)| n == name).map(|(_, h)| h)
    }

    /// The file names in the list, in order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|(n, _)| n.as_str())
    }

    /// Accept `bytes` as the file `name` only if the signed list has it and
    /// its SHA-256 matches.
    ///
    /// # Errors
    /// [`ReleaseSigError::NotListed`] or [`ReleaseSigError::HashMismatch`].
    pub fn check(&self, name: &str, bytes: &[u8]) -> Result<(), ReleaseSigError> {
        let expected = self
            .get(name)
            .ok_or_else(|| ReleaseSigError::NotListed(name.to_owned()))?;
        let actual: [u8; 32] = Sha256::digest(bytes).into();
        if &actual == expected {
            Ok(())
        } else {
            Err(ReleaseSigError::HashMismatch(name.to_owned()))
        }
    }
}

/// Verify `signature` over `checksums` under the keys this build trusts, then
/// parse the list.
///
/// # Errors
/// Any [`ReleaseSigError`] except the per-file ones.
pub fn verified_checksums(
    checksums: &[u8],
    signature: &[u8],
) -> Result<Checksums, ReleaseSigError> {
    verified_checksums_with(RELEASE_KEYS, checksums, signature)
}

/// [`verified_checksums`] against an explicit key list.
///
/// # Errors
/// As [`verified_checksums`].
pub fn verified_checksums_with(
    keys: &[&[u8]],
    checksums: &[u8],
    signature: &[u8],
) -> Result<Checksums, ReleaseSigError> {
    verify_signature(keys, checksums, signature)?;
    parse_checksums(checksums)
}

/// The raw ML-DSA-87 public key inside a DER `SubjectPublicKeyInfo`.
///
/// # Errors
/// [`ReleaseSigError::BadKey`] for anything but an ML-DSA-87 key.
pub fn decode_public_key(spki_der: &[u8]) -> Result<&[u8], ReleaseSigError> {
    match spki_der.strip_prefix(&SPKI_PREFIX[..]) {
        Some(key) if key.len() == MLDSA87_PUBLIC_LEN => Ok(key),
        _ => Err(ReleaseSigError::BadKey),
    }
}

/// The fingerprint printed for a release key: SHA-256 of its DER
/// `SubjectPublicKeyInfo`, lowercase hex. The same value as
/// `openssl pkey -pubin -inform DER -in <key> -outform DER | sha256sum`.
#[must_use]
pub fn key_fingerprint(spki_der: &[u8]) -> String {
    crate::hex::encode(Sha256::digest(spki_der))
}

fn verify_signature(keys: &[&[u8]], msg: &[u8], signature: &[u8]) -> Result<(), ReleaseSigError> {
    if keys.is_empty() {
        return Err(ReleaseSigError::NoTrustedKey);
    }
    if msg.len() > MAX_CHECKSUMS_LEN {
        return Err(ReleaseSigError::TooLarge(msg.len()));
    }
    let encoded = EncodedSignature::<MlDsa87>::try_from(signature)
        .map_err(|_| ReleaseSigError::BadSignatureLength(signature.len()))?;
    let sig =
        ml_dsa::Signature::<MlDsa87>::decode(&encoded).ok_or(ReleaseSigError::SignatureMismatch)?;
    // A key that does not decode is skipped, so one bad entry added during a
    // rotation cannot stop the others from verifying.
    let mut any_key = false;
    for spki in keys {
        let Some(encoded_key) = decode_public_key(spki)
            .ok()
            .and_then(|raw| EncodedVerifyingKey::<MlDsa87>::try_from(raw).ok())
        else {
            continue;
        };
        any_key = true;
        if ml_dsa::VerifyingKey::<MlDsa87>::decode(&encoded_key)
            .verify_with_context(msg, CONTEXT, &sig)
        {
            return Ok(());
        }
    }
    Err(if any_key {
        ReleaseSigError::SignatureMismatch
    } else {
        ReleaseSigError::BadKey
    })
}

/// Parse `sha256sum` output: `<64 hex>  <name>` per line, or `<64 hex> *<name>`
/// (binary mode). A name is a bare file name, never a path.
fn parse_checksums(bytes: &[u8]) -> Result<Checksums, ReleaseSigError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ReleaseSigError::Malformed(1))?;
    let mut entries: Vec<(String, [u8; 32])> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line_no = i + 1;
        if line.is_empty() {
            continue;
        }
        let malformed = || ReleaseSigError::Malformed(line_no);
        let (hex, rest) = line.split_at_checked(64).ok_or_else(malformed)?;
        let name = rest
            .strip_prefix("  ")
            .or_else(|| rest.strip_prefix(" *"))
            .ok_or_else(malformed)?;
        let valid_name = !name.is_empty()
            && name != "."
            && name != ".."
            && !name.contains(['/', '\\', '\r', '\0']);
        if !valid_name {
            return Err(malformed());
        }
        let hash: [u8; 32] = crate::hex::decode(hex)
            .ok()
            .and_then(|h| h.try_into().ok())
            .ok_or_else(malformed)?;
        if entries.iter().any(|(n, _)| n == name) {
            return Err(ReleaseSigError::Duplicate(name.to_owned()));
        }
        entries.push((name.to_owned(), hash));
    }
    if entries.is_empty() {
        return Err(ReleaseSigError::Malformed(1));
    }
    Ok(Checksums { entries })
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for fallible fixtures but still assert on outcomes; the assertions are the test"
    )]

    use super::*;

    // Made with OpenSSL 3.5 and throwaway keys (see the fixture directory's
    // README). Neither key is trusted by any build.
    const KEY_A: &[u8] = include_bytes!("../tests/fixtures/release_sig/TEST-ONLY-key-a.pub.der");
    const KEY_B: &[u8] = include_bytes!("../tests/fixtures/release_sig/TEST-ONLY-key-b.pub.der");
    const LIST: &[u8] = include_bytes!("../tests/fixtures/release_sig/checksums.txt");
    const SIG: &[u8] = include_bytes!("../tests/fixtures/release_sig/checksums.txt.sig");
    const SIG_NO_CONTEXT: &[u8] =
        include_bytes!("../tests/fixtures/release_sig/checksums.txt.no-context.sig");
    const ARCHIVE_MAC: &[u8] =
        include_bytes!("../tests/fixtures/release_sig/hippius-mem-aarch64-apple-darwin.tar.xz");
    const ARCHIVE_LINUX: &[u8] =
        include_bytes!("../tests/fixtures/release_sig/hippius-mem-x86_64-unknown-linux-gnu.tar.xz");
    const MAC: &str = "hippius-mem-aarch64-apple-darwin.tar.xz";
    const LINUX: &str = "hippius-mem-x86_64-unknown-linux-gnu.tar.xz";

    #[test]
    fn an_openssl_signature_verifies_and_its_archives_check() -> Result<(), ReleaseSigError> {
        let list = verified_checksums_with(&[KEY_A], LIST, SIG)?;
        assert_eq!(list.names().collect::<Vec<_>>(), [MAC, LINUX]);
        assert_eq!(list.check(MAC, ARCHIVE_MAC), Ok(()));
        assert_eq!(list.check(LINUX, ARCHIVE_LINUX), Ok(()));
        Ok(())
    }

    #[test]
    fn any_trusted_key_may_sign() {
        assert!(verified_checksums_with(&[KEY_B, KEY_A], LIST, SIG).is_ok());
    }

    #[test]
    fn a_signature_from_an_untrusted_key_is_refused() {
        assert_eq!(
            verified_checksums_with(&[KEY_B], LIST, SIG),
            Err(ReleaseSigError::SignatureMismatch)
        );
    }

    #[test]
    fn no_trusted_key_refuses_everything() {
        assert_eq!(
            verified_checksums_with(&[], LIST, SIG),
            Err(ReleaseSigError::NoTrustedKey)
        );
    }

    #[test]
    fn a_signature_made_without_the_context_string_is_refused() {
        assert_eq!(
            verified_checksums_with(&[KEY_A], LIST, SIG_NO_CONTEXT),
            Err(ReleaseSigError::SignatureMismatch)
        );
    }

    #[test]
    fn a_changed_checksum_list_is_refused() {
        let mut list = LIST.to_vec();
        list[0] = if list[0] == b'0' { b'1' } else { b'0' };
        assert_eq!(
            verified_checksums_with(&[KEY_A], &list, SIG),
            Err(ReleaseSigError::SignatureMismatch)
        );
    }

    #[test]
    fn a_truncated_or_flipped_signature_is_refused() {
        assert_eq!(
            verified_checksums_with(&[KEY_A], LIST, &SIG[..SIG.len() - 1]),
            Err(ReleaseSigError::BadSignatureLength(
                MLDSA87_SIGNATURE_LEN - 1
            ))
        );
        let mut sig = SIG.to_vec();
        sig[100] ^= 1;
        assert!(verified_checksums_with(&[KEY_A], LIST, &sig).is_err());
    }

    #[test]
    fn a_key_that_is_not_ml_dsa_87_is_refused() {
        assert_eq!(decode_public_key(&KEY_A[1..]), Err(ReleaseSigError::BadKey));
        assert_eq!(decode_public_key(&[]), Err(ReleaseSigError::BadKey));
        let mut other_oid = KEY_A.to_vec();
        other_oid[16] = 0x12; // ML-DSA-65's OID ends in .18
        assert_eq!(decode_public_key(&other_oid), Err(ReleaseSigError::BadKey));
        assert_eq!(
            decode_public_key(KEY_A).map(<[u8]>::len),
            Ok(MLDSA87_PUBLIC_LEN)
        );
    }

    #[test]
    fn a_malformed_pinned_key_does_not_block_a_good_one() {
        let truncated = &KEY_B[..KEY_B.len() - 1];
        assert!(verified_checksums_with(&[truncated, KEY_A], LIST, SIG).is_ok());
        assert_eq!(
            verified_checksums_with(&[truncated], LIST, SIG),
            Err(ReleaseSigError::BadKey)
        );
        assert_eq!(
            verified_checksums_with(&[truncated, KEY_B], LIST, SIG),
            Err(ReleaseSigError::SignatureMismatch)
        );
    }

    #[test]
    fn an_archive_that_differs_or_is_not_listed_is_refused() -> Result<(), ReleaseSigError> {
        let list = verified_checksums_with(&[KEY_A], LIST, SIG)?;
        assert_eq!(
            list.check(MAC, ARCHIVE_LINUX),
            Err(ReleaseSigError::HashMismatch(MAC.into()))
        );
        assert_eq!(
            list.check("hippius-mem-evil.tar.xz", ARCHIVE_MAC),
            Err(ReleaseSigError::NotListed("hippius-mem-evil.tar.xz".into()))
        );
        Ok(())
    }

    #[test]
    fn the_parser_takes_only_bare_file_names_once() {
        let h = "a".repeat(64);
        assert!(parse_checksums(format!("{h}  a.tar.xz\n{h} *b.tar.xz\n").as_bytes()).is_ok());
        for bad in [
            format!("{h}  ../a.tar.xz"),
            format!("{h}  dir/a.tar.xz"),
            format!("{h}  a.tar.xz\r"),
            format!("{h} a.tar.xz"),
            format!("{}  a.tar.xz", "g".repeat(64)),
            format!("{}  a.tar.xz", "a".repeat(62)),
            format!("{h}  "),
            String::new(),
        ] {
            assert!(parse_checksums(bad.as_bytes()).is_err(), "accepted {bad:?}");
        }
        assert_eq!(
            parse_checksums(format!("{h}  a.tar.xz\n{h}  a.tar.xz\n").as_bytes()),
            Err(ReleaseSigError::Duplicate("a.tar.xz".into()))
        );
    }

    #[test]
    fn an_oversized_list_is_refused_before_verifying() {
        let big = vec![b'a'; MAX_CHECKSUMS_LEN + 1];
        assert_eq!(
            verified_checksums_with(&[KEY_A], &big, SIG),
            Err(ReleaseSigError::TooLarge(MAX_CHECKSUMS_LEN + 1))
        );
    }

    /// Fails until the real release key is pinned, so no build ships with an
    /// empty trust list.
    #[test]
    fn every_pinned_release_key_is_ml_dsa_87() {
        assert!(!RELEASE_KEYS.is_empty(), "no release signing key is pinned");
        for key in RELEASE_KEYS {
            assert!(decode_public_key(key).is_ok());
            assert!(
                !KEY_A.eq(*key) && !KEY_B.eq(*key),
                "a test key is pinned as a release key"
            );
        }
    }
}
