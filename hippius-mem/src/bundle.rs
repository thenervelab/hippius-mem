//! The invite-bundle wire type shared by the founder's `invite` (mint + emit,
//! behind the `console` feature) and the joiner's `join --bundle` (parse +
//! config write, available in EVERY build).
//!
//! This module is compiled unconditionally on purpose: a joiner consuming a
//! bundle must not need the founder-side console stack (reqwest/alloy), so the
//! type and its parse surface live outside the `console` gate while minting
//! stays behind it (`crate::invite`).

use std::fmt::Write as _;
use std::num::NonZeroU64;

#[cfg(any(test, feature = "console"))]
use anyhow::Context as _;
use anyhow::bail;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize as _, Zeroizing};

/// Prefix identifying a compact single-line invite token (`hmem1:<base64>`).
///
/// The payload is standard base64 of the compact JSON serialization of
/// [`InviteBundle`]. Keeping a versioned prefix lets `join --bundle`,
/// `team join`, `setup --invite`, and the dashboard accept both the compact
/// single-line token and legacy multi-line TOML bundles without ambiguity.
pub(crate) const COMPACT_INVITE_PREFIX: &str = "hmem1:";

/// The paste-ready invite bundle: exactly the fields the joiner's primary
/// profile (or a `[[teams]]` entry, with `team` renamed to `name`) needs.
///
/// It carries no team key. The joiner publishes its member key and receives
/// the team key in a wrap the founder seals to it (`team add-member` /
/// `provision`); until then it is pending. A bundle from an older release,
/// which carried the key as `team_key_hex`, is refused by [`decode_any`].
///
/// [`decode_any`]: InviteBundle::decode_any
///
/// `author_seed_hex` is deliberately NOT a field: the joiner's signing seed is
/// generated on THEIR machine and never travels — the type cannot represent a
/// bundle that leaks it. Serialized through `toml`/`serde` rather than string
/// templating so values containing TOML metacharacters (`"`, `\`, newline)
/// are escaped instead of corrupting the document or injecting keys.
/// `join --bundle` parses this same shape back with `toml::from_str`.
///
/// Deliberately NO `deny_unknown_fields`: the header tells the joiner to amend
/// this same text with their `author_seed_hex`, so the parser must accept the
/// amended file rather than reject the very document the instructions produce.
/// Pinned by `amended_bundle_with_author_seed_still_parses`.
#[derive(Serialize, Deserialize)]
pub(crate) struct InviteBundle {
    /// Gateway endpoint — present only when it differs from the default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) s3_endpoint: Option<String>,
    /// Team-owned bucket the sub-token is scoped to.
    pub(crate) bucket: String,
    /// Shared namespace scoping every note (a `[[teams]]` profile's `name`).
    pub(crate) team: String,
    /// The founder's pinned SS58 address — present only when the founder's own
    /// config pins it. Public (not a secret), and the invite's out-of-band
    /// channel is exactly the right conduit: a joiner bootstrapping without
    /// the pin is back on trust-on-genesis, the documented open-team takeover
    /// caveat.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) founder_ss58: Option<String>,
    /// The founder's ML-DSA-65 key fingerprint — present only when the
    /// founder's own config pins it. Public, like `founder_ss58`, and pinned
    /// by the joiner alongside it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) founder_pq_fingerprint: Option<String>,
    /// Highest team-key epoch — present only when the team has rotated. A
    /// parsed FIELD, not a comment: an automated `join --bundle` on a rotated
    /// team must not default to 0, or notes sealed after the rotation
    /// silently never appear on the joiner's machine. `NonZeroU64` makes the
    /// presence rule the type — `Some(0)` is unrepresentable, and serde
    /// rejects a hand-edited `max_epoch = 0` at the parse boundary (pinned
    /// by `max_epoch_zero_is_rejected_at_the_parse_boundary`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) max_epoch: Option<NonZeroU64>,
    /// The join deadline, as `YYYY-MM-DDTHH:MM:SSZ` (UTC): `join` refuses the
    /// invite after it. It limits the INVITE, not the credential: by default
    /// the console is sent no expiry, because the sub-token becomes the
    /// member's own credential at join. Advisory: the bundle is not signed,
    /// so whoever holds a copy can edit or drop the field, the check uses the
    /// joiner's clock, and the sub-token works with any S3 client until it is
    /// revoked. Absent in invites from older releases and `--expires never`
    /// ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) expires_at: Option<String>,
    /// When the founder asked the console to expire the sub-token itself
    /// (`--token-expires`), as `YYYY-MM-DDTHH:MM:SSZ` (UTC). Where the console
    /// enforces it, the member loses bucket access then and needs a replacement
    /// credential installed by hand (see [`credential_renewal_steps`]). Shown on
    /// both ends; absent unless the founder opted in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) token_expires_at: Option<String>,
    /// The team key an older release put in its invites. Never written; read
    /// only so such a bundle is recognized and refused (see
    /// [`InviteBundle::decode_any`]). Zeroized on drop.
    #[serde(rename = "team_key_hex", default, skip_serializing)]
    pub(crate) legacy_team_key_hex: Option<String>,
    /// The freshly minted per-teammate sub-token id.
    pub(crate) access_key_id: String,
    /// The sub-token secret — shown once by the console. Redacted in `Debug`
    /// and zeroized on drop.
    pub(crate) secret: String,
}

impl Drop for InviteBundle {
    fn drop(&mut self) {
        self.legacy_team_key_hex.zeroize();
        self.secret.zeroize();
    }
}

/// Redact the secrets, mirroring `Config`'s hand-written `Debug`: a stray
/// `{bundle:?}` in a log or panic message must never print the S3 secret (or
/// the team key a legacy bundle carries).
impl std::fmt::Debug for InviteBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InviteBundle")
            .field("s3_endpoint", &self.s3_endpoint)
            .field("bucket", &self.bucket)
            .field("team", &self.team)
            .field("founder_ss58", &self.founder_ss58)
            .field("founder_pq_fingerprint", &self.founder_pq_fingerprint)
            .field("max_epoch", &self.max_epoch)
            .field("expires_at", &self.expires_at)
            .field("token_expires_at", &self.token_expires_at)
            .field(
                "legacy_team_key_hex",
                &self.legacy_team_key_hex.as_ref().map(|_| "<redacted>"),
            )
            .field("access_key_id", &self.access_key_id)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl InviteBundle {
    /// Encode this invite bundle as a single-line compact token
    /// (`hmem1:<base64>`), zeroizing the intermediate JSON buffer on drop.
    ///
    /// # Errors
    ///
    /// Returns an error if JSON serialization fails.
    #[cfg(any(test, feature = "console"))]
    pub(crate) fn encode_compact(&self) -> anyhow::Result<Zeroizing<String>> {
        let json = Zeroizing::new(
            serde_json::to_vec(self).context("serializing invite bundle for compact token")?,
        );
        let encoded = Zeroizing::new(hippius_mem_core::base64::encode(json.as_slice()));
        Ok(Zeroizing::new(format!(
            "{COMPACT_INVITE_PREFIX}{}",
            encoded.as_str()
        )))
    }

    /// Decode an invite bundle from either a compact single-line token
    /// (`hmem1:<base64>`) or a legacy multi-line TOML bundle.
    ///
    /// Secret hygiene: parse errors never echo the raw token, secret, or
    /// team encryption key.
    ///
    /// # Errors
    ///
    /// Returns a secret-free error explaining why the compact token or TOML
    /// document could not be decoded, or that it came from an older release
    /// and carries the team key (see [`refuse_legacy_team_key`]).
    pub(crate) fn decode_any(text: &str) -> anyhow::Result<Self> {
        let bundle = Self::decode_any_inner(text).and_then(refuse_legacy_team_key)?;
        refuse_expired(&bundle, unix_now())?;
        Ok(bundle)
    }

    /// The gateway this invite points at: its own endpoint, or the default.
    fn gateway(&self) -> String {
        self.s3_endpoint
            .clone()
            .unwrap_or_else(|| crate::config::Config::default().s3_endpoint.clone())
    }

    /// The values a joiner adopts from this invite and trusts afterwards, in
    /// the order [`Self::safety_code`] covers them, with labels.
    fn trust_values(&self) -> [(&'static str, String); 9] {
        [
            ("team", self.team.clone()),
            ("bucket", self.bucket.clone()),
            ("gateway", self.gateway()),
            (
                "founder_ss58",
                self.founder_ss58.clone().unwrap_or_default(),
            ),
            (
                "founder_pq_fingerprint",
                self.founder_pq_fingerprint.clone().unwrap_or_default(),
            ),
            ("access_key_id", self.access_key_id.clone()),
            ("join by", self.expires_at.clone().unwrap_or_default()),
            (
                "credential expires",
                self.token_expires_at.clone().unwrap_or_default(),
            ),
            (
                "max_epoch",
                self.max_epoch
                    .map(|epoch| epoch.to_string())
                    .unwrap_or_default(),
            ),
        ]
    }

    /// One short code over every trust value, for two people to compare
    /// instead of reading each value aloud.
    ///
    /// BLAKE3 over a domain tag and each value as a little-endian `u64`
    /// length followed by its bytes, so no two different value lists encode
    /// the same. The first 80 bits are shown as 24 decimal digits in six
    /// groups of four. 2^80 is about 1.21 x 10^24, so the reduction mod 10^24
    /// is slightly biased and leaves about 79.5 effective bits.
    ///
    /// Why 80 bits: someone who rewrites the invite on its way sees the real
    /// one first and can then search offline, for as long as delivery can be
    /// delayed, for a forged invite (their own founder key or gateway, any
    /// spelling) whose code matches. That is a second-preimage search: about
    /// 2^80 hashes, out of reach for any attacker. A code the humans compared
    /// in a live call against an attacker who had to answer in real time
    /// could be far shorter (20 bits gives one chance in a million), but
    /// nothing here commits the attacker before they see the real values, so
    /// the offline case sets the length.
    ///
    /// The bound holds only when all 24 digits are compared: each group of
    /// four carries about 13 bits, so checking two groups leaves about 27
    /// bits, which a forger matches in seconds. The notice says so.
    ///
    /// The domain tag names the version of the value list (v2 added
    /// `max_epoch`), so codes from different lists never match by design.
    pub(crate) fn safety_code(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"hippius-mem invite safety code v2");
        for (_, value) in self.trust_values() {
            let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
            hasher.update(&len.to_le_bytes());
            hasher.update(value.as_bytes());
        }
        let digest = hasher.finalize();
        let mut wide = [0_u8; 16];
        wide[6..].copy_from_slice(&digest.as_bytes()[..10]);
        let digits = format!("{:024}", u128::from_be_bytes(wide) % 10_u128.pow(24));
        digits
            .as_bytes()
            .chunks(4)
            .map(|group| String::from_utf8_lossy(group).into_owned())
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The trust values, one per line, escaped for the terminal (see
    /// [`escape_untrusted`]). Holds no secret.
    pub(crate) fn trust_summary(&self) -> String {
        let default_endpoint = crate::config::Config::default().s3_endpoint.clone();
        self.trust_values()
            .iter()
            .fold(String::new(), |mut text, (label, value)| {
                let shown = match (*label, value.is_empty()) {
                    ("founder_ss58", true) => "NONE: this invite pins no founder".to_owned(),
                    ("founder_pq_fingerprint", true) => "none".to_owned(),
                    ("join by", true) => "no deadline".to_owned(),
                    ("credential expires", true) => "never (until revoked)".to_owned(),
                    ("max_epoch", true) => "none (all epochs)".to_owned(),
                    ("gateway", false) if *value == default_endpoint => {
                        format!("{} (default)", escape_untrusted(value))
                    }
                    ("gateway", false) => {
                        format!("{} (NOT the default gateway)", escape_untrusted(value))
                    }
                    _ => escape_untrusted(value),
                };
                let _ = writeln!(text, "  {:<23} {shown}", format!("{label}:"));
                text
            })
    }

    /// The one notice every invite and join path prints (`invite`, `team
    /// invite`, `join --bundle`, `team join`, `setup`, and the dashboard):
    /// the safety code, how to compare it, the values it covers, and the
    /// warnings that apply. Holds no secret.
    pub(crate) fn trust_notice(&self, side: TrustSide) -> String {
        let other = match side {
            TrustSide::Founder => "the teammate",
            TrustSide::Joiner => "the founder",
        };
        let mut text = format!(
            "Invite safety code: {code}\nCompare it with {other} over a different channel than \
             the invite travelled by (a call, or in person). Read all six groups: every digit \
             must match, because a forged invite can be made to match the first groups in \
             seconds. If it differs, the invite was changed on the way: do not use it. It \
             covers these values:\n{values}",
            code = self.safety_code(),
            values = self.trust_summary()
        );
        if self.founder_ss58.is_none() {
            text.push_str(
                "WARNING: this invite pins no founder. The joiner trusts whichever team manifest \
                 the bucket serves first, so anyone who can write the bucket can pose as the \
                 founder.\n",
            );
        } else if self.founder_pq_fingerprint.is_none() {
            text.push_str(
                "Note: this invite pins no post-quantum fingerprint (founder_pq_fingerprint); \
                 the founder pin is classical only.\n",
            );
        }
        if let Some(at) = self.token_expires_at.as_deref() {
            let _ = writeln!(
                text,
                "WARNING: this credential was asked to stop working at {} (UTC). Where the \
                 console enforces that, the member then loses access to the bucket and will \
                 need a manually installed replacement credential. {}",
                escape_untrusted(at),
                credential_renewal_steps(&escape_untrusted(&self.bucket))
            );
        }
        if self.expires_at.is_some() {
            text.push_str(
                "The join deadline is checked by the joiner's own clock and is advisory: the \
                 invite is not signed.\n",
            );
        }
        if matches!(side, TrustSide::Founder) {
            let _ = writeln!(
                text,
                "The sub-token was requested limited to `{}/`, but the gateway may not enforce \
                 that: treat it as reaching the whole bucket.",
                escape_untrusted(&self.team)
            );
        }
        text
    }
}

/// How a member whose sub-token expired gets bucket access back, for `bucket`.
///
/// A new invite does not work: `join` refuses a config or profile that
/// already exists for the team, and joining afresh makes a new author key the
/// founder must add again. No command replaces only a profile's storage
/// credential yet, so the steps edit the two keys by hand; no secret is
/// printed here.
pub(crate) fn credential_renewal_steps(bucket: &str) -> String {
    format!(
        "A new invite does not restore access (join refuses an existing profile). To renew: \
         the founder runs `hippius-mem mint-token --bucket {bucket} --out <file>` and sends the \
         file over a secure channel; the member replaces `access_key_id` and `secret` in this \
         team's profile in their hippius-mem.toml with the file's values (keeping \
         `author_seed_hex`), deletes the file and runs `hippius-mem doctor`; the founder then \
         revokes the expired sub-token in Hippius Console."
    )
}

/// Which end of an invite prints [`InviteBundle::trust_notice`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrustSide {
    /// The founder, who minted the invite.
    #[cfg_attr(
        all(not(feature = "console"), not(test)),
        expect(
            dead_code,
            reason = "only the console-gated invite paths mint an invite"
        )
    )]
    Founder,
    /// The teammate, who joined with it.
    Joiner,
}

/// `value` with every character other than printable ASCII escaped as
/// `\u{...}`. Every trust value is ASCII when genuine (team and bucket names,
/// URLs, SS58, hex), so this shows control, bidirectional, zero-width and
/// other invisible or format characters, and look-alike letters, instead of
/// letting them reorder or hide what is printed.
pub(crate) fn escape_untrusted(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c == ' ' || c.is_ascii_graphic() {
                c.to_string()
            } else {
                c.escape_unicode().to_string()
            }
        })
        .collect()
}

/// Seconds since the Unix epoch, or 0 when the clock is before it.
pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// `unix_secs` as `YYYY-MM-DDTHH:MM:SSZ`: RFC 3339 in UTC with no fraction,
/// a fixed-width form whose byte order is its time order.
pub(crate) fn utc_timestamp(unix_secs: u64) -> String {
    let (year, month, day) = hippius_mem::calendar::civil_from_days(unix_secs / 86_400);
    let secs = unix_secs % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// Whether `value` has exactly the shape [`utc_timestamp`] writes for a year
/// in 1970..=9999, so two such strings compare in time order byte by byte.
fn is_utc_timestamp(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 20
        && bytes.iter().enumerate().all(|(pos, byte)| match pos {
            4 | 7 => *byte == b'-',
            10 => *byte == b'T',
            13 | 16 => *byte == b':',
            19 => *byte == b'Z',
            _ => byte.is_ascii_digit(),
        })
        && value.get(..4).is_some_and(|year| year >= "1970")
        && field_in(value, 5..7, 1..=12)
        && field_in(value, 8..10, 1..=31)
        && field_in(value, 11..13, 0..=23)
        && field_in(value, 14..16, 0..=59)
        && field_in(value, 17..19, 0..=59)
}

/// Whether the digits at `range` of `value` parse to a number in `allowed`.
fn field_in(
    value: &str,
    range: std::ops::Range<usize>,
    allowed: std::ops::RangeInclusive<u32>,
) -> bool {
    value
        .get(range)
        .and_then(|digits| digits.parse::<u32>().ok())
        .is_some_and(|n| allowed.contains(&n))
}

/// Refuse an invite whose recorded expiry has passed at `now` (Unix seconds),
/// or whose expiry is not a timestamp this release writes.
///
/// # Errors
///
/// When `bundle.expires_at` is malformed or not after `now`.
fn refuse_expired(bundle: &InviteBundle, now: u64) -> anyhow::Result<()> {
    if let Some(token_expires_at) = bundle.token_expires_at.as_deref()
        && !is_utc_timestamp(token_expires_at)
    {
        bail!(
            "this invite's `token_expires_at` is not a UTC timestamp (YYYY-MM-DDTHH:MM:SSZ); \
             ask the founder for a new invite"
        );
    }
    let Some(expires_at) = bundle.expires_at.as_deref() else {
        return Ok(());
    };
    if !is_utc_timestamp(expires_at) {
        bail!(
            "this invite's `expires_at` is not a UTC timestamp (YYYY-MM-DDTHH:MM:SSZ); ask the \
             founder for a new invite"
        );
    }
    if expires_at <= utc_timestamp(now).as_str() {
        bail!(
            "this invite's join deadline, {expires_at} (UTC), has passed by this machine's clock \
             (now {now_shown} UTC). If this clock is wrong, correct it and retry; otherwise ask \
             the founder for a new invite. Delete this one: it still holds an S3 secret, which \
             the founder should revoke in the console",
            expires_at = escape_untrusted(expires_at),
            now_shown = utc_timestamp(now)
        );
    }
    Ok(())
}

impl InviteBundle {
    fn decode_any_inner(text: &str) -> anyhow::Result<Self> {
        let cleaned = Zeroizing::new(strip_bracketed_paste(text));
        if let Some(payload) = extract_compact_payload(&cleaned) {
            let decoded =
                Zeroizing::new(hippius_mem_core::base64::decode(payload).map_err(|err| {
                    anyhow::anyhow!(
                        "invalid compact invite token ({err}) — copy the entire `hmem1:...` string"
                    )
                })?);
            let bundle: Self = serde_json::from_slice(decoded.as_slice()).map_err(|err| {
                // `serde_json::Error` prints structural positions/field names,
                // never arbitrary string values — still scrub defensively.
                anyhow::anyhow!(
                    "malformed compact invite token ({}) — ask the founder for a fresh invite",
                    crate::config::scrub_value_payload(&err.to_string())
                )
            })?;
            return Ok(bundle);
        }

        // Fall back to legacy TOML bundle parsing (span-free + value-scrubbed).
        toml::from_str(&cleaned).map_err(|err: toml::de::Error| {
            anyhow::anyhow!("{}", crate::config::scrub_value_payload(err.message())).context(
                "parsing the invite bundle failed — paste either the single-line `hmem1:...` \
                 invite token or the TOML block `hippius-mem invite` printed",
            )
        })
    }
}

/// Refuse a bundle that carries the team key: an older release wrote one, and
/// joining from it would skip the recipient-first flow (the joiner would hold
/// the key without the founder having provisioned it). The key it carries has
/// travelled in plaintext, which the founder should know.
///
/// # Errors
///
/// When `bundle` carries `team_key_hex`. The message never includes it.
fn refuse_legacy_team_key(bundle: InviteBundle) -> anyhow::Result<InviteBundle> {
    if bundle.legacy_team_key_hex.is_some() {
        bail!(
            "this invite was made by an older hippius-mem release and carries the team key \
             (`team_key_hex`); invites no longer do. Ask the founder to upgrade hippius-mem \
             and send a new invite. Delete this one: it holds the team key and a live S3 \
             secret, so the founder may want to revoke its sub-token and, if it may have been \
             seen by anyone else, run `hippius-mem rotate`"
        );
    }
    Ok(bundle)
}

/// Remove terminal bracketed-paste control sequences (`ESC[200~` / `ESC[201~`)
/// that some terminals inject around pasted text.
fn strip_bracketed_paste(text: &str) -> String {
    text.replace("\x1b[200~", "").replace("\x1b[201~", "")
}

/// Whether a CLI path argument looks like a raw invite token or secret-bearing
/// TOML snippet mistakenly passed where a file path was expected.
///
/// Checking this BEFORE calling `fs::read_to_string(path)` prevents a raw
/// `hmem1:...` token (holding a live S3 secret) from being echoed
/// verbatim into stderr/agent transcripts via `reading invite file <path> failed`.
pub(crate) fn looks_like_raw_invite_secret(arg: &str) -> bool {
    let trimmed = strip_wrappers(arg);
    trimmed.starts_with(COMPACT_INVITE_PREFIX)
        || arg.contains('\n')
        || arg.contains("team_key_hex")
        || arg.contains("secret =")
        || arg.contains("secret=")
}

/// Extract the base64 payload after `hmem1:` if `text` carries a compact invite
/// token (bare, surrounded by whitespace/quotes/backticks, or on a non-comment
/// line alongside chat prose). Returns `None` for plain TOML documents.
fn extract_compact_payload(text: &str) -> Option<&str> {
    for line in text.lines() {
        let candidate = line.trim();
        if candidate.is_empty() || candidate.starts_with('#') || candidate.starts_with("```") {
            continue;
        }
        if let Some(rest) = strip_wrappers(candidate).strip_prefix(COMPACT_INVITE_PREFIX) {
            return Some(rest);
        }
    }
    None
}

fn strip_wrappers(s: &str) -> &str {
    s.trim()
        .trim_matches('`')
        .trim_matches('"')
        .trim_matches('\'')
        .trim()
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests construct deterministic fixtures directly"
    )]

    use std::num::NonZeroU64;

    use super::{COMPACT_INVITE_PREFIX, InviteBundle, TrustSide, refuse_expired, utc_timestamp};

    fn sample_bundle() -> InviteBundle {
        InviteBundle {
            s3_endpoint: Some("https://s3.example.com".to_owned()),
            bucket: "team-bucket".to_owned(),
            team: "acme".to_owned(),
            founder_ss58: Some("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY".to_owned()),
            founder_pq_fingerprint: None,
            max_epoch: NonZeroU64::new(2),
            expires_at: None,
            token_expires_at: None,
            legacy_team_key_hex: None,
            access_key_id: "AKIAINVITE".to_owned(),
            secret: "shown-once-secret".to_owned(),
        }
    }

    #[test]
    fn debug_never_leaks_the_secret_or_team_key() {
        // A stray `{bundle:?}` in a log or panic message must redact, exactly
        // as `Config`'s hand-written `Debug` does for the same two fields.
        let mut bundle = sample_bundle();
        bundle.legacy_team_key_hex = Some("ab".repeat(32));
        let debug = format!("{bundle:?}");
        assert!(!debug.contains("shown-once-secret"));
        assert!(!debug.contains(&"ab".repeat(32)));
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn compact_token_round_trips_and_tolerates_markdown_wrapping() {
        let original = sample_bundle();
        let token = original.encode_compact().expect("encode compact");
        assert!(token.starts_with(COMPACT_INVITE_PREFIX));
        assert!(!token.contains('\n'));

        let decoded = InviteBundle::decode_any(&token).expect("decode bare");
        assert_eq!(decoded.team, original.team);
        assert_eq!(decoded.bucket, original.bucket);
        assert_eq!(decoded.access_key_id, original.access_key_id);
        assert_eq!(decoded.secret, original.secret);
        assert_eq!(decoded.legacy_team_key_hex, None);
        assert_eq!(decoded.founder_ss58, original.founder_ss58);
        assert_eq!(decoded.max_epoch, original.max_epoch);
        assert_eq!(decoded.s3_endpoint, original.s3_endpoint);

        // Wrapped in backticks / comments (common when pasted from chat).
        let wrapped = format!("# invite for alice\n```\n`{}`\n```\n", token.as_str());
        let decoded_wrapped = InviteBundle::decode_any(&wrapped).expect("decode wrapped");
        assert_eq!(decoded_wrapped.team, original.team);
        assert_eq!(decoded_wrapped.secret, original.secret);

        // Multi-line paste where line 1 is the compact token and line 2 is trailing prose.
        let with_trailing = format!("{}\nHere is the invite for acme!\n", token.as_str());
        let decoded_trailing = InviteBundle::decode_any(&with_trailing).expect("decode trailing");
        assert_eq!(decoded_trailing.team, original.team);
        assert_eq!(decoded_trailing.secret, original.secret);

        // Terminal bracketed-paste wrappers around a compact token must strip cleanly.
        let bracketed = format!("\x1b[200~{}\x1b[201~\n", token.as_str());
        let decoded_bracketed = InviteBundle::decode_any(&bracketed).expect("decode bracketed");
        assert_eq!(decoded_bracketed.team, original.team);
        assert_eq!(decoded_bracketed.secret, original.secret);
    }

    #[test]
    fn looks_like_raw_invite_secret_catches_compact_and_toml_snippets() {
        assert!(super::looks_like_raw_invite_secret("hmem1:abc123"));
        assert!(super::looks_like_raw_invite_secret("`hmem1:abc123`"));
        assert!(super::looks_like_raw_invite_secret("secret = \"abc\""));
        assert!(!super::looks_like_raw_invite_secret("/tmp/alice.invite"));
        assert!(!super::looks_like_raw_invite_secret("-"));
    }

    /// An invite carries no team key, and one from an older release that does
    /// (compact or TOML) is refused without echoing the key.
    #[test]
    fn an_invite_carries_no_team_key_and_a_legacy_one_is_refused() {
        let token = sample_bundle().encode_compact().expect("encode compact");
        let json = hippius_mem_core::base64::decode(
            token
                .strip_prefix(COMPACT_INVITE_PREFIX)
                .expect("compact prefix"),
        )
        .expect("base64");
        assert!(
            !String::from_utf8_lossy(&json).contains("team_key_hex"),
            "the invite must not carry the team key"
        );

        let key = "cd".repeat(32);
        let mut legacy = sample_bundle();
        legacy.legacy_team_key_hex = Some(key.clone());
        let mut value: serde_json::Value = serde_json::to_value(&legacy).expect("serialize legacy");
        value["team_key_hex"] = serde_json::Value::String(key.clone());
        let legacy_token = format!(
            "{COMPACT_INVITE_PREFIX}{}",
            hippius_mem_core::base64::encode(serde_json::to_vec(&value).expect("json"))
        );
        let legacy_toml = format!(
            "bucket = \"b\"\nteam = \"t\"\nteam_key_hex = \"{key}\"\n\
             access_key_id = \"ak\"\nsecret = \"s\"\n"
        );
        for text in [legacy_token, legacy_toml] {
            let err = InviteBundle::decode_any(&text).expect_err("a legacy bundle is refused");
            let msg = format!("{err:#}");
            assert!(msg.contains("older hippius-mem release"), "{msg}");
            assert!(!msg.contains(&key), "{msg}");
        }
    }

    #[test]
    fn bad_compact_token_errors_without_echoing_payload() {
        let err = InviteBundle::decode_any("hmem1:NOT_VALID_BASE64_SUPERSECRET")
            .expect_err("invalid token must fail");
        let msg = err.to_string();
        assert!(!msg.contains("SUPERSECRET"), "{msg}");
        assert!(msg.contains("hmem1:"), "{msg}");
    }

    /// An invite whose recorded expiry has passed is refused on join; before
    /// the field existed a stale invite was accepted for as long as its token
    /// worked.
    #[test]
    fn an_expired_invite_is_refused_and_a_live_one_accepted() {
        let mut bundle = sample_bundle();
        bundle.expires_at = Some("2001-01-01T00:00:00Z".to_owned());
        let err = InviteBundle::decode_any(&bundle.encode_compact().expect("encode"))
            .expect_err("an expired invite must be refused");
        assert!(
            format!("{err:#}")
                .contains("2001-01-01T00:00:00Z (UTC), has passed by this machine's clock"),
            "{err:#}"
        );
        assert!(!format!("{err:#}").contains("shown-once-secret"));

        bundle.expires_at = Some("9999-12-31T23:59:59Z".to_owned());
        let decoded = InviteBundle::decode_any(&bundle.encode_compact().expect("encode"))
            .expect("a live invite is accepted");
        assert_eq!(decoded.expires_at.as_deref(), Some("9999-12-31T23:59:59Z"));
    }

    /// An expiry this release did not write cannot be compared safely, so it
    /// is refused rather than read as "never".
    #[test]
    fn a_malformed_expiry_is_refused() {
        let mut bundle = sample_bundle();
        for bad in [
            "tomorrow",
            "2026-1-1T00:00:00Z",
            "0999-01-01T00:00:00Z",
            "",
            "2026-13-01T00:00:00Z",
            "2026-12-01T99:00:00Z",
        ] {
            bundle.expires_at = Some(bad.to_owned());
            assert!(refuse_expired(&bundle, 1_700_000_000).is_err(), "{bad}");
        }
        bundle.expires_at = Some(utc_timestamp(1_700_000_000));
        assert!(
            refuse_expired(&bundle, 1_700_000_000).is_err(),
            "expiry at now is past"
        );
        assert!(refuse_expired(&bundle, 1_699_999_999).is_ok());
    }

    /// The values a tampered invite would change are shown, escaped, so the
    /// two ends can compare them out of band; the secret never is.
    #[test]
    fn the_trust_summary_shows_pin_gateway_and_never_the_secret() {
        let mut bundle = sample_bundle();
        bundle.founder_ss58 = None;
        bundle.team = "acme\u{1b}[2J".to_owned();
        let summary = bundle.trust_summary();
        assert!(
            summary.contains("NONE: this invite pins no founder"),
            "{summary}"
        );
        assert!(
            summary.contains("https://s3.example.com (NOT the default gateway)"),
            "{summary}"
        );
        assert!(summary.contains("AKIAINVITE"), "{summary}");
        assert!(!summary.contains('\u{1b}'), "{summary:?}");
        assert!(!summary.contains("shown-once-secret"));
        let notice = bundle.trust_notice(TrustSide::Joiner);
        assert!(
            notice.contains("WARNING: this invite pins no founder"),
            "{notice}"
        );
        assert!(!notice.contains("shown-once-secret"));
    }

    /// Bidirectional overrides, zero-width and other invisible or format
    /// characters in an invite value are shown escaped, never raw.
    #[test]
    fn invisible_and_bidirectional_characters_are_escaped() {
        let mut bundle = sample_bundle();
        bundle.s3_endpoint = Some("https://s3.\u{202e}elpmaxe\u{200b}.com\u{2066}".to_owned());
        bundle.bucket = "team\u{00ad}bucket\u{feff}\u{3164}".to_owned();
        let notice = bundle.trust_notice(TrustSide::Founder);
        for hidden in [
            '\u{202e}', '\u{200b}', '\u{2066}', '\u{00ad}', '\u{feff}', '\u{3164}',
        ] {
            assert!(
                !notice.contains(hidden),
                "{hidden:?} printed raw: {notice:?}"
            );
        }
        assert!(notice.contains("\\u{202e}"), "{notice}");
        assert!(
            notice.contains("but the gateway may not enforce"),
            "{notice}"
        );
    }

    /// The safety code changes with every trust value, is the same on both
    /// ends for the same invite, and its encoding cannot be shifted between
    /// fields.
    #[test]
    fn the_safety_code_covers_every_trust_value() {
        let base = sample_bundle();
        let code = base.safety_code();
        assert_eq!(code.len(), 29, "six groups of four digits: {code}");
        assert!(
            code.split(' ')
                .all(|g| g.len() == 4 && g.bytes().all(|b| b.is_ascii_digit()))
        );
        assert_eq!(code, sample_bundle().safety_code());
        for edit in 0..9 {
            let mut b = sample_bundle();
            match edit {
                0 => b.team = "acmf".to_owned(),
                1 => b.bucket = "team-buckeT".to_owned(),
                2 => b.s3_endpoint = Some("https://s3.example.co".to_owned()),
                3 => b.founder_ss58 = Some("5Other".to_owned()),
                4 => b.founder_pq_fingerprint = Some("ab".repeat(32)),
                5 => b.access_key_id = "AKIAOTHER".to_owned(),
                6 => b.expires_at = Some("2030-01-01T00:00:00Z".to_owned()),
                7 => b.token_expires_at = Some("2030-01-01T00:00:00Z".to_owned()),
                _ => b.max_epoch = NonZeroU64::new(1),
            }
            assert_ne!(b.safety_code(), code, "edit {edit}");
        }
        // Moving a character from one field to the next changes the code.
        let mut shifted = sample_bundle();
        shifted.team = "acmet".to_owned();
        shifted.bucket = "eam-bucket".to_owned();
        assert_ne!(shifted.safety_code(), code);
    }
}
