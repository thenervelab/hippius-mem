//! The invite-bundle wire type shared by the founder's `invite` (mint + emit,
//! behind the `console` feature) and the joiner's `join --bundle` (parse +
//! config write, available in EVERY build).
//!
//! This module is compiled unconditionally on purpose: a joiner consuming a
//! bundle must not need the founder-side console stack (reqwest/alloy), so the
//! type and its parse surface live outside the `console` gate while minting
//! stays behind it (`crate::invite`).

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
        Self::decode_any_inner(text).and_then(refuse_legacy_team_key)
    }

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

    use super::{COMPACT_INVITE_PREFIX, InviteBundle};

    fn sample_bundle() -> InviteBundle {
        InviteBundle {
            s3_endpoint: Some("https://s3.example.com".to_owned()),
            bucket: "team-bucket".to_owned(),
            team: "acme".to_owned(),
            founder_ss58: Some("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY".to_owned()),
            founder_pq_fingerprint: None,
            max_epoch: NonZeroU64::new(2),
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
}
