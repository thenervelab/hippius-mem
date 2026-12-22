//! Shared zero-dependency CLI flag and `--help` helpers.
//!
//! One-shot subcommands share three small rules: `-h` / `--help` prints usage
//! to stdout and exits `0`, value-taking flags accept both `--flag <val>` and
//! `--flag=<val>`, and unknown flags scrub any `=<val>` suffix before echoing
//! the offending flag name so an accidentally passed secret never reaches
//! stderr.

use std::fmt::Write as _;
use std::io::Write as _;

use anyhow::Context as _;

/// Return `true` when `arg` is `-h` or `--help`.
#[must_use]
pub(crate) fn is_help_flag(arg: &str) -> bool {
    matches!(arg, "-h" | "--help")
}

/// What an error message may repeat of an unrecognized argument: a flag's name
/// without any `=<value>`, or a word that looks like a mistyped subcommand.
/// Anything else may be a pasted secret and gives a placeholder.
#[must_use]
pub(crate) fn scrub_flag_value(arg: &str) -> &str {
    let name = arg.split_once('=').map_or(arg, |(name, _)| name);
    let word = name.len() <= 24
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'-' || byte == b'_');
    if word || name.starts_with('-') {
        name
    } else {
        "(not shown)"
    }
}

/// Answer `subcommand` in a build without `feature`: `--help` prints how to get it,
/// anything else fails with that.
///
/// # Errors
///
/// Unless `rest` asks for help.
#[cfg(not(all(
    feature = "console",
    feature = "dashboard",
    feature = "http-mcp",
    feature = "import"
)))]
pub(crate) fn not_built_in(subcommand: &str, feature: &str, rest: &[String]) -> anyhow::Result<()> {
    let hint =
        format!("the `{subcommand}` subcommand requires building with `--features {feature}`");
    if rest.first().is_some_and(|arg| is_help_flag(arg)) {
        return print_help(&hint);
    }
    anyhow::bail!("{hint}")
}

/// Write `usage` (ensuring a trailing newline) to `stdout` and flush.
///
/// # Errors
///
/// Returns an error if writing to or flushing `stdout` fails.
pub(crate) fn print_help(usage: &str) -> anyhow::Result<()> {
    let mut out = std::io::stdout().lock();
    let res = if usage.ends_with('\n') {
        out.write_all(usage.as_bytes())
    } else {
        writeln!(out, "{usage}")
    };
    res.and_then(|()| out.flush())
        .context("writing help text to stdout failed")
}

/// `value` as indented JSON with a trailing newline. Characters that could
/// drive or reorder a terminal, which JSON allows raw in a string, are written
/// as `\uXXXX` escapes: the value a parser reads is the same.
///
/// # Errors
///
/// Returns an error if `value` cannot be serialized.
pub(crate) fn json_text(value: &impl serde::Serialize) -> anyhow::Result<String> {
    let json = serde_json::to_string_pretty(value).context("rendering JSON failed")?;
    let mut text = String::with_capacity(json.len() + 1);
    for ch in json.chars() {
        // A raw newline is the indentation; one inside a string is escaped.
        if ch != '\n' && crate::logging::needs_escape(ch) {
            for unit in ch.encode_utf16(&mut [0; 2]) {
                let _ = write!(text, "\\u{unit:04x}");
            }
        } else {
            text.push(ch);
        }
    }
    text.push('\n');
    Ok(text)
}

/// Write `value` to `stdout` as indented JSON with a trailing newline.
///
/// # Errors
///
/// Returns an error if `value` cannot be serialized, or if writing to or
/// flushing `stdout` fails.
pub(crate) fn print_json(value: &impl serde::Serialize) -> anyhow::Result<()> {
    let text = json_text(value)?;
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .context("writing JSON to stdout failed")
}

/// Match `arg` against `flag` in `--flag=<val>` inline form only, without
/// consuming a separate token from `argv` (used when bare `--flag` takes an
/// optional value or needs custom missing-value handling).
#[must_use]
pub(crate) fn split_inline_flag<'a>(arg: &'a str, flag: &str) -> Option<&'a str> {
    arg.strip_prefix(flag)
        .and_then(|rest| rest.strip_prefix('='))
}

/// Match `arg` against `flag` in either `--flag <val>` or `--flag=<val>` form.
///
/// Returns `Ok(None)` when `arg` is a different flag/token, `Ok(Some(val))`
/// when matched, or an error when `--flag` was given with no following value or
/// when a space-separated next token begins with `-` (requiring `--flag=<val>`
/// for values starting with `-` so a subsequent flag is never silently swallowed
/// as a missing value).
///
/// # Errors
///
/// Returns an error naming `flag` if `arg == flag` and `iter` has no next item
/// or its next item starts with `-`.
pub(crate) fn split_flag_value<'a>(
    arg: &'a str,
    iter: &mut impl Iterator<Item = &'a String>,
    flag: &str,
) -> anyhow::Result<Option<&'a str>> {
    if arg == flag {
        let val = iter
            .next()
            .map(String::as_str)
            .with_context(|| format!("{flag} requires a value"))?;
        if val.starts_with('-') {
            anyhow::bail!(
                "{flag} requires a value (got `{}`; pass `{flag}=<value>` if the value begins with `-`)",
                scrub_flag_value(val)
            );
        }
        return Ok(Some(val));
    }
    Ok(split_inline_flag(arg, flag))
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup while asserting on parsed outcomes"
    )]
    #![expect(
        clippy::expect_used,
        reason = "tests assert on explicit error outcomes directly"
    )]

    use super::{is_help_flag, json_text, scrub_flag_value, split_flag_value};

    #[test]
    fn json_text_escapes_what_could_drive_a_terminal_and_keeps_the_value() -> anyhow::Result<()> {
        let value = serde_json::json!({"message": "a\u{202e}b\u{9b}2J\u{7f}\n\u{1f600}é"});
        let text = json_text(&value)?;
        assert!(text.contains(r"a\u202eb\u009b2J\u007f\n"), "{text}");
        assert!(text.contains("\u{1f600}é"), "{text}");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&text)?, value);
        Ok(())
    }

    #[test]
    fn only_a_flag_or_a_plausible_subcommand_is_repeated() {
        use super::scrub_flag_value;
        assert_eq!(scrub_flag_value("statsu"), "statsu");
        assert_eq!(scrub_flag_value("--secret=hunter2"), "--secret");
        for secret in [
            "AKIAEXAMPLE",
            "0123abcd",
            "a-very-long-lowercase-passphrase",
        ] {
            assert_eq!(scrub_flag_value(secret), "(not shown)");
        }
    }

    #[test]
    fn help_flags_match_short_and_long_only() {
        assert!(is_help_flag("-h"));
        assert!(is_help_flag("--help"));
        assert!(!is_help_flag("help"));
        assert!(!is_help_flag("--help=1"));
    }

    #[test]
    fn split_flag_value_accepts_space_and_equals_forms() -> anyhow::Result<()> {
        let space = ["--bucket".to_owned(), "my-bucket".to_owned()];
        let mut iter = space.iter();
        let first = iter.next().expect("non-empty");
        assert_eq!(
            split_flag_value(first, &mut iter, "--bucket")?,
            Some("my-bucket")
        );

        let equals = ["--bucket=my-bucket".to_owned()];
        let mut iter = equals.iter();
        let first = iter.next().expect("non-empty");
        assert_eq!(
            split_flag_value(first, &mut iter, "--bucket")?,
            Some("my-bucket")
        );

        let prefix_collision = ["--bucket-extra=val".to_owned()];
        let mut iter = prefix_collision.iter();
        let first = iter.next().expect("non-empty");
        assert_eq!(split_flag_value(first, &mut iter, "--bucket")?, None);
        Ok(())
    }

    #[test]
    fn split_flag_value_errors_when_space_form_has_no_value() {
        let missing = ["--bucket".to_owned()];
        let mut iter = missing.iter();
        let first = iter.next().expect("non-empty");
        let err = split_flag_value(first, &mut iter, "--bucket")
            .expect_err("missing value must return an error");
        assert!(err.to_string().contains("--bucket requires a value"));
    }

    #[test]
    fn split_flag_value_rejects_dash_prefixed_token_in_space_form_and_scrubs_rhs()
    -> anyhow::Result<()> {
        let swallowed = ["--query".to_owned(), "--dry-run".to_owned()];
        let mut iter = swallowed.iter();
        let first = iter.next().expect("non-empty");
        let err = split_flag_value(first, &mut iter, "--query")
            .expect_err("space-separated flag must not swallow a following flag");
        let msg = err.to_string();
        assert!(msg.contains("--query requires a value"), "{msg}");
        assert!(msg.contains("--dry-run"), "{msg}");
        assert!(msg.contains("--query=<value>"), "{msg}");

        let secret_flag = ["--query".to_owned(), "--secret=SENTINEL_CLI".to_owned()];
        let mut iter = secret_flag.iter();
        let first = iter.next().expect("non-empty");
        let err = split_flag_value(first, &mut iter, "--query")
            .expect_err("space-separated flag must reject following --secret=...");
        let msg = err.to_string();
        assert!(msg.contains("--secret"), "{msg}");
        assert!(!msg.contains("SENTINEL_CLI"), "{msg}");

        // Explicit inline `--query=--dry-run` is accepted when a value genuinely starts with `-`.
        let explicit = ["--query=--dry-run".to_owned()];
        let mut iter = explicit.iter();
        let first = iter.next().expect("non-empty");
        assert_eq!(
            split_flag_value(first, &mut iter, "--query")?,
            Some("--dry-run")
        );
        Ok(())
    }

    #[test]
    fn scrub_flag_value_drops_rhs_after_equals() {
        assert_eq!(scrub_flag_value("--secret=TOPSECRET"), "--secret");
        assert_eq!(scrub_flag_value("--unknown=a=b"), "--unknown");
        assert_eq!(scrub_flag_value("--plain"), "--plain");
    }
}
