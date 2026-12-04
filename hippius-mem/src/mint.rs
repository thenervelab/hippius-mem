//! The `hippius-mem mint-token` subcommand (gated behind the `console` feature).
//!
//! Mints an S3 sub-token from api.hippius.com as the bucket owner (console API
//! token, or a wallet-created account's mnemonic; see
//! [`crate::invite::resolve_console_auth`]) and either writes the `{access_key_id, secret}` TOML
//! fragment to a freshly created `0600` file (`--out <path>`, printing the
//! confirmation path to stdout) or prints the TOML fragment directly to stdout
//! when `--out` is omitted. Writing to `stdout` unconditionally ensures that
//! `RUST_LOG=warn` never swallows a newly minted one-time S3 secret. The secret
//! is never sent to `tracing` or stderr.

use std::io::Write;

use anyhow::{Context, bail};
use hippius_mem_core::S3Creds;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::cli::{is_help_flag, print_help, scrub_flag_value, split_flag_value};

/// Default sub-token label when `--name` is omitted.
const DEFAULT_TOKEN_NAME: &str = "hippius-mem";

/// Usage text printed for `hippius-mem mint-token --help`.
const USAGE: &str = "\
Usage: hippius-mem mint-token --bucket <name> [--name <label>] [--out <path>]
                              [--api-token-file <path> | --mnemonic-file <path>]

Mint an S3 sub-token scoped to <bucket> from api.hippius.com, signing in as the
bucket owner. Prints the TOML credentials fragment once to stdout, or writes it
to a new 0600 file when --out <path> is given.

The owner's credential is the console API token (hippius-console: Settings ->
API Token) from --api-token-file or HIPPIUS_MEM_API_TOKEN. A wallet-created
account can use its recovery phrase (--mnemonic-file or HIPPIUS_MEM_MNEMONIC).
With neither, a hidden TTY prompt accepts either.

Options:
  --bucket <name>          Team bucket the sub-token is scoped to (required)
  --name <label>           Human-facing sub-token label (default: hippius-mem)
  --out <path>             Write credentials to a new 0600 file instead of stdout
  --api-token-file <path>  Read the bucket owner's console API token from a file
  --mnemonic-file <path>   Read the bucket owner's recovery phrase from a file
  -h, --help               Print this help text
";

/// Run the `mint-token` subcommand over the args following `mint-token`.
///
/// Unlike `invite`/`join`/`provision`, `mint-token` is NOT gated behind
/// [`crate::config::require_s3`] on a `storage = "local"` profile: it operates
/// entirely on its own `--bucket` argument and the owner's console credential, never on
/// the profile's own storage/bucket fields, and it is the exact command that
/// mints the S3 sub-token `hippius-mem upgrade --access-key-id` requires to
/// flip a local trial vault to a paid bucket. `mint-token` needs no config to
/// run at all — this can be the very first command on a fresh machine with no
/// `hippius-mem.toml` yet.
///
/// # Errors
///
/// Returns an error if `--bucket` is missing, no console credential is
/// available, the mint flow fails, or writing the minted credentials (to `--out` or to
/// `stdout`) fails.
pub(crate) async fn run(args: &[String]) -> anyhow::Result<()> {
    let Some(opts) = Options::parse(args)? else {
        return print_help(USAGE);
    };
    let auth = crate::invite::resolve_console_auth(
        opts.api_token_file.as_deref(),
        opts.mnemonic_file.as_deref(),
    )?;
    let creds = crate::invite::mint_sub_token(&auth, &opts.bucket, &opts.name).await?;
    drop(auth);

    if let Some(out_path) = &opts.out {
        write_secret_file(out_path, &creds).with_context(|| {
            format!(
                "writing credentials to {out_path} failed; sub-token {} was ALREADY MINTED — \
                 revoke it in the console and re-run",
                creds.access_key_id
            )
        })?;
        let mut out = std::io::stdout().lock();
        writeln!(
            out,
            "minted S3 sub-token {}; wrote 0600 credentials fragment to {out_path} \
             (keep it private and never commit it)",
            creds.access_key_id
        )
        .and_then(|()| out.flush())
        .with_context(|| {
            format!(
                "failed to print confirmation to stdout after writing {out_path} for sub-token {}",
                creds.access_key_id
            )
        })?;
        tracing::info!(
            access_key_id = %creds.access_key_id,
            out = %out_path,
            "minted S3 sub-token; secret written to a 0600 file — keep it private and never commit it"
        );
    } else {
        let rendered = Zeroizing::new(render_creds_file(&creds)?);
        let mut out = std::io::stdout().lock();
        out.write_all(rendered.as_bytes())
            .and_then(|()| out.flush())
            .with_context(|| {
                format!(
                    "failed to print minted credentials to stdout; sub-token {} was ALREADY \
                     MINTED — revoke it in the console and re-run",
                    creds.access_key_id
                )
            })?;
        tracing::info!(
            access_key_id = %creds.access_key_id,
            "minted S3 sub-token; credentials printed once to stdout — store privately and never commit"
        );
    }
    Ok(())
}

/// Parsed `mint-token` arguments.
#[derive(Debug, PartialEq, Eq)]
struct Options {
    /// Team bucket the sub-token is scoped to.
    bucket: String,
    /// Human-facing sub-token label.
    name: String,
    /// Optional file the credentials are written to; `None` prints to stdout.
    out: Option<String>,
    /// Optional file holding the bucket owner's console API token.
    api_token_file: Option<std::path::PathBuf>,
    /// Optional file holding the bucket owner's recovery phrase.
    mnemonic_file: Option<std::path::PathBuf>,
}

impl Options {
    /// Parse `--bucket <name> [--name <label>] [--out <path>] [-h|--help]`,
    /// returning `Ok(None)` when help was requested.
    fn parse(args: &[String]) -> anyhow::Result<Option<Self>> {
        let mut bucket = None;
        let mut name = None;
        let mut out = None;
        let mut api_token_file = None;
        let mut mnemonic_file = None;
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if is_help_flag(arg) {
                return Ok(None);
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--bucket")? {
                if val.trim().is_empty() {
                    bail!("--bucket requires a non-empty bucket name");
                }
                bucket = Some(val.to_owned());
                continue;
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--name")? {
                if val.trim().is_empty() {
                    bail!("--name requires a non-empty label");
                }
                name = Some(val.to_owned());
                continue;
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--out")? {
                if val.trim().is_empty() {
                    bail!("--out requires a non-empty path");
                }
                out = Some(val.to_owned());
                continue;
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--api-token-file")? {
                if val.trim().is_empty() {
                    bail!("--api-token-file requires a non-empty path");
                }
                api_token_file = Some(std::path::PathBuf::from(val));
                continue;
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--mnemonic-file")? {
                if val.trim().is_empty() {
                    bail!("--mnemonic-file requires a non-empty path");
                }
                mnemonic_file = Some(std::path::PathBuf::from(val));
                continue;
            }
            let flag = scrub_flag_value(arg);
            bail!(
                "unknown mint-token argument `{flag}`; usage: \
                 mint-token --bucket <name> [--name <label>] [--out <path>] \
                 [--api-token-file <path> | --mnemonic-file <path>]"
            );
        }
        Ok(Some(Self {
            bucket: bucket.context("mint-token requires --bucket <name>")?,
            name: name.unwrap_or_else(|| DEFAULT_TOKEN_NAME.to_owned()),
            out,
            api_token_file,
            mnemonic_file,
        }))
    }
}

/// The two-field credentials record written to stdout or the `0600` TOML file.
///
/// Serialized through `toml`/`serde` rather than string templating so a `secret`
/// containing TOML metacharacters (`"`, `\`, newline) is escaped into a valid
/// basic string instead of corrupting the file or injecting extra keys.
#[derive(Serialize, Deserialize)]
struct SubtokenCreds {
    access_key_id: String,
    secret: String,
}

impl Drop for SubtokenCreds {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.secret.zeroize();
    }
}

/// Render the credentials as a TOML document: a comment header plus the two
/// fields serialized by `toml`.
///
/// The header is static text (no injection surface); only the field *values* are
/// untrusted, and routing them through `toml::to_string` escapes them safely. A
/// hand-built `secret = "{}"` literal would break on a `"`/`\`/newline in the
/// secret — exactly the bug this replaces.
///
/// # Errors
///
/// Returns an error if `toml` serialization fails.
fn render_creds_file(creds: &S3Creds) -> anyhow::Result<String> {
    let doc = SubtokenCreds {
        access_key_id: creds.access_key_id.clone(),
        secret: creds.secret.clone(),
    };
    let body = toml::to_string(&doc).context("serializing sub-token credentials as TOML")?;
    Ok(format!(
        "# Generated by `hippius-mem mint-token`. Merge into hippius-mem.toml.\n\
         # Contains a secret — keep it private (mode 0600) and never commit it.\n\
         {body}"
    ))
}

/// Write the credentials as a TOML fragment to a freshly created `0600` file.
fn write_secret_file(path: &str, creds: &S3Creds) -> anyhow::Result<()> {
    // Zeroize the assembled secret-bearing document after it is written: it is the
    // longest-lived plaintext copy of the secret in this process, matching the
    // config seed/key discipline.
    let body = Zeroizing::new(render_creds_file(creds)?);
    let mut file = open_private(path)?;
    file.write_all(body.as_bytes())?;
    Ok(())
}

/// Create `path` owner-read/write only (`0600`), failing if it already exists.
///
/// `create_new(true)` is the guarantee: the `0600` mode is only applied when the
/// OS *creates* the file, so reusing a pre-existing path would silently keep that
/// file's looser permissions. Refusing to open an existing file means the mode is
/// always honored — and it never clobbers a secret an operator already wrote.
#[cfg(unix)]
fn open_private(path: &str) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Non-Unix fallback: create the file (failing if it exists) without a Unix
/// permission mode.
#[cfg(not(unix))]
fn open_private(path: &str) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning test uses `?` for setup but still asserts on outcomes; the assertions are the test"
    )]
    #![expect(
        clippy::expect_used,
        reason = "tests assert on hand-built fixtures where construction cannot fail"
    )]

    use super::{Options, S3Creds, SubtokenCreds, render_creds_file, write_secret_file};

    #[cfg(unix)]
    #[test]
    fn secret_file_is_created_mode_0600() -> anyhow::Result<()> {
        // Security property: the minted credentials file must be owner-only. The
        // source sets `.mode(0o600)` on `create_new`; assert the on-disk mode so a
        // regression (or a non-Unix fallback slipping in) is caught.
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::TempDir::new()?;
        let path = tmp.path().join("creds.toml");
        let path_str = path.to_string_lossy();
        let creds = S3Creds {
            access_key_id: "AKIA".to_owned(),
            secret: "shhh".to_owned(),
        };
        write_secret_file(&path_str, &creds)?;
        let mode = std::fs::metadata(&path)?.permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "the minted secret file must be owner-only (0600)"
        );
        Ok(())
    }

    #[test]
    fn creds_with_toml_metacharacters_round_trip() -> anyhow::Result<()> {
        // A secret carrying every metacharacter that would corrupt or inject into
        // a hand-built TOML string literal: a double quote, a backslash, a
        // newline, and a tab. The serializer must escape them so the document
        // parses back byte-for-byte.
        let creds = S3Creds {
            access_key_id: "AKIA\"WEIRD".to_owned(),
            secret: "s3\"cr\\et\nwith\ttabs".to_owned(),
        };
        let rendered = render_creds_file(&creds)?;
        let parsed: SubtokenCreds = toml::from_str(&rendered)?;
        assert_eq!(parsed.access_key_id, creds.access_key_id);
        assert_eq!(parsed.secret, creds.secret);
        Ok(())
    }

    #[test]
    fn options_default_to_stdout_and_support_equals_and_help() -> anyhow::Result<()> {
        let opts = Options::parse(&["--bucket=team-b".to_owned()])?.expect("not help");
        assert_eq!(opts.bucket, "team-b");
        assert_eq!(opts.name, "hippius-mem");
        assert_eq!(opts.out, None, "omitting --out writes to stdout");

        let with_out = Options::parse(&[
            "--bucket".to_owned(),
            "team-b".to_owned(),
            "--name=alice".to_owned(),
            "--out=/tmp/creds.toml".to_owned(),
        ])?
        .expect("not help");
        assert_eq!(with_out.name, "alice");
        assert_eq!(with_out.out.as_deref(), Some("/tmp/creds.toml"));
        assert_eq!(with_out.api_token_file, None);

        let with_token = Options::parse(&[
            "--bucket=team-b".to_owned(),
            "--api-token-file".to_owned(),
            "/tmp/console.token".to_owned(),
        ])?
        .expect("not help");
        assert_eq!(
            with_token.api_token_file.as_deref(),
            Some(std::path::Path::new("/tmp/console.token"))
        );
        assert_eq!(with_token.mnemonic_file, None);

        assert!(Options::parse(&["--help".to_owned()])?.is_none());
        assert!(Options::parse(&["-h".to_owned()])?.is_none());

        let err =
            Options::parse(&["--secret=TOPSECRET".to_owned()]).expect_err("unknown flag must fail");
        assert!(!err.to_string().contains("TOPSECRET"));
        Ok(())
    }
}
