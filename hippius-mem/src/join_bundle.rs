//! The `join --bundle` flow: consume a founder-emitted invite bundle and turn
//! it into a working local config in one command.
//!
//! The bundle (`crate::bundle::InviteBundle`) is pure TOML: `toml::from_str`
//! on the exact text the founder copied, with no preprocessing on the file
//! and `-` sources (only the interactive paste strips the bracketed-paste
//! markers a terminal may add in transit — see [`strip_paste_markers`]).
//! From the parsed fields it writes the joiner's config — a fresh
//! primary profile on a machine with no config, or an appended `[[teams]]`
//! profile on a machine that already has one — then runs the same member-key
//! publish the bare `join` performs (when a mnemonic is present).
//!
//! Three input sources: `--bundle <path>` (a file), `--bundle -` (stdin to
//! EOF), and `--bundle` with no value — the onboarding path for a joiner who
//! was just sent the bundle in chat: on a terminal it prompts and reads the
//! PASTED text to EOF ([`read_bundle_no_value`]), on piped stdin it behaves
//! exactly like `-`.
//!
//! Terminal echo: the interactive paste keeps stdin in cooked mode, so the
//! TERMINAL itself echoes the pasted bundle into the visible scrollback — a
//! deliberate tradeoff: the joiner copied the bundle out of a chat where it
//! was already on screen, and hidden (no-echo) input would give no feedback
//! that the paste landed at all. Every no-echo guarantee in this module is
//! therefore a claim about this program's own OUTPUT — its prompts, errors,
//! and logs never contain the pasted content — not about what the terminal
//! displays while the user pastes.
//!
//! Secret hygiene: the bundle text and every rendered config fragment hold a
//! live S3 secret and the team key, so they are wrapped in
//! [`zeroize::Zeroizing`] and never logged; config files end up 0600 on both
//! paths (created 0600 fresh, pinned to 0600 after an append); and TOML parse
//! errors surface only toml's span-free message, because the span rendering
//! quotes the offending source line — which here IS the secret. For the
//! config documents that sanitization is structural (`ConfigError::Toml`
//! captures a span-free, value-scrubbed payload at conversion — see
//! `crate::config::TomlParseError`); [`parse_bundle`] applies the same
//! discipline locally for the bundle, which never becomes a `ConfigError`.
//! `author_seed_hex` is ALWAYS generated here via the OS CSPRNG — never
//! prompted for, never taken from the bundle (an amended bundle carrying one
//! still parses, per the leniency contract, but its seed is ignored: the seed
//! is this machine's unique signing identity and must not be shared).

use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use hippius_mem_core::Signer;
use zeroize::Zeroizing;

use crate::bundle::InviteBundle;
use crate::cli::{is_help_flag, scrub_flag_value, split_flag_value, split_inline_flag};
use crate::config::Config;
use crate::resolver::{GitRemoteReader, RemoteReader};

/// Help text printed by `hippius-mem join --help`.
pub(crate) const USAGE: &str = "\
hippius-mem join — join a team from an invite bundle or publish this machine's member key

Usage:
  hippius-mem join [--replace-key]
  hippius-mem join --bundle [<path|->] [--orgs <host/org,...>]

Options:
  --replace-key           Replace an existing published member key that does not
                          match this machine's current identity (bare `join` only)
  --bundle [<path|->]     Consume a founder's invite bundle (`-` reads stdin; no
                          value prompts on a terminal or reads piped stdin)
  --orgs <host/org,...>   Git remote org patterns when appending a [[teams]] profile
  -h, --help              Print this help message

Bare `hippius-mem join` publishes this machine's member key to the routed team's
bucket using `author_seed_hex` when none is published yet, or keeps an existing
key that matches `author_seed_hex` (or `HIPPIUS_MEM_MNEMONIC` when set). If a
different key is already published, `join` refuses unless `--replace-key` is
passed (keys already wrapped to the old key stay unreadable without the old
mnemonic or seed, and the founder must run `hippius-mem rotate` for the new key
to receive a new epoch). `join --bundle` also publishes this machine's member
key automatically when none is published yet.
";

/// Parsed `join` CLI invocation.
#[derive(Debug)]
pub(crate) enum JoinCommand {
    /// Bare `hippius-mem join [--replace-key]`: publish (or verify) this
    /// machine's member key.
    Bare {
        /// Whether `--replace-key` was passed to overwrite a different
        /// published member key on purpose.
        replace_key: bool,
    },
    /// `-h` / `--help`: print [`USAGE`] to stdout and exit 0.
    Help,
    /// `hippius-mem join --bundle ...`: consume an invite bundle.
    Bundle(Options),
}

/// Parsed `join` arguments when `--bundle` is present.
#[derive(Debug)]
pub(crate) struct Options {
    /// Where the bundle text comes from.
    source: BundleSource,
    /// `--orgs` routing patterns for the appended `[[teams]]` profile (or the
    /// fresh primary). Empty when the flag was omitted.
    orgs: Vec<String>,
}

/// Where `--bundle` reads the invite text from.
#[derive(Debug)]
enum BundleSource {
    /// `--bundle -`: read stdin to EOF (e.g. `pbpaste | hippius-mem join --bundle -`).
    Stdin,
    /// `--bundle <path>`: read the file at `path`.
    File(PathBuf),
    /// `--bundle` with no value: on a terminal, prompt and read the pasted
    /// bundle interactively; on piped stdin, behave exactly like `-`. The
    /// TTY check happens at READ time (`std::io::IsTerminal`), not parse
    /// time, so `Options::parse` stays a pure argv function.
    Interactive,
}

impl JoinCommand {
    /// Parse `join`'s CLI arguments into [`Self::Bare`], [`Self::Help`], or
    /// [`Self::Bundle`].
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown flag, a missing `--orgs` value,
    /// `--orgs` without `--bundle`, or an empty `--orgs` list — each BEFORE
    /// any file or network operation runs, matching the CLI's loud-failure
    /// rule.
    pub(crate) fn parse(args: &[String]) -> anyhow::Result<Self> {
        if args.is_empty() {
            return Ok(Self::Bare { replace_key: false });
        }
        let mut source = None;
        let mut orgs = Vec::new();
        let mut replace_key = false;
        let mut iter = args.iter().peekable();
        while let Some(arg) = iter.next() {
            if is_help_flag(arg) {
                return Ok(Self::Help);
            }
            if let Some(inline) = split_inline_flag(arg, "--bundle") {
                if replace_key {
                    bail!("cannot combine `--replace-key` with `--bundle`");
                }
                source = Some(match inline {
                    "" => bail!("--bundle= requires a non-empty path or `-`"),
                    "-" => BundleSource::Stdin,
                    path => BundleSource::File(PathBuf::from(path)),
                });
                continue;
            }
            if let Some(csv) = split_flag_value(arg, &mut iter, "--orgs")? {
                if replace_key {
                    bail!("cannot combine `--replace-key` with `--orgs`");
                }
                orgs = parse_orgs_csv(csv)?;
                continue;
            }
            match arg.as_str() {
                "--replace-key" => {
                    if source.is_some() {
                        bail!("cannot combine `--replace-key` with `--bundle`");
                    }
                    if !orgs.is_empty() {
                        bail!("cannot combine `--replace-key` with `--orgs`");
                    }
                    if replace_key {
                        bail!("duplicate `--replace-key` flag");
                    }
                    replace_key = true;
                }
                "--bundle" => {
                    if replace_key {
                        bail!("cannot combine `--replace-key` with `--bundle`");
                    }
                    // The value is optional: a following `--flag` (or nothing
                    // at all) means "no value", selecting the interactive
                    // paste source. `-` is stdin; any other single-`-`-prefixed
                    // token (such as `-h`) is rejected as an unexpected flag in
                    // value position rather than silently opening a file named
                    // `-h` or printing help.
                    let value = match iter.peek() {
                        Some(next) if !next.starts_with("--") => iter.next(),
                        Some(_) | None => None,
                    };
                    source = Some(match value.map(String::as_str) {
                        None => BundleSource::Interactive,
                        Some("-") => BundleSource::Stdin,
                        Some(flag) if flag.starts_with('-') => {
                            let scrubbed = scrub_flag_value(flag);
                            bail!(
                                "--bundle requires a file path or `-` (got `{scrubbed}`; \
                                 pass `--bundle=<path>` if the filename begins with `-`)"
                            );
                        }
                        Some(path) => BundleSource::File(PathBuf::from(path)),
                    });
                }
                other => {
                    let flag = scrub_flag_value(other);
                    bail!(
                        "unknown join argument `{flag}`; usage: join [--replace-key | --bundle [<path|->] [--orgs <host/org,...>]]"
                    );
                }
            }
        }
        if replace_key {
            return Ok(Self::Bare { replace_key: true });
        }
        let Some(source) = source else {
            bail!(
                "`join` takes no arguments except `--replace-key` or \
                 `--bundle [<path|->] [--orgs <host/org,...>]`"
            );
        };
        Ok(Self::Bundle(Options { source, orgs }))
    }
}

/// Split and validate a comma-separated `--orgs` value.
pub(crate) fn parse_orgs_csv(csv: &str) -> anyhow::Result<Vec<String>> {
    let orgs: Vec<String> = csv
        .split(',')
        .map(str::trim)
        .filter(|pattern| !pattern.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if orgs.is_empty() {
        bail!("--orgs needs at least one non-empty pattern (e.g. --orgs github.com/acme)");
    }
    Ok(orgs)
}

#[cfg(test)]
impl Options {
    /// Parse `join`'s non-help arguments: `Ok(None)` for bare `join`,
    /// `Ok(Some(_))` when `--bundle` selects this flow.
    fn parse(args: &[String]) -> anyhow::Result<Option<Self>> {
        match JoinCommand::parse(args)? {
            JoinCommand::Bare { .. } | JoinCommand::Help => Ok(None),
            JoinCommand::Bundle(opts) => Ok(Some(opts)),
        }
    }
}

/// How the bundle landed in the config file — drives the next-steps output.
#[derive(Debug, Clone, Copy)]
pub(crate) enum WriteOutcome {
    /// No config existed: the bundle became the primary (flat) profile.
    FreshPrimary,
    /// A config existed: the bundle was appended as a `[[teams]]` profile.
    AppendedProfile,
}

/// Run `join --bundle`: parse the bundle, write the config, then perform the
/// same member-key publish the bare `join` does (when a mnemonic is present).
///
/// # Errors
///
/// Returns an error if the bundle cannot be read or parsed (the parse error
/// names the missing field), no config path can be resolved, the write is
/// refused (conflicting profile name, top-level key conflict, missing
/// `--orgs` on append, or a config the append would invalidate), or — with
/// `HIPPIUS_MEM_MNEMONIC` set — the member-key publish fails. A publish
/// failure happens AFTER the config write; the error says so, and re-running
/// the bare `join` retries only the publish.
pub(crate) async fn run(opts: Options) -> anyhow::Result<()> {
    let text = read_bundle_text(&opts.source)?;
    let bundle = parse_bundle(&text)?;
    drop(text); // zeroized: the raw bundle carries the live secret
    let seed_hex = generate_seed_hex()?;
    let path = resolve_target_path()?;
    let outcome = write_config(&path, &bundle, &seed_hex, &opts.orgs)?;

    // Round-trip proof, from the bytes on disk: the file `Config` will load at
    // the next server start must validate offline NOW, not at that later boot.
    // (`doctor`'s live probe is still the recommended follow-up — see the
    // next-steps output.)
    let written = Zeroizing::new(std::fs::read_to_string(&path).with_context(|| {
        format!(
            "re-reading the just-written config at {} failed",
            path.display()
        )
    })?);
    let cfg = Config::from_toml_str(&written).with_context(|| {
        format!(
            "the just-written config at {} failed validation",
            path.display()
        )
    })?;
    drop(written);

    // The DELETE-the-bundle warning is printed BEFORE the fallible publish
    // below: the bundle text is a live shown-once secret whether or not the
    // member-key publish succeeds, so the warning must reach the user either way.
    print_written(&path, &bundle, outcome);
    let published = publish_member_key(&cfg, &bundle.team).await?;
    print_next_steps(&bundle, published);
    // Only public coordinates reach the log — never the secret or team key.
    tracing::info!(
        team = %bundle.team,
        access_key_id = %bundle.access_key_id,
        config = %path.display(),
        "joined via invite bundle"
    );
    Ok(())
}

/// Read the bundle text from the selected source, zeroized on drop.
fn read_bundle_text(source: &BundleSource) -> anyhow::Result<Zeroizing<String>> {
    let text = match source {
        BundleSource::Stdin => std::io::read_to_string(std::io::stdin())
            .context("reading the invite bundle from stdin failed")?,
        BundleSource::File(path) => {
            if crate::bundle::looks_like_raw_invite_secret(&path.to_string_lossy()) {
                bail!(
                    "invite secrets must not be passed as a CLI argument (they would appear in \
                     argv/history); pass a file path, `-` for stdin, or bare `--bundle` to paste"
                );
            }
            std::fs::read_to_string(path).with_context(|| {
                format!("reading the invite bundle at {} failed", path.display())
            })?
        }
        BundleSource::Interactive => {
            // The TTY probe lives at this production edge — not inside the
            // seam — so tests drive both semantics without a terminal. The
            // prompt goes to stderr: stdout is protocol/product space.
            let stdin = std::io::stdin();
            let is_tty = stdin.is_terminal();
            return read_bundle_no_value(stdin.lock(), is_tty, &mut std::io::stderr());
        }
    };
    Ok(Zeroizing::new(text))
}

/// Bracketed-paste begin marker (`ESC[200~`) a terminal in paste mode wraps
/// around pasted text. This flow never enables that mode, but stripping the
/// markers is trivial and keeps a paste relayed through such a wrapper
/// parseable; a legitimate bundle can never contain a raw ESC byte (toml
/// escapes it), so unconditional stripping cannot corrupt one.
const PASTE_BEGIN: &str = "\u{1b}[200~";
/// Bracketed-paste end marker (`ESC[201~`). See [`PASTE_BEGIN`].
const PASTE_END: &str = "\u{1b}[201~";

/// Read the bundle when `--bundle` was given NO value: the paste flow.
///
/// `is_tty` selects the semantics — injected (rather than probed here, see
/// [`read_bundle_text`]) so tests can drive both without a real terminal.
/// BOTH arms read `reader` to EOF, and on the terminal arm that is
/// load-bearing, not a convenience:
///
/// - **terminal**: write a short prompt to `prompt` (stderr in production —
///   stdout stays protocol-clean), read EVERYTHING pasted until EOF (Ctrl-D
///   on an empty line), strip bracketed-paste markers, and return the full
///   text for the CALLER's one [`parse_bundle`] pass. An earlier revision
///   stopped the moment the accumulated lines parsed as a complete
///   [`InviteBundle`]; that left every pasted byte after the completing
///   `secret` line unread in the TTY input queue, where the parent SHELL
///   echoed, executed, and historized it — a double paste put the second
///   copy's `team_key_hex` and `secret` lines into shell history, and the
///   invite header's amend-with-`author_seed_hex` instruction fed the shell
///   a live signing seed. It also silently dropped trailing `Option` fields
///   of a reordered (parser-legal) bundle — a dropped `max_epoch` hides
///   every post-rotation note. Reading to EOF consumes the whole paste
///   (nothing remains for the shell) and parses with full fidelity, and
///   `InviteBundle`'s serialized field order stops being load-bearing. The
///   cost: a double paste now FAILS the parse on duplicate keys — through
///   `parse_bundle`'s span-free, value-scrubbed rendering, so the failure
///   is loud and safe. A blank-line terminator stays wrong (pure TOML
///   legitimately contains blank lines); no parse is attempted here at all,
///   because an error rendered mid-read embeds document values — here,
///   potentially the live secret.
/// - **piped stdin**: exactly `--bundle -` — read to EOF, no prompt, no
///   marker stripping (parity with `-` is the pinned contract, and a pipe
///   carries no terminal paste markers); an amended trailing
///   `author_seed_hex` line, allowed by the leniency contract, survives
///   into the text on both arms.
///
/// # Errors
///
/// Returns an error only when reading or prompting itself fails;
/// unparseable text is NOT an error here (see above).
fn read_bundle_no_value(
    mut reader: impl std::io::BufRead,
    is_tty: bool,
    prompt: &mut impl std::io::Write,
) -> anyhow::Result<Zeroizing<String>> {
    if !is_tty {
        let mut text = new_secret_text_buffer();
        reader
            .read_to_string(&mut text)
            .context("reading the invite bundle from stdin failed")?;
        return Ok(text);
    }

    writeln!(
        prompt,
        "Paste the invite bundle from your founder now (the whole block \
         `hippius-mem invite` printed, comment lines included)."
    )
    .and_then(|()| {
        writeln!(
            prompt,
            "When the whole block is in, press Ctrl-D on an empty line to finish."
        )
    })
    .context("writing the paste prompt failed")?;

    let mut text = new_secret_text_buffer();
    reader
        .read_to_string(&mut text)
        .context("reading the pasted invite bundle failed")?;
    Ok(strip_paste_markers(text))
}

/// A fresh accumulator for the secret-bearing bundle text: zeroized on drop,
/// with one up-front reserve covering a canonical bundle (a few hundred
/// bytes) many times over. The reserve makes reallocation the exception, not
/// an impossibility: input larger than the reserve still reallocates, and
/// each reallocation strands an un-zeroized partial copy that [`Zeroizing`]
/// never sees (it scrubs only the final buffer it owns at drop). That
/// residual exposure is process-memory hygiene — the same class the final
/// `toml` parse of this text already accepts.
fn new_secret_text_buffer() -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(4096))
}

/// Return `text` with bracketed-paste markers removed (see [`PASTE_BEGIN`]);
/// marker-free text — the common case — passes through untouched. Each
/// replacement buffer is wrapped in [`Zeroizing`] immediately: the text
/// holds the live secret. Whole-text stripping is exactly the per-line
/// stripping an earlier revision did: neither marker contains a newline, so
/// no marker ever spans a line boundary, and `str::replace` is
/// position-independent.
fn strip_paste_markers(text: Zeroizing<String>) -> Zeroizing<String> {
    if !text.contains(PASTE_BEGIN) && !text.contains(PASTE_END) {
        return text;
    }
    let without_begin = Zeroizing::new(text.replace(PASTE_BEGIN, ""));
    Zeroizing::new(without_begin.replace(PASTE_END, ""))
}

/// Parse the bundle text. The serde error already names a missing field
/// ("missing field bucket"); the context anchors it to the bundle.
///
/// Only the scrubbed `toml::de::Error::message()` travels — never the error
/// itself. toml's span rendering (its `Display`) quotes the offending SOURCE
/// LINE, and this input carries a live secret: a malformed `secret = "...`
/// line would be echoed verbatim to stderr. Nor is `message()` alone enough:
/// a wrong-typed field (`max_epoch = "SECRET"`) embeds the document VALUE in
/// the message itself, so the same value scrub `ConfigError::Toml` applies at
/// conversion is applied here too. What survives is the diagnosis only
/// ("invalid string", "missing field `bucket`", "value has the wrong type,
/// expected a nonzero u64").
pub(crate) fn parse_bundle(text: &str) -> anyhow::Result<InviteBundle> {
    InviteBundle::decode_any(text)
}

/// Generate 32 CSPRNG bytes as hex — this machine's `author_seed_hex`, or
/// (via [`crate::quickstart`]) a freshly minted `team_key_hex` for a solo
/// trial vault that has no founder to mint the team key elsewhere.
///
/// The seed is the machine's unique op-log signing identity: it is never
/// prompted for and never accepted from the bundle, matching the installer's
/// `gen_seed` and the never-downgrade rule the dashboard token follows — no
/// seed is safer than a guessable one. `pub(crate)`: `quickstart` reuses the
/// exact same CSPRNG mechanism for its `team_key_hex`.
///
/// # Errors
///
/// Returns an error if the OS CSPRNG fails to produce 32 random bytes.
pub(crate) fn generate_seed_hex() -> anyhow::Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut())
        .map_err(|err| anyhow::anyhow!("OS CSPRNG unavailable for author_seed_hex: {err}"))?;

    Ok(Zeroizing::new(hippius_mem_core::hex::encode(&bytes[..])))
}

/// The config file `--bundle` writes: `HIPPIUS_MEM_CONFIG` when set (matching
/// how the binary itself resolves config), else the installer's global
/// `${XDG_CONFIG_HOME:-$HOME/.config}/hippius-mem/hippius-mem.toml`.
///
/// An empty env value counts as unset, matching the shell `:-` fallback the
/// installer uses (`scripts/install.sh`). `pub(crate)`: `quickstart` resolves
/// its trial config to the exact same location, so the file it writes is the
/// one `setup::install`'s global MCP registration (and any later `join
/// --bundle`) will also find.
///
/// # Errors
///
/// Returns an error when neither `HIPPIUS_MEM_CONFIG` nor a global XDG/`HOME`
/// config directory can be resolved.
pub(crate) fn resolve_target_path() -> anyhow::Result<PathBuf> {
    if let Some(path) = crate::config::explicit_config_path() {
        return Ok(path);
    }
    crate::setup::mcp::resolved_global_config_path().context(
        "cannot resolve a config path: set HIPPIUS_MEM_CONFIG, or set HOME/XDG_CONFIG_HOME",
    )
}

/// Serialization shape of the fresh primary-profile config. Borrowing `&str`
/// avoids a second owned copy of each secret; `toml`/serde escaping (not
/// string templating) is what keeps a metacharacter-bearing secret from
/// corrupting the file — the same rule `InviteBundle` itself follows.
#[derive(serde::Serialize)]
struct PrimaryDoc<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    s3_endpoint: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_epoch: Option<std::num::NonZeroU64>,
    team: &'a str,
    bucket: &'a str,
    access_key_id: &'a str,
    secret: &'a str,
    /// Only the founder's own profile carries it (`team create`).
    #[serde(skip_serializing_if = "Option::is_none")]
    team_key_hex: Option<&'a str>,
    author_seed_hex: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    founder_ss58: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    founder_pq_fingerprint: Option<&'a str>,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    orgs: &'a [String],
}

/// Serialization shape of one appended `[[teams]]` profile. `s3_endpoint` and
/// `max_epoch` are deliberately absent: they are TOP-LEVEL config keys
/// (`TeamProfile` is `deny_unknown_fields` without them), so a bundle carrying
/// them is reconciled against the existing top level instead — see
/// [`append_profile`].
#[derive(serde::Serialize)]
struct ProfileDoc<'a> {
    name: &'a str,
    orgs: &'a [String],
    bucket: &'a str,
    access_key_id: &'a str,
    secret: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    team_key_hex: Option<&'a str>,
    author_seed_hex: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    founder_ss58: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    founder_pq_fingerprint: Option<&'a str>,
}

/// Wrapper whose single field serializes as the `[[teams]]` array-of-tables
/// header, so the appended block is produced by the same serde escaping path
/// as everything else.
#[derive(serde::Serialize)]
struct AppendDoc<'a> {
    teams: [ProfileDoc<'a>; 1],
}

/// Open a brand-new private config file (`create_new`, mode `0600` on Unix).
pub(crate) fn open_private_new(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Pin `path` to owner-only `0600` permissions on Unix (no-op on Windows).
pub(crate) fn pin_private_permissions(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting 0600 on {} failed", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Write the bundle into the config at `path`: a fresh 0600 primary-profile
/// file when none exists, else an appended `[[teams]]` profile.
///
/// The fresh-vs-append decision is `create_new` on the filesystem itself —
/// not a separate `exists()` probe — so two racing invocations cannot both
/// take the fresh path. In BOTH branches the candidate document is validated
/// with [`Config::from_toml_str`] before any byte lands on disk.
///
/// # Errors
///
/// See [`run`]; additionally any I/O failure creating the parent directory or
/// writing the file.
pub(crate) fn write_config(
    path: &Path,
    bundle: &InviteBundle,
    seed_hex: &str,
    orgs: &[String],
) -> anyhow::Result<WriteOutcome> {
    write_config_with_team_key(path, bundle, None, seed_hex, orgs)
}

/// [`write_config`] for the founder's own profile (`team create`), which
/// holds the team key it minted. A joiner's config never does: its keys come
/// from wraps.
///
/// # Errors
///
/// As [`write_config`].
pub(crate) fn write_founder_config(
    path: &Path,
    bundle: &InviteBundle,
    team_key_hex: &str,
    seed_hex: &str,
    orgs: &[String],
) -> anyhow::Result<WriteOutcome> {
    write_config_with_team_key(path, bundle, Some(team_key_hex), seed_hex, orgs)
}

fn write_config_with_team_key(
    path: &Path,
    bundle: &InviteBundle,
    team_key_hex: Option<&str>,
    seed_hex: &str,
    orgs: &[String],
) -> anyhow::Result<WriteOutcome> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).with_context(|| {
            format!("creating the config directory {} failed", parent.display())
        })?;
    }
    let body = render_fresh_config(bundle, team_key_hex, seed_hex, orgs)?;
    // Validate BEFORE creating the file: a refusal must leave no half-config.
    Config::from_toml_str(&body).context(
        "the invite bundle does not form a valid config (is a field empty, or the team key not 64 hex chars?)",
    )?;
    // 0600 at create time via `mode` on Unix (umask can only clear further
    // bits, so the file is never group/world readable even transiently), then
    // pinned to exactly 0600 after the write — the installer's
    // umask-077-then-chmod discipline, in Rust.
    match open_private_new(path) {
        Ok(mut file) => {
            // A failed write must not leave a partial config behind: the next
            // run would take the append path against a broken file.
            let written = file
                .write_all(body.as_bytes())
                .and_then(|()| file.sync_all());
            if let Err(err) = written {
                drop(file);
                let _ = std::fs::remove_file(path);
                return Err(err)
                    .with_context(|| format!("writing the config at {} failed", path.display()));
            }
            pin_private_permissions(path)?;
            Ok(WriteOutcome::FreshPrimary)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            append_profile(path, bundle, team_key_hex, seed_hex, orgs)
        }
        Err(err) => {
            Err(err).with_context(|| format!("creating the config at {} failed", path.display()))
        }
    }
}

/// Render the fresh primary-profile config: a warning header (comments only,
/// like the installer's) plus the serde-escaped fields.
fn render_fresh_config(
    bundle: &InviteBundle,
    team_key_hex: Option<&str>,
    seed_hex: &str,
    orgs: &[String],
) -> anyhow::Result<Zeroizing<String>> {
    let doc = PrimaryDoc {
        s3_endpoint: bundle.s3_endpoint.as_deref(),
        max_epoch: bundle.max_epoch,
        team: &bundle.team,
        bucket: &bundle.bucket,
        access_key_id: &bundle.access_key_id,
        secret: &bundle.secret,
        team_key_hex,
        author_seed_hex: seed_hex,
        founder_ss58: bundle.founder_ss58.as_deref(),
        founder_pq_fingerprint: bundle.founder_pq_fingerprint.as_deref(),
        orgs,
    };

    let fields =
        Zeroizing::new(toml::to_string(&doc).context("serializing the joiner config as TOML")?);

    Ok(Zeroizing::new(format!(
        "# hippius-mem per-user config. Holds secrets — never commit. Mode 0600.\n\
         # Written by `hippius-mem join --bundle`.\n\
         {}",
        fields.as_str()
    )))
}

/// Append the bundle as a `[[teams]]` profile to the existing config at
/// `path`, refusing every conflict rather than silently overwriting:
///
/// - a profile (primary or `[[teams]]`) already named `bundle.team`;
/// - an `s3_endpoint` differing from the existing top level (a shared
///   TOP-LEVEL key — one file cannot speak to two gateways);
/// - no `--orgs` (an org-less `[[teams]]` profile is a second catch-all,
///   which `Config::validate` rejects at the next launch).
///
/// A bundle `max_epoch` above the existing top-level one is not a conflict:
/// startup lists the epochs wrapped to this member, and `max_epoch` is only the
/// range it tries when that listing fails. It is raised to the bundle's, so
/// that range covers the joined team too; a higher value only costs another
/// profile GETs of epochs it never minted.
///
/// The full candidate document is validated before the block is appended, so
/// a refused append leaves the existing file byte-identical. A successful
/// append then pins the file to exactly 0600 — a pre-existing looser mode is
/// tightened, not preserved, because the file now provably holds a live
/// secret.
fn append_profile(
    path: &Path,
    bundle: &InviteBundle,
    team_key_hex: Option<&str>,
    seed_hex: &str,
    orgs: &[String],
) -> anyhow::Result<WriteOutcome> {
    let existing_text =
        Zeroizing::new(std::fs::read_to_string(path).with_context(|| {
            format!("reading the existing config at {} failed", path.display())
        })?);
    let existing = Config::from_toml_str(&existing_text).with_context(|| {
        format!(
            "the existing config at {} failed to load; fix it before `join --bundle` can append",
            path.display()
        )
    })?;

    if existing.team == bundle.team || existing.teams.iter().any(|p| p.name == bundle.team) {
        bail!(
            "a profile named `{team}` already exists in {path} — refusing to overwrite it; \
             if you meant to replace its credentials, edit the file by hand (it is 0600) or \
             remove the old profile first",
            team = bundle.team,
            path = path.display()
        );
    }

    let default_endpoint = Config::default().s3_endpoint.clone();
    let bundle_endpoint = bundle.s3_endpoint.as_deref().unwrap_or(&default_endpoint);
    if existing.s3_endpoint != bundle_endpoint {
        bail!(
            "this bundle's gateway is `{bundle_endpoint}` but {path} sets s3_endpoint = \
             `{existing_endpoint}`; s3_endpoint is a shared TOP-LEVEL key, so one config file \
             cannot hold teams on two gateways — use a separate config \
             (HIPPIUS_MEM_CONFIG=<other file> hippius-mem join --bundle ...)",
            existing_endpoint = existing.s3_endpoint,
            path = path.display()
        );
    }
    if orgs.is_empty() {
        let suggestion = derived_org_suggestion().map_or_else(String::new, |org| {
            format!(", e.g. --orgs {org} (this repo's origin)")
        });
        bail!(
            "appending a [[teams]] profile needs `--orgs <host/org,...>` so repos can route to \
             it (an org-less profile would be a second catch-all, which config validation \
             rejects) — re-run with --orgs{suggestion}"
        );
    }

    let doc = AppendDoc {
        teams: [ProfileDoc {
            name: &bundle.team,
            orgs,
            bucket: &bundle.bucket,
            access_key_id: &bundle.access_key_id,
            secret: &bundle.secret,
            team_key_hex,
            author_seed_hex: seed_hex,
            founder_ss58: bundle.founder_ss58.as_deref(),
            founder_pq_fingerprint: bundle.founder_pq_fingerprint.as_deref(),
        }],
    };
    let block =
        Zeroizing::new(toml::to_string(&doc).context("serializing the [[teams]] profile as TOML")?);
    let raised = bundle
        .max_epoch
        .map(std::num::NonZeroU64::get)
        .filter(|&bundle_max| bundle_max > existing.max_epoch);
    let head = match raised {
        None => Zeroizing::new(existing_text.as_str().to_owned()),
        Some(bundle_max) => with_max_epoch(&existing_text, bundle_max, path)?,
    };
    // Validate the exact document the file will hold; only then touch disk.
    let candidate = Zeroizing::new(format!("{}\n{}", head.as_str(), block.as_str()));
    Config::from_toml_str(&candidate).with_context(|| {
        format!(
            "appending team `{}` would make {} invalid; nothing was written",
            bundle.team,
            path.display()
        )
    })?;
    replace_config(path, &candidate)?;
    if let Some(bundle_max) = raised {
        tracing::info!(
            path = %path.display(),
            from = existing.max_epoch,
            to = bundle_max,
            "raised the top-level max_epoch to match the joined team"
        );
    }
    Ok(WriteOutcome::AppendedProfile)
}

/// `text` with its top-level `max_epoch` set to `max_epoch`, every other line
/// kept as written.
fn with_max_epoch(text: &str, max_epoch: u64, path: &Path) -> anyhow::Result<Zeroizing<String>> {
    let mut document: toml_edit::DocumentMut = text.parse().with_context(|| {
        format!(
            "the existing config at {} is not valid TOML",
            path.display()
        )
    })?;
    let value = i64::try_from(max_epoch).context("max_epoch does not fit a TOML integer")?;
    document["max_epoch"] = toml_edit::value(value);
    Ok(Zeroizing::new(document.to_string()))
}

/// Replace the config at `path` with `text`: written to a 0600 sibling first,
/// then renamed over it, so a failed write leaves the old file whole.
///
/// A config reached through a symlink (a dotfiles manager's) keeps the link:
/// the sibling is staged beside the file the link resolves to, and the rename
/// replaces that file. A leftover at the staging path (an earlier run that
/// stopped, or a planted symlink) is removed, and the staged file is created
/// new at 0600, so the secret is never written through a link or into a file
/// with a looser mode. The file ends at exactly 0600 whatever mode it had
/// before: keeping a looser one would keep a leak.
pub(crate) fn replace_config(path: &Path, text: &str) -> anyhow::Result<()> {
    let target = std::fs::canonicalize(path)
        .with_context(|| format!("resolving the config path {} failed", path.display()))?;
    let staged = target.with_extension("toml.joining");
    match std::fs::remove_file(&staged) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err)
                .with_context(|| format!("removing the stale {} failed", staged.display()));
        }
    }
    let mut file = open_private_new(&staged)
        .with_context(|| format!("creating {} failed", staged.display()))?;
    let write_res: std::io::Result<()> = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(text.as_bytes())?;
        file.sync_all()
    })();
    if let Err(err) = write_res {
        drop(file);
        let _ = std::fs::remove_file(&staged);
        return Err(err).with_context(|| format!("writing {} failed", staged.display()));
    }
    drop(file);
    if let Err(err) = std::fs::rename(&staged, &target) {
        let _ = std::fs::remove_file(&staged);
        return Err(err).with_context(|| format!("replacing {} failed", target.display()));
    }
    Ok(())
}

/// Best-effort `--orgs` suggestion from the current repo's `origin` remote,
/// so the missing-orgs refusal is actionable without leaving the terminal.
pub(crate) fn derived_org_suggestion() -> Option<String> {
    let cwd = std::env::current_dir().ok()?;
    let url = GitRemoteReader.origin_url(&cwd)?;
    let coord = crate::resolver::normalize_remote(&url)?;
    Some(format!("{}/{}", coord.host, coord.org))
}

/// Publish this machine's member key for the joined team from the newly
/// generated `author_seed_hex` (`Identity::from_seed`) when none is published
/// yet, so teammates running `hippius-mem join --bundle` are rotation-ready
/// immediately without a mnemonic. Never replaces a different published member
/// key (`MemoryStore::join_as_member` refuses with `MemberKeyMismatch`).
///
/// Best-effort on network I/O: the config is already written on disk when this
/// runs, so an offline joiner or unreachable gateway logs a warning and returns
/// `Ok(false)` (directing the user in `print_next_steps` to run `hippius-mem
/// join` once online), whereas a reachable gateway publishes `_memberkeys/{ss58}`
/// immediately and returns `Ok(true)`.
///
/// # Errors
///
/// Returns an error if the newly written profile cannot be found, its
/// `author_seed_hex` fails identity derivation, or its store fails offline
/// construction.
pub(crate) async fn publish_member_key(cfg: &Config, team: &str) -> anyhow::Result<bool> {
    // `all_profiles` covers both outcomes: the fresh primary and the appended
    // `[[teams]]` profile. The joined team is picked by name, not by the git
    // remote the bare `join` routes by, since the cwd need not route to it.
    let profile = cfg
        .all_profiles()
        .into_iter()
        .find(|profile| profile.name == team)
        .with_context(|| format!("the just-written config holds no profile named `{team}`"))?;
    // No embedder and no chain client: publishing a key needs neither, and a
    // model download that fails must not fail a join whose config is already
    // written (a re-run refuses that config).
    let store = crate::doctor::key_probe_store(cfg, &profile).await;
    publish_member_key_on(&store, &profile).await
}

/// [`publish_member_key`] for `profile` on an already-built `store` (or the
/// error building it), so a caller that needs the store for more than the
/// key publish builds it once.
///
/// # Errors
///
/// As [`publish_member_key`].
pub(crate) async fn publish_member_key_on(
    store: &anyhow::Result<hippius_mem_core::MemoryStore>,
    profile: &crate::config::TeamProfile,
) -> anyhow::Result<bool> {
    let team = profile.name.as_str();
    let identity = crate::admin::seed_identity_for_profile(profile)?;
    let published = match store {
        Ok(store) => store
            .join_as_member(&identity)
            .await
            .map_err(anyhow::Error::new),
        Err(err) => Err(anyhow::anyhow!("{err:#}")),
    };
    if let Err(err) = published {
        tracing::warn!(
            error = %format!("{err:#}"),
            team = %team,
            "the config was written, but publishing the member key to the bucket failed — \
             run `hippius-mem join` (without --bundle) once the gateway is reachable"
        );
        return Ok(false);
    }
    let member = profile.signer()?.author_ss58();
    tracing::info!(
        team = %team,
        member = %member.as_str(),
        "published member key; the founder can now `provision` the team key to it"
    );
    Ok(true)
}

/// Print the config-written line and the DELETE-the-bundle warning.
///
/// Called BEFORE the fallible member-key publish, deliberately: the bundle
/// text is a live shown-once secret whether or not the publish succeeds, so
/// this warning must reach the user on the failure path too. Advisory output
/// (the config write already succeeded), so write failures are ignored like
/// `rotate`'s — unlike `invite`, whose stdout IS the shown-once product.
fn print_written(path: &Path, bundle: &InviteBundle, outcome: WriteOutcome) {
    let mut out = std::io::stdout();
    let what = match outcome {
        WriteOutcome::FreshPrimary => "wrote the primary profile to",
        WriteOutcome::AppendedProfile => "appended a [[teams]] profile to",
    };
    let _ = writeln!(
        out,
        "joined team `{team}`: {what} {path} (0600 — holds live secrets, never commit it)",
        team = bundle.team,
        path = path.display()
    );
    let _ = writeln!(
        out,
        "\nThe invite bundle text contains a live secret shown once — DELETE it now."
    );
    let _ = write!(out, "{}", adopted_values_notice(bundle));
}

/// What this machine now trusts from the invite: the shared joiner-side
/// trust notice ([`InviteBundle::trust_notice`]), set off by blank lines.
pub(crate) fn adopted_values_notice(bundle: &InviteBundle) -> String {
    format!(
        "\nThis machine now trusts the values of the invite below.\n{}",
        bundle.trust_notice(crate::bundle::TrustSide::Joiner)
    )
}

/// Print the numbered next steps, after the member-key publish resolved
/// (`published` selects the rotated-team instruction variant). Same advisory
/// output rules as [`print_written`].
fn print_next_steps(bundle: &InviteBundle, published: bool) {
    let mut out = std::io::stdout();
    let step2 = if published {
        "2. Member key published to the team bucket (rotation-ready; no mnemonic needed)."
    } else {
        "2. Publish this machine's member key from a checkout of one of the team's\n\
            repositories once the gateway is reachable (no mnemonic needed — uses\n\
            this machine's author_seed_hex):\n\
              hippius-mem join"
    };
    let _ = writeln!(
        out,
        "\nNext steps:\n\
         1. Wire your coding agents and repository hooks:\n\
              hippius-mem install --all-detected\n\
              cd <your-repo> && hippius-mem init\n\
            (Already wired? Reconnect Claude Code with /mcp or start a new session.)\n\
         {step2}\n\
         3. Verify the setup:\n\
              hippius-mem doctor   (--offline to skip the gateway probe)\n\
         4. Send the founder your author_ss58, from `hippius-mem doctor --offline`.\n\
            The invite carries no team key: this machine is PENDING (it reads and\n\
            writes nothing for team `{team}`) until the founder runs\n\
              hippius-mem team add-member <your-ss58>\n\
            which wraps every team key to your member key. This machine loads the key\n\
            on its next refresh or write.",
        team = bundle.team,
    );
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
    )]
    #![expect(
        clippy::expect_used,
        reason = "tests assert on hand-built fixtures where construction cannot fail"
    )]

    use std::num::NonZeroU64;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use super::{
        BundleSource, JoinCommand, Options, parse_bundle, read_bundle_no_value, write_config,
    };
    use crate::bundle::InviteBundle;
    use crate::config::Config;

    /// 64 hex chars decoding to 32 bytes — valid key/seed material.
    fn hex64(byte: &str) -> String {
        byte.repeat(32)
    }

    fn sample_bundle(team: &str) -> InviteBundle {
        InviteBundle {
            s3_endpoint: None,
            bucket: "team-bucket".to_owned(),
            team: team.to_owned(),
            founder_ss58: None,
            founder_pq_fingerprint: None,
            max_epoch: None,
            expires_at: None,
            token_expires_at: None,
            legacy_team_key_hex: None,
            access_key_id: "AKIAJOIN".to_owned(),
            secret: "shown-once".to_owned(),
        }
    }

    /// A valid pre-existing primary-profile config, as the installer writes it.
    fn existing_primary(dir: &Path) -> anyhow::Result<std::path::PathBuf> {
        let path = dir.join("hippius-mem.toml");
        std::fs::write(
            &path,
            format!(
                "team = \"primary\"\nbucket = \"b1\"\naccess_key_id = \"AK1\"\n\
                 secret = \"s1\"\nteam_key_hex = \"{key}\"\nauthor_seed_hex = \"{seed}\"\n",
                key = hex64("11"),
                seed = hex64("22"),
            ),
        )?;
        Ok(path)
    }

    #[test]
    fn fresh_bundle_becomes_a_valid_primary_config() -> anyhow::Result<()> {
        // The whole point of --bundle: bundle fields → primary profile the
        // next `Config` load validates, with the seed generated locally (the
        // bundle has no seed to take). The nested path also proves the parent
        // directory is created, as a fresh XDG target needs.
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("nested").join("hippius-mem.toml");
        let seed = hex64("cd");
        write_config(&path, &sample_bundle("acme"), &seed, &[])?;
        let cfg = Config::from_toml_str(&std::fs::read_to_string(&path)?)?;
        assert_eq!(cfg.team, "acme");
        assert_eq!(cfg.bucket, "team-bucket");
        assert_eq!(cfg.access_key_id, "AKIAJOIN");
        assert_eq!(cfg.secret, "shown-once");
        assert!(
            cfg.team_key_hex.is_empty(),
            "a joined config carries no team key: its keys come from wraps"
        );
        assert_eq!(cfg.author_seed_hex, seed);
        Ok(())
    }

    #[test]
    fn fresh_config_carries_the_conditional_top_level_keys() -> anyhow::Result<()> {
        // s3_endpoint / max_epoch / founder_ss58 must land as TOP-LEVEL keys
        // (the bundle header's contract), and a NonZeroU64 epoch survives.
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        let mut bundle = sample_bundle("acme");
        bundle.s3_endpoint = Some("https://gw.example".to_owned());
        bundle.max_epoch = NonZeroU64::new(3);
        bundle.founder_ss58 = Some("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY".to_owned());
        write_config(&path, &bundle, &hex64("cd"), &[])?;
        let cfg = Config::from_toml_str(&std::fs::read_to_string(&path)?)?;
        assert_eq!(cfg.s3_endpoint, "https://gw.example");
        assert_eq!(cfg.max_epoch, 3);
        assert_eq!(
            cfg.founder_ss58.as_deref(),
            Some("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY")
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn written_config_is_owner_only_0600() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        write_config(&path, &sample_bundle("acme"), &hex64("cd"), &[])?;
        let mode = std::fs::metadata(&path)?.permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "config must be owner-only: {mode:o}");
        Ok(())
    }

    #[test]
    fn amended_bundle_parses_and_its_seed_is_ignored() -> anyhow::Result<()> {
        // End-to-end leniency contract: the header tells the joiner to amend
        // the bundle text with author_seed_hex; --bundle must accept that
        // amended file AND still use a locally generated seed — the seed in
        // the text travelled, so it must never become this machine's identity.
        let travelled_seed = hex64("ee");
        let text = format!(
            "{}author_seed_hex = \"{travelled_seed}\"\n",
            toml::to_string(&sample_bundle("acme"))?
        );
        let bundle = parse_bundle(&text)?;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        let local_seed = hex64("cd");
        write_config(&path, &bundle, &local_seed, &[])?;
        let cfg = Config::from_toml_str(&std::fs::read_to_string(&path)?)?;
        assert_eq!(cfg.author_seed_hex, local_seed);
        assert_ne!(cfg.author_seed_hex, travelled_seed);
        Ok(())
    }

    #[test]
    fn malformed_bundle_error_names_the_missing_field() {
        let err = parse_bundle("team = \"acme\"\n").expect_err("a bucket-less bundle must fail");
        assert!(
            format!("{err:#}").contains("bucket"),
            "the error must name the missing field: {err:#}"
        );
    }

    #[test]
    fn parse_error_never_echoes_the_secret_line() {
        // Confirmed leak (spec review): toml's span rendering quotes the
        // offending SOURCE LINE, so an unterminated `secret = "...` string
        // echoed the live secret to stderr. Only the span-free message may
        // survive, in EVERY rendering anyhow offers ({:#} alternate and the
        // {:?} chain main() prints).
        let text = "bucket = \"b\"\nteam = \"t\"\nsecret = \"SENTINELSECRET123\n";
        let err = parse_bundle(text).expect_err("an unterminated string must fail");
        for rendering in [format!("{err:#}"), format!("{err:?}")] {
            assert!(
                !rendering.contains("SENTINELSECRET123"),
                "the secret must never be echoed: {rendering}"
            );
        }
    }

    #[test]
    fn wrong_typed_bundle_field_error_never_echoes_the_value() {
        // The span-free message is not value-free: serde type errors embed the
        // document value (`invalid type: string "…", expected a nonzero u64`),
        // so a secret pasted into a wrong-typed bundle field (max_epoch is the
        // one typed field) must be scrubbed exactly like ConfigError::Toml's.
        let text = "bucket = \"b\"\nteam = \"t\"\n\
                    access_key_id = \"k\"\nsecret = \"s\"\n\
                    max_epoch = \"BUNDLETYPESENTINEL\"\n";
        let err = parse_bundle(text).expect_err("a wrong-typed field must fail");
        for rendering in [format!("{err:#}"), format!("{err:?}")] {
            assert!(
                !rendering.contains("BUNDLETYPESENTINEL"),
                "the mistyped value must never be echoed: {rendering}"
            );
        }
    }

    #[test]
    fn broken_existing_config_error_never_echoes_its_secrets() -> anyhow::Result<()> {
        // The append path parses the EXISTING config, which also holds live
        // secrets — a malformed secret line there must be sanitized exactly
        // like the bundle's.
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        std::fs::write(&path, "team = \"t\"\nsecret = \"EXISTINGSENTINEL456\n")?;
        let err = write_config(
            &path,
            &sample_bundle("acme"),
            &hex64("cd"),
            &["github.com/acme".to_owned()],
        )
        .expect_err("a broken existing config must refuse the append");
        for rendering in [format!("{err:#}"), format!("{err:?}")] {
            assert!(
                !rendering.contains("EXISTINGSENTINEL456"),
                "the existing config's secret must never be echoed: {rendering}"
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn append_tightens_a_loose_mode_to_0600() -> anyhow::Result<()> {
        // A pre-existing 0644 config gains a live secret on append, so the
        // mode is pinned to 0600 — tightened, not preserved.
        let dir = tempfile::tempdir()?;
        let path = existing_primary(dir.path())?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        write_config(
            &path,
            &sample_bundle("acme"),
            &hex64("cd"),
            &["github.com/acme".to_owned()],
        )?;
        let mode = std::fs::metadata(&path)?.permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "append must end owner-only: {mode:o}");
        Ok(())
    }

    #[test]
    fn append_adds_an_org_routed_profile() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = existing_primary(dir.path())?;
        let orgs = vec!["github.com/acme".to_owned()];
        write_config(&path, &sample_bundle("acme"), &hex64("cd"), &orgs)?;
        let cfg = Config::from_toml_str(&std::fs::read_to_string(&path)?)?;
        assert_eq!(cfg.team, "primary", "the primary profile is untouched");
        assert_eq!(cfg.teams.len(), 1);
        assert_eq!(cfg.teams[0].name, "acme");
        assert_eq!(cfg.teams[0].orgs, orgs);
        assert_eq!(cfg.teams[0].author_seed_hex, hex64("cd"));
        Ok(())
    }

    #[test]
    fn conflicting_profile_name_is_refused_without_modifying_the_file() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = existing_primary(dir.path())?;
        let before = std::fs::read_to_string(&path)?;
        let err = write_config(
            &path,
            &sample_bundle("primary"),
            &hex64("cd"),
            &["github.com/acme".to_owned()],
        )
        .expect_err("a duplicate profile name must be refused");
        assert!(
            format!("{err:#}").contains("primary"),
            "names the profile: {err:#}"
        );
        assert_eq!(
            std::fs::read_to_string(&path)?,
            before,
            "file must be untouched"
        );
        Ok(())
    }

    #[test]
    fn append_without_orgs_is_refused() -> anyhow::Result<()> {
        // An org-less [[teams]] profile is a second catch-all — refused here
        // with guidance rather than discovered as a validation error at the
        // next server launch.
        let dir = tempfile::tempdir()?;
        let path = existing_primary(dir.path())?;
        let before = std::fs::read_to_string(&path)?;
        let err = write_config(&path, &sample_bundle("acme"), &hex64("cd"), &[])
            .expect_err("append without orgs must be refused");
        assert!(
            format!("{err:#}").contains("--orgs"),
            "points at the flag: {err:#}"
        );
        assert_eq!(std::fs::read_to_string(&path)?, before);
        Ok(())
    }

    #[test]
    fn append_with_mismatched_endpoint_is_refused() -> anyhow::Result<()> {
        // s3_endpoint is a shared TOP-LEVEL key: a bundle for another gateway
        // cannot be represented in this file, so it is refused with guidance.
        let dir = tempfile::tempdir()?;
        let path = existing_primary(dir.path())?;
        let mut bundle = sample_bundle("acme");
        bundle.s3_endpoint = Some("https://other-gateway.example".to_owned());
        let err = write_config(
            &path,
            &bundle,
            &hex64("cd"),
            &["github.com/acme".to_owned()],
        )
        .expect_err("a different gateway must be refused");
        assert!(
            format!("{err:#}").contains("s3_endpoint"),
            "names the conflicting key: {err:#}"
        );
        Ok(())
    }

    /// A bundle from a team that rotated appends to a config whose top-level
    /// `max_epoch` is lower, and raises it to the bundle's, so the range
    /// startup tries when listing the wraps fails covers the joined team. The
    /// append used to be refused, and then kept the lower value.
    #[test]
    fn append_with_a_lower_max_epoch_is_accepted() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = existing_primary(dir.path())?;
        let mut bundle = sample_bundle("acme");
        bundle.max_epoch = NonZeroU64::new(2);
        write_config(
            &path,
            &bundle,
            &hex64("cd"),
            &["github.com/acme".to_owned()],
        )?;
        let text = std::fs::read_to_string(&path)?;
        let cfg = Config::from_toml_str(&text)?;
        assert_eq!(cfg.max_epoch, 2);
        assert_eq!(cfg.teams[0].name, "acme");
        assert!(
            text.contains("team = \"primary\"\nbucket = \"b1\""),
            "the existing lines are kept as written: {text}"
        );
        Ok(())
    }

    /// A config that already sets a lower top-level `max_epoch` has that line
    /// replaced, not a second one added (a duplicate key would not load).
    #[test]
    fn append_replaces_a_lower_max_epoch_line() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = existing_primary(dir.path())?;
        let text = format!("max_epoch = 1\n{}", std::fs::read_to_string(&path)?);
        std::fs::write(&path, text)?;
        let mut bundle = sample_bundle("acme");
        bundle.max_epoch = NonZeroU64::new(3);
        write_config(
            &path,
            &bundle,
            &hex64("cd"),
            &["github.com/acme".to_owned()],
        )?;
        let text = std::fs::read_to_string(&path)?;
        assert_eq!(Config::from_toml_str(&text)?.max_epoch, 3);
        assert_eq!(text.matches("max_epoch").count(), 1, "{text}");
        Ok(())
    }

    /// A config that is a symlink (a dotfiles manager's) stays one: the
    /// append lands in the file it points to. A file planted at the staging
    /// path, here a symlink to another file, is replaced, never written
    /// through. The append used to rename its staged file over the symlink,
    /// and opened the staging path following a symlink there.
    #[cfg(unix)]
    #[test]
    fn append_writes_through_a_symlinked_config() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let managed = dir.path().join("dotfiles");
        std::fs::create_dir(&managed)?;
        let target = existing_primary(&managed)?;
        let path = dir.path().join("hippius-mem.toml");
        std::os::unix::fs::symlink(&target, &path)?;
        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&elsewhere, "untouched")?;
        std::os::unix::fs::symlink(&elsewhere, target.with_extension("toml.joining"))?;

        write_config(
            &path,
            &sample_bundle("acme"),
            &hex64("cd"),
            &["github.com/acme".to_owned()],
        )?;
        assert!(std::fs::symlink_metadata(&path)?.file_type().is_symlink());
        let cfg = Config::from_toml_str(&std::fs::read_to_string(&target)?)?;
        assert_eq!(cfg.teams[0].name, "acme");
        assert_eq!(std::fs::read_to_string(&elsewhere)?, "untouched");
        let mode = std::fs::metadata(&target)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        Ok(())
    }

    /// A leftover at the staging path that cannot be removed (here a
    /// directory) stops the append with that cause, and the config is left
    /// as it was. Taking every removal failure for "nothing there" would
    /// report a confusing create failure instead.
    #[test]
    fn append_names_a_staging_leftover_it_cannot_remove() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = existing_primary(dir.path())?;
        let before = std::fs::read(&path)?;
        let staged = path.with_extension("toml.joining");
        std::fs::create_dir(&staged)?;
        std::fs::write(staged.join("inside"), "x")?;

        let err = write_config(
            &path,
            &sample_bundle("acme"),
            &hex64("cd"),
            &["github.com/acme".to_owned()],
        )
        .expect_err("the leftover cannot be removed");
        assert!(format!("{err:#}").contains("removing the stale"), "{err:#}");
        assert_eq!(std::fs::read(&path)?, before);
        Ok(())
    }

    #[test]
    fn duplicate_org_pattern_is_refused_by_candidate_validation() -> anyhow::Result<()> {
        // The candidate document is validated before any byte is appended, so
        // a routing conflict (here: an org the primary already owns) refuses
        // cleanly instead of corrupting the config for the next launch.
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("hippius-mem.toml");
        std::fs::write(
            &path,
            format!(
                "team = \"primary\"\norgs = [\"github.com/acme\"]\ncatch_all = true\n\
                 bucket = \"b1\"\naccess_key_id = \"AK1\"\nsecret = \"s1\"\n\
                 team_key_hex = \"{key}\"\nauthor_seed_hex = \"{seed}\"\n",
                key = hex64("11"),
                seed = hex64("22"),
            ),
        )?;
        let before = std::fs::read_to_string(&path)?;
        let err = write_config(
            &path,
            &sample_bundle("acme"),
            &hex64("cd"),
            &["github.com/acme".to_owned()],
        )
        .expect_err("a duplicate org pattern must be refused");
        assert!(
            format!("{err:#}").contains("nothing was written"),
            "says the file is untouched: {err:#}"
        );
        assert_eq!(std::fs::read_to_string(&path)?, before);
        Ok(())
    }

    /// The bundle text as a joiner would paste it, WITH a blank line between
    /// fields: pure TOML tolerates it, so the paste flow must too — a
    /// blank-line terminator would truncate this very text.
    fn pasted_bundle_text() -> String {
        "bucket = \"team-bucket\"\nteam = \"acme\"\n\n\
         access_key_id = \"AKIAJOIN\"\nsecret = \"shown-once\"\n"
            .to_owned()
    }

    #[test]
    fn pasted_bundle_with_a_blank_line_parses_at_eof() -> anyhow::Result<()> {
        // The termination rule is EOF-only: the whole paste (blank lines
        // included — pure TOML legitimately contains them, ruling out a
        // blank-line terminator) is returned verbatim for ONE parse. The
        // prompt must be honest about the finish: Ctrl-D on a NON-empty line
        // needs a second press, so it has to say "empty line".
        let full = pasted_bundle_text();
        let reader = std::io::Cursor::new(full.clone());
        let mut prompt = Vec::new();
        let text = read_bundle_no_value(reader, true, &mut prompt)?;
        assert_eq!(text.as_str(), full, "the paste is returned verbatim");
        let bundle = parse_bundle(&text)?;
        assert_eq!(bundle.team, "acme");
        assert_eq!(bundle.secret, "shown-once");
        let prompt = String::from_utf8(prompt)?;
        assert!(
            prompt.contains("Paste"),
            "the TTY flow must prompt: {prompt}"
        );
        assert!(
            prompt.contains("Ctrl-D") && prompt.contains("empty line"),
            "the finish instruction must name Ctrl-D on an empty line: {prompt}"
        );
        Ok(())
    }

    #[test]
    fn tty_paste_consumes_to_eof_including_lines_after_the_secret() -> anyhow::Result<()> {
        // The founder header's manual alternative tells the joiner to amend
        // the block with `author_seed_hex` AFTER the secret line. An earlier
        // early-stop rule never read those trailing bytes: they stayed in the
        // TTY input queue and the parent SHELL echoed, executed, and
        // historized them — a live seed line in shell history. EOF-only
        // termination must consume the WHOLE paste (nothing left for the
        // shell) and feed the full text to the parse.
        let full = format!(
            "{}author_seed_hex = \"{}\"\n",
            pasted_bundle_text(),
            hex64("ee")
        );
        let mut reader = std::io::Cursor::new(full.clone());
        let mut prompt = Vec::new();
        let text = read_bundle_no_value(&mut reader, true, &mut prompt)?;
        assert_eq!(text.as_str(), full, "every pasted byte reaches the parse");
        assert_eq!(
            usize::try_from(reader.position())?,
            full.len(),
            "no pasted byte may remain unread for the parent shell"
        );
        assert_eq!(parse_bundle(&text)?.secret, "shown-once");
        Ok(())
    }

    #[test]
    fn reordered_bundle_with_max_epoch_after_secret_binds_max_epoch() -> anyhow::Result<()> {
        // A hand-assembled bundle is parser-legal in ANY key order. Under the
        // early-stop rule the text "completed" the moment `secret` arrived,
        // silently dropping a trailing Option field — a dropped `max_epoch`
        // hides every post-rotation note (the exact failure bundle.rs's
        // max_epoch doc forbids). Full-text-at-EOF parsing must bind it.
        let full = format!("{}max_epoch = 3\n", pasted_bundle_text());
        let reader = std::io::Cursor::new(full);
        let mut prompt = Vec::new();
        let text = read_bundle_no_value(reader, true, &mut prompt)?;
        assert_eq!(parse_bundle(&text)?.max_epoch, NonZeroU64::new(3));
        Ok(())
    }

    #[test]
    fn double_pasted_bundle_fails_span_free_without_echoing_content() -> anyhow::Result<()> {
        // The clipboard slip: the same bundle pasted twice. Early-stop used
        // to "succeed" on the first copy and leave the second to the parent
        // shell — live secrets in ~/.zsh_history. Now the whole double paste
        // is consumed and the duplicate keys fail the ONE parse at EOF; the
        // diagnosis must stay span-free and value-free, and nothing this
        // program writes (the prompt writer included) may echo the content.
        let copy = pasted_bundle_text().replace("shown-once", "DOUBLESENTINEL321");
        let full = format!("{copy}{copy}");
        let mut reader = std::io::Cursor::new(full.clone());
        let mut prompt = Vec::new();
        let text = read_bundle_no_value(&mut reader, true, &mut prompt)
            .expect("EOF returns the accumulated text for diagnosis");
        assert_eq!(
            usize::try_from(reader.position())?,
            full.len(),
            "both pasted copies must be consumed"
        );
        let err = parse_bundle(&text).expect_err("duplicate keys must fail the parse");
        let prompt = String::from_utf8(prompt)?;
        for rendering in [format!("{err:#}"), format!("{err:?}"), prompt] {
            assert!(
                !rendering.contains("DOUBLESENTINEL321"),
                "the pasted secret must never be echoed: {rendering}"
            );
        }
        Ok(())
    }

    #[test]
    fn pasted_bundle_without_trailing_newline_still_parses() -> anyhow::Result<()> {
        // Ctrl-D on a non-empty final line delivers it WITHOUT a newline
        // (and a second Ctrl-D delivers EOF): the accumulated text must
        // still parse.
        let text = pasted_bundle_text();
        let reader = std::io::Cursor::new(text.trim_end().to_owned());
        let mut prompt = Vec::new();
        let text = read_bundle_no_value(reader, true, &mut prompt)?;
        assert_eq!(parse_bundle(&text)?.secret, "shown-once");
        Ok(())
    }

    #[test]
    fn pasted_bundle_cut_short_fails_at_eof_naming_the_missing_field() {
        // EOF (Ctrl-D) is the explicit finish: whatever accumulated goes to
        // parse_bundle, whose span-free diagnosis names what is missing.
        let reader = std::io::Cursor::new("bucket = \"b\"\nteam = \"acme\"\n".to_owned());
        let mut prompt = Vec::new();
        let text = read_bundle_no_value(reader, true, &mut prompt)
            .expect("EOF returns the accumulated text for diagnosis");
        let err = parse_bundle(&text).expect_err("an incomplete bundle must fail");
        assert!(
            format!("{err:#}").contains("access_key_id"),
            "the error must name the missing field: {err:#}"
        );
    }

    #[test]
    fn pasted_garbage_at_eof_fails_span_free_without_echoing_input() {
        // EOF with text that never parses: the failure must go through
        // parse_bundle's span-free discipline — the pasted line IS the
        // secret, so no rendering may echo it.
        let reader = std::io::Cursor::new("secret = \"PASTEDSENTINEL789\n".to_owned());
        let mut prompt = Vec::new();
        let text = read_bundle_no_value(reader, true, &mut prompt)
            .expect("EOF returns the accumulated text for diagnosis");
        let err = parse_bundle(&text).expect_err("garbage must fail to parse");
        for rendering in [format!("{err:#}"), format!("{err:?}")] {
            assert!(
                !rendering.contains("PASTEDSENTINEL789"),
                "the pasted secret must never be echoed: {rendering}"
            );
        }
    }

    #[test]
    fn non_tty_no_value_reads_stdin_to_eof_like_dash() -> anyhow::Result<()> {
        // `join --bundle` on piped stdin must behave EXACTLY like
        // `--bundle -`: read to EOF with no prompt and no early stop — an
        // amended line after the bundle's last field (the leniency contract)
        // must survive into the returned text.
        let full = format!(
            "{}author_seed_hex = \"{}\"\n",
            pasted_bundle_text(),
            hex64("ee")
        );
        let reader = std::io::Cursor::new(full.clone());
        let mut prompt = Vec::new();
        let text = read_bundle_no_value(reader, false, &mut prompt)?;
        assert_eq!(
            text.as_str(),
            full,
            "piped input is read to EOF, never stopped early"
        );
        assert!(prompt.is_empty(), "no prompt on piped stdin");
        Ok(())
    }

    #[test]
    fn bracketed_paste_markers_are_stripped_from_pasted_lines() -> anyhow::Result<()> {
        // Terminals in bracketed-paste mode wrap a paste in ESC[200~ /
        // ESC[201~. This flow never enables that mode, but stripping the
        // markers is trivial and keeps a paste relayed through such a
        // wrapper parseable.
        let wrapped = format!(
            "\u{1b}[200~{}\u{1b}[201~\n",
            pasted_bundle_text().trim_end()
        );
        let reader = std::io::Cursor::new(wrapped);
        let mut prompt = Vec::new();
        let text = read_bundle_no_value(reader, true, &mut prompt)?;
        assert_eq!(parse_bundle(&text)?.secret, "shown-once");
        Ok(())
    }

    #[test]
    fn bare_join_still_parses_as_the_legacy_flow() -> anyhow::Result<()> {
        assert!(Options::parse(&[])?.is_none());
        Ok(())
    }

    #[test]
    fn bundle_flag_selects_stdin_or_a_file() -> anyhow::Result<()> {
        let stdin = Options::parse(&["--bundle".to_owned(), "-".to_owned()])?
            .expect("--bundle selects the bundle flow");
        assert!(matches!(stdin.source, BundleSource::Stdin));
        let file = Options::parse(&["--bundle".to_owned(), "invite.toml".to_owned()])?
            .expect("--bundle selects the bundle flow");
        match file.source {
            BundleSource::File(path) => assert_eq!(path, Path::new("invite.toml")),
            BundleSource::Stdin => anyhow::bail!("a path must not parse as stdin"),
            BundleSource::Interactive => anyhow::bail!("a path must not parse as interactive"),
        }
        Ok(())
    }

    #[test]
    fn bundle_flag_without_value_selects_the_interactive_source() -> anyhow::Result<()> {
        // The onboarding gap this closes: a joiner who was just sent the
        // bundle in chat runs `join --bundle` and simply pastes. No value —
        // either at the end of the args or before another flag — selects the
        // interactive source; `-` and paths keep their exact old meaning
        // (covered by `bundle_flag_selects_stdin_or_a_file`).
        let bare = Options::parse(&["--bundle".to_owned()])?
            .expect("--bundle alone selects the bundle flow");
        assert!(matches!(bare.source, BundleSource::Interactive));
        let before_flag = Options::parse(&[
            "--bundle".to_owned(),
            "--orgs".to_owned(),
            "github.com/acme".to_owned(),
        ])?
        .expect("--bundle before --orgs selects the bundle flow");
        assert!(matches!(before_flag.source, BundleSource::Interactive));
        assert_eq!(before_flag.orgs, ["github.com/acme"]);
        Ok(())
    }

    #[test]
    fn orgs_flag_splits_and_trims_the_csv() -> anyhow::Result<()> {
        let opts = Options::parse(&[
            "--bundle".to_owned(),
            "-".to_owned(),
            "--orgs".to_owned(),
            " github.com/acme , github.com/acme-labs ,".to_owned(),
        ])?
        .expect("--bundle selects the bundle flow");
        assert_eq!(opts.orgs, ["github.com/acme", "github.com/acme-labs"]);
        Ok(())
    }

    #[test]
    fn join_args_reject_junk_and_orphaned_flags() {
        // Loud failure BEFORE any file or network operation, matching the
        // other subcommands' arg discipline. (A bare `--bundle` is no longer
        // junk — it selects the interactive paste source, pinned by
        // `bundle_flag_without_value_selects_the_interactive_source`.)
        assert!(
            Options::parse(&["--bogus".to_owned()]).is_err(),
            "unknown flag"
        );
        assert!(
            Options::parse(&["--orgs".to_owned(), "github.com/acme".to_owned()]).is_err(),
            "--orgs without --bundle"
        );
        assert!(
            Options::parse(&[
                "--bundle".to_owned(),
                "-".to_owned(),
                "--orgs".to_owned(),
                " , ".to_owned()
            ])
            .is_err(),
            "empty orgs list"
        );
    }

    #[test]
    fn join_command_supports_help_equals_flags_and_scrubs_unknown_values() -> anyhow::Result<()> {
        assert!(matches!(
            JoinCommand::parse(&["--help".to_owned()])?,
            JoinCommand::Help
        ));
        assert!(matches!(
            JoinCommand::parse(&["-h".to_owned()])?,
            JoinCommand::Help
        ));
        let inline = JoinCommand::parse(&[
            "--bundle=invite.toml".to_owned(),
            "--orgs=github.com/acme".to_owned(),
        ])?;
        let JoinCommand::Bundle(opts) = inline else {
            anyhow::bail!("expected bundle variant");
        };
        assert!(matches!(opts.source, BundleSource::File(ref p) if p == Path::new("invite.toml")));
        assert_eq!(opts.orgs, ["github.com/acme"]);

        let err = JoinCommand::parse(&["--secret=SENTINEL999".to_owned()])
            .expect_err("unknown flag must fail");
        let rendered = err.to_string();
        assert!(rendered.contains("--secret"), "{rendered}");
        assert!(!rendered.contains("SENTINEL999"), "{rendered}");

        // `--bogus -h` rejects `--bogus` (no pre-scan swallowing errors before `-h`),
        // and `--bundle -h` / `--orgs -h` error on `-h` in value position instead of
        // silently printing help or opening a file named `-h`.
        assert!(
            JoinCommand::parse(&["--bogus".to_owned(), "-h".to_owned()]).is_err(),
            "unknown flag before -h must fail"
        );
        assert!(
            JoinCommand::parse(&["--bundle".to_owned(), "-h".to_owned()]).is_err(),
            "`join --bundle -h` must error on `-h` rather than printing help or opening `-h`"
        );
        assert!(
            JoinCommand::parse(&[
                "--bundle".to_owned(),
                "-".to_owned(),
                "--orgs".to_owned(),
                "-h".to_owned(),
            ])
            .is_err(),
            "`join --orgs -h` must error on missing `--orgs` value"
        );
        Ok(())
    }

    #[tokio::test]
    async fn publish_member_key_publishes_author_seed_key_without_mnemonic() -> anyhow::Result<()> {
        use hippius_mem_core::{Identity, load_member_keys};

        let dir = tempfile::tempdir()?;
        let seed = [0x42_u8; 32];
        let seed_hex = hippius_mem_core::hex::encode(seed);
        let toml = format!(
            "team = \"acme\"\nteam_key_hex = \"{key}\"\nauthor_seed_hex = \"{seed_hex}\"\n\
             storage = \"local\"\nlocal_root = '{root}'\nsemantic_embeddings = false\n",
            key = hex64("ab"),
            root = dir.path().display(),
        );
        let cfg = Config::from_toml_str(&toml)?;
        let published = super::publish_member_key(&cfg, "acme").await?;
        assert!(
            published,
            "publish_member_key must publish unconditionally from author_seed_hex without HIPPIUS_MEM_MNEMONIC"
        );

        let blob = hippius_mem_core::FsBlobStore::new(dir.path().to_path_buf());
        let keys = load_member_keys(&blob, "acme").await?;
        assert_eq!(keys.len(), 1, "expected 1 published MemberKey: {keys:?}");
        let expected = Identity::from_seed(
            zeroize::Zeroizing::new(seed),
            crate::admin::HIPPIUS_SS58_PREFIX,
        )?;
        assert_eq!(keys[0].x25519_public, expected.x25519_public());
        Ok(())
    }

    #[test]
    fn replace_key_flag_parses_strictly_in_bare_join_only() -> anyhow::Result<()> {
        let args = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(matches!(
            JoinCommand::parse(&args(&[]))?,
            JoinCommand::Bare { replace_key: false }
        ));
        assert!(matches!(
            JoinCommand::parse(&args(&["--replace-key"]))?,
            JoinCommand::Bare { replace_key: true }
        ));

        for rejected in [
            args(&["--replace-key", "--bundle"]),
            args(&["--bundle", "--replace-key"]),
            args(&["--bundle", "-", "--replace-key"]),
            args(&["--bundle=invite.toml", "--replace-key"]),
            args(&["--replace-key", "--bundle=invite.toml"]),
            args(&["--replace-key", "--orgs", "github.com/acme"]),
            args(&["--replace-key=true"]),
            args(&["--replace-key", "--replace-key"]),
            args(&["--replace-key", "extra"]),
            args(&["--bundle", "--replace-key", "-h"]),
        ] {
            assert!(
                JoinCommand::parse(&rejected).is_err(),
                "expected refusal for {rejected:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn publish_member_key_never_replaces_a_different_published_key() -> anyhow::Result<()> {
        use hippius_mem_core::{
            MemberKey, NetworkPrefix, Sr25519Signer, derive_identity, load_member_keys,
            publish_member_key,
        };

        const MNEMONIC: &str =
            "bottom drive obey lake curtain smoke basket hold race lonely fit walk";

        let dir = tempfile::tempdir()?;
        let seed = [0x42_u8; 32];
        let seed_hex = hippius_mem_core::hex::encode(seed);
        let toml = format!(
            "team = \"acme\"\nteam_key_hex = \"{key}\"\nauthor_seed_hex = \"{seed_hex}\"\n\
             storage = \"local\"\nlocal_root = '{root}'\nsemantic_embeddings = false\n",
            key = hex64("ab"),
            root = dir.path().display(),
        );
        let cfg = Config::from_toml_str(&toml)?;

        // Pre-publish a member key for this author using a different identity
        // (e.g. from a prior mnemonic join).
        let blob = hippius_mem_core::FsBlobStore::new(dir.path().to_path_buf());
        let signer = Sr25519Signer::from_seed_with_prefix(&seed, NetworkPrefix::HIPPIUS)?;
        let prior = derive_identity(MNEMONIC, NetworkPrefix::HIPPIUS)?;
        let existing = MemberKey::create_signed(&signer, &prior);
        publish_member_key(&blob, "acme", &existing).await?;

        let published = super::publish_member_key(&cfg, "acme").await?;
        assert!(
            !published,
            "automatic bundle publisher must not claim success when refusing a different key"
        );
        let keys = load_member_keys(&blob, "acme").await?;
        assert_eq!(keys.len(), 1);
        assert_eq!(
            keys[0].x25519_public,
            prior.x25519_public(),
            "the pre-existing published member key must not be replaced"
        );
        Ok(())
    }
}
