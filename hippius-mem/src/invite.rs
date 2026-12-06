//! The `hippius-mem invite` subcommand (gated behind the `console` feature).
//!
//! Founder-only onboarding: mints a fresh per-teammate S3 sub-token against
//! the resolved team profile's bucket (reusing the `mint-token` console flow)
//! and prints ONE paste-ready TOML bundle — the exact fields the joiner's
//! primary profile (or appended `[[teams]]` entry) needs. The bundle goes to
//! stdout ONLY: it is never written to a file (a secret-on-disk hazard the
//! operator did not ask for), and neither the secret nor the team key ever
//! reaches `tracing` — only the public `access_key_id` is logged.
//!
//! Scope: routes the current working directory's git `origin` remote through
//! [`crate::resolver::resolve_cwd`] just like the other team commands, or
//! selects an explicit profile from [`Config::all_profiles`] when
//! `--team <profile>` is passed, so a multi-profile config never leaks an
//! unrelated primary profile's bucket or team key.

use std::io::{IsTerminal as _, Write};
use std::num::NonZeroU64;
use std::path::Path;

use anyhow::{Context, bail};
use hippius_mem_core::{ConsoleClient, DEFAULT_CONSOLE_BASE_URL, S3Creds};
use zeroize::Zeroizing;

use crate::bundle::InviteBundle;
use crate::cli::{is_help_flag, print_help, scrub_flag_value, split_flag_value};
use crate::config::{Config, TeamProfile};
use crate::labels::MemberDirectory;
use crate::resolver::{GitRemoteReader, RemoteReader};

/// Default sub-token label when `--name` is omitted. Distinct from
/// `mint-token`'s default so founder-minted invite tokens are recognizable
/// (and individually revocable) in the console's sub-token list.
pub(crate) const DEFAULT_TOKEN_NAME: &str = "hippius-mem-invite";

/// Usage text printed for `hippius-mem invite --help`.
const USAGE: &str = "\
Usage: hippius-mem invite [--name <label>] [--team <profile>] [--compact]
                          [--out <path>] [--api-token-file <path> | --mnemonic-file <path>]

Mint a fresh per-teammate S3 sub-token against the team bucket and emit a
paste-ready invite bundle (default: TOML; use --compact for a single-line
`hmem1:...` token).

Minting signs in to api.hippius.com as the account that owns the bucket, with
ONE of these credentials:
  --api-token-file <path>   console API token (hippius-console: Settings -> API Token)
  --mnemonic-file <path>    wallet recovery phrase (only for wallet-created accounts)
The two flags are mutually exclusive. With neither, HIPPIUS_MEM_API_TOKEN is
used, then HIPPIUS_MEM_MNEMONIC (on a terminal you are asked to confirm it or
paste an API token instead), then a hidden prompt that accepts either.

Options:
  --name <label>           Human-facing sub-token label in hippius-console
                           (default: hippius-mem-invite)
  --team <profile>         Explicitly select a configured team profile by name instead
                           of routing from the current directory's git origin remote
  --compact                Emit a single-line `hmem1:...` invite token instead of TOML
  --out <path>             Write the invite bundle to a new 0600 file instead of stdout
  --api-token-file <path>  Read the bucket owner's console API token from a file
  --mnemonic-file <path>   Read the bucket owner's recovery phrase from a file
  -h, --help               Print this help text
";

/// Environment variable carrying the bucket owner's console API token.
pub(crate) const API_TOKEN_ENV: &str = "HIPPIUS_MEM_API_TOKEN";

/// Environment variable carrying the bucket owner's wallet mnemonic.
pub(crate) const MNEMONIC_ENV: &str = "HIPPIUS_MEM_MNEMONIC";

/// Environment variable overriding the console base URL.
const CONSOLE_URL_ENV: &str = "HIPPIUS_MEM_CONSOLE_URL";

/// Opt-in that allows sending a console API token to a non-default,
/// non-loopback `HIPPIUS_MEM_CONSOLE_URL`.
const ALLOW_CUSTOM_CONSOLE_URL_ENV: &str = "HIPPIUS_MEM_ALLOW_CUSTOM_CONSOLE_URL";

/// Where to find the console API token, repeated in every refusal that asks for it.
const API_TOKEN_HELP: &str = "hippius-console -> Settings -> API Token";

/// The secret a founder signs in to api.hippius.com with to mint a sub-token.
///
/// Accounts created by hippius-console's backend (email or social sign-in) have
/// no recovery phrase the user holds, so their only credential is the console
/// API token. Wallet-created accounts can still sign in with their mnemonic.
/// A Drive (HCFS) phrase is NOT a console account phrase: it derives a
/// different, empty account, which the backend answers with
/// "One or more buckets not found".
pub(crate) enum Credential {
    /// The account's console API token (`Authorization: Token <token>`).
    ApiToken(Zeroizing<String>),
    /// A wallet recovery phrase whose derived account owns the bucket.
    Mnemonic(Zeroizing<String>),
}

/// A [`Credential`] plus where it came from, so a refusal can name the source
/// (an exported `HIPPIUS_MEM_MNEMONIC` the founder forgot about, say).
pub(crate) struct ConsoleAuth {
    /// The secret itself.
    pub(crate) credential: Credential,
    /// Human-readable origin: a file path, an env var name, or a prompt.
    pub(crate) source: String,
}

impl ConsoleAuth {
    /// An API token from `raw`, refusing an empty or multi-word value.
    fn api_token(raw: &str, source: &str) -> anyhow::Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("the console API token from {source} is empty");
        }
        if trimmed.contains(char::is_whitespace) {
            bail!(
                "the console API token from {source} contains spaces; it is one string \
                 ({API_TOKEN_HELP}). A recovery phrase goes in --mnemonic-file or {MNEMONIC_ENV}"
            );
        }
        Ok(Self {
            credential: Credential::ApiToken(Zeroizing::new(trimmed.to_owned())),
            source: source.to_owned(),
        })
    }

    /// A mnemonic from `raw`, normalized the way hippius-console normalizes
    /// it (trimmed, lowercased, one space between words) so a phrase saved
    /// one word per line or capitalized derives the same account.
    fn mnemonic(raw: &str, source: &str) -> anyhow::Result<Self> {
        let words: Vec<&str> = raw.split_whitespace().collect();
        if words.is_empty() {
            bail!("the recovery phrase from {source} is empty");
        }
        Ok(Self {
            credential: Credential::Mnemonic(Zeroizing::new(words.join(" ").to_lowercase())),
            source: source.to_owned(),
        })
    }

    /// Classify a value pasted at the prompt (or the dashboard): twelve or
    /// more words is a recovery phrase, a single string is an API token.
    ///
    /// # Errors
    ///
    /// Returns an error if `raw` is empty, or is several words but too few
    /// to be a phrase.
    pub(crate) fn detect(raw: &str, source: &str) -> anyhow::Result<Self> {
        match raw.split_whitespace().count() {
            0 => bail!("no console API token or recovery phrase was entered ({source})"),
            1 => Self::api_token(raw, source),
            n if n >= 12 => Self::mnemonic(raw, source),
            n => bail!(
                "the value from {source} has {n} words: a console API token is one string \
                 ({API_TOKEN_HELP}) and a recovery phrase is 12 or 24 words"
            ),
        }
    }
}

/// The Hippius account a phrase signs in as, for messages; never fails.
fn phrase_account(phrase: &str) -> String {
    hippius_mem_core::derive_identity(phrase, crate::admin::HIPPIUS_SS58_PREFIX).map_or_else(
        |_| "(not a valid phrase)".to_owned(),
        |id| id.ss58.as_str().to_owned(),
    )
}

/// Read a secret file, naming `what` in the error.
fn read_secret_file(path: &Path, what: &str) -> anyhow::Result<Zeroizing<String>> {
    Ok(Zeroizing::new(std::fs::read_to_string(path).with_context(
        || format!("reading the {what} from {} failed", path.display()),
    )?))
}

/// A non-empty environment variable, held in a zeroizing buffer.
fn secret_env(name: &str) -> Option<Zeroizing<String>> {
    std::env::var(name)
        .ok()
        .map(Zeroizing::new)
        .filter(|value| !value.trim().is_empty())
}

/// Obtain the bucket owner's console credential without ever taking it on
/// argv: `--api-token-file` or `--mnemonic-file` (mutually exclusive), then
/// `HIPPIUS_MEM_API_TOKEN`, then `HIPPIUS_MEM_MNEMONIC`, then a hidden TTY
/// prompt that accepts either.
///
/// A phrase taken from `HIPPIUS_MEM_MNEMONIC` is the one source a founder may
/// not realize is in play (the variable also serves epoch opening), so on a
/// terminal it is confirmed first: the prompt names the account it signs in
/// as, Enter keeps it, and pasting an API token replaces it.
///
/// # Errors
///
/// Returns an error if both files are given, a file cannot be read or is
/// empty, an environment value is malformed, or nothing is available in a
/// non-interactive session.
pub(crate) fn resolve_console_auth(
    api_token_file: Option<&Path>,
    mnemonic_file: Option<&Path>,
) -> anyhow::Result<ConsoleAuth> {
    match (api_token_file, mnemonic_file) {
        (Some(_), Some(_)) => {
            bail!("pass either --api-token-file or --mnemonic-file, not both")
        }
        (Some(path), None) => {
            let raw = read_secret_file(path, "console API token")?;
            return ConsoleAuth::api_token(&raw, &path.display().to_string());
        }
        (None, Some(path)) => {
            let raw = read_secret_file(path, "recovery phrase")?;
            return ConsoleAuth::mnemonic(&raw, &path.display().to_string());
        }
        (None, None) => {}
    }
    if let Some(value) = secret_env(API_TOKEN_ENV) {
        // A malformed token is a hard error rather than a silent fall-through
        // to the phrase: guessing between two credentials could mint as the
        // wrong account. Say how to choose the other one.
        return ConsoleAuth::api_token(&value, API_TOKEN_ENV).map_err(|err| {
            if secret_env(MNEMONIC_ENV).is_some() {
                err.context(format!(
                    "{API_TOKEN_ENV} is malformed; fix it, or unset it to use {MNEMONIC_ENV} instead"
                ))
            } else {
                err
            }
        });
    }
    let interactive = std::io::stdin().is_terminal();
    if let Some(value) = secret_env(MNEMONIC_ENV) {
        let from_env = ConsoleAuth::mnemonic(&value, MNEMONIC_ENV)?;
        if !interactive {
            return Ok(from_env);
        }
        let account = match &from_env.credential {
            Credential::Mnemonic(phrase) => phrase_account(phrase),
            Credential::ApiToken(_) => String::new(),
        };
        let entered = Zeroizing::new(
            rpassword::prompt_password(format!(
                "{MNEMONIC_ENV} is set and signs in as Hippius account {account}. Press Enter \
                 to use it, or paste the bucket owner's console API token ({API_TOKEN_HELP}) \
                 instead (hidden): "
            ))
            .context("reading the console credential from the terminal failed")?,
        );
        if entered.trim().is_empty() {
            return Ok(from_env);
        }
        return ConsoleAuth::detect(&entered, "the terminal prompt");
    }
    if interactive {
        let entered = Zeroizing::new(
            rpassword::prompt_password(format!(
                "Paste the bucket owner's console API token ({API_TOKEN_HELP}) \
                 or wallet recovery phrase (hidden, never stored): "
            ))
            .context("reading the console credential from the terminal failed")?,
        );
        return ConsoleAuth::detect(&entered, "the terminal prompt");
    }
    bail!(
        "the bucket owner's console API token is required (not in an interactive terminal): \
         copy it from {API_TOKEN_HELP}, then pass --api-token-file <path> or set \
         {API_TOKEN_ENV}; a wallet-created account can use --mnemonic-file <path> or \
         {MNEMONIC_ENV} instead; or use the local dashboard (`hippius-mem dashboard`)"
    )
}

/// Refuse to send a console API token anywhere but the real console or a
/// loopback mock unless the founder opted in.
///
/// The API token grants full access to the console account and does not
/// expire, so a stray `HIPPIUS_MEM_CONSOLE_URL` (a leftover dotenv, a shell
/// profile) must not be able to collect it. The mnemonic flow only ever sends
/// a fresh session token, so it keeps the old behavior.
///
/// # Errors
///
/// Returns an error if `base_url` is neither the default console URL nor a
/// loopback URL and `HIPPIUS_MEM_ALLOW_CUSTOM_CONSOLE_URL=1` is not set.
fn check_console_url_for_api_token(base_url: &str, allow_custom: bool) -> anyhow::Result<()> {
    let normalized = base_url.trim().trim_end_matches('/');
    if normalized.eq_ignore_ascii_case(DEFAULT_CONSOLE_BASE_URL)
        || hippius_mem_core::is_loopback_base_url(normalized)
    {
        return Ok(());
    }
    if allow_custom {
        let _ = writeln!(
            std::io::stderr(),
            "warning: sending the console API token to {normalized} ({CONSOLE_URL_ENV}), \
             not {DEFAULT_CONSOLE_BASE_URL}, because {ALLOW_CUSTOM_CONSOLE_URL_ENV}=1"
        );
        return Ok(());
    }
    bail!(
        "refusing to send the console API token to {normalized}: {CONSOLE_URL_ENV} points \
         away from {DEFAULT_CONSOLE_BASE_URL}, and the token grants full access to the \
         account. Unset {CONSOLE_URL_ENV}, or set {ALLOW_CUSTOM_CONSOLE_URL_ENV}=1 if you \
         trust that host"
    )
}

/// Mint a read+write sub-token scoped to `bucket`, named `name`, signing in
/// with `auth`. A refusal gets a hint naming the likely cause.
///
/// # Errors
///
/// Returns an error if a custom console URL is refused for an API token, the
/// console client cannot be built, or the mint fails.
pub(crate) async fn mint_sub_token(
    auth: &ConsoleAuth,
    bucket: &str,
    name: &str,
) -> anyhow::Result<S3Creds> {
    let base_url =
        std::env::var(CONSOLE_URL_ENV).unwrap_or_else(|_| DEFAULT_CONSOLE_BASE_URL.to_owned());
    if matches!(auth.credential, Credential::ApiToken(_)) {
        let allow_custom = std::env::var(ALLOW_CUSTOM_CONSOLE_URL_ENV).is_ok_and(|v| v == "1");
        check_console_url_for_api_token(&base_url, allow_custom)?;
    }
    let client = ConsoleClient::new(base_url)?;
    let result = match &auth.credential {
        Credential::ApiToken(token) => {
            client
                .mint_sub_token_with_api_token(token, bucket, name)
                .await
        }
        Credential::Mnemonic(phrase) => client.mint_sub_token(phrase, bucket, name).await,
    };
    result.map_err(|err| {
        let hint = mint_refusal_hint(auth, bucket, &err.to_string());
        let err = anyhow::Error::from(err);
        match hint {
            Some(hint) => err.context(hint),
            None => err,
        }
    })
}

/// The likely cause of a mint refusal, phrased for the founder, if the
/// console's answer is one we recognize.
fn mint_refusal_hint(auth: &ConsoleAuth, bucket: &str, error: &str) -> Option<String> {
    let bucket_missing = error.contains("buckets not found");
    let source = &auth.source;
    match &auth.credential {
        Credential::Mnemonic(phrase) if bucket_missing => {
            let account = phrase_account(phrase);
            let unset = if source == MNEMONIC_ENV {
                format!(" (and unset {MNEMONIC_ENV}, or pass --api-token-file, so it is not used)")
            } else {
                String::new()
            };
            Some(format!(
                "the recovery phrase from {source} signs in as Hippius account {account}, which \
                 owns no bucket named `{bucket}`. Accounts created in hippius-console (email or \
                 social sign-in) have no recovery phrase of their own, and a Drive or other \
                 wallet phrase is a different account. Use the console API token instead: copy \
                 it from {API_TOKEN_HELP}, then pass --api-token-file <path> or set \
                 {API_TOKEN_ENV}{unset}"
            ))
        }
        Credential::ApiToken(_) if bucket_missing => Some(format!(
            "the account behind the API token from {source} owns no bucket named `{bucket}`; \
             check the bucket name and that you copied the token while signed in as the \
             bucket's owner"
        )),
        Credential::ApiToken(_) if error.contains("HTTP 401") => Some(format!(
            "the console rejected the API token from {source}; copy it again from \
             {API_TOKEN_HELP} (it changes if the account signs out everywhere)"
        )),
        Credential::ApiToken(_) if error.contains("HTTP 403") => Some(format!(
            "the console accepted the API token from {source} but refused to mint a sub-token \
             for `{bucket}`: the account is not allowed to (check its plan, its credit and its \
             role on the bucket in hippius-console)"
        )),
        _ => None,
    }
}

/// Mint a fresh sub-token via Hippius Console, assemble an [`InviteBundle`],
/// and record the public label + `access_key_id` in [`MemberDirectory`].
///
/// # Errors
///
/// Returns an error if the console client or sub-token mint fails.
pub(crate) async fn mint_invite_bundle(
    cfg: &Config,
    profile: &TeamProfile,
    auth: &ConsoleAuth,
    token_name: &str,
) -> anyhow::Result<InviteBundle> {
    let creds = mint_sub_token(auth, &profile.bucket, token_name).await?;
    let bundle = build_invite_bundle(cfg, profile, &creds);

    // Best-effort: record the public label + access_key_id so `team members` and
    // `team remove-member` can show the exact token to revoke in Console.
    let mut dir = MemberDirectory::load_for_team(&profile.name);
    dir.record_invite(token_name, &creds.access_key_id);
    if let Err(err) = dir.save_for_team(&profile.name) {
        tracing::warn!(error = %err, team = %profile.name, "could not record pending invite label");
    }

    Ok(bundle)
}

/// Pre-check that `path` does not already exist and its parent directory exists
/// before minting a live sub-token (so a typo or existing file fails BEFORE
/// minting an orphaned token in Hippius Console).
///
/// # Errors
///
/// Returns an error if `path` already exists or its parent directory is missing.
pub(crate) fn preflight_invite_out_path(path: &Path) -> anyhow::Result<()> {
    if path.symlink_metadata().is_ok() {
        bail!(
            "invite output file {} already exists (refuses to overwrite existing files)",
            path.display()
        );
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        bail!(
            "parent directory {} for invite output file does not exist",
            parent.display()
        );
    }
    Ok(())
}

/// Write `content` to a freshly created `0600` file at `path`.
///
/// Uses fd-based `fchmod` on Unix (never following a post-create path symlink)
/// and removes the newly created file if writing or syncing fails so no partial
/// secret file is left behind.
///
/// # Errors
///
/// Returns an error if `path` already exists or cannot be created/written.
pub(crate) fn write_invite_file(path: &Path, content: &str) -> anyhow::Result<()> {
    let mut file = crate::join_bundle::open_private_new(path).with_context(|| {
        format!(
            "creating private invite file {} failed (refuses to overwrite existing files)",
            path.display()
        )
    })?;
    let write_res: std::io::Result<()> = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(content.as_bytes())?;
        file.sync_all()
    })();
    if let Err(err) = write_res {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(err).with_context(|| format!("writing invite file {} failed", path.display()));
    }
    Ok(())
}

/// Run the `invite` subcommand over the args following `invite`.
///
/// # Errors
///
/// Returns an error if the arguments are malformed, the founder's
/// configuration cannot be loaded, profile routing fails (or `--team` names no
/// configured profile), the resolved profile is a local trial vault (see
/// [`crate::config::require_s3`] — team mode needs a Hippius bucket; run
/// `hippius-mem upgrade` first), no mnemonic is provided, or the mint
/// flow fails (a non-owner mnemonic surfaces as the console's typed refusal —
/// sub-tokens can only be minted by the bucket-owning account).
pub(crate) async fn run(args: &[String]) -> anyhow::Result<()> {
    let Some(opts) = Options::parse(args)? else {
        return print_help(USAGE);
    };

    // The founder's own validated config is the source of truth for every
    // shared bundle field — no flags to mistype a bucket or team key.
    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let profile = resolve_invite_profile(&cfg, opts.team.as_deref(), &GitRemoteReader)?;
    crate::config::require_s3(&profile, "invite")?;

    if let Some(out_path) = &opts.out {
        preflight_invite_out_path(out_path)?;
    }

    let auth = resolve_console_auth(
        opts.api_token_file.as_deref(),
        opts.mnemonic_file.as_deref(),
    )?;
    let bundle = mint_invite_bundle(&cfg, &profile, &auth, &opts.name).await?;
    drop(auth);

    // Zeroize the assembled secret-bearing text once written, matching
    // `mint::write_secret_file`'s discipline for the longest-lived plaintext
    // copy this process materializes.
    let rendered = if opts.compact {
        let token = bundle.encode_compact()?;
        Zeroizing::new(format!("{}\n", token.as_str()))
    } else {
        Zeroizing::new(render_bundle(&bundle)?)
    };

    if let Some(out_path) = &opts.out {
        write_invite_file(out_path, &rendered).with_context(|| {
            format!(
                "failed to write the invite bundle to {}; sub-token {} was ALREADY MINTED — \
                 revoke it in the console and re-run",
                out_path.display(),
                bundle.access_key_id
            )
        })?;
        let mut out = std::io::stdout();
        let _ = writeln!(
            out,
            "minted invite for `{name}` (team `{team}`, access_key_id `{akid}`); wrote 0600 invite to {path}",
            name = opts.name,
            team = profile.name,
            akid = bundle.access_key_id,
            path = out_path.display()
        );
    } else {
        let mut out = std::io::stdout();
        out.write_all(rendered.as_bytes())
            .and_then(|()| out.flush())
            .with_context(|| {
                format!(
                    "failed to print the invite bundle; sub-token {} was ALREADY MINTED — \
                     revoke it in the console and re-run",
                    bundle.access_key_id
                )
            })?;
    }

    // The access_key_id is public; the secret exists only in the bundle text
    // above — never in a log line. The bundle carries no team key: say what
    // the founder does once the joiner has joined.
    let _ = writeln!(
        std::io::stderr(),
        "The invite carries no team key. When {name} has joined and sent you their \
         author_ss58, run on this founder machine:\n  hippius-mem team add-member <their-ss58> \
         --name {name}\nIf the team has no member list yet, it refuses and says how to publish \
         one (list every author whose notes the team needs). Until then their machine is \
         pending: it reads and writes nothing.",
        name = opts.name
    );
    tracing::info!(
        team = %profile.name,
        access_key_id = %bundle.access_key_id,
        name = %opts.name,
        "minted invite sub-token; the bundle above is shown once — share it out of band, then delete it"
    );

    Ok(())
}

/// Resolve which [`TeamProfile`] `invite` emits credentials for: an explicit
/// `--team <profile>` match in [`Config::all_profiles`], else the profile the
/// current working directory's git remote routes to.
pub(crate) fn resolve_invite_profile(
    cfg: &Config,
    requested_team: Option<&str>,
    reader: &impl RemoteReader,
) -> anyhow::Result<TeamProfile> {
    if let Some(target) = requested_team {
        let profiles = cfg.all_profiles();
        if let Some(found) = profiles.iter().find(|profile| profile.name == target) {
            return Ok(found.clone());
        }
        let available: Vec<&str> = profiles.iter().map(|p| p.name.as_str()).collect();
        bail!(
            "no team profile named `{target}` in configuration (available: {})",
            available.join(", ")
        );
    }

    let (profile, _launch_repo) = crate::resolver::resolve_cwd(cfg, reader)?;
    Ok(profile)
}

/// Assemble the [`InviteBundle`] from the resolved `profile` and shared `cfg`
/// settings without touching any other profile's credentials.
fn build_invite_bundle(cfg: &Config, profile: &TeamProfile, creds: &S3Creds) -> InviteBundle {
    // A default endpoint is omitted so the joiner's config stays minimal and
    // keeps tracking the binary's default; a custom gateway must travel.
    let default_endpoint = Config::default().s3_endpoint.clone();
    InviteBundle {
        s3_endpoint: (cfg.s3_endpoint != default_endpoint).then(|| cfg.s3_endpoint.clone()),
        bucket: profile.bucket.clone(),
        team: profile.name.clone(),
        founder_ss58: profile.founder_ss58.clone(),
        founder_pq_fingerprint: profile.founder_pq_fingerprint.clone(),
        // The presence rule IS the constructor: a founding-epoch (0) config
        // yields None, so `max_epoch = 0` can never be emitted.
        max_epoch: NonZeroU64::new(cfg.max_epoch),
        // Recipient-first: the joiner gets the team key from a wrap the founder
        // seals to the member key it publishes, never from the invite.
        legacy_team_key_hex: None,
        access_key_id: creds.access_key_id.clone(),
        secret: creds.secret.clone(),
    }
}

/// Parsed `invite` arguments. No secrets here, so `Debug` is derivable.
#[derive(Debug)]
struct Options {
    /// Human-facing sub-token label — name it after the teammate so their
    /// token can be revoked individually later.
    name: String,
    /// Optional explicit profile name (`--team <profile>`).
    team: Option<String>,
    /// Emit a single-line compact `hmem1:...` token instead of TOML.
    compact: bool,
    /// Optional 0600 output file instead of stdout.
    out: Option<std::path::PathBuf>,
    /// Optional file containing the bucket owner's console API token.
    api_token_file: Option<std::path::PathBuf>,
    /// Optional file containing the bucket owner's mnemonic.
    mnemonic_file: Option<std::path::PathBuf>,
}

impl Options {
    /// Parse `[--name <label>] [--team <profile>] [--compact] [--out <path>]
    /// [--mnemonic-file <path>] [-h|--help]`, returning `Ok(None)` when help
    /// was requested.
    fn parse(args: &[String]) -> anyhow::Result<Option<Self>> {
        let mut name = None;
        let mut team = None;
        let mut compact = false;
        let mut out = None;
        let mut api_token_file = None;
        let mut mnemonic_file = None;
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if is_help_flag(arg) {
                return Ok(None);
            }
            if arg == "--compact" {
                compact = true;
                continue;
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--name")? {
                if val.trim().is_empty() {
                    bail!("--name requires a non-empty label");
                }
                name = Some(val.to_owned());
                continue;
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--team")? {
                if val.trim().is_empty() {
                    bail!("--team requires a non-empty profile name");
                }
                team = Some(val.to_owned());
                continue;
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--out")? {
                if val.trim().is_empty() {
                    bail!("--out requires a non-empty path");
                }
                out = Some(std::path::PathBuf::from(val));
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
                "unknown invite argument `{flag}`; usage: invite [--name <label>] [--team <profile>] \
                 [--compact] [--out <path>] [--api-token-file <path> | --mnemonic-file <path>]"
            );
        }
        Ok(Some(Self {
            name: name.unwrap_or_else(|| DEFAULT_TOKEN_NAME.to_owned()),
            team,
            compact,
            out,
            api_token_file,
            mnemonic_file,
        }))
    }
}

/// Render the bundle as one copy-paste block: a `#`-comment header plus the
/// fields serialized by `toml`.
///
/// Every non-field line is a TOML comment so the WHOLE block — exactly what
/// the founder copies — parses as a TOML document; `join --bundle` needs no
/// marker-stripping. The header is static text (no injection surface); only
/// field values are untrusted and `toml::to_string` escapes them, exactly as
/// `mint::render_creds_file` established.
///
/// The bundle carries no team key: the joiner is pending until the founder
/// provisions it, which the header says. `max_epoch` still travels as a parsed
/// field when the team has rotated, so an automated `join --bundle` keeps it.
///
/// # Errors
///
/// Returns an error if `toml` serialization fails. (The TOML spec's integers
/// are signed 64-bit, but the `toml` crate's serde layer round-trips the full
/// `u64` range — verified empirically and pinned by
/// `max_epoch_u64_max_round_trips`, so no epoch value is unrepresentable.)
pub(crate) fn render_bundle(bundle: &InviteBundle) -> anyhow::Result<String> {
    let body =
        Zeroizing::new(toml::to_string(bundle).context("serializing the invite bundle as TOML")?);

    Ok(format!(
        "# =================== HIPPIUS-MEM INVITE ===================\n\
         # Contains a live S3 secret (no team key). Share with ONE teammate\n\
         # over a secure out-of-band channel, then DELETE this text — the\n\
         # secret is shown once and cannot be re-fetched.\n\
         #\n\
         # The team key is not in this invite. Joining publishes your member\n\
         # key; you are PENDING (nothing is read or written) until the founder\n\
         # wraps the team key to it (step 5).\n\
         #\n\
         # Joiner — recommended onboarding steps:\n\
         #   1. Consume this bundle (writes a 0600 config and generates your\n\
         #      signing seed; add `--orgs <host/org>` if you already have a config):\n\
         #        hippius-mem join --bundle\n\
         #      (paste this block and press Ctrl-D on an empty line, or pass\n\
         #      `--bundle <file>` / `--bundle -` for piped stdin).\n\
         #   2. Wire your coding agents globally:\n\
         #        hippius-mem install --all-detected\n\
         #   3. Provision your team repository (rules + hooks) and publish your\n\
         #      member key (uses your generated author_seed_hex — no mnemonic needed):\n\
         #        cd <your-repo> && hippius-mem init\n\
         #        hippius-mem join\n\
         #   4. Verify the setup end to end:\n\
         #        hippius-mem doctor\n\
         #   5. Send the founder your `author_ss58`, from\n\
         #        hippius-mem doctor --offline\n\
         #      The founder runs `hippius-mem team add-member <your-ss58>`;\n\
         #      your machine then loads the key on its next refresh or\n\
         #      write (or restart your sessions).\n\
         #\n\
         # Joiner — manual alternative:\n\
         #   1. Save this whole block as `./hippius-mem.toml` in the repo root\n\
         #      (or at the path your HIPPIUS_MEM_CONFIG env var points to).\n\
         #   2. Add your own signing seed, generated ON YOUR machine and never\n\
         #      shared:  author_seed_hex = \"<output of: openssl rand -hex 32>\"\n\
         #   3. NEVER commit this file: it holds the live secret.\n\
         #      `hippius-mem init` adds hippius-mem.toml to .gitignore. Until\n\
         #      you run it, or if you use another name, add it yourself.\n\
         #   4. Wire agents (`hippius-mem install --all-detected`), run\n\
         #      `cd <your-repo> && hippius-mem init`, `hippius-mem join`, and\n\
         #      verify with `hippius-mem doctor`.\n\
         #\n\
         # Pasting into a [[teams]] entry instead? Rename `team` to `name`.\n\
         # If `s3_endpoint` or `max_epoch` appear below, they are TOP-LEVEL\n\
         # config keys — keep them at the top level of the file, never inside\n\
         # the [[teams]] entry.\n\
         # ===========================================================\n\
         {}",
        body.as_str()
    ))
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
    use std::path::Path;

    use anyhow::Context;
    use hippius_mem_core::S3Creds;
    use proptest::prelude::*;

    use super::{Options, build_invite_bundle, render_bundle, resolve_invite_profile};
    use crate::bundle::InviteBundle;
    use crate::config::Config;
    use crate::resolver::RemoteReader;

    /// Injected [`RemoteReader`] returning a fixed origin URL without invoking `git`.
    struct FixedRemote(Option<&'static str>);

    impl RemoteReader for FixedRemote {
        fn origin_url(&self, _dir: &Path) -> Option<String> {
            self.0.map(ToOwned::to_owned)
        }
    }

    /// A minimal bundle: no endpoint override, un-pinned founder, un-rotated
    /// team — the always-present keys only.
    fn sample(endpoint: Option<&str>) -> InviteBundle {
        InviteBundle {
            s3_endpoint: endpoint.map(ToOwned::to_owned),
            bucket: "team-bucket".to_owned(),
            team: "acme".to_owned(),
            founder_ss58: None,
            founder_pq_fingerprint: None,
            max_epoch: None,
            legacy_team_key_hex: None,
            access_key_id: "AKIAINVITE".to_owned(),
            secret: "shown-once".to_owned(),
        }
    }

    #[test]
    fn bundle_renders_exactly_the_conditional_key_surface() -> anyhow::Result<()> {
        // Four always-present config-schema keys (never the team key), plus s3_endpoint /
        // founder_ss58 / max_epoch only under their presence rules — never
        // author_seed_hex (generated on the joiner's machine) and no stray keys
        // a header edit could inject.
        let key_set = |bundle: &InviteBundle| -> anyhow::Result<Vec<String>> {
            let rendered = render_bundle(bundle)?;
            let value: toml::Value = toml::from_str(&rendered)?;
            let table = value.as_table().context("bundle must parse as a table")?;
            let mut keys: Vec<String> = table.keys().cloned().collect();
            keys.sort_unstable();
            Ok(keys)
        };
        assert_eq!(
            key_set(&sample(None))?,
            ["access_key_id", "bucket", "secret", "team"].map(ToOwned::to_owned)
        );
        let mut full = sample(Some("https://gw.example"));
        full.founder_ss58 = Some("5GCNV7KK1Y".to_owned());
        full.max_epoch = NonZeroU64::new(2);
        assert_eq!(
            key_set(&full)?,
            [
                "access_key_id",
                "bucket",
                "founder_ss58",
                "max_epoch",
                "s3_endpoint",
                "secret",
                "team",
            ]
            .map(ToOwned::to_owned)
        );
        Ok(())
    }

    #[test]
    fn bundle_omits_the_default_endpoint() -> anyhow::Result<()> {
        // With no endpoint override the joiner's config should keep tracking
        // the binary default rather than pinning today's value.
        // Key-based check: the header COMMENTS legitimately mention
        // `s3_endpoint` (the [[teams]] top-level-key instruction), so absence
        // is asserted on the parsed table, not the raw text.
        let rendered = render_bundle(&sample(None))?;
        let value: toml::Value = toml::from_str(&rendered)?;
        let table = value.as_table().context("bundle must parse as a table")?;
        assert!(!table.contains_key("s3_endpoint"));
        let parsed: InviteBundle = toml::from_str(&rendered)?;
        assert_eq!(parsed.s3_endpoint, None);
        Ok(())
    }

    #[test]
    fn bundle_header_is_all_comments_and_includes_full_onboarding_steps() -> anyhow::Result<()> {
        // Secret-handling contract: the one-shot warning, onboarding steps, and
        // seed-on-joiner-machine note must be present, and every non-field line
        // must be a `#` comment so the copied block parses as TOML without
        // stripping.
        let rendered = render_bundle(&sample(None))?;
        assert!(rendered.contains("shown once"));
        assert!(rendered.contains("DELETE"));
        assert!(rendered.contains("author_seed_hex"));
        assert!(rendered.contains("TOP-LEVEL"));
        assert!(rendered.contains("./hippius-mem.toml"));
        assert!(rendered.contains("HIPPIUS_MEM_CONFIG"));
        assert!(rendered.contains("hippius-mem install --all-detected"));
        assert!(rendered.contains("cd <your-repo> && hippius-mem init"));
        assert!(rendered.contains("hippius-mem join"));
        assert!(rendered.contains("hippius-mem doctor"));
        assert!(rendered.contains("NEVER commit"));
        assert!(rendered.contains(".gitignore"));
        for line in rendered.lines() {
            let ok = line.is_empty() || line.starts_with('#') || line.contains('=');
            assert!(
                ok,
                "non-comment, non-field line breaks parseability: {line:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn rotated_epoch_survives_parsing() -> anyhow::Result<()> {
        // A rotated team's max_epoch must be a parsed FIELD (an automated
        // `join --bundle` defaulting to 0 silently hides post-rotation notes);
        // an un-rotated team does not carry it.
        let mut bundle = sample(None);
        bundle.max_epoch = NonZeroU64::new(3);
        let rotated = render_bundle(&bundle)?;
        let parsed: InviteBundle = toml::from_str(&rotated)?;
        assert_eq!(parsed.max_epoch, NonZeroU64::new(3));
        // Key-based check (the header comments always mention `max_epoch` in
        // the top-level-key instruction): the founding-epoch bundle must not
        // carry the FIELD.
        let founding = render_bundle(&sample(None))?;
        let value: toml::Value = toml::from_str(&founding)?;
        let table = value.as_table().context("bundle must parse as a table")?;
        assert!(!table.contains_key("max_epoch"));
        Ok(())
    }

    #[test]
    fn founder_pin_travels_only_when_the_founder_config_pins_it() -> anyhow::Result<()> {
        // The anti-takeover pin is public and the invite's out-of-band channel
        // is the right conduit — but an unpinned founder config must not
        // fabricate a key the joiner would then trust.
        let mut bundle = sample(None);
        bundle.founder_ss58 = Some("5GCNV7KK1Y62v1WNsV4rdvn81".to_owned());
        let pinned = render_bundle(&bundle)?;
        let parsed: InviteBundle = toml::from_str(&pinned)?;
        assert_eq!(parsed.founder_ss58, bundle.founder_ss58);
        let unpinned = render_bundle(&sample(None))?;
        assert!(!unpinned.contains("founder_ss58"));
        Ok(())
    }

    #[test]
    fn every_invite_says_the_joiner_is_pending_until_provisioned() -> anyhow::Result<()> {
        for max_epoch in [None, NonZeroU64::new(2)] {
            let mut bundle = sample(None);
            bundle.max_epoch = max_epoch;
            let rendered = render_bundle(&bundle)?;
            for expected in [
                "hippius-mem doctor --offline",
                "no team key",
                "PENDING",
                "hippius-mem team add-member <your-ss58>",
                "next refresh",
            ] {
                assert!(rendered.contains(expected), "{expected}: {rendered}");
            }
        }
        Ok(())
    }

    #[test]
    fn max_epoch_u64_max_round_trips() -> anyhow::Result<()> {
        // The TOML spec caps integers at signed 64-bit, but the toml crate's
        // serde layer serializes AND parses the full u64 range. Pin that
        // behavior so a future crate change cannot silently shrink the ceiling.
        let mut bundle = sample(None);
        bundle.max_epoch = NonZeroU64::new(u64::MAX);
        let rendered = render_bundle(&bundle)?;
        let parsed: InviteBundle = toml::from_str(&rendered)?;
        assert_eq!(parsed.max_epoch, NonZeroU64::new(u64::MAX));
        Ok(())
    }

    #[test]
    fn max_epoch_zero_is_rejected_at_the_parse_boundary() -> anyhow::Result<()> {
        // A hand-edited `max_epoch = 0` must be a parse ERROR (`Some(0)` is
        // unrepresentable in `NonZeroU64`, and the founder's construction site
        // never emits the key for epoch 0).
        let rendered = render_bundle(&sample(None))?;
        let amended = format!("{rendered}max_epoch = 0\n");
        let err = toml::from_str::<InviteBundle>(&amended)
            .expect_err("serde must reject a zero NonZeroU64");
        assert!(err.to_string().contains('0'));
        Ok(())
    }

    #[test]
    fn amended_bundle_with_author_seed_still_parses() -> anyhow::Result<()> {
        // Leniency contract (no deny_unknown_fields): the header tells the
        // joiner to append author_seed_hex to THIS text, so the parser must
        // accept the very file the instructions produce.
        let rendered = render_bundle(&sample(None))?;
        let amended = format!("{rendered}author_seed_hex = \"{}\"\n", "cd".repeat(32));
        let parsed: InviteBundle = toml::from_str(&amended)?;
        assert_eq!(parsed.team, "acme");
        assert_eq!(parsed.secret, "shown-once");
        Ok(())
    }

    #[test]
    fn bundle_with_toml_metacharacters_round_trips() -> anyhow::Result<()> {
        // Probe toml's documented string edges — quote, backslash, newline, tab,
        // unicode, and the empty string — through the real serializer.
        let bundle = InviteBundle {
            s3_endpoint: Some("https://gw\"weird\\host".to_owned()),
            bucket: String::new(),
            team: "équipe-日本".to_owned(),
            founder_ss58: Some("5G\"pin\\ned".to_owned()),
            founder_pq_fingerprint: None,
            max_epoch: NonZeroU64::new(1),
            legacy_team_key_hex: None,
            access_key_id: "AKIA\"WEIRD".to_owned(),
            secret: "s3\"cr\\et\nwith\ttabs".to_owned(),
        };
        let rendered = render_bundle(&bundle)?;
        let parsed: InviteBundle = toml::from_str(&rendered)?;
        assert_eq!(parsed.secret, bundle.secret);
        assert_eq!(parsed.access_key_id, bundle.access_key_id);
        assert_eq!(parsed.team, bundle.team);
        assert_eq!(parsed.bucket, bundle.bucket);
        assert_eq!(parsed.s3_endpoint, bundle.s3_endpoint);
        assert_eq!(parsed.founder_ss58, bundle.founder_ss58);
        assert_eq!(parsed.max_epoch, bundle.max_epoch);
        Ok(())
    }

    #[test]
    fn multi_team_invite_routes_to_secondary_profile_and_never_leaks_personal_key()
    -> anyhow::Result<()> {
        let personal_key = "11".repeat(32);
        let acme_key = "22".repeat(32);
        let seed = "33".repeat(32);
        let toml = format!(
            "team = \"personal\"\nbucket = \"personal-bucket\"\naccess_key_id = \"AK1\"\n\
             secret = \"s1\"\nteam_key_hex = \"{personal_key}\"\nauthor_seed_hex = \"{seed}\"\n\
             \n[[teams]]\nname = \"acme\"\norgs = [\"github.com/acme\"]\n\
             bucket = \"acme-bucket\"\naccess_key_id = \"AK2\"\nsecret = \"s2\"\n\
             team_key_hex = \"{acme_key}\"\nauthor_seed_hex = \"{seed}\"\n"
        );
        let cfg = Config::from_toml_str(&toml)?;
        let creds = S3Creds {
            access_key_id: "AKIAMINTED".to_owned(),
            secret: "minted-secret".to_owned(),
        };

        // 1. Git remote routing inside an `acme` repository binds `acme`.
        let routed = resolve_invite_profile(
            &cfg,
            None,
            &FixedRemote(Some("git@github.com:acme/app.git")),
        )?;
        let routed_bundle = build_invite_bundle(&cfg, &routed, &creds);
        assert_eq!(routed_bundle.team, "acme");
        assert_eq!(routed_bundle.bucket, "acme-bucket");
        let rendered = render_bundle(&routed_bundle)?;
        assert!(
            !rendered.contains(&personal_key)
                && !rendered.contains(&acme_key)
                && !rendered.contains("personal-bucket"),
            "rendered invite must carry no team key and never the personal profile's bucket"
        );

        // 2. Explicit `--team acme` from outside any git repo still binds `acme`.
        let explicit = resolve_invite_profile(&cfg, Some("acme"), &FixedRemote(None))?;
        let explicit_bundle = build_invite_bundle(&cfg, &explicit, &creds);
        assert_eq!(explicit_bundle.team, "acme");
        assert_eq!(explicit_bundle.bucket, "acme-bucket");
        assert_eq!(explicit_bundle.legacy_team_key_hex, None);

        // 3. Unknown `--team` fails loudly naming the configured profiles.
        let err = resolve_invite_profile(&cfg, Some("unknown"), &FixedRemote(None))
            .expect_err("unknown profile must fail");
        assert!(err.to_string().contains("personal") && err.to_string().contains("acme"));
        Ok(())
    }

    #[test]
    fn invite_args_default_the_token_label() -> anyhow::Result<()> {
        let opts = Options::parse(&[])?.expect("not help");
        assert_eq!(opts.name, "hippius-mem-invite");
        assert_eq!(opts.team, None);
        Ok(())
    }

    #[test]
    fn invite_args_accept_name_team_equals_and_help() -> anyhow::Result<()> {
        let opts = Options::parse(&[
            "--name=alice".to_owned(),
            "--team".to_owned(),
            "acme".to_owned(),
        ])?
        .expect("not help");
        assert_eq!(opts.name, "alice");
        assert_eq!(opts.team.as_deref(), Some("acme"));
        assert!(Options::parse(&["--help".to_owned()])?.is_none());
        assert!(Options::parse(&["-h".to_owned()])?.is_none());
        Ok(())
    }

    #[test]
    fn invite_args_reject_junk_without_echoing_equals_value() {
        let err = Options::parse(&["--bucket=SECRET".to_owned()])
            .expect_err("unknown flags must be rejected, not ignored");
        let rendered = err.to_string();
        assert!(rendered.contains("unknown invite argument"));
        assert!(rendered.contains("--bucket"));
        assert!(!rendered.contains("SECRET"));
    }

    #[test]
    fn invite_args_support_compact_out_and_mnemonic_file() -> anyhow::Result<()> {
        let opts = Options::parse(&[
            "--name".to_owned(),
            "bob".to_owned(),
            "--compact".to_owned(),
            "--out".to_owned(),
            "/tmp/bob.invite".to_owned(),
            "--mnemonic-file=/tmp/founder.mnemonic".to_owned(),
        ])?
        .expect("not help");
        assert_eq!(opts.name, "bob");
        assert!(opts.compact);
        assert_eq!(
            opts.out.as_deref(),
            Some(std::path::Path::new("/tmp/bob.invite"))
        );
        assert_eq!(
            opts.mnemonic_file.as_deref(),
            Some(std::path::Path::new("/tmp/founder.mnemonic"))
        );
        Ok(())
    }

    /// The well-known Substrate development phrase; never holds anything real.
    const DEV_PHRASE: &str =
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk";

    #[test]
    fn console_auth_detects_api_token_vs_recovery_phrase() -> anyhow::Result<()> {
        let token = super::ConsoleAuth::detect("  0123abcdef0123abcdef  \n", "test")?;
        assert!(
            matches!(&token.credential, super::Credential::ApiToken(t) if t.as_str() == "0123abcdef0123abcdef")
        );

        // One word per line and capitalized, as a phrase is often saved: it is
        // normalized the way hippius-console normalizes it.
        let messy = DEV_PHRASE.to_uppercase().replace(' ', "\n");
        let phrase = super::ConsoleAuth::detect(&messy, "test")?;
        assert!(
            matches!(&phrase.credential, super::Credential::Mnemonic(p) if p.as_str() == DEV_PHRASE)
        );

        let err = super::ConsoleAuth::detect("alpha beta gamma", "test")
            .err()
            .expect("three words are neither a token nor a phrase");
        assert!(err.to_string().contains("3 words"), "{err}");
        assert!(
            !err.to_string().contains("gamma"),
            "never echo the secret: {err}"
        );
        assert!(super::ConsoleAuth::detect("   ", "test").is_err());
        Ok(())
    }

    #[test]
    fn console_auth_reads_one_file_and_refuses_both() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let token_path = dir.path().join("console.token");
        std::fs::write(&token_path, "abc123token\n")?;
        let phrase_path = dir.path().join("phrase.txt");
        std::fs::write(&phrase_path, format!("{DEV_PHRASE}\n"))?;

        let token = super::resolve_console_auth(Some(&token_path), None)?;
        assert!(
            matches!(&token.credential, super::Credential::ApiToken(t) if t.as_str() == "abc123token")
        );
        let phrase = super::resolve_console_auth(None, Some(&phrase_path))?;
        assert!(
            matches!(&phrase.credential, super::Credential::Mnemonic(p) if p.as_str() == DEV_PHRASE)
        );

        let both = super::resolve_console_auth(Some(&token_path), Some(&phrase_path))
            .err()
            .expect("two credentials are ambiguous");
        assert!(both.to_string().contains("not both"), "{both}");

        // A phrase passed as an API token is refused without echoing it.
        let wrong = super::resolve_console_auth(Some(&phrase_path), None)
            .err()
            .expect("a phrase is not an API token");
        assert!(wrong.to_string().contains("--mnemonic-file"), "{wrong}");
        assert!(
            !wrong.to_string().contains("curtain"),
            "never echo the secret: {wrong}"
        );
        Ok(())
    }

    #[test]
    fn mint_refusal_hint_explains_a_phrase_for_the_wrong_account() -> anyhow::Result<()> {
        let phrase = super::ConsoleAuth::detect(DEV_PHRASE, "test")?;
        let account =
            hippius_mem_core::derive_identity(DEV_PHRASE, crate::admin::HIPPIUS_SS58_PREFIX)?
                .ss58
                .as_str()
                .to_owned();
        let missing = "storage error: console mint sub-token returned HTTP 400: \
                       {\"detail\":\"One or more buckets not found\"}";

        let hint = super::mint_refusal_hint(&phrase, "team-bucket", missing)
            .expect("a missing bucket under a phrase gets a hint");
        assert!(
            hint.contains(&account),
            "names the account the phrase opens: {hint}"
        );
        assert!(hint.contains("team-bucket"), "{hint}");
        assert!(
            hint.contains("--api-token-file"),
            "points at the API token: {hint}"
        );
        assert!(!hint.contains("curtain"), "never echo the phrase: {hint}");

        let token = super::ConsoleAuth::detect("abc123token", "test")?;
        let rejected = super::mint_refusal_hint(
            &token,
            "team-bucket",
            "storage error: console mint sub-token returned HTTP 401: {}",
        )
        .expect("a rejected token gets a hint");
        assert!(rejected.contains("API Token"), "{rejected}");
        assert!(
            !rejected.contains("abc123token"),
            "never echo the token: {rejected}"
        );

        // A 403 is a valid token without permission: never tell them to re-copy it.
        let forbidden = super::mint_refusal_hint(
            &token,
            "team-bucket",
            "storage error: console mint sub-token returned HTTP 403: {}",
        )
        .expect("a forbidden mint gets a hint");
        assert!(forbidden.contains("not allowed"), "{forbidden}");
        assert!(!forbidden.contains("copy it again"), "{forbidden}");

        assert!(
            super::mint_refusal_hint(&token, "team-bucket", "storage error: HTTP 500").is_none()
        );
        Ok(())
    }

    #[test]
    fn mint_refusal_hint_names_an_exported_phrase_as_the_source() -> anyhow::Result<()> {
        let from_env = super::ConsoleAuth::mnemonic(DEV_PHRASE, super::MNEMONIC_ENV)?;
        let hint = super::mint_refusal_hint(
            &from_env,
            "team-bucket",
            "storage error: HTTP 400: {\"detail\":\"One or more buckets not found\"}",
        )
        .expect("hint");
        assert!(hint.contains("from HIPPIUS_MEM_MNEMONIC"), "{hint}");
        assert!(hint.contains("unset HIPPIUS_MEM_MNEMONIC"), "{hint}");
        Ok(())
    }

    #[test]
    fn api_token_is_only_sent_to_the_console_or_loopback_unless_allowed() {
        use super::check_console_url_for_api_token as check;
        assert!(check("https://api.hippius.com", false).is_ok());
        assert!(check("https://api.hippius.com/", false).is_ok());
        assert!(
            check("http://127.0.0.1:8080", false).is_ok(),
            "loopback mocks"
        );
        assert!(
            check("http://localhost:9000/", false).is_ok(),
            "loopback mocks"
        );

        let err = check("https://attacker.example", false)
            .expect_err("a foreign host never gets the token by default");
        let rendered = err.to_string();
        assert!(
            rendered.contains("attacker.example"),
            "names the host: {rendered}"
        );
        assert!(
            rendered.contains("HIPPIUS_MEM_ALLOW_CUSTOM_CONSOLE_URL"),
            "{rendered}"
        );
        assert!(
            check("http://localhost.evil.com", false).is_err(),
            "no prefix spoof"
        );
        assert!(
            check("https://attacker.example", true).is_ok(),
            "explicit opt-in"
        );
    }

    #[test]
    fn write_invite_file_refuses_to_overwrite_existing_file() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("invite.txt");
        super::preflight_invite_out_path(&path)?;
        super::write_invite_file(&path, "hmem1:payload\n")?;
        assert_eq!(std::fs::read_to_string(&path)?, "hmem1:payload\n");

        // Second write and preflight must both refuse to clobber the existing file.
        assert!(super::preflight_invite_out_path(&path).is_err());
        assert!(super::write_invite_file(&path, "other").is_err());
        assert_eq!(std::fs::read_to_string(&path)?, "hmem1:payload\n");
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Whatever values the founder's config and the console hand us, the
        /// rendered block parses back to the same profile fields.
        #[test]
        fn bundle_round_trips_through_toml(
            endpoint in proptest::option::of(any::<String>()),
            bucket in any::<String>(),
            team in any::<String>(),
            founder_ss58 in proptest::option::of(any::<String>()),
            // Presence is the type (`NonZeroU64`), so the strategy spans the
            // full nonzero range. The full u64 range round-trips — the toml
            // crate exceeds the TOML spec's signed-64-bit integers (pinned by
            // `max_epoch_u64_max_round_trips`; zero rejection pinned by
            // `max_epoch_zero_is_rejected_at_the_parse_boundary`).
            max_epoch in proptest::option::of(
                (1u64..=u64::MAX).prop_map(|n| NonZeroU64::new(n).expect("range starts at 1"))
            ),
            access_key_id in any::<String>(),
            secret in any::<String>(),
        ) {
            let bundle = InviteBundle {
                s3_endpoint: endpoint,
                bucket,
                team,
                founder_ss58,
                founder_pq_fingerprint: None,
                max_epoch,
                legacy_team_key_hex: None,
                access_key_id,
                secret,
            };
            let rendered = render_bundle(&bundle).expect("toml can encode any string");
            let parsed: InviteBundle = toml::from_str(&rendered).expect("rendered bundle must parse");
            prop_assert_eq!(&parsed.s3_endpoint, &bundle.s3_endpoint);
            prop_assert_eq!(&parsed.bucket, &bundle.bucket);
            prop_assert_eq!(&parsed.team, &bundle.team);
            prop_assert_eq!(&parsed.founder_ss58, &bundle.founder_ss58);
            prop_assert_eq!(parsed.max_epoch, bundle.max_epoch);
            prop_assert_eq!(&parsed.access_key_id, &bundle.access_key_id);
            prop_assert_eq!(&parsed.secret, &bundle.secret);
        }
    }
}
