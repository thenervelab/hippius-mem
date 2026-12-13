//! MCP-registration and `.gitignore` provisioning.
//!
//! hippius-mem registers its MCP server ONLY in user-scope `~/.claude.json` (see
//! [`register_mcp_global`]); it does NOT write a project-scope `<repo>/.mcp.json`
//! entry. A project entry would be per-machine (gitignored — no cross-teammate
//! value) yet would OVERRIDE the good user-scope entry: a stale one shadows it and
//! fails to spawn (the ENOENT / config-not-found `-32000` failures). So `init`
//! instead REMOVES any hippius-mem entry a prior version left in a repo's
//! `.mcp.json` (see [`deregister_mcp_repo`]), preserving other servers, and the one
//! global entry serves every repo — routing to the right team by the launch repo's
//! git remote against the `[[teams]]` in the global config.
//!
//! Secrets never enter these files: the global entry points `HIPPIUS_MEM_CONFIG`
//! at an absolute config path — a location, never a key.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use anyhow::Context;
use serde_json::{Value, json};
use zeroize::Zeroize;

/// The server key under `mcpServers`. Stable: teammates' configs and this
/// installer must agree on it for a re-run to update rather than duplicate.
pub(crate) const SERVER_NAME: &str = "hippius-mem";

/// Remove any `hippius-mem` server entry from project-scope `<repo>/.mcp.json`,
/// leaving every other server untouched.
///
/// hippius-mem registers only in user-scope `~/.claude.json`; a project entry would
/// merely shadow it, and a stale one is the `-32000`/ENOENT failure. This cleans up
/// entries a prior version wrote. Guarantees:
///
/// - It NEVER creates `.mcp.json` (a missing file is a no-op).
/// - When our entry is ABSENT it does not rewrite the file at all — a repo that
///   commits `.mcp.json` for other servers sees no diff. (When our entry IS present,
///   removing it is a deliberate change; the surviving servers are re-serialized, so
///   their key order / indentation may normalize — that is the intended cleanup, not
///   a spurious diff.)
/// - It tolerates a malformed `.mcp.json` (a repo's file for another server with a
///   syntax error): it is left untouched rather than erroring, so this cleanup step
///   cannot fail an `init`/uninstall on a file that is not ours.
/// - If removing our entry leaves `{"mcpServers": {}}` and nothing else, the now
///   purposeless file is deleted rather than left as an empty artifact.
///
/// # Errors
///
/// Returns an error only on a genuine I/O fault reading, writing, or removing the
/// file (not on a missing or malformed one).
pub(crate) fn deregister_mcp_repo(repo: &Path) -> anyhow::Result<()> {
    let path = repo.join(".mcp.json");
    // Never read through a link out of the repository (its content would be
    // written back into the working tree): see `super::atomic::read_within`.
    let Some(content) = super::atomic::read_within(repo, ".mcp.json")? else {
        return Ok(());
    };
    let Ok(mut config) = serde_json::from_str::<Value>(&content) else {
        tracing::debug!(
            path = %path.display(),
            "deregister: .mcp.json is not valid JSON; leaving it untouched"
        );
        return Ok(());
    };
    let removed = config
        .get_mut("mcpServers")
        .and_then(Value::as_object_mut)
        .is_some_and(|servers| servers.remove(SERVER_NAME).is_some());
    if !removed {
        return Ok(());
    }
    // Removing our entry may have emptied the file; delete a now-purposeless
    // `{"mcpServers": {}}` rather than leave an artifact, else rewrite the remainder.
    if is_empty_config(&config) {
        return std::fs::remove_file(&path)
            .with_context(|| format!("removing {} failed", path.display()));
    }
    // Remove just our entry's bytes, keeping the file's key order and
    // formatting; fall back to a re-serialization only if that edit fails.
    match super::jsonc::remove_nested_server(&content, "mcpServers", SERVER_NAME) {
        Some(text) if serde_json::from_str::<Value>(&text).ok().as_ref() == Some(&config) => {
            super::atomic::atomic_write(&path, text.as_bytes())
        }
        _ => write_json(&path, &config),
    }
}

/// Remove the `hippius-mem` server from user-scope `~/.claude.json`, the inverse of
/// [`register_mcp_global`].
///
/// Unlike [`deregister_mcp_repo`], this NEVER deletes the file: `~/.claude.json` is
/// Claude Code's PRIMARY user state (projects, settings, other MCP servers), so only
/// our one `mcpServers` entry is removed and everything else is rewritten untouched.
/// A missing or malformed file is left as-is without erroring, matching the repo path.
///
/// # Errors
///
/// Returns an error only on a genuine I/O fault reading or writing the file.
pub(crate) fn deregister_mcp_global(home: &Path) -> anyhow::Result<()> {
    let path = home.join(".claude.json");
    let content = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("reading {} failed", path.display())),
    };
    let Ok(mut config) = serde_json::from_str::<Value>(&content) else {
        tracing::debug!(
            path = %path.display(),
            "deregister: ~/.claude.json is not valid JSON; leaving it untouched"
        );
        return Ok(());
    };
    let removed = config
        .get_mut("mcpServers")
        .and_then(Value::as_object_mut)
        .is_some_and(|servers| servers.remove(SERVER_NAME).is_some());
    if !removed {
        return Ok(());
    }
    super::agents::refuse_symlink_uninstall(&path)?;
    // Rewrite the remainder — NEVER delete: the file holds Claude Code's own state
    // even when our removal leaves `mcpServers` empty.
    write_json(&path, &config)
}

/// Whether `config` is exactly `{"mcpServers": {}}` — nothing of value remains after
/// removing our entry.
fn is_empty_config(config: &Value) -> bool {
    config.as_object().is_some_and(|root| {
        root.len() == 1
            && root
                .get("mcpServers")
                .and_then(Value::as_object)
                .is_some_and(serde_json::Map::is_empty)
    })
}

/// Loopback port the HTTP MCP daemon binds when `install` wires clients and
/// when `hippius-mem serve` is launched with no `--port`. Unprivileged, fixed
/// so client configs written at install time keep matching the daemon.
#[cfg(any(test, feature = "http-mcp"))]
pub(crate) const DEFAULT_HTTP_PORT: u16 = 17432;

/// URL path the streamable-HTTP MCP data plane lives at.
#[cfg(any(test, feature = "http-mcp"))]
pub(crate) const MCP_HTTP_PATH: &str = "/mcp";

/// Body of the daemon's unauthenticated `/health` answer.
///
/// It names hippius-mem on purpose: a bare `ok` is what countless local dev
/// services answer, and both `serve` (deciding to exit 0 as "already
/// running") and `install` (deciding the daemon is up) would mistake one for
/// this daemon.
#[cfg(any(test, feature = "http-mcp"))]
pub(crate) const HEALTH_BODY: &str = "hippius-mem-mcp ok";

/// Whether a raw HTTP/1.1 response to `GET /health` came from this daemon.
#[cfg(any(test, feature = "http-mcp"))]
#[must_use]
pub(crate) fn health_response_is_ours(response: &[u8]) -> bool {
    let response = String::from_utf8_lossy(response);
    let Some((_, body)) = response.split_once("\r\n\r\n") else {
        return false;
    };
    body.trim() == HEALTH_BODY
}

/// The `GET /token-proof` request that challenges the daemon on the loopback
/// `port` with `nonce`.
#[cfg(feature = "http-mcp")]
pub(crate) fn token_proof_request(port: u16, nonce: &str) -> String {
    format!(
        "GET /token-proof?nonce={nonce} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
         Connection: close\r\n\r\n"
    )
}

/// The proof in a raw HTTP/1.1 answer to [`token_proof_request`]: the trimmed
/// body of a 200 answer, `None` for anything else.
#[cfg(feature = "http-mcp")]
pub(crate) fn token_proof_body(response: &[u8]) -> Option<String> {
    let response = String::from_utf8_lossy(response);
    let (head, body) = response.split_once("\r\n\r\n")?;
    head.starts_with("HTTP/1.1 200")
        .then(|| body.trim().to_owned())
}

/// Whether a raw HTTP/1.1 answer to [`token_proof_request`] for `nonce` proves
/// that the daemon holds `token`.
///
/// `/health` answers alike for every user's daemon on a shared host. Only a
/// holder of the token computes [`hippius_mem_core::token_proof`] for a fresh
/// nonce, and the token itself never leaves the caller.
#[cfg(feature = "http-mcp")]
#[must_use]
pub(crate) fn response_proves_token(response: &[u8], token: &str, nonce: &str) -> bool {
    token_proof_body(response)
        .is_some_and(|proof| proof == hippius_mem_core::token_proof(token, nonce))
}

/// Loopback streamable-HTTP MCP listen URL for `port`.
#[cfg(any(test, feature = "http-mcp"))]
#[must_use]
pub(crate) fn http_listen_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}{MCP_HTTP_PATH}")
}

/// Path of the standing MCP bearer token, sibling of the config file.
///
/// Reused across daemon restarts so `install` can pin the same secret into
/// client configs that the next `serve` will accept. A missing parent (a
/// config path with no directory component) falls back to `mcp-token` in
/// the cwd — only tests construct that shape.
#[cfg(any(test, feature = "http-mcp"))]
#[must_use]
pub(crate) fn default_token_path(config_path: &Path) -> PathBuf {
    config_path.parent().map_or_else(
        || PathBuf::from("mcp-token"),
        |parent| parent.join("mcp-token"),
    )
}

/// Load the standing MCP bearer token, creating it with OS CSPRNG bytes
/// (0600) when the file is missing.
///
/// An existing file is used only when [`read_token_file`] accepts it. The
/// new file is written to a private temporary file and linked into place,
/// which fails when the name exists: of two processes minting at once, one
/// token wins and the other process reads it back rather than overwriting
/// it under a client that already holds it. Staged files that an earlier
/// mint left behind (it crashed before linking) are removed first, and the
/// directory is synced once the file is in place, so a power loss does not
/// take back a token a client was just given.
///
/// # Errors
///
/// Returns an error if the OS CSPRNG is unavailable, the existing file is
/// refused by [`read_token_file`], or the file cannot be read or written.
#[cfg(any(test, feature = "http-mcp"))]
pub(crate) fn load_or_create_token(path: &Path) -> anyhow::Result<String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => return read_token_file(path),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("reading {} failed", path.display()));
        }
    }
    let token = crate::secret_token::generate()?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("creating {} failed", parent.display()))?;
    remove_stale_staged_tokens(parent);
    let staged = path.with_file_name(format!(
        "{STAGED_TOKEN_PREFIX}{}.{}",
        std::process::id(),
        hippius_mem_core::Ulid::new()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options
        .open(&staged)
        .and_then(|mut file| {
            std::io::Write::write_all(&mut file, format!("{token}\n").as_bytes())?;
            file.sync_all()
        })
        .with_context(|| format!("writing {} failed", staged.display()));
    written?;
    let linked = std::fs::hard_link(&staged, path);
    let outcome = match linked {
        Ok(()) => Ok(token),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => read_token_file(path),
        Err(err) if hard_links_unsupported(&err) => publish_by_rename(&staged, path),
        Err(err) => Err(err).with_context(|| format!("creating {} failed", path.display())),
    };
    let _ = std::fs::remove_file(&staged);
    if outcome.is_ok() {
        sync_dir(parent);
    }
    outcome
}

/// The name prefix of a token file being minted, before it is linked into
/// place.
#[cfg(any(test, feature = "http-mcp"))]
const STAGED_TOKEN_PREFIX: &str = ".mcp-token.";

/// How old a staged token file must be before a mint takes it for one left
/// by a crash. A mint links its own within milliseconds, so a younger one may
/// belong to a process minting right now.
#[cfg(any(test, feature = "http-mcp"))]
const STALE_STAGED_TOKEN: std::time::Duration = std::time::Duration::from_secs(60);

/// Remove the staged token files in `dir` that a mint which crashed before
/// linking left behind. Best effort: one that cannot be removed stays.
#[cfg(any(test, feature = "http-mcp"))]
fn remove_stale_staged_tokens(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let staged = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(STAGED_TOKEN_PREFIX));
        let stale = entry.metadata().is_ok_and(|meta| {
            meta.file_type().is_file()
                && meta
                    .modified()
                    .ok()
                    .and_then(|modified| modified.elapsed().ok())
                    .is_some_and(|age| age >= STALE_STAGED_TOKEN)
        });
        if staged && stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Flush `dir`'s entries to disk, so a file just linked or renamed into it
/// survives a power loss. Unix only (Windows cannot open a directory as a
/// file); best effort, since some filesystems refuse to sync a directory.
#[cfg(any(test, feature = "http-mcp"))]
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(handle) = std::fs::File::open(dir) {
        let _ = handle.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Whether a failed `hard_link` means the filesystem has no hard links (a
/// FAT volume, some network and FUSE filesystems), rather than a fault that
/// writing the file another way would not cure.
#[cfg(any(test, feature = "http-mcp"))]
fn hard_links_unsupported(err: &std::io::Error) -> bool {
    // EPERM on Unix ("the filesystem does not support hard links" for link(2)),
    // ERROR_INVALID_FUNCTION on Windows: both are 1.
    const NO_LINKS: i32 = 1;
    err.kind() == std::io::ErrorKind::Unsupported || err.raw_os_error() == Some(NO_LINKS)
}

/// Move the complete, private `staged` token file to `path` when nothing is
/// there yet, then read `path` back. A rename never exposes a half-written
/// file, so a crash cannot leave a token `serve` refuses. Without hard links
/// there is no exclusive publish: of two processes minting at that instant,
/// the later rename wins, and each returns what the file holds once its own
/// rename is done.
#[cfg(any(test, feature = "http-mcp"))]
fn publish_by_rename(staged: &Path, path: &Path) -> anyhow::Result<String> {
    if std::fs::symlink_metadata(path).is_err() {
        std::fs::rename(staged, path)
            .with_context(|| format!("creating {} failed", path.display()))?;
    }
    read_token_file(path)
}

/// Read the daemon's bearer token from `path`, refusing a file another
/// local user could have read or planted.
///
/// The file must be a regular file (not a symlink), owned by this user, with
/// no group or other permission bits, holding 32 lowercase hex characters
/// (what [`crate::secret_token::generate`] mints). A token anyone else could
/// read may already be known to them, and a weak one can be guessed from the
/// unauthenticated `/token-proof` answers, so neither is used; the error
/// says to delete the file, after which `hippius-mem install` mints a new
/// token and rewrites the clients that carry it.
///
/// # Errors
///
/// Returns an error if the file cannot be read or is refused as above.
#[cfg(any(test, feature = "http-mcp"))]
pub(crate) fn read_token_file(path: &Path) -> anyhow::Result<String> {
    let remint = "delete it and run `hippius-mem install` to mint a new token and rewrite the \
                  clients that carry it";
    let linked = std::fs::symlink_metadata(path)
        .with_context(|| format!("reading {} failed", path.display()))?;
    anyhow::ensure!(
        linked.file_type().is_file(),
        "MCP token file {} is not a regular file (a symlink or other); {remint}",
        path.display()
    );
    let file =
        std::fs::File::open(path).with_context(|| format!("reading {} failed", path.display()))?;
    // Checked on the open handle, so a file swapped in after the check above
    // is caught rather than read.
    let metadata = file
        .metadata()
        .with_context(|| format!("reading {} failed", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        anyhow::ensure!(
            metadata.dev() == linked.dev() && metadata.ino() == linked.ino(),
            "MCP token file {} changed while it was read; {remint}",
            path.display()
        );
    }
    anyhow::ensure!(
        hippius_mem_core::fs_owner::owned_by_this_user(&metadata),
        "MCP token file {} is owned by another user; {remint}",
        path.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        const GROUP_AND_OTHER: u32 = 0o077;
        let mode = metadata.permissions().mode() & 0o777;
        anyhow::ensure!(
            mode & GROUP_AND_OTHER == 0,
            "MCP token file {} is readable or writable by other users (mode {mode:o}), so the \
             token may be known to them; {remint}",
            path.display()
        );
    }
    let mut body = String::new();
    std::io::Read::read_to_string(&mut std::io::Read::take(&file, 1024), &mut body)
        .with_context(|| format!("reading {} failed", path.display()))?;
    let token = body.trim();
    anyhow::ensure!(
        token.len() == 32
            && token
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "MCP token file {} does not hold a token hippius-mem minted (32 lowercase hex \
         characters); {remint}",
        path.display()
    );
    Ok(token.to_owned())
}

/// HTTP MCP coordinates written into clients that speak streamable HTTP.
#[derive(Clone)]
pub(crate) struct McpHttp {
    /// `http://127.0.0.1:<port>/mcp`.
    pub(crate) url: String,
    /// Bearer token the daemon requires on every `/mcp` request.
    pub(crate) token: String,
}

impl core::fmt::Debug for McpHttp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("McpHttp")
            .field("url", &self.url)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl Drop for McpHttp {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// TOML key for the static `Authorization` map on an HTTP MCP entry.
///
/// Grok reads `headers`; Codex reads `http_headers` and ignores `headers`,
/// so a shared table 401s Codex against the loopback daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TomlHttpAuth {
    /// Grok: `[mcp_servers.name.headers]`.
    Headers,
    /// Codex: `[mcp_servers.name.http_headers]`.
    HttpHeaders,
}

impl TomlHttpAuth {
    fn key(self) -> &'static str {
        match self {
            Self::Headers => "headers",
            Self::HttpHeaders => "http_headers",
        }
    }
}

/// The launch payload every agent adapter writes.
///
/// Stdio shape: absolute binary path, no args, and `HIPPIUS_MEM_CONFIG`
/// pinned to an absolute config path. HTTP shape (when [`Self::http`] is
/// `Some`): a loopback `url` plus `Authorization` header, used only for
/// clients that speak streamable HTTP (Claude / Grok / Codex / Cursor /
/// VS Code). A user-scope MCP server has no predictable cwd, so the relative
/// default `hippius-mem.toml` would not resolve. Tests construct this directly
/// so they never touch `current_exe` or the process environment.
#[derive(Debug, Clone)]
pub(crate) struct McpLaunch {
    /// Absolute (or PATH-fallback) command the client should spawn.
    pub(crate) command: String,
    /// Absolute path of `hippius-mem.toml`, written into the server's env.
    pub(crate) config_path: PathBuf,
    /// Loopback HTTP MCP coordinates. `None` keeps the stdio entry (the
    /// default, and the only shape Gemini / `OpenClaw` / Hermes / Windsurf /
    /// Antigravity / Zed receive).
    pub(crate) http: Option<McpHttp>,
}

impl McpLaunch {
    /// Resolve the live binary and the process's global config path, falling
    /// back to `<home>/.config/hippius-mem/hippius-mem.toml`.
    pub(crate) fn resolve(home: &Path) -> Self {
        let explicit = crate::config::explicit_config_path();
        let config_path = wired_config_path(
            explicit.as_deref().map(Path::as_os_str),
            resolved_global_config_path(),
            home,
        );
        Self {
            command: resolved_binary_path(),
            config_path,
            http: None,
        }
    }

    /// The standing bearer token next to the config file, minted when missing:
    /// the token the `serve` daemon of this config loads.
    ///
    /// # Errors
    ///
    /// Returns an error if the token file cannot be created or read.
    #[cfg(feature = "http-mcp")]
    pub(crate) fn standing_token(&self) -> anyhow::Result<String> {
        load_or_create_token(&default_token_path(&self.config_path))
    }

    /// Point the clients that speak HTTP at the daemon on
    /// [`DEFAULT_HTTP_PORT`], authenticating with `token`.
    ///
    /// Starts and checks nothing: call it only once the daemon has proved it
    /// holds `token` ([`super::daemon::install_and_start`]).
    #[cfg(feature = "http-mcp")]
    pub(crate) fn attach_http(&mut self, token: String) {
        self.http = Some(McpHttp {
            url: http_listen_url(DEFAULT_HTTP_PORT),
            token,
        });
    }

    /// Whether the entry written for a client with this transport preference
    /// embeds the standing bearer token.
    ///
    /// Such a file must end up owner-only: the `mcp-token` file is `0600`, and
    /// a `0644` `~/.codex/config.toml` carrying the same secret would hand it
    /// to every other local user.
    pub(crate) fn writes_token(&self, prefer_http: bool) -> bool {
        prefer_http && self.http.is_some()
    }

    /// The JSON object stored under `mcpServers.hippius-mem` (Claude, Gemini).
    ///
    /// `prefer_http` is how Claude (true) vs Gemini/OpenClaw (false) choose
    /// a transport when both are available on this launch.
    pub(crate) fn json_entry(&self, prefer_http: bool) -> Value {
        if prefer_http && let Some(http) = &self.http {
            return json!({
                "type": "http",
                "url": http.url,
                "headers": { "Authorization": format!("Bearer {}", http.token) },
            });
        }
        json!({
            "command": self.command,
            "args": [],
            "env": { "HIPPIUS_MEM_CONFIG": self.config_path.to_string_lossy() },
        })
    }

    /// TOML table stored under `[mcp_servers.hippius-mem]` (Grok, Codex).
    ///
    /// `auth` selects the Authorization map key; unused on the stdio path.
    pub(crate) fn toml_entry(&self, prefer_http: bool, auth: TomlHttpAuth) -> toml::Value {
        if prefer_http && let Some(http) = &self.http {
            let mut headers = toml::Table::new();
            headers.insert(
                "Authorization".to_owned(),
                toml::Value::String(format!("Bearer {}", http.token)),
            );
            let mut entry = toml::Table::new();
            entry.insert("url".to_owned(), toml::Value::String(http.url.clone()));
            entry.insert(auth.key().to_owned(), toml::Value::Table(headers));
            return toml::Value::Table(entry);
        }
        let mut env = toml::Table::new();
        env.insert(
            "HIPPIUS_MEM_CONFIG".to_owned(),
            toml::Value::String(self.config_path.to_string_lossy().into_owned()),
        );
        let mut entry = toml::Table::new();
        entry.insert(
            "command".to_owned(),
            toml::Value::String(self.command.clone()),
        );
        entry.insert("args".to_owned(), toml::Value::Array(Vec::new()));
        entry.insert("env".to_owned(), toml::Value::Table(env));
        toml::Value::Table(entry)
    }
}

/// Register the server in user-scope `~/.claude.json`.
///
/// MCP servers live in `~/.claude.json`, NOT `~/.claude/settings.json` (Claude
/// Code's loader ignores `mcpServers` there). The global entry pins
/// `HIPPIUS_MEM_CONFIG` to an absolute path because a user-scope server has no
/// predictable cwd to resolve the default relative config against.
///
/// # Errors
///
/// Returns an error if the existing file is not valid JSON or cannot be written.
pub(crate) fn register_mcp_global(home: &Path, launch: &McpLaunch) -> anyhow::Result<()> {
    let path = home.join(".claude.json");
    super::agents::refuse_symlink(&path)?;
    register_json_mcp_servers(&path, launch, true)
}

/// Upsert `mcpServers.hippius-mem` in a Claude/Gemini-shaped JSON file.
///
/// Creates parent directories when absent. A missing file is treated as `{}`.
///
/// # Errors
///
/// Returns an error if the target or its directory is a symlink, or if the
/// existing file is not valid JSON or cannot be written.
pub(crate) fn register_json_mcp_servers(
    path: &Path,
    launch: &McpLaunch,
    prefer_http: bool,
) -> anyhow::Result<()> {
    super::agents::refuse_symlink(path)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {} failed", parent.display()))?;
    }
    let mut config = load_json(path)?;
    upsert_server(&mut config, launch.json_entry(prefer_http))?;
    if launch.writes_token(prefer_http) {
        return write_json_private(path, &config);
    }
    write_json(path, &config)
}

/// Remove `mcpServers.hippius-mem` from a Claude/Gemini-shaped JSON file.
///
/// A missing file, a file without our entry, or a malformed file is a no-op
/// (malformed is left byte-identical). The file is never deleted: it may hold
/// other servers or unrelated keys.
///
/// # Errors
///
/// Returns an error on a symlinked target holding our entry or a genuine I/O fault.
pub(crate) fn unregister_json_mcp_servers(path: &Path) -> anyhow::Result<()> {
    let content = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("reading {} failed", path.display())),
    };
    let Ok(mut config) = serde_json::from_str::<Value>(&content) else {
        tracing::debug!(
            path = %path.display(),
            "unregister: MCP JSON is not valid JSON; leaving it untouched"
        );
        return Ok(());
    };
    let removed = config
        .get_mut("mcpServers")
        .and_then(Value::as_object_mut)
        .is_some_and(|servers| servers.remove(SERVER_NAME).is_some());
    if !removed {
        return Ok(());
    }
    super::agents::refuse_symlink_uninstall(path)?;
    write_json(path, &config)
}

/// The user-global config file path, honoring `XDG_CONFIG_HOME` then `$HOME`.
///
/// Mirrors the installer's `${XDG_CONFIG_HOME:-$HOME/.config}/hippius-mem/
/// hippius-mem.toml` (`scripts/install.sh`) and `dashboard::global_config_path`, so
/// all three agree on where the config lives — hardcoding `~/.config` here made
/// `HIPPIUS_MEM_CONFIG` point at a nonexistent file whenever `XDG_CONFIG_HOME` was
/// set. Pure so the precedence is unit-testable; an empty value is treated as unset
/// to match the shell `:-` fallback. `None` when neither var yields a base dir.
pub(crate) fn global_config_path(
    xdg_config_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    let base = xdg_config_home
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            home.filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".config"))
        })?;
    Some(base.join("hippius-mem").join("hippius-mem.toml"))
}

/// [`global_config_path`] resolved from the current environment, or `None` if
/// neither `XDG_CONFIG_HOME` nor `$HOME` (or `%USERPROFILE%` on Windows) is set.
pub(crate) fn resolved_global_config_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty());
    #[cfg(windows)]
    let home = home.or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()));
    global_config_path(
        std::env::var_os("XDG_CONFIG_HOME").as_deref(),
        home.as_deref(),
    )
}

/// The config path to pin into the MCP registration in `~/.claude.json`.
///
/// Precedence: an explicit, non-empty `HIPPIUS_MEM_CONFIG` wins — so wiring done
/// right after a custom-path `quickstart` points the server at the file that was
/// actually written, not a nonexistent XDG-global default (the server would
/// otherwise fail its first spawn with "bucket is required but empty"). Else the
/// XDG-global path; else a `$HOME/.config` fallback. Pure so the precedence is
/// unit-testable, mirroring [`global_config_path`].
fn wired_config_path(explicit: Option<&OsStr>, global: Option<PathBuf>, home: &Path) -> PathBuf {
    explicit
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or(global)
        .unwrap_or_else(|| home.join(".config/hippius-mem/hippius-mem.toml"))
}

/// Insert/replace `mcpServers.hippius-mem`, leaving all other servers untouched.
fn upsert_server(config: &mut Value, entry: Value) -> anyhow::Result<()> {
    let root = config
        .as_object_mut()
        .context("MCP config root is not a JSON object")?;
    let servers = root.entry("mcpServers").or_insert_with(|| json!({}));
    let servers = servers
        .as_object_mut()
        .context("`mcpServers` is not a JSON object")?;
    servers.insert(SERVER_NAME.to_string(), entry);
    Ok(())
}

/// Append `entry` (e.g. `.hippius-mem/`) to `<repo>/.gitignore` if not already
/// listed, creating the file when absent.
///
/// # Errors
///
/// Returns an error if `.gitignore` cannot be read or written.
pub(crate) fn ensure_gitignore_entry(repo: &Path, entry: &str) -> anyhow::Result<()> {
    let path = repo.join(".gitignore");
    let content = super::atomic::read_within(repo, ".gitignore")?.unwrap_or_default();
    if content.lines().any(|line| line.trim() == entry) {
        return Ok(());
    }
    let mut updated = content;
    // Ensure the appended entry lands on its own line even if the file did not
    // end with a newline.
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(entry);
    updated.push('\n');
    // Atomic + symlink-safe (CWE-59/377): a co-resident process could plant a
    // symlink at `.gitignore` to redirect this write onto another operator file.
    super::atomic::atomic_write(&path, updated.as_bytes())
}

/// Remove every full-line occurrence of `entry` from `<repo>/.gitignore`.
///
/// The inverse of [`ensure_gitignore_entry`], to undo a line an earlier version
/// added (`.mcp.json`) once hippius-mem no longer manages that path. A missing file
/// or absent line is a no-op, and only a whole-line match is removed, so unrelated
/// patterns survive. The file's trailing-newline state is preserved.
///
/// # Errors
///
/// Returns an error if `.gitignore` cannot be read or written.
pub(crate) fn remove_gitignore_entry(repo: &Path, entry: &str) -> anyhow::Result<()> {
    let path = repo.join(".gitignore");
    let Some(content) = super::atomic::read_within(repo, ".gitignore")? else {
        return Ok(());
    };
    if !content.lines().any(|line| line.trim() == entry) {
        return Ok(());
    }
    let kept: Vec<&str> = content
        .lines()
        .filter(|line| line.trim() != entry)
        .collect();
    let mut updated = kept.join("\n");
    // `lines()` drops the line terminator; restore a trailing newline if the source
    // had one, so removing an entry does not strip the file's final newline.
    if content.ends_with('\n') && !updated.is_empty() {
        updated.push('\n');
    }
    super::atomic::atomic_write(&path, updated.as_bytes())
}

/// The absolute path of the running binary, for the MCP `command` field.
///
/// Falls back to the bare name (resolved via `PATH` by the client) if the
/// platform cannot report `current_exe` — better a name than a hard failure
/// during provisioning. [`register_mcp_global`] pins whatever path this returns
/// into `~/.claude.json` for EVERY repo, so a path that looks ephemeral (a
/// `cargo build` output dir, the OS temp dir) gets a warning, not a hard
/// failure: `cargo run`-during-dev must keep working, but the operator should
/// know a later `cargo clean` will break every repo's MCP spawn with no
/// self-heal (`-32000`/ENOENT).
pub(crate) fn resolved_binary_path() -> String {
    let Some(path) = std::env::current_exe().ok() else {
        return "hippius-mem".to_string();
    };
    if is_ephemeral_install_path(&path, &std::env::temp_dir()) {
        tracing::warn!(
            path = %path.display(),
            "hippius-mem's binary path looks ephemeral (under a `target/` build \
             directory or the OS temp dir); registering it in ~/.claude.json means a \
             later `cargo clean` or temp-dir cleanup will delete it, breaking every \
             repo's MCP spawn (-32000/ENOENT) with nothing pointing back here — \
             install to a stable location (e.g. `cargo install --path .` or \
             /usr/local/bin) before running init/install"
        );
    }
    path.to_str()
        .map_or_else(|| "hippius-mem".to_string(), String::from)
}

/// Whether `path` looks like an ephemeral build/temp location: under a
/// `target/` path component (a `cargo build` output directory `cargo clean`
/// wipes) or inside `temp_dir` (the OS scratch directory, cleared on reboot or
/// by OS housekeeping on some platforms).
///
/// Pure and `temp_dir`-parameterized (rather than calling [`std::env::temp_dir`]
/// internally) so the heuristic is unit-testable without touching the real
/// environment. A heuristic, not a proof: a legitimately stable install could
/// coincidentally live under a directory named `target`, and a symlinked
/// `current_exe` this does not resolve could evade the temp-dir check — false
/// negatives here just mean a missed warning, never a hard failure, so erring
/// toward simplicity is the right tradeoff for a diagnostic.
fn is_ephemeral_install_path(path: &Path, temp_dir: &Path) -> bool {
    path.components().any(|c| c.as_os_str() == "target") || path.starts_with(temp_dir)
}

/// Read and parse a JSON config, treating absent-or-empty as `{}`.
///
/// # Errors
///
/// Returns an error if the file exists and cannot be read or is not valid JSON.
pub(crate) fn load_json(path: &Path) -> anyhow::Result<Value> {
    match std::fs::read_to_string(path) {
        Ok(s) if s.trim().is_empty() => Ok(json!({})),
        Ok(s) => serde_json::from_str(&s)
            .with_context(|| format!("{} is not valid JSON", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!({})),
        Err(e) => Err(e).with_context(|| format!("reading {} failed", path.display())),
    }
}

/// Pretty-print `config` back to `path` with a trailing newline, atomically and
/// with the destination's permissions preserved.
///
/// Delegates to [`super::atomic::atomic_write`] rather than a hand-rolled
/// `std::fs::write` to a predictable `<name>.tmp.<pid>` sibling, which got two
/// things wrong on this exact file. (1) Mode: `~/.claude.json` is created `0600`
/// by Claude Code and holds OAuth account data, but `std::fs::write` created its
/// temp at the umask default (`0644`) and the rename carried that onto the
/// destination — silently widening the secret-bearing file to group/other-
/// readable on EVERY `install`/`init`. `atomic_write` preserves an existing
/// regular file's mode (via `symlink_metadata`, so `0600` stays `0600`) and keeps
/// tempfile's owner-only `0600` for a fresh file. (2) Symlink: the predictable
/// temp name was plantable, and `deregister_mcp_repo` runs this in the repo root;
/// `atomic_write`'s temp is uniquely named (`O_EXCL`) and it renames OVER — never
/// through — a symlink at `path` (CWE-59/CWE-377). The crash-safety the previous
/// impl provided is retained: `path` is only ever named by the final rename, and
/// the temp is fsynced first, so a crash leaves the disposable temp, never a torn
/// `path`.
///
/// # Errors
///
/// Returns an error if serialization, the temp-file write/fsync, or the rename
/// fails (see [`super::atomic::atomic_write`]).
pub(crate) fn write_json(path: &Path, config: &Value) -> anyhow::Result<()> {
    let body = serde_json::to_string_pretty(config).context("serializing MCP config failed")?;
    super::atomic::atomic_write(path, format!("{body}\n").as_bytes())
}

/// [`write_json`], but forcing the result owner-only (`0600`) because the
/// config now embeds the daemon's bearer token. A pre-existing looser mode is
/// tightened rather than preserved.
///
/// # Errors
///
/// Returns an error if serialization, the temp-file write/fsync, or the rename
/// fails (see [`super::atomic::atomic_write_private`]).
pub(crate) fn write_json_private(path: &Path, config: &Value) -> anyhow::Result<()> {
    let body = serde_json::to_string_pretty(config).context("serializing MCP config failed")?;
    super::atomic::atomic_write_private(path, format!("{body}\n").as_bytes())
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests assert success of Result-returning filesystem/JSON steps"
    )]

    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};

    use serde_json::{Value, json};
    use tempfile::TempDir;

    use super::{
        DEFAULT_HTTP_PORT, MCP_HTTP_PATH, McpHttp, McpLaunch, SERVER_NAME, STAGED_TOKEN_PREFIX,
        STALE_STAGED_TOKEN, TomlHttpAuth, default_token_path, deregister_mcp_repo,
        ensure_gitignore_entry, global_config_path, http_listen_url, is_ephemeral_install_path,
        load_or_create_token, read_token_file, remove_gitignore_entry, sync_dir, wired_config_path,
        write_json,
    };

    fn mcp(dir: &TempDir) -> Value {
        let raw = std::fs::read_to_string(dir.path().join(".mcp.json")).expect(".mcp.json exists");
        serde_json::from_str(&raw).expect("valid JSON")
    }

    /// Only a 200 answer carries a proof, and its body is taken whole and
    /// trimmed: a refusal's body (a 401 page that happens to hold the right
    /// hex) is no proof, and a body that is not UTF-8 is compared lossily
    /// rather than read as no answer.
    #[cfg(feature = "http-mcp")]
    #[test]
    fn token_proof_body_takes_only_a_200_answers_body() {
        use super::token_proof_body;

        let ok = b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n abcd\n";
        assert_eq!(token_proof_body(ok).as_deref(), Some("abcd"));
        let refused = b"HTTP/1.1 401 Unauthorized\r\n\r\nabcd";
        assert_eq!(token_proof_body(refused), None);
        assert_eq!(token_proof_body(b"HTTP/1.1 200 OK\r\nabcd"), None);
        assert_eq!(token_proof_body(b"").as_deref(), None);
        let lossy = b"HTTP/1.1 200 OK\r\n\r\nab\xffcd";
        assert_eq!(token_proof_body(lossy).as_deref(), Some("ab\u{fffd}cd"));
    }

    #[test]
    fn deregister_removes_our_entry_preserving_others() {
        let tmp = TempDir::new().expect("tempdir");
        // A .mcp.json carrying our (stale) entry alongside another server.
        let seed = json!({ "mcpServers": {
            "hippius-mem": { "command": "hippius-mem", "args": [] },
            "other-tool": { "command": "other-tool-server", "args": ["serve"] },
        }});
        std::fs::write(
            tmp.path().join(".mcp.json"),
            serde_json::to_string_pretty(&seed).expect("seed json"),
        )
        .expect("seed");
        deregister_mcp_repo(tmp.path()).expect("deregister");
        let config = mcp(&tmp);
        assert!(
            config["mcpServers"].get(SERVER_NAME).is_none(),
            "our entry must be removed so the global registration is not shadowed: {config}"
        );
        assert_eq!(
            config["mcpServers"]["other-tool"]["command"], "other-tool-server",
            "a sibling server must survive"
        );
    }

    #[test]
    fn deregister_deletes_file_when_our_entry_was_the_only_server() {
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join(".mcp.json");
        // The common upgrade case: a prior version wrote a .mcp.json holding ONLY our
        // entry. Removing it must delete the file, not leave `{"mcpServers": {}}`.
        let seed = json!({ "mcpServers": { "hippius-mem": { "command": "x", "args": [] } } });
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&seed).expect("seed json"),
        )
        .expect("seed");
        deregister_mcp_repo(tmp.path()).expect("deregister");
        assert!(
            !path.exists(),
            "an emptied .mcp.json must be deleted, not left as an artifact"
        );
    }

    #[test]
    fn deregister_tolerates_a_malformed_foreign_file() {
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join(".mcp.json");
        // A repo's committed .mcp.json for another server with a syntax error must not
        // fail the cleanup (and must be left byte-identical).
        let junk = "{ \"mcpServers\": { \"other-tool\": }, trailing";
        std::fs::write(&path, junk).expect("seed");
        deregister_mcp_repo(tmp.path()).expect("must not error on malformed JSON");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            junk,
            "a malformed file must be left untouched"
        );
    }

    #[test]
    fn remove_gitignore_entry_strips_only_the_matching_line() {
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join(".gitignore");
        std::fs::write(&path, "/target\n.mcp.json\n.hippius-mem/\n").expect("seed");
        remove_gitignore_entry(tmp.path(), ".mcp.json").expect("remove");
        let body = std::fs::read_to_string(&path).expect("read");
        assert_eq!(
            body, "/target\n.hippius-mem/\n",
            "only the .mcp.json line must go, others preserved with trailing newline: {body:?}"
        );
        // Idempotent + no-op when the line (or file) is absent.
        remove_gitignore_entry(tmp.path(), ".mcp.json").expect("second");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            "/target\n.hippius-mem/\n"
        );
    }

    #[test]
    fn global_config_path_honors_xdg_then_home() {
        // XDG_CONFIG_HOME wins when set and non-empty.
        assert_eq!(
            global_config_path(Some(OsStr::new("/xdg")), Some(OsStr::new("/home/u"))),
            Some("/xdg/hippius-mem/hippius-mem.toml".into())
        );
        // Falls back to $HOME/.config when XDG is unset or empty (the shell `:-`).
        assert_eq!(
            global_config_path(None, Some(OsStr::new("/home/u"))),
            Some("/home/u/.config/hippius-mem/hippius-mem.toml".into())
        );
        assert_eq!(
            global_config_path(Some(OsStr::new("")), Some(OsStr::new("/home/u"))),
            Some("/home/u/.config/hippius-mem/hippius-mem.toml".into())
        );
        // Neither set -> no path (caller falls back).
        assert_eq!(global_config_path(None, None), None);
    }

    #[test]
    fn wired_config_path_prefers_explicit_env_then_global() {
        let home = std::path::Path::new("/home/u");
        let global = std::path::PathBuf::from("/xdg/hippius-mem/hippius-mem.toml");
        // An explicit HIPPIUS_MEM_CONFIG wins, so wiring after a custom-path
        // quickstart points the server at the file actually written.
        assert_eq!(
            wired_config_path(
                Some(OsStr::new("/custom/mem.toml")),
                Some(global.clone()),
                home
            ),
            std::path::PathBuf::from("/custom/mem.toml")
        );
        // Empty explicit is treated as unset (shell `:-`) -> the XDG-global path.
        assert_eq!(
            wired_config_path(Some(OsStr::new("")), Some(global.clone()), home),
            global
        );
        // No explicit -> the XDG-global path.
        assert_eq!(wired_config_path(None, Some(global.clone()), home), global);
        // No explicit, no global -> the $HOME/.config fallback.
        assert_eq!(
            wired_config_path(None, None, home),
            home.join(".config/hippius-mem/hippius-mem.toml")
        );
    }

    #[test]
    fn deregister_never_creates_the_file() {
        let tmp = TempDir::new().expect("tempdir");
        // No .mcp.json -> no-op, and the file is NOT created: hippius-mem registers
        // only in ~/.claude.json, so a fresh repo must gain no project entry.
        deregister_mcp_repo(tmp.path()).expect("deregister");
        assert!(
            !tmp.path().join(".mcp.json").exists(),
            "deregister must not create .mcp.json"
        );
    }

    #[test]
    fn deregister_leaves_a_foreign_file_byte_identical() {
        let tmp = TempDir::new().expect("tempdir");
        // A .mcp.json with only OTHER servers must be untouched (no spurious diff for
        // a repo that legitimately commits .mcp.json for another server), and the
        // second call is idempotent.
        let seed = "{\n  \"mcpServers\": {\n    \"other-tool\": {\n      \"command\": \"other-tool-server\"\n    }\n  }\n}\n";
        let path = tmp.path().join(".mcp.json");
        std::fs::write(&path, seed).expect("seed");
        deregister_mcp_repo(tmp.path()).expect("first");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            seed,
            "a file without our entry must be left byte-identical"
        );
        deregister_mcp_repo(tmp.path()).expect("second");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), seed);
    }

    #[test]
    fn gitignore_appends_once_and_is_idempotent() {
        let tmp = TempDir::new().expect("tempdir");
        std::fs::write(tmp.path().join(".gitignore"), "/target\n").expect("seed");
        ensure_gitignore_entry(tmp.path(), ".hippius-mem/").expect("first");
        ensure_gitignore_entry(tmp.path(), ".hippius-mem/").expect("second");
        let body = std::fs::read_to_string(tmp.path().join(".gitignore")).expect("read");
        assert_eq!(
            body.matches(".hippius-mem/").count(),
            1,
            "entry must appear once: {body}"
        );
        assert!(
            body.contains("/target"),
            "existing entries must survive: {body}"
        );
    }

    #[test]
    fn gitignore_created_when_absent() {
        let tmp = TempDir::new().expect("tempdir");
        ensure_gitignore_entry(tmp.path(), ".hippius-mem/").expect("create");
        let body = std::fs::read_to_string(tmp.path().join(".gitignore")).expect("read");
        assert_eq!(body, ".hippius-mem/\n");
    }

    #[test]
    fn write_json_round_trips_and_leaves_no_stray_temp_file() {
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join(".claude.json");
        let config = json!({ "mcpServers": { "hippius-mem": { "command": "hippius-mem" } } });
        write_json(&path, &config).expect("write_json succeeds");
        let read_back: Value = serde_json::from_str(&std::fs::read_to_string(&path).expect("read"))
            .expect("valid json");
        assert_eq!(read_back, config);
        // The temp file must be consumed by `rename`, not left behind: the
        // directory holds exactly the target, no `.tmp.<pid>` litter.
        let entries: Vec<_> = std::fs::read_dir(tmp.path())
            .expect("read dir")
            .map(|e| e.expect("dir entry").file_name())
            .collect();
        assert_eq!(
            entries,
            vec![std::ffi::OsString::from(".claude.json")],
            "no stray temp file must remain after a successful write: {entries:?}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn write_json_leaves_the_original_untouched_when_the_write_fails() {
        use std::os::unix::fs::PermissionsExt;
        // write_json is atomic: `path` is only ever named by the final rename, so a
        // failure to create/write the temp leaves the original byte-identical
        // (never the whole-file truncation a bare `std::fs::write(path, ...)` risks
        // — for `~/.claude.json` that is every OTHER MCP server's registration).
        // Force the failure by making the parent directory unwritable so the temp
        // file cannot be created.
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path().join("cfg");
        std::fs::create_dir(&dir).expect("cfg dir");
        let path = dir.join(".claude.json");
        let original = json!({ "mcpServers": { "other": { "command": "other-server" } } });
        let original_body = serde_json::to_string_pretty(&original).expect("seed json");
        std::fs::write(&path, &original_body).expect("seed original");

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500))
            .expect("make dir read-only");
        let new_config = json!({ "mcpServers": { "hippius-mem": { "command": "x" } } });
        let result = write_json(&path, &new_config);
        // Restore write access so the original reads back and TempDir can clean up.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("restore dir perms");

        assert!(
            result.is_err(),
            "write_json must fail when its temp file cannot be created"
        );
        let survived = std::fs::read_to_string(&path).expect("original still readable");
        assert_eq!(
            survived, original_body,
            "the original file must be byte-identical after a failed write"
        );
    }

    #[test]
    #[cfg(unix)]
    fn write_json_preserves_the_destinations_0600_mode() {
        use std::os::unix::fs::PermissionsExt;
        // Regression: `~/.claude.json` is created 0600 and holds OAuth data.
        // write_json must NOT widen it — the old bare `std::fs::write` created its
        // temp at the umask default (0644) and the rename carried that onto the
        // destination on every install/init.
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join(".claude.json");
        std::fs::write(&path, "{}\n").expect("seed");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600");

        let config = json!({ "mcpServers": { "hippius-mem": { "command": "hippius-mem" } } });
        write_json(&path, &config).expect("write_json succeeds");

        let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "write_json must preserve the destination's 0600 mode, not widen it to 0644"
        );
    }

    #[test]
    fn ephemeral_install_path_detection() {
        let temp_dir = Path::new("/tmp");
        assert!(
            is_ephemeral_install_path(Path::new("/repo/target/release/hippius-mem"), temp_dir),
            "a target/ build output dir must be flagged"
        );
        assert!(
            is_ephemeral_install_path(Path::new("/tmp/x/hippius-mem"), temp_dir),
            "a path under the OS temp dir must be flagged"
        );
        assert!(
            !is_ephemeral_install_path(Path::new("/usr/local/bin/hippius-mem"), temp_dir),
            "a stable install location must not be flagged"
        );
        assert!(
            !is_ephemeral_install_path(Path::new("/home/u/.cargo/bin/hippius-mem"), temp_dir),
            "cargo install's bin dir must not be flagged"
        );
    }

    fn stdio_launch() -> McpLaunch {
        McpLaunch {
            command: "/opt/hippius-mem".to_owned(),
            config_path: PathBuf::from("/cfg/hippius-mem.toml"),
            http: None,
        }
    }

    fn http_launch() -> McpLaunch {
        McpLaunch {
            command: "/opt/hippius-mem".to_owned(),
            config_path: PathBuf::from("/cfg/hippius-mem.toml"),
            http: Some(McpHttp {
                url: http_listen_url(DEFAULT_HTTP_PORT),
                token: "abc".to_owned(),
            }),
        }
    }

    #[test]
    fn json_entry_stays_stdio_when_http_is_absent_or_unwanted() {
        let launch = stdio_launch();
        let entry = launch.json_entry(true);
        assert_eq!(entry["command"], "/opt/hippius-mem");
        assert!(entry.get("url").is_none());

        let http = http_launch();
        let gemini = http.json_entry(false);
        assert_eq!(gemini["command"], "/opt/hippius-mem");
        assert!(
            gemini.get("url").is_none(),
            "Gemini/OpenClaw must keep stdio even when a daemon is available"
        );
    }

    #[test]
    fn json_entry_uses_url_when_http_is_preferred() {
        let entry = http_launch().json_entry(true);
        assert_eq!(entry["type"], "http");
        assert_eq!(entry["url"], http_listen_url(DEFAULT_HTTP_PORT));
        assert_eq!(entry["headers"]["Authorization"], "Bearer abc");
        assert!(
            entry.get("command").is_none(),
            "an HTTP entry must not also spawn a child: {entry}"
        );
        assert_eq!(MCP_HTTP_PATH, "/mcp");
    }

    fn auth_map<'a>(entry: &'a toml::Value, key: &str) -> Option<&'a str> {
        entry
            .get(key)
            .and_then(toml::Value::as_table)
            .and_then(|h| h.get("Authorization"))
            .and_then(toml::Value::as_str)
    }

    #[test]
    fn toml_entry_uses_url_when_http_is_preferred() {
        let entry = http_launch().toml_entry(true, TomlHttpAuth::Headers);
        assert_eq!(
            entry.get("url").and_then(toml::Value::as_str),
            Some(http_listen_url(DEFAULT_HTTP_PORT).as_str())
        );
        assert_eq!(auth_map(&entry, "headers"), Some("Bearer abc"));
        assert!(entry.get("command").is_none());
        assert!(
            entry.get("http_headers").is_none(),
            "Grok must not emit Codex's http_headers key: {entry:?}"
        );
    }

    #[test]
    fn toml_entry_codex_uses_http_headers_not_headers() {
        let entry = http_launch().toml_entry(true, TomlHttpAuth::HttpHeaders);
        assert_eq!(auth_map(&entry, "http_headers"), Some("Bearer abc"));
        assert!(
            entry.get("headers").is_none(),
            "Codex ignores `headers` and would 401: {entry:?}"
        );
        assert!(entry.get("command").is_none());
    }

    #[test]
    fn health_response_is_ours_rejects_a_strangers_bare_ok() {
        use super::{HEALTH_BODY, health_response_is_ours};

        let ours = format!("HTTP/1.1 200 OK\r\ncontent-length: 18\r\n\r\n{HEALTH_BODY}");
        assert!(health_response_is_ours(ours.as_bytes()));

        assert!(
            !health_response_is_ours(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
            "an unrelated service answering `ok` must not pass for this daemon"
        );
        assert!(!health_response_is_ours(b""));
        assert!(!health_response_is_ours(b"garbage with no header break"));
    }

    /// `install` pins into client configs the token that `serve` of the same
    /// config loads (the `mcp-token` beside the config), so the clients it
    /// points at the daemon are accepted.
    #[cfg(feature = "http-mcp")]
    #[test]
    fn the_standing_token_is_the_one_serve_of_that_config_loads() {
        let tmp = TempDir::new().expect("tempdir");
        let config_path = tmp.path().join("hippius-mem.toml");
        seed_token(&tmp.path().join("mcp-token"), SEEDED_TOKEN);
        let launch = McpLaunch {
            command: "hippius-mem".to_owned(),
            config_path,
            http: None,
        };

        assert_eq!(
            launch.standing_token().expect("the token file reads"),
            SEEDED_TOKEN
        );
    }

    /// A token as `secret_token::generate` mints it.
    const SEEDED_TOKEN: &str = "0123456789abcdef0123456789abcdef";

    /// Write `token` to `path` as `serve` would: owner-only.
    fn seed_token(path: &Path, token: &str) {
        std::fs::write(path, format!("{token}\n")).expect("seed");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
    }

    /// A token file other users can read, one that is a symlink, and one
    /// holding something `generate` never mints are all refused, with the
    /// way to mint a new one; none of them is replaced behind the clients'
    /// backs.
    #[cfg(unix)]
    #[test]
    fn a_token_file_others_could_read_or_plant_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = TempDir::new().expect("tempdir");

        let loose = tmp.path().join("loose");
        seed_token(&loose, SEEDED_TOKEN);
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let err = load_or_create_token(&loose).expect_err("a world-readable token was used");
        assert!(err.to_string().contains("hippius-mem install"), "{err:#}");

        let weak = tmp.path().join("weak");
        seed_token(&weak, "hunter2");
        assert!(
            load_or_create_token(&weak).is_err(),
            "a weak token was used"
        );

        let target = tmp.path().join("target");
        seed_token(&target, SEEDED_TOKEN);
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(
            load_or_create_token(&link).is_err(),
            "a symlinked token was used"
        );

        assert_eq!(
            std::fs::read_to_string(&weak).expect("read"),
            "hunter2\n",
            "a refused file must be left for the user to remove"
        );
    }

    /// Only the errors that mean "no hard links here" take the fallback: a
    /// permission or I/O fault fails the mint instead.
    #[test]
    fn only_missing_hard_link_support_takes_the_fallback() {
        use std::io::{Error, ErrorKind};
        assert!(super::hard_links_unsupported(&Error::from(
            ErrorKind::Unsupported
        )));
        assert!(super::hard_links_unsupported(&Error::from_raw_os_error(1)));
        for refused in [
            Error::from(ErrorKind::PermissionDenied),
            Error::from_raw_os_error(13),
            Error::from_raw_os_error(18),
            Error::from(ErrorKind::Other),
        ] {
            assert!(!super::hard_links_unsupported(&refused), "{refused:?}");
        }
    }

    /// The no-hard-link fallback publishes a complete private file by rename,
    /// and never replaces a token that is already there.
    #[cfg(unix)]
    #[test]
    fn the_fallback_publishes_a_whole_private_file_and_keeps_an_existing_one() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("mcp-token");
        let stage = |name: &str, token: &str| {
            let staged = dir.path().join(name);
            std::fs::write(&staged, format!("{token}\n")).expect("stage");
            std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600))
                .expect("chmod");
            staged
        };
        let first = stage(".first", SEEDED_TOKEN);
        assert_eq!(
            super::publish_by_rename(&first, &path).expect("publish"),
            SEEDED_TOKEN
        );
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let second = stage(".second", "ffffffffffffffffffffffffffffffff");
        assert_eq!(
            super::publish_by_rename(&second, &path).expect("publish"),
            SEEDED_TOKEN,
            "an existing token was replaced"
        );
    }

    /// A minted token file is owner-only, and two processes minting at once
    /// end up with the same token.
    #[cfg(unix)]
    #[test]
    fn a_minted_token_is_private_and_concurrent_mints_agree() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join("mcp-token");
        let tokens: Vec<String> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| load_or_create_token(&path).expect("mint")))
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("thread"))
                .collect()
        });
        assert!(
            tokens.windows(2).all(|pair| pair[0] == pair[1]),
            "{tokens:?}"
        );
        assert_eq!(read_token_file(&path).expect("read"), tokens[0]);
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let leftovers = std::fs::read_dir(tmp.path()).expect("list").count();
        assert_eq!(leftovers, 1, "staging files were left behind");
    }

    #[test]
    fn load_or_create_token_reuses_existing_and_mints_missing() {
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join("mcp-token");
        seed_token(&path, SEEDED_TOKEN);
        assert_eq!(load_or_create_token(&path).expect("reuse"), SEEDED_TOKEN);
        let minted_path = tmp.path().join("missing-token");
        let minted = load_or_create_token(&minted_path).expect("mint");
        assert_eq!(minted.len(), 32);
        assert_eq!(
            load_or_create_token(&minted_path).expect("second"),
            minted,
            "a second load must reuse the minted token, not rotate it"
        );
        assert_eq!(
            default_token_path(Path::new("/cfg/hippius-mem.toml")),
            PathBuf::from("/cfg/mcp-token")
        );
    }

    /// A staged token file a crashed mint left behind is removed at the next
    /// mint; one young enough to belong to a mint in progress, and any other
    /// file, are left alone.
    #[test]
    fn a_mint_removes_staged_files_left_by_a_crash() {
        let tmp = TempDir::new().expect("tempdir");
        let stale = tmp.path().join(".mcp-token.41.01J0000000000000000000000");
        let fresh = tmp.path().join(".mcp-token.42.01J0000000000000000000001");
        let other = tmp.path().join("hippius-mem.toml");
        for file in [&stale, &fresh, &other] {
            std::fs::write(file, "x").expect("write");
        }
        let long_ago = std::time::SystemTime::now() - STALE_STAGED_TOKEN * 2;
        std::fs::File::options()
            .write(true)
            .open(&stale)
            .and_then(|file| file.set_modified(long_ago))
            .expect("age the stale file");

        load_or_create_token(&tmp.path().join("mcp-token")).expect("mint");
        assert!(!stale.exists(), "the crashed mint's file is still there");
        assert!(fresh.exists(), "a mint in progress lost its staged file");
        assert!(other.exists());
        let left: Vec<_> = std::fs::read_dir(tmp.path())
            .expect("list")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(STAGED_TOKEN_PREFIX))
            .collect();
        assert_eq!(left.len(), 1, "{left:?}");
        sync_dir(tmp.path());
    }

    #[test]
    fn mcp_http_debug_redacts_bearer_token() {
        let secret = "super-secret-bearer-token-value";
        let http = McpHttp {
            url: http_listen_url(DEFAULT_HTTP_PORT),
            token: secret.to_owned(),
        };
        let launch = McpLaunch {
            command: "/opt/hippius-mem".to_owned(),
            config_path: PathBuf::from("/cfg/hippius-mem.toml"),
            http: Some(http.clone()),
        };
        let http_dbg = format!("{http:?}");
        let launch_dbg = format!("{launch:?}");
        assert!(http_dbg.contains("<redacted>"), "{http_dbg}");
        assert!(
            !http_dbg.contains(secret),
            "token leaked in McpHttp Debug: {http_dbg}"
        );
        assert!(launch_dbg.contains("<redacted>"), "{launch_dbg}");
        assert!(
            !launch_dbg.contains(secret),
            "token leaked in McpLaunch Debug: {launch_dbg}"
        );
    }
}
