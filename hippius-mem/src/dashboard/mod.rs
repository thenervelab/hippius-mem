//! Local browse/search dashboard served over loopback HTTP.
//!
//! This module is compiled ONLY under the `dashboard` feature so the default
//! stdio MCP binary never links axum. The `hippius-mem dashboard` command binds
//! loopback and speaks plain HTTP; the handlers return *decrypted plaintext*
//! (note bodies the team stores encrypted at rest), so exposure of this surface
//! is exposure of the team's cleartext memory. The security boundary is
//! therefore two-fold and non-negotiable: bind loopback only, and gate every
//! route behind a per-launch token (`require_token`). Neither alone suffices —
//! loopback stops the network, the token stops other local users and CSRF-style
//! drive-by requests from a browser tab.
mod manage;
mod personal_taste;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use axum::Router;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{get, post};
use hippius_mem_core::{
    Blake3Hash, HistoryEntry, IndexRecord, LinkRel, MemError, MemoryStore, Note, NoteHistory,
    NoteId, ParseNoteIdError, RepoScope, TasteAuthority, TasteTopic, TeamReport, build_report,
    taste_topic_of,
};
use serde::{Deserialize, Serialize};

use crate::config::{
    Config, ConfigError, DEFAULT_CONFIG_PATH, TeamProfile, VaultLock, VaultLockAttempt,
};
use crate::resolver::{self, GitRemoteReader, RemoteReader, Resolution};
use crate::setup_cmd::SetupOutcome;

/// Sliding idle lifetime of the session cookie / header token: refreshed on
/// every authenticated request.
const SESSION_TTL: Duration = Duration::from_mins(30);

/// Cookie that carries the session token after the one-shot bootstrap exchange.
const SESSION_COOKIE: &str = "hippius_dashboard";

/// Run the `hippius-mem dashboard` subcommand: bind a loopback HTTP server that
/// browses and searches every configured team memory as a selectable "vault".
///
/// Unlike the MCP server boot, this builds NO store up front. It loads config,
/// records which vault THIS cwd's git remote routes to (`current_vault`, for the
/// UI's "current" badge — a repo that routes nowhere is simply `None`, not an
/// error, since the user can still open another vault), mints the launch token, and
/// serves. Each vault's store is built, epoch-bootstrapped, and synced lazily on
/// first access and then cached (see [`DashboardState::store_for`]), so opening the
/// dashboard is instant and a vault's sync cost is paid only when it is entered.
/// Binding a LOCAL trial vault also registers this process as a live session
/// on it (the shared liveness flock, held for as long as the vault stays
/// cached — see [`BoundVault`]), so `hippius-mem upgrade` refuses to migrate
/// a vault an open dashboard is still serving; a vault already mid-migration
/// refuses to bind (409) instead of serving doomed state.
///
/// The security boundary is loopback + the per-launch token generated here (see the
/// module docs and `require_token`).
///
/// # Errors
///
/// Returns an error if configuration cannot be loaded, the OS CSPRNG is
/// unavailable, or the loopback socket cannot be bound. A repo routing to no
/// profile is NOT an error here (the user picks a vault); a vault's store-build
/// failure surfaces per-request via `store_for`, not at launch.
const DASHBOARD_HELP: &str = "\
Usage: hippius-mem dashboard [OPTIONS]

Serve the local team-memory browser, setup wizard, and team management UI over loopback HTTP.
Works even before a config exists (opens directly into Setup).

Options:
  --port <n>, --port=<n>  Loopback TCP port to bind (default: 0, OS-assigned)
  --no-open               Print the one-shot bootstrap URL instead of launching a browser
  --setup                 Open directly on the Setup & Agents view
  -h, --help              Print this help message
";

fn write_dashboard_help() -> anyhow::Result<()> {
    use std::io::Write as _;

    let mut out = std::io::stdout().lock();
    out.write_all(DASHBOARD_HELP.as_bytes())
        .context("writing dashboard help to stdout failed")?;
    out.flush().context("flushing stdout failed")
}

/// Load the dashboard config if present and valid; returns `None` when no
/// config exists yet so the dashboard can launch straight into the Setup Wizard.
fn load_optional_config() -> Option<Config> {
    Config::from_env_and_file_with_default(&dashboard_config_default()).ok()
}

pub(crate) async fn run(args: &[String]) -> anyhow::Result<()> {
    let DashboardArgs {
        help,
        port,
        no_open,
        setup_mode,
    } = parse_args(args)?;
    if help {
        return write_dashboard_help();
    }

    let cfg = load_optional_config();
    let current_vault = cfg.as_ref().and_then(resolve_current_vault);

    let session = generate_token()?;
    let bootstrap = generate_token()?;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .with_context(|| format!("failed to bind loopback dashboard port {port}"))?;
    let bound = listener
        .local_addr()
        .context("resolving the bound dashboard address")?;
    if !is_loopback_addr(bound) {
        anyhow::bail!("dashboard refused to serve on non-loopback {bound}; bind 127.0.0.1 only");
    }

    let vault_label = current_vault
        .clone()
        .unwrap_or_else(|| "(none — choose a vault or complete Setup in the UI)".to_owned());
    let state = DashboardState {
        cfg: Arc::new(RwLock::new(cfg)),
        token: Arc::from(session.as_str()),
        bootstrap: Arc::new(Mutex::new(Some(Arc::from(bootstrap.as_str())))),
        last_active: Arc::new(Mutex::new(Instant::now())),
        stores: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        current_vault: Arc::new(RwLock::new(current_vault)),
        prefer_setup_mode: setup_mode,
        handoff: Arc::new(Mutex::new(None)),
        last_setup: Arc::new(Mutex::new(None)),
        shutdown: Arc::new(tokio::sync::Notify::new()),
    };

    let listen = listen_url(bound.port());
    log_listening(&vault_label, bound.port());

    let bootstrap_url = format!("{listen}?t={bootstrap}");
    let print_url =
        no_open || is_headless(&BrowserEnv::from_process()) || !open_in_browser(&bootstrap_url);
    if print_url {
        log_bootstrap_needed(&bootstrap_url);
    }

    axum::serve(listener, router(state))
        .await
        .context("dashboard HTTP server error")?;
    Ok(())
}

/// Launch the loopback dashboard in **setup-handoff mode** for
/// `hippius-mem setup --web`: opens the browser to the Setup Wizard so the
/// human enters secrets directly into `127.0.0.1` (never touching an agent's
/// context or shell history), waits until setup completes in the browser, and
/// returns the secret-free [`SetupOutcome`].
///
/// # Errors
///
/// Returns an error if the loopback port cannot be bound, CSPRNG fails, or the
/// server exits before setup completes.
pub(crate) async fn run_setup_handoff(port: u16, no_open: bool) -> anyhow::Result<SetupOutcome> {
    let cfg = load_optional_config();
    let current_vault = cfg.as_ref().and_then(resolve_current_vault);

    let session = generate_token()?;
    let bootstrap = generate_token()?;

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .with_context(|| format!("failed to bind loopback setup port {port}"))?;
    let bound = listener
        .local_addr()
        .context("resolving the bound setup dashboard address")?;
    if !is_loopback_addr(bound) {
        anyhow::bail!("setup dashboard refused to serve on non-loopback {bound}");
    }

    let (tx, rx) = tokio::sync::oneshot::channel::<SetupOutcome>();
    let shutdown = Arc::new(tokio::sync::Notify::new());
    let state = DashboardState {
        cfg: Arc::new(RwLock::new(cfg)),
        token: Arc::from(session.as_str()),
        bootstrap: Arc::new(Mutex::new(Some(Arc::from(bootstrap.as_str())))),
        last_active: Arc::new(Mutex::new(Instant::now())),
        stores: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        current_vault: Arc::new(RwLock::new(current_vault)),
        prefer_setup_mode: true,
        handoff: Arc::new(Mutex::new(Some(tx))),
        last_setup: Arc::new(Mutex::new(None)),
        shutdown: Arc::clone(&shutdown),
    };

    let listen = listen_url(bound.port());
    let bootstrap_url = format!("{listen}?t={bootstrap}");
    let opened =
        !no_open && !is_headless(&BrowserEnv::from_process()) && open_in_browser(&bootstrap_url);
    {
        use std::io::Write as _;
        let mut err = std::io::stderr();
        if opened {
            let _ = writeln!(
                err,
                "Opened local setup wizard at {listen} — complete setup in your browser (secrets stay local to 127.0.0.1)."
            );
        } else {
            let _ = writeln!(
                err,
                "Open this one-shot local setup URL in your browser (secrets stay local to 127.0.0.1):\n  {bootstrap_url}"
            );
        }
        let _ = writeln!(
            err,
            "Waiting for setup to finish in browser (Ctrl-C to cancel)..."
        );
        let _ = err.flush();
    }

    let server_shutdown = Arc::clone(&shutdown);
    let server = axum::serve(listener, router(state)).with_graceful_shutdown(async move {
        tokio::select! {
            () = server_shutdown.notified() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    });

    server.await.context("setup dashboard HTTP server error")?;
    rx.await
        .map_err(|_| anyhow::anyhow!("setup cancelled before completion"))
}

/// Resolve which configured vault THIS cwd's git remote routes to, for the UI's
/// "current" badge. Mirrors the server boot's routing but returns `Option`: a
/// disabled resolution (no matching profile and no catch-all) is `None`, not a
/// bail — the dashboard still lists and serves every other vault.
fn resolve_current_vault(cfg: &Config) -> Option<String> {
    let profiles = cfg.all_profiles();
    let cwd = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    let remote = GitRemoteReader.origin_url(&cwd);
    match resolver::resolve(&profiles, remote.as_deref()) {
        Resolution::Bound(profile) => Some(profile.name.clone()),
        Resolution::Disabled(_) => None,
    }
}

/// The dashboard's default config path when `HIPPIUS_MEM_CONFIG` is unset: the user's
/// GLOBAL config, so the vault list shows EVERY namespace no matter which repo the
/// command is launched from. A repo-local `./hippius-mem.toml` is the MCP server's
/// per-repo routing override, not the browse-everything view. Falls back to the
/// cwd-local [`DEFAULT_CONFIG_PATH`] when no global config exists (a dev / local-only
/// setup); `HIPPIUS_MEM_CONFIG` still overrides both inside the loader.
pub(super) fn dashboard_config_default() -> String {
    let xdg = std::env::var_os("XDG_CONFIG_HOME");
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty());
    #[cfg(windows)]
    let home = home.or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()));
    match global_config_path(xdg.as_deref(), home.as_deref()) {
        Some(path) if path.exists() => path.to_string_lossy().into_owned(),
        _ => DEFAULT_CONFIG_PATH.to_owned(),
    }
}

/// Compute the global config path from the two env values, mirroring the installer's
/// `${XDG_CONFIG_HOME:-$HOME/.config}/hippius-mem/hippius-mem.toml` (`scripts/install.sh`).
/// Pure — no env or filesystem access — so the precedence is unit-testable; an empty
/// value is treated as unset to match the shell `:-` fallback. `None` when neither var
/// yields a base directory.
fn global_config_path(xdg_config_home: Option<&OsStr>, home: Option<&OsStr>) -> Option<PathBuf> {
    let base = xdg_config_home
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            home.filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".config"))
        })?;
    Some(base.join("hippius-mem").join("hippius-mem.toml"))
}

/// Parsed `hippius-mem dashboard` arguments: help flag, bind port, and whether to
/// suppress the browser auto-open.
struct DashboardArgs {
    /// Print usage to stdout and exit `0`.
    help: bool,
    /// Loopback bind port. `0` asks the OS for an ephemeral port, read back from the
    /// bound socket.
    port: u16,
    /// The operator's explicit `--no-open` override. Headless detection can suppress
    /// the auto-open independently; this is the deliberate "never open" switch.
    no_open: bool,
    /// Open directly on the Setup & Agents view.
    setup_mode: bool,
}

fn parse_args(args: &[String]) -> anyhow::Result<DashboardArgs> {
    let mut help = false;
    let mut port = 0u16;
    let mut no_open = false;
    let mut setup_mode = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                help = true;
                i += 1;
            }
            "--no-open" => {
                no_open = true;
                i += 1;
            }
            "--setup" => {
                setup_mode = true;
                i += 1;
            }
            "--port" => {
                let Some(value) = args.get(i + 1) else {
                    anyhow::bail!("--port requires a value");
                };
                port = value
                    .parse::<u16>()
                    .with_context(|| format!("invalid --port value `{value}`"))?;
                i += 2;
            }
            other if let Some(value) = other.strip_prefix("--port=") => {
                anyhow::ensure!(!value.is_empty(), "--port requires a value");
                port = value
                    .parse::<u16>()
                    .with_context(|| format!("invalid --port value `{value}`"))?;
                i += 1;
            }
            other => {
                let flag = crate::cli::scrub_flag_value(other);
                anyhow::bail!(
                    "unknown dashboard argument `{flag}`; usage: dashboard [--port <n>] [--no-open] [--setup] [-h|--help]"
                )
            }
        }
    }
    Ok(DashboardArgs {
        help,
        port,
        no_open,
        setup_mode,
    })
}

/// Environment inputs to the headless decision, snapshotted so [`is_headless`] is a
/// pure function testable without mutating the real process environment.
struct BrowserEnv {
    ssh_connection: Option<String>,
    ssh_tty: Option<String>,
    display: Option<String>,
    wayland_display: Option<String>,
}

impl BrowserEnv {
    /// Snapshot the four relevant variables. Emptiness is interpreted by
    /// [`is_headless`], not here, so the predicate owns the whole rule.
    fn from_process() -> Self {
        Self {
            ssh_connection: std::env::var("SSH_CONNECTION").ok(),
            ssh_tty: std::env::var("SSH_TTY").ok(),
            display: std::env::var("DISPLAY").ok(),
            wayland_display: std::env::var("WAYLAND_DISPLAY").ok(),
        }
    }
}

/// Whether auto-opening a browser would be wrong or would hang: an SSH session (the
/// display is on the remote operator's machine, not this host) or a Linux host with
/// neither X11 nor Wayland. macOS and Windows always carry a windowing system when a
/// user is present, so the display check is Linux-only — there `open`/`start` address
/// the GUI session directly.
fn is_headless(env: &BrowserEnv) -> bool {
    // `std::env::var` returns `Ok("")` for a set-but-empty variable; an empty
    // `SSH_CONNECTION` or `DISPLAY` is not a real session/display, so treat empty as
    // absent. This is the documented env-var edge the test fixtures probe.
    let present = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.is_empty());
    if present(&env.ssh_connection) || present(&env.ssh_tty) {
        return true;
    }
    if cfg!(target_os = "linux") {
        return !present(&env.display) && !present(&env.wayland_display);
    }
    false
}

/// The platform command that opens `url` in the default browser, as `(program,
/// args)`. Pure — spawning is [`open_in_browser`]'s job — so the per-OS mapping is
/// unit-testable. The Windows form is `cmd /C start "" <url>`: `start` treats a first
/// quoted argument as the window title, so the empty `""` title keeps a URL bearing
/// `&`/`?` from being misparsed as one.
fn browser_command(url: &str) -> (&'static str, Vec<String>) {
    if cfg!(target_os = "macos") {
        ("open", vec![url.to_owned()])
    } else if cfg!(target_os = "windows") {
        (
            "cmd",
            vec![
                "/C".to_owned(),
                "start".to_owned(),
                String::new(),
                url.to_owned(),
            ],
        )
    } else {
        ("xdg-open", vec![url.to_owned()])
    }
}

/// Best-effort: launch the default browser at `url`. Returns whether spawn
/// succeeded. The caller logs the one-shot URL only on failure — success must
/// not put the bootstrap token in the log. Uses `spawn` (not `status`/`output`)
/// so the dashboard never blocks on the browser process.
fn open_in_browser(url: &str) -> bool {
    let (program, args) = browser_command(url);
    match std::process::Command::new(program).args(&args).spawn() {
        Ok(_child) => {
            log_browser_opened();
            true
        }
        Err(error) => {
            tracing::warn!(%error, program, "could not launch a browser automatically");
            false
        }
    }
}

/// Listen URL with no query — never includes the bootstrap token.
fn listen_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}/")
}

fn log_listening(current_vault: &str, port: u16) {
    let url = listen_url(port);
    tracing::info!(current_vault, %url, "Hippius Memory dashboard listening");
}

fn log_browser_opened() {
    tracing::info!("opened the dashboard in your default browser");
}

fn log_bootstrap_needed(bootstrap_url: &str) {
    tracing::info!(%bootstrap_url, "open this one-shot URL in a browser");
}

/// Generate the per-launch dashboard token: 16 CSPRNG bytes as 32 lowercase hex
/// characters.
///
/// The token MUST come from a CSPRNG. It is the dashboard's ONLY authentication
/// capability — every route is gated behind exact equality against it
/// (`require_token`) — so a predictable or low-entropy token would let any local
/// process, or a drive-by request from a malicious browser tab, guess it and read
/// the team's decrypted memory, defeating the loopback+token boundary. 128 bits of
/// OS entropy makes that guess computationally infeasible. `hex::encode` (core's codec) yields 32
/// lowercase hex chars, which is inherently non-empty (satisfying `router`'s
/// `debug_assert!(!token.is_empty())`) and URL-safe (so `require_token` compares
/// the raw, un-percent-decoded `?t=` value correctly).
///
/// # Errors
///
/// Returns an error if the OS CSPRNG is unavailable (`getrandom::fill` fails). The
/// failure is never downgraded to a weaker source: no token is safer than a
/// guessable one.
fn generate_token() -> anyhow::Result<String> {
    crate::secret_token::generate()
}

/// Shared handler state for the multi-vault dashboard. Every field is cheap to
/// `Clone` (axum requires `State: Clone`): `cfg`/`token`/`stores` are reference
/// counts and `current_vault` is a short owned label.
#[derive(Clone)]
pub(crate) struct DashboardState {
    /// Live resolved configuration (`None` when launched before any config
    /// exists yet; reloaded in place after setup/join/create/upgrade/route).
    cfg: Arc<RwLock<Option<Config>>>,
    /// Per-launch **session** secret compared by `require_token` (cookie or
    /// `x-dashboard-token`). `Arc<str>` because it is read-only and cloned into
    /// every request via the state. Not accepted from `?t=` on API routes.
    token: Arc<str>,
    /// One-shot bootstrap token accepted only on `GET /?t=…`. `None` after the
    /// first successful exchange (or in tests that skip bootstrap).
    bootstrap: Arc<Mutex<Option<Arc<str>>>>,
    /// Last authenticated activity; session tokens expire after `SESSION_TTL` of
    /// inactivity and slide forward on each valid session request.
    last_active: Arc<Mutex<Instant>>,
    /// Lazily-built vault bindings keyed by vault name.
    stores: Arc<tokio::sync::Mutex<HashMap<String, BoundVault>>>,
    /// The vault THIS cwd's git remote routes to, if any.
    current_vault: Arc<RwLock<Option<String>>>,
    /// Whether the UI should land on the Setup & Agents tab first.
    pub(super) prefer_setup_mode: bool,
    /// Present when launched via `hippius-mem setup --web` to signal completion.
    handoff: Arc<Mutex<Option<tokio::sync::oneshot::Sender<SetupOutcome>>>>,
    /// Last completed setup outcome recorded during this dashboard session.
    last_setup: Arc<Mutex<Option<SetupOutcome>>>,
    /// Graceful-shutdown notifier used by `run_setup_handoff`.
    shutdown: Arc<tokio::sync::Notify>,
}

/// One vault the dashboard has bound: its lazily-built store plus, for a
/// LOCAL trial vault, the SHARED liveness flock (`{root}/.live.lock`) that
/// registers this dashboard process as a live session on that vault.
///
/// The lock rides in the cache entry deliberately: it must live exactly as
/// long as this process can still serve the vault's (decrypted) contents,
/// and the cache entry is precisely that lifetime — dropping the map drops
/// the flock, and the OS releases it even on a crash. Without it, `upgrade`'s
/// exclusive liveness probe could not see an open dashboard and would
/// migrate the vault out from under a live browser tab (the same reason
/// every `serve` — reader or writer — holds this lock; see
/// `main.rs::acquire_serve_vault_lock`).
struct BoundVault {
    /// The vault's built, synced store.
    store: Arc<MemoryStore>,
    /// Shared liveness hold for a `storage = "local"` vault; `None` for S3
    /// profiles, which have no local vault directory to lock. Held, never
    /// read.
    _liveness: Option<VaultLock>,
}

impl DashboardState {
    /// Snapshot the currently loaded [`Config`], if any.
    pub(super) fn current_config(&self) -> Option<Config> {
        self.cfg
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Reload configuration from disk after a setup/join/create/upgrade/route
    /// mutation and clear cached stores so subsequent requests reflect the new config.
    pub(super) async fn reload_config(&self) {
        let reloaded = load_optional_config();
        let next_current = reloaded.as_ref().and_then(resolve_current_vault);
        *self.cfg.write().unwrap_or_else(PoisonError::into_inner) = reloaded;
        *self
            .current_vault
            .write()
            .unwrap_or_else(PoisonError::into_inner) = next_current;
        self.release_all_cached_stores().await;
    }

    /// Drop every cached store (and any local trial vault liveness flocks).
    pub(super) async fn release_all_cached_stores(&self) {
        let mut guard = self.stores.lock().await;
        guard.clear();
    }

    /// Drop one cached store (e.g. after key rotation).
    pub(super) async fn evict_cached_store(&self, vault: &str) {
        let mut guard = self.stores.lock().await;
        guard.remove(vault);
    }

    /// Whether a `setup --web` CLI caller is waiting for handoff completion.
    pub(super) fn has_pending_handoff(&self) -> bool {
        self.handoff
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Record the latest setup outcome for handoff mode.
    pub(super) fn record_last_setup(&self, outcome: SetupOutcome) {
        *self
            .last_setup
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(outcome);
    }

    /// Complete the `setup --web` handoff and notify the server to exit cleanly.
    pub(super) fn finish_handoff(&self) -> bool {
        let tx = self
            .handoff
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(tx) = tx else {
            return false;
        };
        let status = crate::status::collect_status_with_default(&dashboard_config_default());
        let live_agents_wired = status.agents.iter().any(|a| a.wired);
        let live_repo_initialized = status.repo.mandates_installed;
        let outcome = if let Some(mut recorded) = self
            .last_setup
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            recorded.agents_wired = recorded.agents_wired || live_agents_wired;
            recorded.repo_initialized = recorded.repo_initialized || live_repo_initialized;
            recorded
        } else {
            let first = status.profiles.first();
            SetupOutcome {
                ok: status.config_valid,
                mode: "web".to_owned(),
                team: first.map(|p| p.name.clone()).unwrap_or_default(),
                bucket: first.map(|p| p.bucket.clone()).filter(|b| !b.is_empty()),
                author_ss58: first.and_then(|p| p.author_ss58.clone()),
                config_path: status.config_path,
                agents_wired: live_agents_wired,
                repo_initialized: live_repo_initialized,
                trust_notice: None,
            }
        };
        let _ = tx.send(outcome);
        self.shutdown.notify_waiters();
        true
    }

    async fn store_for(&self, vault: &str) -> Result<Arc<MemoryStore>, ApiError> {
        let mut guard = self.stores.lock().await;
        if let Some(bound) = guard.get(vault) {
            return Ok(Arc::clone(&bound.store));
        }
        let cfg = self.current_config().ok_or(ApiError::NotFound)?;
        let profile = cfg
            .all_profiles()
            .into_iter()
            .find(|profile| profile.name == vault)
            .ok_or(ApiError::NotFound)?;
        // Liveness BEFORE build (see the doc above): a vault being migrated
        // must refuse here, and an uncontended one must be registered as
        // in-use before this process starts reading it.
        let liveness = match profile.try_lock_vault_liveness_shared() {
            Ok(VaultLockAttempt::NotLocal) => None,
            Ok(VaultLockAttempt::Acquired(lock)) => Some(lock),
            // A SHARED take only fails against an EXCLUSIVE holder, and the
            // only exclusive taker of the liveness file is `upgrade`
            // mid-migration.
            Ok(VaultLockAttempt::Held) => return Err(ApiError::VaultMigrating),
            Err(err) => return Err(ApiError::VaultUnavailable(err)),
        };
        let store = Arc::new(
            profile
                .build_store(&cfg)
                .await
                .map_err(ApiError::VaultUnavailable)?,
        );
        // Parity with the server boot: unwrap rotated epoch keys from
        // `HIPPIUS_MEM_MNEMONIC` when set, else from `author_seed_hex` so
        // headless machines read post-rotation notes without a mnemonic.
        bootstrap_vault_epochs(&store, &profile, cfg.max_epoch).await;
        // Best-effort freshen so the first view reflects teammates' latest notes; a
        // sync error is non-fatal (the op-log is durable and reads self-heal).
        match store.sync().await {
            Ok(count) => tracing::info!(vault, count, "synced vault index from op-log"),
            Err(err) => {
                tracing::warn!(vault, error = %err, "vault sync failed; serving whatever is indexed");
            }
        }
        guard.insert(
            vault.to_owned(),
            BoundVault {
                store: Arc::clone(&store),
                _liveness: liveness,
            },
        );
        Ok(store)
    }
}

async fn bootstrap_vault_epochs(store: &MemoryStore, profile: &TeamProfile, max_epoch: u64) {
    crate::admin::bootstrap_epochs_for_profile(store, profile, max_epoch).await;
}

/// Build the dashboard router with the token gate applied to *every* route.
///
/// The `.layer(require_token)` sits above all routes, so there is no path — not
/// even `/api/vaults` or `/` — reachable without presenting the token. The note
/// routes are vault-scoped: each resolves `{vault}` to a lazily-built store via
/// [`DashboardState::store_for`]; only `/api/vaults` (the landing list) is
/// store-free.
pub(crate) fn router(state: DashboardState) -> Router {
    // An empty token would make `presented == Some("")` authorize any request that
    // sends `?t=` (or the header) with an empty value — the gate would be open. Pin
    // the hazard at the boundary; `run` supplies the real CSPRNG token, so a
    // violation here is a construction bug, not a runtime input.
    debug_assert!(
        !state.token.is_empty(),
        "dashboard launch token must be non-empty"
    );
    Router::new()
        .route("/", get(index_html))
        .route("/assets/{file}", get(asset))
        // Status, setup wizard, coding agents, and repo init (all work even before config exists).
        .route("/api/status", get(manage::get_status))
        .route("/api/setup/solo", post(manage::setup_solo))
        .route("/api/setup/join", post(manage::setup_join))
        .route("/api/setup/create", post(manage::setup_create))
        .route("/api/setup/upgrade", post(manage::setup_upgrade))
        .route("/api/setup/complete", post(manage::setup_complete))
        .route("/api/agents/install", post(manage::agents_install))
        .route("/api/repo/init", post(manage::repo_init))
        // The vault list is the landing data — no store is built to serve it.
        .route("/api/vaults", get(vaults))
        // Every note & team route is vault-scoped.
        .route("/api/vaults/{vault}/overview", get(overview))
        .route("/api/vaults/{vault}/repos", get(list_repos))
        .route("/api/vaults/{vault}/notes", get(list_notes))
        .route("/api/vaults/{vault}/notes/{id}", get(get_note))
        .route(
            "/api/vaults/{vault}/notes/{id}/history",
            get(get_note_history),
        )
        .route(
            "/api/vaults/{vault}/taste",
            get(list_taste).post(save_taste),
        )
        .route("/api/vaults/{vault}/taste/proposals", get(taste_proposals))
        .route(
            "/api/vaults/{vault}/taste/personal",
            get(personal_taste::list_personal_taste).post(personal_taste::save_personal_taste),
        )
        .route(
            "/api/vaults/{vault}/taste/consolidate",
            get(taste_consolidate),
        )
        .route("/api/vaults/{vault}/taste/decide", post(decide_taste))
        .route("/api/vaults/{vault}/health", get(health))
        .route("/api/vaults/{vault}/report", get(report))
        .route("/api/vaults/{vault}/team", get(manage::get_team))
        .route(
            "/api/vaults/{vault}/team/confirm-roster",
            post(manage::confirm_roster),
        )
        .route(
            "/api/vaults/{vault}/team/invite",
            post(manage::create_invite),
        )
        .route(
            "/api/vaults/{vault}/team/members/add",
            post(manage::add_member),
        )
        .route(
            "/api/vaults/{vault}/team/members/remove",
            post(manage::remove_member),
        )
        .route(
            "/api/vaults/{vault}/team/members/label",
            post(manage::label_member),
        )
        .route(
            "/api/vaults/{vault}/team/provision",
            post(manage::provision_team),
        )
        .route("/api/vaults/{vault}/team/rotate", post(manage::rotate_team))
        .route("/api/vaults/{vault}/team/route", post(manage::update_route))
        .layer(from_fn(require_origin))
        .layer(from_fn_with_state(state.clone(), require_token))
        .layer(from_fn(security_headers))
        .with_state(state)
}

/// Constant-time equality for equal-length secrets. Length mismatch returns
/// `false` immediately (the tokens are fixed 32-hex; a length leak is not
/// useful). Equal-length compares XOR every byte so a prefix match does not
/// return early.
fn tokens_equal(a: &str, b: &str) -> bool {
    crate::secret_token::constant_time_eq(a, b)
}

fn valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

/// Whether `host` names a loopback authority (`127.0.0.1`, `localhost`, or
/// `[::1]`, bare or with an optional `:<u16>` port), matching `http_mcp`.
/// Any numeric port is accepted so an SSH `-L` remapped local port still
/// works; the name check is the DNS-rebind gate.
fn host_is_loopback(host: &str) -> bool {
    if host == "[::1]" || host == "::1" {
        return true;
    }
    if let Some(port) = host.strip_prefix("[::1]:") {
        return valid_port(port);
    }
    let name = match host.split_once(':') {
        Some((name, port)) if valid_port(port) => name,
        Some(_) => return false,
        None => host,
    };
    name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost")
}

/// `Origin` is loopback when its `http://` authority satisfies
/// [`host_is_loopback`] (`127.0.0.1`, `localhost`, or `[::1]`, bare or with a
/// numeric `<u16>` port). Missing / non-`http://` / other hosts fail closed.
fn origin_is_loopback(origin: &str) -> bool {
    origin.strip_prefix("http://").is_some_and(host_is_loopback)
}

/// When a browser attaches `Sec-Fetch-Site`, only `"same-origin"` and `"none"`
/// may touch `/api/*` (or non-GET routes). A cross-port tab on
/// `http://127.0.0.1:3000` sends `Sec-Fetch-Site: same-site` and is blocked;
/// non-browser clients (curl, `oneshot` tests) send no `Sec-Fetch-Site` header
/// and remain permitted.
fn sec_fetch_site_allowed(req: &Request) -> bool {
    let Some(raw) = req.headers().get("sec-fetch-site") else {
        return true;
    };
    let Ok(site) = raw.to_str() else {
        return false;
    };
    matches!(site, "same-origin" | "none")
}

/// Reject cross-origin/cross-port browser CSRF on `/api/*` (via
/// `Sec-Fetch-Site`) and require a loopback `Origin` on non-GET requests.
async fn require_origin(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let is_api = path == "/api" || path.starts_with("/api/");
    if (is_api || req.method() != axum::http::Method::GET) && !sec_fetch_site_allowed(&req) {
        return (
            StatusCode::FORBIDDEN,
            "same-origin browser request required",
        )
            .into_response();
    }
    if req.method() == axum::http::Method::GET {
        return next.run(req).await;
    }
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    // Bind POST Origin to the exact loopback Host (including port!) so a
    // malicious local server on another port cannot issue cross-port CSRF
    // requests using port-agnostic localhost cookies even if Sec-Fetch-Site is absent.
    let origin_matches_host = origin.strip_prefix("http://").is_some_and(|authority| {
        host_is_loopback(authority) && authority.eq_ignore_ascii_case(host)
    });
    if origin_is_loopback(origin) && origin_matches_host {
        next.run(req).await
    } else {
        (
            StatusCode::FORBIDDEN,
            "same-origin loopback origin required",
        )
            .into_response()
    }
}

/// Return a matching `hippius_dashboard` cookie value if ANY
/// `hippius_dashboard=` entry in `Cookie` equals `expected` under
/// [`tokens_equal`], preventing cross-port cookie shadowing.
fn session_cookie<'a>(req: &'a Request, expected: &str) -> Option<&'a str> {
    req.headers()
        .get_all(axum::http::header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|header| header.split(';'))
        .filter_map(|part| {
            part.trim()
                .strip_prefix(SESSION_COOKIE)
                .and_then(|rest| rest.strip_prefix('='))
        })
        .find(|candidate| tokens_equal(candidate, expected))
}

fn session_cookie_header(
    token: &str,
) -> Result<HeaderValue, axum::http::header::InvalidHeaderValue> {
    let raw = format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
        SESSION_TTL.as_secs()
    );
    HeaderValue::from_str(&raw)
}

/// Reject any request that does not present the **session** token, before it
/// reaches a handler. The session may arrive as the `hippius_dashboard` cookie
/// (browser after bootstrap) or the `x-dashboard-token` header (tests /
/// `oneshot`). `?t=` is NOT accepted here — that query is the one-shot
/// bootstrap on `/` only.
///
/// `Host` must be loopback first: a DNS-rebind tab with a stolen cookie still
/// fails the Host check. Valid session authentication slides `last_active`
/// forward by [`SESSION_TTL`].
async fn require_token(State(state): State<DashboardState>, req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if !host_is_loopback(host) {
        return (StatusCode::FORBIDDEN, "loopback host required").into_response();
    }

    // One-shot bootstrap on GET /?t=… is validated in `index_html`, not here.
    if req.method() == axum::http::Method::GET
        && req.uri().path() == "/"
        && query_t(req.uri().query()).is_some()
    {
        return next.run(req).await;
    }

    let now = Instant::now();
    let expired = {
        let last = state
            .last_active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        now.saturating_duration_since(*last) >= SESSION_TTL
    };
    if expired {
        return (
            StatusCode::UNAUTHORIZED,
            "dashboard session expired; re-run hippius-mem dashboard",
        )
            .into_response();
    }

    let cookie_authed = session_cookie(&req, state.token.as_ref()).is_some();
    let header_authed = !cookie_authed
        && req
            .headers()
            .get("x-dashboard-token")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| tokens_equal(value, state.token.as_ref()));

    if !cookie_authed && !header_authed {
        return (
            StatusCode::UNAUTHORIZED,
            "missing or invalid dashboard token",
        )
            .into_response();
    }

    {
        let mut last = state
            .last_active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if now > *last {
            *last = now;
        }
    }

    let mut resp = next.run(req).await;
    if cookie_authed && let Ok(cookie) = session_cookie_header(&state.token) {
        resp.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    resp
}

/// Raw `t=` query value, not percent-decoded (tokens are lowercase hex).
fn query_t(query: Option<&str>) -> Option<&str> {
    query?
        .split('&')
        .find_map(|kv| kv.strip_prefix("t="))
        .filter(|value| !value.is_empty())
}

/// Per-response CSP nonce, stashed on the request so the HTML handler injects
/// the same value the `Content-Security-Policy` header names.
#[derive(Clone)]
struct CspNonce(String);

/// Attach hardened headers to every response, including 401/403.
async fn security_headers(mut req: Request, next: Next) -> Response {
    let nonce = generate_token().unwrap_or_else(|_| "unavailable".to_owned());
    req.extensions_mut().insert(CspNonce(nonce.clone()));
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; \
         connect-src 'self'; img-src 'self' data:; font-src 'self' data:; \
         frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    );
    if let Ok(value) = HeaderValue::from_str(&csp) {
        headers.insert(header::CONTENT_SECURITY_POLICY, value);
    }
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    resp
}

/// Consume the one-shot bootstrap token and issue the session cookie, or
/// redirect an already-bootstrapped browser holding a valid unexpired session
/// cookie cleanly to `/`.
fn bootstrap_exchange(state: &DashboardState, req: &Request, presented: &str) -> Response {
    let mut slot = state
        .bootstrap
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let Some(expected) = slot.as_deref() else {
        drop(slot);
        return redirect_if_valid_session_cookie(state, req);
    };
    if !tokens_equal(presented, expected) {
        return (
            StatusCode::UNAUTHORIZED,
            "missing or invalid dashboard token",
        )
            .into_response();
    }
    *slot = None;
    drop(slot);
    *state
        .last_active
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = Instant::now();

    session_redirect_response(&state.token)
}

fn redirect_if_valid_session_cookie(state: &DashboardState, req: &Request) -> Response {
    let now = Instant::now();
    let unexpired = {
        let last = state
            .last_active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        now.saturating_duration_since(*last) < SESSION_TTL
    };
    if unexpired && session_cookie(req, state.token.as_ref()).is_some() {
        let mut last = state
            .last_active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if now > *last {
            *last = now;
        }
        drop(last);
        return session_redirect_response(&state.token);
    }
    (
        StatusCode::UNAUTHORIZED,
        "missing or invalid dashboard token",
    )
        .into_response()
}

fn session_redirect_response(token: &str) -> Response {
    let Ok(cookie) = session_cookie_header(token) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "cookie encode").into_response();
    };
    let mut resp = (StatusCode::SEE_OTHER, "see other").into_response();
    resp.headers_mut()
        .insert(header::LOCATION, HeaderValue::from_static("/"));
    resp.headers_mut().insert(header::SET_COOKIE, cookie);
    resp
}

/// Whether `addr` is IPv4/IPv6 loopback. Used by the fail-closed bind check.
fn is_loopback_addr(addr: SocketAddr) -> bool {
    addr.ip().is_loopback()
}

/// Default recall breadth for the search box: enough rows to fill a browse table
/// without paging, matching the MCP server's own recall default order of
/// magnitude. Search has no pagination, so this is the whole search result.
const DEFAULT_LIST_K: usize = 50;

/// One incoming typed relation asserted over a note by `from`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct RelationDto {
    /// Relation kind: `supersedes`, `duplicates`, `contradicts`, or `refines`.
    rel: String,
    /// The `mem_...` id of the note asserting this relation.
    from: String,
}

/// One browse row — deliberately body-free. `note_type`/`tags` power the browse
/// filters that the recall [`Pointer`](hippius_mem_core::Pointer) does not carry,
/// which is why this is a dashboard-local DTO and not the server's `PointerDto`.
/// The absence of a `body` field is the point: browse never ships plaintext
/// bodies, only summaries (a body is fetched one-at-a-time via `get_note`).
#[derive(Serialize)]
struct NoteSummaryDto {
    id: String,
    summary: String,
    note_type: String,
    repo: String,
    updated: i64,
    tags: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    relations: Vec<RelationDto>,
}

/// One selectable vault in the landing list. Built purely from config
/// (`all_profiles`), so listing vaults never builds or syncs a store.
#[derive(Serialize)]
struct VaultDto {
    /// Profile name — also the path segment the note routes are scoped under.
    name: String,
    /// The remote patterns this vault owns; empty for the catch-all profile.
    orgs: Vec<String>,
    bucket: String,
    /// Whether this is the vault THIS cwd's git remote routes to.
    is_current: bool,
}

/// The one-shot browse payload rendered on page load.
#[derive(Serialize)]
struct OverviewDto {
    team: String,
    note_count: usize,
    /// Whether recall runs the semantic leg — drives the honesty badge; a lexical
    /// (`HashEmbedder`) build reports `false` so the UI never claims paraphrase
    /// matching it cannot do.
    semantic: bool,
    notes: Vec<NoteSummaryDto>,
}

/// The `GET /api/notes` response — a single `notes` array so the browse and
/// search paths share one wire shape.
#[derive(Serialize)]
struct NotesDto {
    notes: Vec<NoteSummaryDto>,
    /// How many notes matched before the page cut: equal to `notes.len()` for a
    /// browse, possibly more for a search (see [`search_rows`]).
    total: usize,
}

/// The detail for one note: its decrypted body and version — the payload behind
/// a row click.
///
/// The op **history** and the **links** are deliberately NOT here. Both are
/// served by a separate, lazily-loaded endpoint (`get_note_history`, see
/// [`NoteHistoryDto`]) because building them re-reads and re-verifies the WHOLE
/// op-log plus every anchor record — seconds of gateway I/O that would otherwise
/// block simply opening a note to read its body. Links come from `Link` ops,
/// which only that op-log convergence folds in: the sealed note `get` returns
/// keeps the links it was written with, which are empty.
#[derive(Serialize)]
struct NoteDetailDto {
    id: String,
    note_type: String,
    repo: String,
    author: String,
    created: i64,
    updated: i64,
    tags: Vec<String>,
    summary: String,
    body: String,
    /// Current content version (hex BLAKE3 of the ciphertext) — the compare-and-
    /// swap token an `edit` precondition round-trips; surfaced so the contract is
    /// stable.
    version: String,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    relations: Vec<RelationDto>,
}

/// A note's op history and converged links, projected for the UI. This is a
/// compact projection of the core [`NoteHistory`], NOT the server's full
/// `HistoryDto`: the drawer shows who did what and whether it is anchored, so the
/// per-op Merkle proof is reduced to an `anchored` boolean rather than carrying
/// the whole inclusion path.
#[derive(Serialize)]
struct NoteHistoryDto {
    tombstoned: bool,
    redacted: bool,
    /// The note's outbound links, as `mem_...` ids: the converged union of its
    /// `Link` ops.
    links: Vec<String>,
    entries: Vec<HistoryEntryRow>,
}

/// One op in a note's history, reduced to the fields the drawer renders: who
/// (`author`), when (`lamport`), what (`kind`), and whether it is anchored. The
/// op id and content cid are intentionally omitted — the drawer does not surface
/// them, so shipping them would be dead wire weight.
#[derive(Serialize)]
struct HistoryEntryRow {
    author: String,
    lamport: u64,
    kind: String,
    /// Whether this op has been committed to an anchored Merkle batch yet.
    anchored: bool,
}

/// The health panel payload.
#[derive(Serialize)]
struct HealthDto {
    team: String,
    semantic: bool,
    /// Whether this request's change check found teammates' new ops and synced
    /// them in (`false`: the index was already current). A failed check is an
    /// error response, never `false`.
    synced: bool,
    note_count: usize,
}

/// The dashboard's HTTP error surface, mapped to status codes by
/// [`IntoResponse`]. Typed rather than stringly so each failure category renders
/// its own status, and a store error is never silently downgraded to a 200.
enum ApiError {
    /// 404 — a well-formed id names no note indexed on this machine.
    NotFound,
    /// 400 — a request value was malformed (e.g. an unparseable note id). Carries
    /// the parser's own detail so the caller sees exactly what was wrong.
    BadRequest(String),
    /// 500 — the memory store failed servicing the read.
    Internal(MemError),
    /// 500 — the blocking recall task panicked or the runtime is shutting down.
    /// A distinct category from [`Internal`](ApiError::Internal): a task-join
    /// failure is a runtime fault, not a store fault, so it is not collapsed into
    /// a `MemError` (whose `Storage` variant specifically denotes an S3-gateway
    /// failure).
    Recall,
    /// 500 — a vault's store could not be built (bad credentials, unreachable
    /// anchoring chain, malformed key). Carries the [`ConfigError`] so the loopback
    /// caller sees which coordinate was wrong; `ConfigError`'s `Display` is
    /// secret-free (it names fields, never key material).
    VaultUnavailable(ConfigError),
    /// 409 — optimistic concurrency conflict (e.g. stale `expected_version`
    /// while saving a taste profile) or another session holds the local writer lock.
    Conflict(String),
    /// 503 — the loopback `serve` daemon owns this vault and did not complete
    /// the write cleanly (never falls back to a second local writer).
    #[cfg(feature = "http-mcp")]
    DaemonError(String),
    /// 409 — a LOCAL trial vault whose liveness lock is held EXCLUSIVELY: a
    /// `hippius-mem upgrade` is migrating it right now, so binding it — even
    /// for reads — would serve objects being copied out of a vault whose
    /// config is about to flip. The same refusal `serve` gives at boot
    /// (`main.rs::acquire_serve_vault_lock`), surfaced per-vault here because
    /// the dashboard binds vaults lazily. Conflict (not 500) because nothing
    /// is broken: the resource is transiently owned by the migration and the
    /// request can be retried once it finishes.
    VaultMigrating,
}

impl From<MemError> for ApiError {
    /// Route the store's own not-found to a 404; every other store failure is an
    /// internal 500. `MemError` is `#[non_exhaustive]`, so the catch-all arm is
    /// mandatory, not a style lapse.
    fn from(err: MemError) -> Self {
        match err {
            MemError::NotFound { .. } => ApiError::NotFound,
            MemError::Conflict { .. } => ApiError::Conflict(err.to_string()),
            other => ApiError::Internal(other),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            ApiError::NotFound => (StatusCode::NOT_FOUND, "note not found".to_owned()),
            ApiError::BadRequest(detail) => (StatusCode::BAD_REQUEST, detail),
            // Surface the store's own message: `MemError`'s `Display` is
            // deliberately secret-free (the `Crypto`/`Identity` variants carry no
            // key material), so echoing it aids local debugging on a loopback-only
            // surface without leaking anything the bodies do not already expose.
            ApiError::Internal(err) => (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
            ApiError::Recall => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "recall task failed".to_owned(),
            ),
            // Secret-free by construction: `ConfigError` names the offending field
            // and the fix, never the key/secret value.
            ApiError::VaultUnavailable(err) => (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
            ApiError::Conflict(detail) => (StatusCode::CONFLICT, detail),
            #[cfg(feature = "http-mcp")]
            ApiError::DaemonError(detail) => (StatusCode::SERVICE_UNAVAILABLE, detail),
            ApiError::VaultMigrating => (
                StatusCode::CONFLICT,
                "this trial vault is being migrated by a running `hippius-mem upgrade` \
                 (its liveness lock is held exclusively); wait for the upgrade to \
                 finish, then reload"
                    .to_owned(),
            ),
        };
        (status, Json(serde_json::json!({ "error": message }))).into_response()
    }
}

fn link_rel_name(rel: LinkRel) -> Option<&'static str> {
    match rel {
        LinkRel::Supersedes => Some("supersedes"),
        LinkRel::Duplicates => Some("duplicates"),
        LinkRel::Contradicts => Some("contradicts"),
        LinkRel::Refines => Some("refines"),
        _ => None,
    }
}

/// Invert outgoing typed `IndexRecord.relations` into a per-target map of
/// incoming [`RelationDto`]s (`Contradicts` is mutual on both endpoints,
/// matching recall's `build_incoming_relations`).
fn incoming_relations_map(records: &[IndexRecord]) -> BTreeMap<NoteId, Vec<RelationDto>> {
    let mut incoming: BTreeMap<NoteId, Vec<RelationDto>> = BTreeMap::new();
    for record in records {
        let from = record.note_id;
        for tl in &record.relations {
            let Some(rel_name) = link_rel_name(tl.rel) else {
                continue;
            };
            incoming.entry(tl.to).or_default().push(RelationDto {
                rel: rel_name.to_owned(),
                from: from.to_string(),
            });
            if tl.rel == LinkRel::Contradicts {
                incoming.entry(from).or_default().push(RelationDto {
                    rel: "contradicts".to_owned(),
                    from: tl.to.to_string(),
                });
            }
        }
    }
    for list in incoming.values_mut() {
        list.sort();
        list.dedup();
    }
    incoming
}

/// Project one [`IndexRecord`] onto a browse row. Shared by the overview, the
/// unfiltered list, and the search-result enrichment so every row — however it
/// was found — carries the identical field set.
fn row_from(record: &IndexRecord, relations: Vec<RelationDto>) -> NoteSummaryDto {
    NoteSummaryDto {
        id: record.note_id.to_string(),
        summary: record.summary.clone(),
        note_type: record.note_type.to_string(),
        repo: repo_to_dto(&record.scope.repo),
        updated: record.updated.as_millis(),
        tags: record.tags.iter().cloned().collect(),
        relations,
    }
}

/// Render a [`RepoScope`] as the `repo` string the DTOs and the repos list carry.
/// Mirrors `server.rs`'s private mapper, duplicated so the dashboard's wire
/// strings are pinned here; parsing goes the other way through
/// `hippius_mem::server::parse_repo` (see [`RowFilter`]).
fn repo_to_dto(repo: &RepoScope) -> String {
    match repo {
        RepoScope::Global => "global".to_owned(),
        RepoScope::Repo(name) => name.clone(),
    }
}

/// Treat an absent OR empty query parameter as "no filter": an empty `?type=`
/// from a cleared UI input must not filter to notes whose type is the empty
/// string (which would match nothing).
fn non_empty(value: Option<&String>) -> Option<&str> {
    value.map(String::as_str).filter(|s| !s.is_empty())
}

/// Order a browse list newest-first, with the id as a stable tiebreak so equal
/// timestamps do not reorder between requests.
fn sort_rows(rows: &mut [NoteSummaryDto]) {
    rows.sort_by(|a, b| b.updated.cmp(&a.updated).then_with(|| a.id.cmp(&b.id)));
}

async fn index_html(State(state): State<DashboardState>, req: Request) -> Response {
    if let Some(presented) = query_t(req.uri().query()) {
        return bootstrap_exchange(&state, &req, presented);
    }
    let nonce = req
        .extensions()
        .get::<CspNonce>()
        .map_or("", |n| n.0.as_str());
    let html = include_str!("dashboard.html").replace("__CSP_NONCE__", nonce);
    Html(html).into_response()
}

/// Serve one of the page's bundled static files: the Hippius logo (header and
/// favicon) and the three fonts.
///
/// They ship inside the binary because the CSP allows only `'self'` sources, and
/// a loopback tool must render the same with no network. A fixed match, not a
/// directory lookup, so the path segment can never name any other file. The
/// fonts are SIL OFL 1.1; their licenses sit beside them in
/// `src/dashboard/assets/`.
async fn asset(Path(file): Path<String>) -> Response {
    let (content_type, bytes): (&str, &'static [u8]) = match file.as_str() {
        "hippius-logo.svg" => ("image/svg+xml", include_bytes!("assets/hippius-logo.svg")),
        "geist.woff2" => ("font/woff2", include_bytes!("assets/geist.woff2")),
        "geist-mono.woff2" => ("font/woff2", include_bytes!("assets/geist-mono.woff2")),
        "unbounded.woff2" => ("font/woff2", include_bytes!("assets/unbounded.woff2")),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    ([(header::CONTENT_TYPE, content_type)], bytes).into_response()
}

/// List every configured vault. A pure config projection — no store is built, so
/// the landing page is instant regardless of vault count or size.
async fn vaults(State(state): State<DashboardState>) -> Json<Vec<VaultDto>> {
    let current = state
        .current_vault
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let guard = state.cfg.read().unwrap_or_else(PoisonError::into_inner);
    let Some(cfg) = guard.as_ref() else {
        return Json(Vec::new());
    };
    let mut vaults = Vec::with_capacity(1 + cfg.teams.len());
    vaults.push(vault_dto(
        &cfg.team,
        &cfg.orgs,
        &cfg.bucket,
        current.as_deref(),
    ));
    for team in &cfg.teams {
        vaults.push(vault_dto(
            &team.name,
            &team.orgs,
            &team.bucket,
            current.as_deref(),
        ));
    }
    Json(vaults)
}

/// Build a [`VaultDto`] from one profile's borrowed label fields, cloning only the
/// three non-secret strings (name/orgs/bucket) — never the profile's key material.
fn vault_dto(name: &str, orgs: &[String], bucket: &str, current: Option<&str>) -> VaultDto {
    VaultDto {
        is_current: current == Some(name),
        name: name.to_owned(),
        orgs: orgs.to_vec(),
        bucket: bucket.to_owned(),
    }
}

/// Page-load browse payload for one vault: resolve the vault's store, best-effort
/// freshen, then enumerate every note.
async fn overview(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
) -> Result<Json<OverviewDto>, ApiError> {
    let store = state.store_for(&vault).await?;
    // Best-effort: a stale probe failure must not fail the page — serve the current
    // index and let health surface sync state. On a FIRST access `store_for` just
    // synced, so this probe is a no-op (the index is fresh); on a cached access it is
    // the normal staleness check — so it is not redundant, do not remove it.
    let _ = store.refresh_if_stale().await;
    let records = store.list_records()?;
    let mut incoming = incoming_relations_map(&records);
    let mut notes: Vec<NoteSummaryDto> = records
        .iter()
        .map(|record| {
            let rels = incoming.remove(&record.note_id).unwrap_or_default();
            row_from(record, rels)
        })
        .collect();
    sort_rows(&mut notes);
    Ok(Json(OverviewDto {
        team: store.team().to_owned(),
        note_count: notes.len(),
        semantic: store.is_semantic(),
        notes,
    }))
}

/// Browse or search. With `q` present the rows are recall-ranked; otherwise they
/// are the enumeration filtered in-memory by `type`/`repo`/`tag`.
async fn list_notes(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<NotesDto>, ApiError> {
    let store = state.store_for(&vault).await?;
    let _ = store.refresh_if_stale().await;
    let filter = RowFilter::from_params(&params);
    let dto = if let Some(query) = non_empty(params.get("q")) {
        search_rows(&store, query, &filter).await?
    } else {
        let notes = filter_rows(&store, &filter)?;
        NotesDto {
            total: notes.len(),
            notes,
        }
    };
    Ok(Json(dto))
}

/// One entry on a vault's repos page: a repo (the `global` sentinel for team-wide
/// notes) and its live-note count. Body-free — the repos page is pure navigation, so
/// like [`NoteSummaryDto`] it never carries a summary or body.
#[derive(Serialize)]
struct RepoRow {
    repo: String,
    count: usize,
}

/// The repos-drill-down payload for one vault.
#[derive(Serialize)]
struct ReposDto {
    repos: Vec<RepoRow>,
}

/// List the distinct repos in a vault with their live-note counts — the middle level
/// of the Vault → Repos → Notes drill-down. `global` is the team-wide bucket (notes
/// scoped to no repo). Ordering is `global` first, then most-populated repos, then
/// name, so the busiest repos surface without scanning.
///
/// Reuses [`repo_to_dto`] for the group key so a row's `repo` is byte-identical to the
/// value `list_notes`'s `?repo=` filter expects — the page can hand it straight back.
async fn list_repos(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
) -> Result<Json<ReposDto>, ApiError> {
    let store = state.store_for(&vault).await?;
    let _ = store.refresh_if_stale().await;
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for record in &store.list_records()? {
        *counts.entry(repo_to_dto(&record.scope.repo)).or_default() += 1;
    }
    let mut repos: Vec<RepoRow> = counts
        .into_iter()
        .map(|(repo, count)| RepoRow { repo, count })
        .collect();
    // `global` pinned first, then count descending, then name — a total order, so the
    // list is stable across calls (BTreeMap already gave us name order to break ties).
    repos.sort_by(|a, b| {
        (b.repo == "global")
            .cmp(&(a.repo == "global"))
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.repo.cmp(&b.repo))
    });
    Ok(Json(ReposDto { repos }))
}

/// The `repo`/`type`/`tag` filters of a notes request, parsed once so browse
/// ([`filter_rows`]) and search ([`search_rows`]) narrow rows identically. An
/// absent or empty parameter matches everything.
struct RowFilter<'a> {
    /// Parsed by the MCP `recall` path's own parser (trims, maps `global` to the
    /// team-wide scope), so the UI and the tool agree on what a repo filter means.
    repo: Option<RepoScope>,
    note_type: Option<&'a str>,
    tag: Option<&'a str>,
}

impl<'a> RowFilter<'a> {
    fn from_params(params: &'a HashMap<String, String>) -> Self {
        Self {
            repo: non_empty(params.get("repo"))
                .map(|name| hippius_mem::server::parse_repo(Some(name))),
            note_type: non_empty(params.get("type")),
            tag: non_empty(params.get("tag")),
        }
    }

    fn matches(&self, record: &IndexRecord) -> bool {
        self.repo
            .as_ref()
            .is_none_or(|want| record.scope.repo == *want)
            && self
                .note_type
                .is_none_or(|want| record.note_type.to_string() == want)
            && self.tag.is_none_or(|want| record.tags.contains(want))
    }
}

/// Enumerate every note matching `filter`, newest first.
fn filter_rows(
    store: &MemoryStore,
    filter: &RowFilter<'_>,
) -> Result<Vec<NoteSummaryDto>, ApiError> {
    let records = store.list_records()?;
    let mut incoming = incoming_relations_map(&records);
    let mut rows: Vec<NoteSummaryDto> = records
        .iter()
        .filter(|record| filter.matches(record))
        .map(|record| {
            let rels = incoming.remove(&record.note_id).unwrap_or_default();
            row_from(record, rels)
        })
        .collect();
    sort_rows(&mut rows);
    Ok(rows)
}

/// Rank the notes matching `filter` against `query`, best first, keeping at most
/// [`DEFAULT_LIST_K`] and reporting how many matched in all.
///
/// Ranks across every repo of the vault ([`MemoryStore::recall_all_repos`]) with no
/// cut, applies `filter`, and only then keeps the top rows. Cutting first would let
/// notes outside the filter (team-global notes outranking a selected repo's, say)
/// fill the page and hide matches the same browse lists. The ranking spans the
/// whole vault even with a repo selected, so its term weights come from the vault
/// and the order can differ slightly from an agent's repo-scoped `recall`.
///
/// Recall returns body-free [`Pointer`](hippius_mem_core::Pointer)s that lack
/// `note_type`/`tags`, so each ranked hit is joined back to its [`IndexRecord`]
/// (via a one-shot `list_records` map) to fill the full browse row — the search
/// and browse paths therefore yield identical row shapes.
async fn search_rows(
    store: &Arc<MemoryStore>,
    query: &str,
    filter: &RowFilter<'_>,
) -> Result<NotesDto, ApiError> {
    let records = store.list_records()?;
    let mut incoming = incoming_relations_map(&records);
    let by_id: BTreeMap<NoteId, IndexRecord> = records
        .into_iter()
        .map(|record| (record.note_id, record))
        .collect();
    let text = query.to_owned();
    let store = Arc::clone(store);
    // Recall is synchronous CPU work — a keyword scan over every note always, plus an ONNX
    // query embedding under `--features embeddings` — so it runs on the blocking
    // pool, never on an async worker (mirrors `server.rs::logic_recall`).
    // Outer `?`: a JoinError (panic / shutdown) becomes `ApiError::Recall`; inner
    // `?`: the recall's own `MemError` propagates via `From`.
    let result = tokio::task::spawn_blocking(move || store.recall_all_repos(&text, usize::MAX))
        .await
        .map_err(|_| ApiError::Recall)??;
    // Browse enumerates every match, while search keeps the top `DEFAULT_LIST_K`.
    let matched: Vec<&IndexRecord> = result
        .pointers
        .iter()
        .filter_map(|pointer| by_id.get(&pointer.note_id))
        .filter(|record| filter.matches(record))
        .collect();
    Ok(NotesDto {
        total: matched.len(),
        notes: matched
            .into_iter()
            .take(DEFAULT_LIST_K)
            .map(|record| {
                let rels = incoming.remove(&record.note_id).unwrap_or_default();
                row_from(record, rels)
            })
            .collect(),
    })
}

/// Detail drawer for one note: parse the id, freshen, then hydrate body +
/// version. This is the FAST path — one blob fetch + an index lookup — so opening
/// a note to read it is instant. The op history is served separately by
/// [`get_note_history`] and loaded lazily, because it re-reads the whole op-log.
async fn get_note(
    State(state): State<DashboardState>,
    Path((vault, id)): Path<(String, String)>,
) -> Result<Json<NoteDetailDto>, ApiError> {
    // Resolve the vault BEFORE parsing the id so an unknown vault is a 404 even when
    // the id is also malformed — the vault is the outer resource.
    let store = state.store_for(&vault).await?;
    let note_id: NoteId = id
        .parse()
        .map_err(|err: ParseNoteIdError| ApiError::BadRequest(err.to_string()))?;
    let _ = store.refresh_if_stale().await;
    // `hydrate_with_version` errors `MemError::NotFound` for an unindexed id,
    // which `From` maps to a 404, and pairs the note body with the exact
    // verified `cid` from the same lookup. Not `get`: browsing the dashboard is
    // not a use that should append a `Reinforce` op while the request waits.
    let (note, cid) = store.hydrate_with_version(note_id).await?;
    let version = cid.to_hex();
    let mut relations: Vec<RelationDto> = store
        .incoming_relations_for(note_id)?
        .into_iter()
        .filter_map(|r| {
            let rel_name = link_rel_name(r.rel)?;
            Some(RelationDto {
                rel: rel_name.to_owned(),
                from: r.from.to_string(),
            })
        })
        .collect();
    relations.sort();
    relations.dedup();
    Ok(Json(detail_from(&note, version, relations)))
}

/// The op history + audit proofs for one note, loaded lazily by the drawer's
/// "audit trail" section.
///
/// Separated from [`get_note`] on purpose: [`MemoryStore::history`] reads and
/// crypto-verifies the ENTIRE op-log and every anchor record to reconstruct one
/// note's ~handful of ops — seconds of gateway I/O. Keeping it off the note-open
/// path means reading a note never pays for the audit trail; you pay only when you
/// ask to see it.
async fn get_note_history(
    State(state): State<DashboardState>,
    Path((vault, id)): Path<(String, String)>,
) -> Result<Json<NoteHistoryDto>, ApiError> {
    let store = state.store_for(&vault).await?;
    let note_id: NoteId = id
        .parse()
        .map_err(|err: ParseNoteIdError| ApiError::BadRequest(err.to_string()))?;
    // `history` reads the op-log directly and yields an empty history for an unknown
    // note rather than erroring, so an unknown-but-well-formed id returns an empty
    // trail rather than a 404 — matching the tool's contract.
    let history = store.history(note_id).await?;
    Ok(Json(history_from(&history)))
}

/// One hydrated taste profile row returned by `GET /api/vaults/{vault}/taste`
/// and `POST /api/vaults/{vault}/taste`.
#[derive(Serialize, Deserialize)]
struct DashboardTasteDto {
    id: String,
    topic: String,
    repo: String,
    summary: String,
    body: String,
    version: String,
    author: String,
    updated: i64,
    #[serde(default)]
    duplicates: usize,
}

/// Body of `POST /api/vaults/{vault}/taste` (create or replace a taste profile).
#[derive(Deserialize)]
struct SaveTasteRequest {
    topic: String,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    body: String,
    #[serde(default)]
    expected_version: Option<String>,
    /// Set by "Create profile": refuse instead of replacing a profile that
    /// already exists for this topic and scope (the browser cannot see
    /// aliases such as `rs` for `rust`, or a teammate's profile made since
    /// the list loaded).
    #[serde(default)]
    create_only: bool,
}

/// Body of `POST /api/vaults/{vault}/taste/decide` (owner only).
#[derive(Deserialize)]
struct DecideTasteRequest {
    /// The proposal id from `GET /api/vaults/{vault}/taste/proposals`.
    id: String,
    /// `"accept"` or `"deny"`.
    decision: String,
    /// Picks one change of a `direct_write` entry.
    #[serde(default)]
    rule: Option<String>,
    /// Required for a deny: the proposer reads it.
    #[serde(default)]
    reason: Option<String>,
    /// The proposal's `version` as listed: the decision is refused when the
    /// proposal changed since.
    #[serde(default)]
    version: Option<String>,
}

/// List every live, non-superseded taste profile across the entire vault
/// (team-global plus every repository override), hydrated with full bodies and
/// version tokens for editing in the Taste tab.
///
/// Only owner-signed versions are listed (see
/// [`hippius_mem_core::taste_governance`]): a teammate's unsanctioned edit or
/// profile shows under `GET .../taste/proposals` instead.
async fn list_taste(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
) -> Result<Json<Vec<DashboardTasteDto>>, ApiError> {
    let store = state.store_for(&vault).await?;
    let _ = store.refresh_if_stale().await;
    let records = store.list_records()?;
    let view = match store.taste_authority().await {
        Ok(view) => view,
        Err(err) => {
            tracing::warn!(%err, "dashboard taste view unavailable; using the index alone");
            Arc::new(match store.taste_owner() {
                Some(owner) => TasteAuthority::index_only(&records, owner),
                None => TasteAuthority::open(),
            })
        }
    };
    let taste = view.taste_records(&records);

    // Scope-aware superseding: a Global note is demoted only by a Global
    // superseder, and a Repo(r) note is demoted by a superseder in Repo(r) or
    // Global (matching `taste_records_in_scope` and `render_brief`).
    let mut global_replaced: HashSet<NoteId> = HashSet::new();
    let mut repo_replaced: HashMap<String, HashSet<NoteId>> = HashMap::new();
    for record in taste {
        for link in &record.relations {
            if !link.rel.demotes_target() {
                continue;
            }
            match &record.scope.repo {
                RepoScope::Global => {
                    global_replaced.insert(link.to);
                }
                RepoScope::Repo(name) => {
                    repo_replaced
                        .entry(name.clone())
                        .or_default()
                        .insert(link.to);
                }
            }
        }
    }

    // Group by (topic, is_repo_override, repo_label) so topics sort
    // alphabetically with team-global first and repo overrides right beneath.
    let mut grouped: BTreeMap<(TasteTopic, bool, String), Vec<&IndexRecord>> = BTreeMap::new();
    for record in taste {
        let is_replaced = match &record.scope.repo {
            RepoScope::Global => global_replaced.contains(&record.note_id),
            RepoScope::Repo(name) => {
                global_replaced.contains(&record.note_id)
                    || repo_replaced
                        .get(name)
                        .is_some_and(|set| set.contains(&record.note_id))
            }
        };
        if is_replaced {
            continue;
        }
        let Some(topic) = taste_topic_of(record) else {
            continue;
        };
        let is_repo = record.scope.repo != RepoScope::Global;
        let label = repo_to_dto(&record.scope.repo);
        grouped
            .entry((topic, is_repo, label))
            .or_default()
            .push(record);
    }

    let mut out = Vec::with_capacity(grouped.len());
    for ((topic, _, _), mut group) in grouped {
        group.sort_by(|a, b| {
            b.updated
                .as_millis()
                .cmp(&a.updated.as_millis())
                .then(a.note_id.cmp(&b.note_id))
        });
        let Some(&winner) = group.first() else {
            continue;
        };
        let note = match store.hydrate_record(winner).await {
            Ok(note) => note,
            Err(err) => {
                tracing::warn!(
                    note_id = %winner.note_id,
                    topic = %topic,
                    %err,
                    "dashboard taste hydration skipped unreadable profile"
                );
                continue;
            }
        };
        out.push(DashboardTasteDto {
            id: note.id.to_string(),
            topic: topic.to_string(),
            repo: repo_to_dto(&note.scope.repo),
            summary: note.summary,
            body: note.body,
            version: winner.cid.to_hex(),
            author: note.author.as_str().to_owned(),
            updated: note.updated.as_millis(),
            duplicates: group.len().saturating_sub(1),
        });
    }
    Ok(Json(out))
}

/// The taste governance state for the Taste tab: who the owner is, whether
/// this vault's identity is it, the changes waiting for review, recent
/// decisions, and the taste versions no owner signed.
async fn taste_proposals(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let store = state.store_for(&vault).await?;
    let _ = store.refresh_if_stale().await;
    let mut out =
        local_taste_call(&store, &vault, serde_json::json!({ "action": "proposals" })).await?;
    let list = local_taste_call(&store, &vault, serde_json::json!({ "action": "list" })).await?;
    if let Some(map) = out.as_object_mut() {
        for key in ["unsanctioned", "redacted", "former_founders"] {
            if let Some(value) = list.get(key) {
                map.insert(key.to_owned(), value.clone());
            }
        }
    }
    if let Some(map) = out.as_object_mut() {
        map.insert(
            "identity".to_owned(),
            serde_json::Value::String(store.author().as_str().to_owned()),
        );
    }
    Ok(Json(out))
}

/// The `taste` tool's read-only `consolidate` report for one profile
/// (`?topic=<topic>&repo=<global|name>`, `repo` defaulting to `global`), for
/// the Taste tab's "Check profile" button. Changes nothing.
async fn taste_consolidate(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let topic = non_empty(params.get("topic"))
        .ok_or_else(|| ApiError::BadRequest("`topic` is required".to_owned()))?;
    let topic = TasteTopic::parse(topic).map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let repo = non_empty(params.get("repo")).unwrap_or("global");
    let store = state.store_for(&vault).await?;
    let _ = store.refresh_if_stale().await;
    let out = local_taste_call(
        &store,
        &vault,
        serde_json::json!({ "action": "consolidate", "topic": topic.as_str(), "repo": repo }),
    )
    .await?;
    Ok(Json(out))
}

/// Accept or deny a taste proposal from the Taste tab (owner only; the
/// `taste` tool refuses anyone else).
async fn decide_taste(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
    Json(req): Json<DecideTasteRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let decision = req.decision.trim().to_ascii_lowercase();
    if decision != "accept" && decision != "deny" {
        return Err(ApiError::BadRequest(
            "decision must be `accept` or `deny`".to_owned(),
        ));
    }
    let mut payload = serde_json::Map::new();
    payload.insert("action".to_owned(), decision.into());
    payload.insert("id".to_owned(), req.id.trim().into());
    if let Some(rule) = req.rule.as_deref().filter(|r| !r.trim().is_empty()) {
        payload.insert("rule".to_owned(), rule.into());
    }
    if let Some(reason) = req.reason.as_deref().filter(|r| !r.trim().is_empty()) {
        payload.insert("reason".to_owned(), reason.into());
    }
    if let Some(version) = req.version.as_deref().filter(|v| !v.trim().is_empty()) {
        payload.insert("expected_version".to_owned(), version.trim().into());
    }
    let out = taste_write_call(&state, &vault, serde_json::Value::Object(payload)).await?;
    Ok(Json(out))
}

/// Run the `taste` tool in-process over `store`, the way the `serve` daemon's
/// `POST /call/taste` would, so a dashboard read or a daemon-less write gets
/// the same owner governance an agent does.
async fn local_taste_call(
    store: &Arc<MemoryStore>,
    vault: &str,
    arguments: serde_json::Value,
) -> Result<serde_json::Value, ApiError> {
    let (_tx, warm) = tokio::sync::watch::channel(true);
    let mut server = hippius_mem::server::MemoryServer::with_warmup(Arc::clone(store), warm);
    // Personal taste is listed and layered exactly as through the daemon.
    // Unit tests leave it unbound so they never touch this machine's state.
    if !cfg!(test)
        && let Some(personal) = crate::config::personal_taste_for(vault)
    {
        server = server.with_personal_taste(personal);
    }
    server
        .call_plain("taste", arguments)
        .await
        .map_err(|err| match err {
            hippius_mem::server::PlainCallError::Conflict(msg) => ApiError::Conflict(msg),
            hippius_mem::server::PlainCallError::Failed(msg) => ApiError::BadRequest(msg),
            hippius_mem::server::PlainCallError::UnknownTool => {
                ApiError::BadRequest("the taste tool is unavailable".to_owned())
            }
        })
}

/// Run a `taste` write: through the running loopback `serve` daemon when it
/// serves `vault` (so only one process appends to the author's op-log
/// chain), otherwise in-process under the local trial vault's writer lock.
async fn taste_write_call(
    state: &DashboardState,
    vault: &str,
    arguments: serde_json::Value,
) -> Result<serde_json::Value, ApiError> {
    let store = state.store_for(vault).await?;

    // Unit tests skip the daemon so they never reach a real one on this
    // machine; the daemon path itself is tested against a live router in
    // `http_mcp`.
    #[cfg(feature = "http-mcp")]
    if !cfg!(test)
        && let Some(target) = local_daemon_target()
        && let Some(out) = try_taste_call_via_daemon(target, vault, &arguments).await?
    {
        let _ = store.refresh_now().await;
        return Ok(out);
    }

    // Acquire the exclusive writer lock for local trial vaults before writing
    // directly, upholding the single-writer invariant against any concurrent
    // stdio MCP session.
    let _writer_lock = {
        let cfg_guard = state.cfg.read().unwrap_or_else(PoisonError::into_inner);
        let profile = cfg_guard
            .as_ref()
            .and_then(|c| c.all_profiles().into_iter().find(|p| p.name == vault));
        match profile.as_ref().map(TeamProfile::try_lock_vault_writer) {
            Some(Ok(VaultLockAttempt::Acquired(lock))) => Some(lock),
            Some(Ok(VaultLockAttempt::Held)) => {
                return Err(ApiError::Conflict(
                    "another local hippius-mem session holds the write lock for this vault; \
                     close it or start `hippius-mem serve` to edit taste profiles"
                        .to_owned(),
                ));
            }
            Some(Ok(VaultLockAttempt::NotLocal)) | None => None,
            Some(Err(err)) => return Err(ApiError::VaultUnavailable(err)),
        }
    };
    local_taste_call(&store, vault, arguments).await
}

/// Resolve the loopback `serve` daemon port, honoring `HIPPIUS_MEM_DAEMON_PORT`
/// when set (matching `stdio_proxy.rs`).
#[cfg(feature = "http-mcp")]
fn dashboard_daemon_port() -> u16 {
    std::env::var("HIPPIUS_MEM_DAEMON_PORT")
        .ok()
        .and_then(|raw| raw.trim().parse::<u16>().ok())
        .filter(|&port| port > 0)
        .unwrap_or(crate::setup::mcp::DEFAULT_HTTP_PORT)
}

/// Probe read-only `GET /teams` on the loopback daemon to confirm it is live
/// and serving `vault` before issuing any write.
#[cfg(feature = "http-mcp")]
async fn daemon_serves_vault(port: u16, token: String, vault: String) -> Result<bool, ApiError> {
    tokio::task::spawn_blocking(move || {
        let req = crate::daemon_client::Request {
            port,
            target: "/teams",
            body: None,
            read_timeout: Duration::from_secs(2),
        };
        let Ok((200, teams_body)) = crate::daemon_client::send(&req, &token) else {
            return false;
        };
        crate::daemon_client::parse_teams(&teams_body).is_ok_and(|teams| teams.contains(&vault))
    })
    .await
    .map_err(|_| ApiError::Recall)
}

/// Where the loopback `serve` daemon listens, and the bearer token to call it.
#[cfg(feature = "http-mcp")]
struct DaemonTarget {
    port: u16,
    token: String,
}

/// The local daemon's port and token, or `None` when there is no token file
/// (no daemon was ever installed for this user).
#[cfg(feature = "http-mcp")]
fn local_daemon_target() -> Option<DaemonTarget> {
    let token_path = crate::daemon_client::token_path(None);
    let token = crate::daemon_client::token(&token_path).ok()?;
    Some(DaemonTarget {
        port: dashboard_daemon_port(),
        token,
    })
}

/// Forward a dashboard taste call through the running loopback `serve`
/// daemon at `target` when that daemon is provably serving `vault`, so a live
/// daemon and the dashboard never create competing op-log writers under the
/// same identity.
///
/// Safety contract:
/// 1. First probes read-only `GET /teams`. Only when the daemon is
///    unreachable or `vault` is not in the daemon's team list does this return
///    `Ok(None)` to permit direct store fallback.
/// 2. Once `GET /teams` confirms the daemon owns `vault`, `POST /call/taste` is
///    authoritative: ANY failure (timeout, 500, 422, 401) returns `Err(ApiError)`
///    and NEVER falls back to a second local write (avoiding op-chain forks).
#[cfg(feature = "http-mcp")]
async fn try_taste_call_via_daemon(
    target: DaemonTarget,
    vault: &str,
    arguments: &serde_json::Value,
) -> Result<Option<serde_json::Value>, ApiError> {
    let DaemonTarget { port, token } = target;

    if !daemon_serves_vault(port, token.clone(), vault.to_owned()).await? {
        return Ok(None);
    }

    let payload_str = arguments.to_string();
    let target = format!(
        "/call/taste?team={}",
        crate::daemon_client::percent_encode(vault)
    );
    let result = tokio::task::spawn_blocking(move || {
        let req = crate::daemon_client::Request {
            port,
            target: &target,
            body: Some(&payload_str),
            read_timeout: Duration::from_secs(60),
        };
        crate::daemon_client::send(&req, &token)
    })
    .await
    .map_err(|_| ApiError::Recall)?;

    let (status, resp_body) = result.map_err(|err| {
        ApiError::DaemonError(format!(
            "the running `hippius-mem serve` daemon did not answer in time ({err}); \
             reload before retrying so you do not overwrite a completed write"
        ))
    })?;
    match status {
        200 => serde_json::from_str(&resp_body).map(Some).map_err(|err| {
            ApiError::DaemonError(format!("unexpected daemon taste response: {err}"))
        }),
        // `/call/{tool}` answers 409 for a stale `expected_version` or a
        // create-only write whose profile exists, and 422 for bad input.
        409 => Err(ApiError::Conflict(resp_body.trim().to_owned())),
        422 => Err(ApiError::BadRequest(resp_body.trim().to_owned())),
        other => Err(ApiError::DaemonError(format!(
            "the running `hippius-mem serve` daemon answered HTTP {other}: {}",
            resp_body.trim()
        ))),
    }
}

/// Create or update a living taste profile from the Dashboard Taste tab.
///
/// Runs the `taste` tool's `set`, so the owner's save is applied while a
/// teammate's becomes proposals: the answer is the saved profile
/// ([`DashboardTasteDto`]) or the tool's result with `outcome: "proposed"`.
async fn save_taste(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
    Json(req): Json<SaveTasteRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let topic =
        TasteTopic::parse(&req.topic).map_err(|err| ApiError::BadRequest(err.to_string()))?;
    if req.body.trim().is_empty() {
        return Err(ApiError::BadRequest("body must not be empty".to_owned()));
    }
    // Same rule as every MCP tool, so `Global` names the same scope here as
    // in `taste get repo=Global`.
    let write_scope = hippius_mem::server::parse_repo(req.repo.as_deref());
    let summary = req
        .summary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let expected_version = req
        .expected_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(hex) = expected_version {
        Blake3Hash::from_hex(hex)
            .map_err(|err| ApiError::BadRequest(format!("invalid expected_version: {err}")))?;
    }

    let mut payload = serde_json::Map::new();
    payload.insert("action".to_owned(), "set".into());
    payload.insert("topic".to_owned(), topic.as_str().into());
    payload.insert("repo".to_owned(), repo_to_dto(&write_scope).into());
    payload.insert("body".to_owned(), req.body.into());
    if let Some(summary) = summary {
        payload.insert("summary".to_owned(), summary.into());
    }
    if let Some(version) = expected_version {
        payload.insert("expected_version".to_owned(), version.into());
    }
    if req.create_only {
        payload.insert("create_only".to_owned(), true.into());
    }
    let out = taste_write_call(&state, &vault, serde_json::Value::Object(payload)).await?;
    match out.get("profile") {
        Some(profile) => {
            let dto: DashboardTasteDto = serde_json::from_value(profile.clone())
                .map_err(|err| ApiError::BadRequest(format!("malformed taste profile: {err}")))?;
            let value = serde_json::to_value(dto)
                .map_err(|err| ApiError::BadRequest(format!("malformed taste profile: {err}")))?;
            Ok(Json(value))
        }
        None => Ok(Json(out)),
    }
}

/// Project a hydrated [`Note`] onto the detail DTO (no history — see
/// [`NoteDetailDto`]).
fn detail_from(note: &Note, version: String, relations: Vec<RelationDto>) -> NoteDetailDto {
    NoteDetailDto {
        id: note.id.to_string(),
        note_type: note.note_type.to_string(),
        repo: repo_to_dto(&note.scope.repo),
        author: note.author.as_str().to_owned(),
        created: note.created.as_millis(),
        updated: note.updated.as_millis(),
        tags: note.tags.iter().cloned().collect(),
        summary: note.summary.clone(),
        body: note.body.clone(),
        version,
        relations,
    }
}

/// Project the core [`NoteHistory`] onto the compact drawer DTO.
fn history_from(history: &NoteHistory) -> NoteHistoryDto {
    NoteHistoryDto {
        tombstoned: history.tombstoned,
        redacted: history.redacted,
        links: history.links.iter().map(NoteId::to_string).collect(),
        entries: history.entries.iter().map(entry_from).collect(),
    }
}

/// Project one core [`HistoryEntry`] onto its drawer row, reducing the anchor
/// proof to a committed/pending boolean.
fn entry_from(entry: &HistoryEntry) -> HistoryEntryRow {
    HistoryEntryRow {
        author: entry.author.as_str().to_owned(),
        lamport: entry.lamport,
        kind: entry.kind.as_str().to_owned(),
        anchored: entry.anchor.is_some(),
    }
}

/// Health panel for one vault: team, retrieval mode, sync freshness, and note count.
async fn health(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
) -> Result<Json<HealthDto>, ApiError> {
    let store = state.store_for(&vault).await?;
    // The dashboard calls this to ask "is there anything new?", so it always
    // probes: `refresh_if_stale` would skip inside the window every other route
    // just opened and answer without looking. A failed probe is an error, so the
    // page can say the check failed instead of showing a stale index as synced.
    let synced = store.refresh_now().await.inspect_err(|error| {
        tracing::error!(vault, %error, "dashboard sync check failed");
    })?;
    let note_count = store.indexed_count()?;
    Ok(Json(HealthDto {
        team: store.team().to_owned(),
        semantic: store.is_semantic(),
        synced,
        note_count,
    }))
}

/// The "This week" report panel for one vault: reuse leaders (all-time) plus
/// windowed activity over the default 7-day span, computed by the exact same
/// [`build_report`] the `report` CLI subcommand (`crate::report::run`)
/// renders to markdown.
///
/// Serves the core [`TeamReport`] directly rather than a dashboard-local DTO
/// (unlike every other route here): the CLI and this endpoint must never
/// silently diverge on a NUMBER, so both wrap the identical aggregation with
/// no re-derivation in either layer — see `crate::report`'s module docs.
async fn report(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
) -> Result<Json<TeamReport>, ApiError> {
    let store = state.store_for(&vault).await?;
    let _ = store.refresh_if_stale().await;
    let window =
        crate::report::window_since(std::time::SystemTime::now(), crate::report::DEFAULT_SINCE);
    let report = build_report(&store, window).await?;
    Ok(Json(report))
}

// The enclosing `mod dashboard` is itself `#[cfg(feature = "dashboard")]` in
// main.rs, so `feature = "dashboard"` is already guaranteed inside this file;
// a plain `#[cfg(test)]` here is equivalent (and canonical for tooling).
#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "tests assert on in-memory fixtures where construction cannot fail"
    )]
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
    )]

    use std::collections::{BTreeSet, HashMap};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::response::Response;
    use hippius_mem_core::{
        BlobStore, HashEmbedder, InMemoryIndex, MemError, MemoryBlobStore, MemoryStore,
        NetworkPrefix, NoopAnchor, NoteId, NoteType, OpLogStore, RecallInput, RememberInput,
        RepoScope, SecretKey, Signer, Sr25519Signer,
    };
    use tower::ServiceExt;

    use crate::config::{Config, StorageBackend, TeamProfile, VaultLockAttempt};

    use std::ffi::OsStr;
    use std::path::PathBuf;

    use super::{
        ApiError, BoundVault, BrowserEnv, DashboardState, SESSION_TTL, browser_command,
        generate_token, global_config_path, host_is_loopback, is_headless, is_loopback_addr,
        listen_url, log_browser_opened, log_listening, origin_is_loopback, parse_args, router,
        tokens_equal,
    };

    #[test]
    fn generate_token_is_thirty_two_lowercase_hex_and_unique() {
        let a = generate_token().unwrap();
        let b = generate_token().unwrap();
        assert_eq!(
            a.len(),
            32,
            "16 CSPRNG bytes hex-encode to exactly 32 chars"
        );
        assert!(
            !a.is_empty(),
            "router's debug_assert rejects an empty token"
        );
        assert!(
            a.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "token must be lowercase hex so bootstrap URLs stay URL-safe: {a}"
        );
        // Two independent CSPRNG draws over 128 bits collide with negligible
        // probability, so inequality confirms the token is drawn per call, not fixed.
        assert_ne!(a, b, "each launch must draw a fresh token");
    }

    /// Anchor threshold high enough that the token tests never trip anchoring;
    /// mirrors the fixture in `src/server.rs`'s test module.
    const ANCHOR_THRESHOLD: usize = 16;

    /// An in-memory `MemoryStore` named "test-team" — the vault the route tests
    /// pre-seed into `DashboardState::stores` so `store_for` hits the cache and
    /// never builds from config/S3.
    fn test_store() -> Arc<MemoryStore> {
        test_store_over(Arc::new(MemoryBlobStore::default()))
    }

    fn test_store_over(blob: Arc<dyn BlobStore>) -> Arc<MemoryStore> {
        let index = Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default())));
        let key = SecretKey::from_bytes([7u8; 32]);
        let oplog = OpLogStore::new(blob.clone());
        let signer: Arc<dyn Signer> = Arc::new(
            Sr25519Signer::from_seed_with_prefix(&[5u8; 32], NetworkPrefix::HIPPIUS)
                .expect("valid test seed"),
        );
        Arc::new(MemoryStore::new(
            blob,
            index,
            oplog,
            Arc::new(NoopAnchor),
            signer,
            std::collections::BTreeMap::from([(0_u64, key)]),
            0,
            "test-team".to_owned(),
            ANCHOR_THRESHOLD,
        ))
    }

    /// A minimal config whose sole profile is named "test-team". Route tests never
    /// build from it (the store is pre-seeded into the map), so the credentials stay
    /// empty; it exists only so `all_profiles()` / `store_for` can resolve the vault
    /// name. Relies on `Config: Default` (required by its `#[serde(default)]`).
    fn test_cfg() -> Config {
        let mut cfg = Config::default();
        cfg.team = "test-team".to_owned();
        cfg
    }

    /// Build a multi-vault state with the "test-team" vault pre-seeded and marked
    /// current. Token-only tests use this via [`test_state`]; seeding tests use
    /// [`test_state_seeded`] to also get the store `Arc`.
    fn test_state(token: &str) -> DashboardState {
        test_state_seeded(token).0
    }

    /// Like [`test_state`] but also returns the store `Arc` so a test can `seed`
    /// notes into the very instance the vault-scoped routes read.
    fn test_state_seeded(token: &str) -> (DashboardState, Arc<MemoryStore>) {
        let store = test_store();
        let mut stores = HashMap::new();
        stores.insert(
            "test-team".to_owned(),
            BoundVault {
                store: Arc::clone(&store),
                // In-memory fixture, not a local vault on disk: no liveness
                // flock to hold.
                _liveness: None,
            },
        );
        let state = DashboardState {
            cfg: Arc::new(std::sync::RwLock::new(Some(test_cfg()))),
            token: Arc::from(token),
            bootstrap: Arc::new(Mutex::new(None)),
            last_active: Arc::new(Mutex::new(Instant::now())),
            stores: Arc::new(tokio::sync::Mutex::new(stores)),
            current_vault: Arc::new(std::sync::RwLock::new(Some("test-team".to_owned()))),
            prefer_setup_mode: false,
            handoff: Arc::new(Mutex::new(None)),
            last_setup: Arc::new(Mutex::new(None)),
            shutdown: Arc::new(tokio::sync::Notify::new()),
        };
        (state, store)
    }

    #[tokio::test]
    async fn missing_token_is_unauthorized() {
        let app = router(test_state("secret-token"));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/vaults/test-team/overview")
                    .header("host", "127.0.0.1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn correct_token_is_authorized() {
        let app = router(test_state("secret-token"));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/vaults/test-team/overview")
                    .header("host", "127.0.0.1")
                    .header("x-dashboard-token", "secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn wrong_token_is_unauthorized() {
        let app = router(test_state("secret-token"));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/vaults/test-team/overview")
                    .header("host", "127.0.0.1")
                    .header("x-dashboard-token", "not-the-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn header_token_is_authorized() {
        let app = router(test_state("secret-token"));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/vaults/test-team/overview")
                    .header("host", "127.0.0.1")
                    .header("x-dashboard-token", "secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn missing_host_is_rejected() {
        let app = router(test_state("secret-token"));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/vaults")
                    .header("x-dashboard-token", "secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn non_loopback_host_is_rejected() {
        let app = router(test_state("secret-token"));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/vaults")
                    .header("host", "evil.example")
                    .header("x-dashboard-token", "secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn query_token_on_an_api_route_is_unauthorized() {
        let app = router(test_state("secret-token"));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/vaults?t=secret-token")
                    .header("host", "127.0.0.1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn tokens_equal_rejects_prefix_and_length_mismatch() {
        assert!(tokens_equal("abcd", "abcd"));
        assert!(!tokens_equal("abcd", "abce"));
        assert!(!tokens_equal("abcd", "abc"));
        assert!(!tokens_equal("abcd", "abcde"));
    }

    #[test]
    fn host_is_loopback_accepts_any_numeric_port_on_loopback() {
        assert!(host_is_loopback("127.0.0.1"));
        assert!(host_is_loopback("127.0.0.1:3847"));
        assert!(
            host_is_loopback("127.0.0.1:9999"),
            "SSH -L remapped local port must still pass"
        );
        assert!(host_is_loopback("localhost"));
        assert!(host_is_loopback("LOCALHOST:8123"));
        assert!(host_is_loopback("[::1]"));
        assert!(host_is_loopback("[::1]:8123"));
        assert!(host_is_loopback("::1"));
        assert!(!host_is_loopback("evil.example"));
        assert!(!host_is_loopback("localhost.evil.example"));
        assert!(!host_is_loopback("127.0.0.1:notaport"));
        assert!(!host_is_loopback("[::1]:notaport"));
        assert!(!host_is_loopback("[::1]:70000"));
    }

    #[tokio::test]
    async fn router_accepts_localhost_and_ipv6_loopback_hosts_and_rejects_evil() {
        for ok_host in ["localhost:8123", "[::1]:8123", "127.0.0.1:8123"] {
            let app = router(test_state("secret-token"));
            let resp = app
                .oneshot(
                    Request::builder()
                        .uri("/api/vaults")
                        .header("host", ok_host)
                        .header("x-dashboard-token", "secret-token")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "host `{ok_host}` must succeed"
            );
        }

        let app = router(test_state("secret-token"));
        let evil = app
            .oneshot(
                Request::builder()
                    .uri("/api/vaults")
                    .header("host", "evil.example")
                    .header("x-dashboard-token", "secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(evil.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn origin_is_loopback_accepts_any_numeric_port_on_loopback() {
        assert!(origin_is_loopback("http://127.0.0.1"));
        assert!(origin_is_loopback("http://127.0.0.1:8080"));
        assert!(origin_is_loopback("http://localhost"));
        assert!(origin_is_loopback("http://localhost:8080"));
        assert!(origin_is_loopback("http://[::1]"));
        assert!(origin_is_loopback("http://[::1]:8080"));
        assert!(!origin_is_loopback("http://evil.example"));
        assert!(!origin_is_loopback("http://localhost.evil.example"));
        assert!(!origin_is_loopback("https://127.0.0.1:8080"));
        assert!(!origin_is_loopback(""));
        assert!(!origin_is_loopback("null"));
    }

    #[test]
    fn is_loopback_addr_accepts_v4_loopback_only() {
        assert!(is_loopback_addr("127.0.0.1:9".parse().unwrap()));
        assert!(!is_loopback_addr("0.0.0.0:9".parse().unwrap()));
        assert!(!is_loopback_addr("8.8.8.8:9".parse().unwrap()));
    }

    fn test_state_with_bootstrap(session: &str, boot: &str) -> DashboardState {
        let mut state = test_state(session);
        state.bootstrap = Arc::new(Mutex::new(Some(Arc::from(boot))));
        state
    }

    fn host_get(uri: &str) -> Request<Body> {
        Request::builder()
            .uri(uri)
            .header("host", "127.0.0.1")
            .body(Body::empty())
            .unwrap()
    }

    fn host_get_cookie(uri: &str, cookie: &str) -> Request<Body> {
        Request::builder()
            .uri(uri)
            .header("host", "127.0.0.1")
            .header("cookie", cookie)
            .body(Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn bootstrap_sets_session_cookie_and_redirects() {
        let state = test_state_with_bootstrap("session-tok", "boot-tok");
        let app = router(state);
        let resp = app.oneshot(host_get("/?t=boot-tok")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(resp.headers().get("location").unwrap(), "/");
        let cookie = resp.headers().get("set-cookie").unwrap().to_str().unwrap();
        assert!(cookie.contains("hippius_dashboard=session-tok"));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(
            !cookie.contains("boot-tok"),
            "bootstrap must not become the cookie"
        );
    }

    #[tokio::test]
    async fn bootstrap_replay_is_unauthorized_without_cookie_but_redirects_with_valid_cookie() {
        let state = test_state_with_bootstrap("session-tok", "boot-tok");
        let first = router(state.clone())
            .oneshot(host_get("/?t=boot-tok"))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::SEE_OTHER);

        // Without the session cookie, a replay of `/?t=boot-tok` fails closed (401).
        let unauth = router(state.clone())
            .oneshot(host_get("/?t=boot-tok"))
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Re-clicking `/?t=boot-tok` in the already-authenticated browser redirects to `/`.
        let reclick = router(state.clone())
            .oneshot(host_get_cookie(
                "/?t=boot-tok",
                "hippius_dashboard=session-tok",
            ))
            .await
            .unwrap();
        assert_eq!(reclick.status(), StatusCode::SEE_OTHER);
        assert_eq!(reclick.headers().get("location").unwrap(), "/");

        // Once the session expires, even a request carrying the cookie gets 401.
        *state.last_active.lock().unwrap() = Instant::now()
            .checked_sub(SESSION_TTL + Duration::from_secs(1))
            .expect("session TTL fits in Instant");
        let expired = router(state)
            .oneshot(host_get_cookie(
                "/?t=boot-tok",
                "hippius_dashboard=session-tok",
            ))
            .await
            .unwrap();
        assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn cookie_authenticates_after_bootstrap() {
        let state = test_state_with_bootstrap("session-tok", "boot-tok");
        let app = router(state);
        let resp = app
            .oneshot(host_get_cookie(
                "/api/vaults",
                "hippius_dashboard=session-tok",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn html_and_api_responses_carry_security_headers() {
        let app = router(test_state("secret-token"));
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/vaults")
                    .header("host", "127.0.0.1")
                    .header("x-dashboard-token", "secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("referrer-policy").unwrap(),
            "no-referrer"
        );
        assert_eq!(
            resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
        let csp = resp
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("default-src 'none'"));
        assert!(!csp.contains("unsafe-inline"));
        assert!(resp.headers().get("permissions-policy").is_some());
    }

    fn assert_security_headers(resp: &Response) {
        assert_eq!(
            resp.headers().get("referrer-policy").unwrap(),
            "no-referrer"
        );
        assert_eq!(
            resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
        assert!(resp.headers().get("content-security-policy").is_some());
        assert!(resp.headers().get("permissions-policy").is_some());
    }

    #[tokio::test]
    async fn unauthorized_and_forbidden_responses_carry_security_headers() {
        let app = router(test_state("secret-token"));
        let unauthorized = app
            .oneshot(
                Request::builder()
                    .uri("/api/vaults")
                    .header("host", "127.0.0.1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
        assert_security_headers(&unauthorized);

        let app = router(test_state("secret-token"));
        let forbidden = app
            .oneshot(
                Request::builder()
                    .uri("/api/vaults")
                    .header("host", "evil.example")
                    .header("x-dashboard-token", "secret-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        assert_security_headers(&forbidden);
    }

    #[tokio::test]
    async fn html_csp_nonce_is_substituted_and_matches_header() {
        let app = router(test_state("t"));
        let resp = app.oneshot(get_req("/")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let csp = resp
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        let nonce = csp
            .split("script-src 'nonce-")
            .nth(1)
            .and_then(|rest| rest.split('\'').next())
            .expect("CSP must name a script-src nonce");
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let html = std::str::from_utf8(&bytes).unwrap();
        assert!(
            !html.contains("__CSP_NONCE__"),
            "placeholder must be replaced"
        );
        assert!(html.contains(&format!("nonce=\"{nonce}\"")));
        assert!(html.contains("session expired or missing — re-run hippius-mem dashboard"));
    }

    #[tokio::test]
    async fn expired_session_is_unauthorized() {
        let state = test_state("t");
        *state.last_active.lock().unwrap() = Instant::now()
            .checked_sub(SESSION_TTL + Duration::from_secs(1))
            .expect("session TTL fits in Instant");
        let app = router(state);
        let resp = app.oneshot(get_req("/api/vaults")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn authenticated_request_slides_session_ttl_forward() {
        let state = test_state("t");
        let window = SESSION_TTL
            .checked_sub(Duration::from_secs(5))
            .expect("SESSION_TTL exceeds 5s");
        let older_active = Instant::now().checked_sub(window).expect("fits in Instant");
        *state.last_active.lock().unwrap() = older_active;

        // Unauthenticated requests must NOT refresh `last_active`.
        let unauth = router(state.clone())
            .oneshot(host_get("/api/vaults"))
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(*state.last_active.lock().unwrap(), older_active);

        // Authenticated request slides `last_active` forward and refreshes cookie Max-Age.
        let ok = router(state.clone())
            .oneshot(host_get_cookie("/api/vaults", "hippius_dashboard=t"))
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert!(
            *state.last_active.lock().unwrap() > older_active,
            "authenticated request must slide last_active forward"
        );
        let set_cookie = ok.headers().get("set-cookie").unwrap().to_str().unwrap();
        assert!(set_cookie.contains("Max-Age=1800"));
    }

    #[tokio::test]
    async fn cookie_auth_succeeds_even_when_shadowed_by_stale_cross_port_cookie() {
        let state = test_state("session-tok");
        let resp = router(state)
            .oneshot(host_get_cookie(
                "/api/vaults",
                "hippius_dashboard=stale-other-port; other=1; hippius_dashboard=session-tok",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn sec_fetch_site_blocks_cross_port_csrf_and_allows_same_origin_or_absent() {
        for blocked in ["same-site", "cross-site"] {
            let resp = router(test_state("t"))
                .oneshot(
                    Request::builder()
                        .uri("/api/vaults")
                        .header("host", "127.0.0.1")
                        .header("x-dashboard-token", "t")
                        .header("sec-fetch-site", blocked)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "Sec-Fetch-Site: {blocked} must be rejected on /api/*"
            );
        }

        for allowed in ["same-origin", "none"] {
            let resp = router(test_state("t"))
                .oneshot(
                    Request::builder()
                        .uri("/api/vaults")
                        .header("host", "127.0.0.1")
                        .header("x-dashboard-token", "t")
                        .header("sec-fetch-site", allowed)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "Sec-Fetch-Site: {allowed} must succeed"
            );
        }
    }

    #[tokio::test]
    async fn post_without_origin_is_forbidden() {
        let app = router(test_state("t"));
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vaults/test-team/refresh")
                    .header("host", "127.0.0.1")
                    .header("x-dashboard-token", "t")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn post_with_non_loopback_origin_is_forbidden() {
        let app = router(test_state("t"));
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/vaults/test-team/refresh")
                    .header("host", "127.0.0.1")
                    .header("origin", "http://evil.example")
                    .header("x-dashboard-token", "t")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    fn capture_tracing(f: impl FnOnce()) -> String {
        use std::io::{self, Write};

        #[derive(Clone)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl Write for Buf {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf(Arc::new(Mutex::new(Vec::new())));
        let subscriber = crate::logging::Subscriber::new(
            crate::logging::Filter::at_least(tracing::level_filters::LevelFilter::TRACE),
            buf.clone(),
        );
        tracing::subscriber::with_default(subscriber, f);
        String::from_utf8(buf.0.lock().unwrap().clone()).unwrap()
    }

    #[test]
    fn listen_and_open_success_logs_omit_the_bootstrap_token() {
        let token = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let logs = capture_tracing(|| {
            log_listening("hippius", 3847);
            log_browser_opened();
        });
        assert!(logs.contains("http://127.0.0.1:3847/"));
        assert!(
            !logs.contains("?t="),
            "success-path logs must not carry the bootstrap query: {logs}"
        );
        assert!(!logs.contains(token));
        assert_eq!(listen_url(3847), "http://127.0.0.1:3847/");
    }

    /// A session-authenticated GET for `uri`. Every data route is gated; tests
    /// send `Host: 127.0.0.1` and the session header (never `?t=`).
    fn get_req(uri: &str) -> Request<Body> {
        Request::builder()
            .uri(uri)
            .header("host", "127.0.0.1")
            .header("x-dashboard-token", "t")
            .body(Body::empty())
            .unwrap()
    }

    /// Decode a JSON response body. `usize::MAX` is safe here: the fixtures are
    /// tiny in-memory payloads, not untrusted network input.
    async fn json_body(resp: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// Seed one note through the PUBLIC ingestion path (`remember`), so the tests
    /// exercise what a real write puts in the index rather than a direct insert.
    async fn seed(store: &MemoryStore, note_type: NoteType, summary: &str) -> NoteId {
        seed_repo(store, note_type, RepoScope::Global, summary).await
    }

    /// Seed a note under a specific repo scope through the public `remember` path, so
    /// the repos-drill-down test exercises the real ingestion rather than a fixture
    /// insert.
    async fn seed_repo(
        store: &MemoryStore,
        note_type: NoteType,
        repo: RepoScope,
        summary: &str,
    ) -> NoteId {
        store
            .remember(RememberInput {
                force: false,
                note_type,
                repo,
                tags: BTreeSet::new(),
                summary: summary.to_owned(),
                body: format!("body of {summary}"),
            })
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn repos_lists_distinct_repos_with_counts_global_first() {
        let (state, store) = test_state_seeded("t");
        seed_repo(
            &store,
            NoteType::Gotcha,
            RepoScope::Repo("alpha".to_owned()),
            "a1",
        )
        .await;
        seed_repo(
            &store,
            NoteType::Decision,
            RepoScope::Repo("alpha".to_owned()),
            "a2",
        )
        .await;
        seed_repo(
            &store,
            NoteType::Reference,
            RepoScope::Repo("beta".to_owned()),
            "b1",
        )
        .await;
        seed_repo(&store, NoteType::Convention, RepoScope::Global, "g1").await;
        let app = router(state);

        let resp = app
            .oneshot(get_req("/api/vaults/test-team/repos?t=t"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;
        let repos = body["repos"].as_array().unwrap();

        // `global` pinned first, then count descending: alpha (2) before beta (1).
        let ordered: Vec<(&str, u64)> = repos
            .iter()
            .map(|r| (r["repo"].as_str().unwrap(), r["count"].as_u64().unwrap()))
            .collect();
        assert_eq!(ordered, vec![("global", 1), ("alpha", 2), ("beta", 1)]);
    }

    #[tokio::test]
    async fn overview_lists_seeded_notes() {
        let (state, store) = test_state_seeded("t");
        seed(&store, NoteType::Decision, "the first note").await;
        seed(&store, NoteType::Gotcha, "the second note").await;
        let app = router(state);

        let resp = app
            .oneshot(get_req("/api/vaults/test-team/overview?t=t"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;

        assert_eq!(body["note_count"], 2, "both seeded notes are counted");
        let notes = body["notes"].as_array().unwrap();
        assert_eq!(notes.len(), 2);
        let types: BTreeSet<&str> = notes
            .iter()
            .map(|n| n["note_type"].as_str().unwrap())
            .collect();
        assert_eq!(
            types,
            BTreeSet::from(["decision", "gotcha"]),
            "each row carries the note_type the browse filter needs"
        );
    }

    #[tokio::test]
    async fn list_notes_filters_by_type() {
        let (state, store) = test_state_seeded("t");
        seed(&store, NoteType::Decision, "a decision note").await;
        seed(&store, NoteType::Gotcha, "a gotcha note").await;
        let app = router(state);

        let resp = app
            .oneshot(get_req("/api/vaults/test-team/notes?t=t&type=gotcha"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;

        let notes = body["notes"].as_array().unwrap();
        assert_eq!(notes.len(), 1, "only the gotcha survives the type filter");
        assert_eq!(notes[0]["note_type"], "gotcha");
    }

    #[tokio::test]
    async fn get_note_returns_body_and_version() {
        let (state, store) = test_state_seeded("t");
        let id = seed(&store, NoteType::Decision, "a note with a body").await;
        let app = router(state);

        let resp = app
            .oneshot(get_req(&format!("/api/vaults/test-team/notes/{id}?t=t")))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;

        assert_eq!(body["id"], id.to_string());
        assert_eq!(body["body"], "body of a note with a body");
        // The version is the hex BLAKE3 of the ciphertext: 32 bytes -> 64 hex chars.
        assert_eq!(body["version"].as_str().unwrap().len(), 64);
        // The detail is the FAST path: it must NOT carry the history, which is now
        // fetched lazily from its own endpoint (re-reading the whole op-log).
        assert!(
            body.get("history").is_none(),
            "note detail must not include the op history: {body}"
        );
    }

    #[tokio::test]
    async fn note_history_endpoint_returns_the_op_trail() {
        let (state, store) = test_state_seeded("t");
        let id = seed(&store, NoteType::Decision, "a note").await;
        let app = router(state);

        let resp = app
            .oneshot(get_req(&format!(
                "/api/vaults/test-team/notes/{id}/history?t=t"
            )))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;

        let entries = body["entries"].as_array().expect("entries array");
        assert_eq!(entries.len(), 1, "one Remember op in the trail");
        assert_eq!(entries[0]["kind"], "Remember");
        assert_eq!(body["tombstoned"], false);
        assert_eq!(body["redacted"], false);
        assert_eq!(body["links"], serde_json::json!([]));
    }

    #[tokio::test]
    async fn note_history_carries_links_added_after_the_write() {
        // A `Link` op never rewrites the sealed note, so only the history's
        // op-log convergence can report it; the detail used to read the sealed
        // copy and always showed no links.
        let (state, store) = test_state_seeded("t");
        let from = seed(&store, NoteType::Decision, "a linking note").await;
        let to = seed(&store, NoteType::Reference, "the linked target").await;
        store.link(from, to).await.unwrap();

        let resp = router(state)
            .oneshot(get_req(&format!(
                "/api/vaults/test-team/notes/{from}/history"
            )))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;
        assert_eq!(body["links"], serde_json::json!([to.to_string()]));
    }

    #[tokio::test]
    async fn get_note_unknown_id_is_404() {
        let state = test_state("t");
        let app = router(state);

        // A valid-format ULID that was never remembered: the id parses (not a 400),
        // but no note is indexed, so `get` reports NotFound -> 404.
        let resp = app
            .oneshot(get_req(
                "/api/vaults/test-team/notes/mem_01ARZ3NDEKTSV4RRFFQ69G5FAV?t=t",
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// A blob store that works until `down` is set, then fails every call: a
    /// gateway that went away after the vault opened.
    struct OutageBlob {
        inner: MemoryBlobStore,
        down: std::sync::atomic::AtomicBool,
    }

    impl OutageBlob {
        fn check(&self) -> Result<(), MemError> {
            // Relaxed: the test sets `down` and then awaits the request, so the
            // store is ordered before this load.
            if self.down.load(std::sync::atomic::Ordering::Relaxed) {
                return Err(MemError::Storage("simulated gateway outage".to_owned()));
            }
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl BlobStore for OutageBlob {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.check()?;
            self.inner.put(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            self.check()?;
            self.inner.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            self.check()?;
            self.inner.list(prefix).await
        }

        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.check()?;
            self.inner.delete(key).await
        }
    }

    #[tokio::test]
    async fn health_reports_a_failed_sync_check_as_an_error() {
        // The page shows "Synced" only on a 200, so a probe that cannot reach
        // the bucket must not come back as `synced: false`.
        let blob = Arc::new(OutageBlob {
            inner: MemoryBlobStore::default(),
            down: std::sync::atomic::AtomicBool::new(false),
        });
        let store = test_store_over(Arc::clone(&blob) as Arc<dyn BlobStore>);
        let (state, _) = test_state_seeded("t");
        state.stores.lock().await.insert(
            "test-team".to_owned(),
            BoundVault {
                store,
                _liveness: None,
            },
        );

        let ok = router(state.clone())
            .oneshot(get_req("/api/vaults/test-team/health"))
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);

        blob.down.store(true, std::sync::atomic::Ordering::Relaxed);
        let down = router(state)
            .oneshot(get_req("/api/vaults/test-team/health"))
            .await
            .unwrap();
        assert_eq!(down.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn health_reports_lexical_for_hash_embedder() {
        let state = test_state("t");
        let app = router(state);

        let resp = app
            .oneshot(get_req("/api/vaults/test-team/health?t=t"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;

        assert_eq!(
            body["semantic"], false,
            "the HashEmbedder test store ranks lexically, not semantically"
        );
        assert_eq!(body["team"], "test-team");
    }

    /// Seeds the SAME hand-countable activity/reuse pattern
    /// `hippius-mem/tests/integration/report_cli.rs::seed_known_activity` seeds for the
    /// CLI: 4 remembers, 1 edit, 1 link, 1 forget, and two notes each
    /// reinforced once. This is the dashboard half of the parity requirement
    /// — the CLI test asserts these numbers appear in `report`'s rendered
    /// markdown; this test asserts `/api/vaults/{vault}/report`'s JSON
    /// carries the identical NUMBERS, proving the two surfaces cannot
    /// silently diverge (both wrap the one `build_report` call, so a
    /// mismatch here would mean one layer mangled or re-derived the data).
    async fn seed_report_fixture(store: &MemoryStore) -> (NoteId, NoteId) {
        let reused_a = seed(
            store,
            NoteType::Reference,
            "postmortem template teammates reuse",
        )
        .await;
        let reused_b = seed(
            store,
            NoteType::Reference,
            "release checklist for the gateway",
        )
        .await;
        let edited = seed(store, NoteType::Convention, "a note edited and linked").await;
        let forgotten = seed(store, NoteType::Convention, "a note that will be forgotten").await;

        store
            .edit(
                edited,
                RememberInput {
                    force: true,
                    note_type: NoteType::Convention,
                    repo: RepoScope::Global,
                    tags: BTreeSet::new(),
                    summary: "revised: edited and linked".to_owned(),
                    body: "revised body".to_owned(),
                },
            )
            .await
            .unwrap();
        store.link(edited, reused_a).await.unwrap();
        store.forget(forgotten).await.unwrap();

        store
            .recall(RecallInput {
                text: "postmortem".to_owned(),
                repo: RepoScope::Global,
                k: 10,
                token_budget: None,
            })
            .unwrap();
        store.get(reused_a).await.unwrap();
        store
            .recall(RecallInput {
                text: "checklist".to_owned(),
                repo: RepoScope::Global,
                k: 10,
                token_budget: None,
            })
            .unwrap();
        store.get(reused_b).await.unwrap();

        (reused_a, reused_b)
    }

    #[tokio::test]
    async fn report_endpoint_returns_the_same_numbers_the_cli_renders() {
        let (state, store) = test_state_seeded("t");
        seed_report_fixture(&store).await;
        let app = router(state);

        let resp = app
            .oneshot(get_req("/api/vaults/test-team/report?t=t"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;

        assert_eq!(body["activity"]["added"], 4, "4 remembers were seeded");
        assert_eq!(body["activity"]["edited"], 1, "1 edit was seeded");
        assert_eq!(body["activity"]["linked"], 1, "1 link was seeded");
        assert_eq!(body["activity"]["tombstoned"], 1, "1 forget was seeded");
        assert_eq!(body["activity"]["redacted"], 0, "no redact ops were seeded");

        let reuse = body["reuse"].as_array().unwrap();
        assert_eq!(reuse.len(), 2, "both reinforced notes are ranked");
        for entry in reuse {
            assert_eq!(
                entry["distinct_reinforcers"], 1,
                "each note was reinforced by exactly this one machine's author"
            );
        }
        assert_eq!(body["reuse_total"], 2, "no cap truncation at only 2 notes");

        let since_ms = body["window"]["since_ms"].as_u64().unwrap();
        let until_ms = body["window"]["until_ms"].as_u64().unwrap();
        assert!(
            since_ms < until_ms,
            "the default window must be a real, non-empty span"
        );
    }

    #[tokio::test]
    async fn list_notes_search_ranks_matching_note() {
        // Exercises the `q` path: `search_rows` + `spawn_blocking(recall)`. Under
        // the HashEmbedder the recall is deterministic keyword coverage, so a query
        // token present in exactly one summary returns exactly that note (the
        // other scores 0 in the only leg and is not relevant).
        let (state, store) = test_state_seeded("t");
        seed(&store, NoteType::Decision, "alpha widget design").await;
        seed(&store, NoteType::Gotcha, "beta gadget failure").await;
        let app = router(state);

        let resp = app
            .oneshot(get_req("/api/vaults/test-team/notes?t=t&q=widget"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;

        let notes = body["notes"].as_array().unwrap();
        assert_eq!(
            notes.len(),
            1,
            "only the note whose summary has 'widget' ranks"
        );
        assert_eq!(notes[0]["summary"], "alpha widget design");
    }

    #[tokio::test]
    async fn repo_search_is_not_crowded_out_by_higher_ranked_notes_elsewhere() {
        // More team-global matches than one page holds, each repeating the query
        // word so it outranks the repo's single note. Filtering after the cut
        // would leave the repo's note off the page.
        let (state, store) = test_state_seeded("t");
        for i in 0..=super::DEFAULT_LIST_K {
            store
                .remember(RememberInput {
                    force: true,
                    note_type: NoteType::Reference,
                    repo: RepoScope::Global,
                    tags: BTreeSet::new(),
                    summary: format!("warmup warmup warmup global {i}"),
                    body: String::new(),
                })
                .await
                .unwrap();
        }
        let api = RepoScope::Repo("api".to_owned());
        seed_repo(&store, NoteType::Decision, api, "warmup for the api").await;

        let resp = router(state.clone())
            .oneshot(get_req("/api/vaults/test-team/notes?q=warmup&repo=api"))
            .await
            .unwrap();
        let body = json_body(resp).await;
        let notes = body["notes"].as_array().unwrap();
        assert_eq!(notes.len(), 1, "{body}");
        assert_eq!(notes[0]["summary"], "warmup for the api");
        assert_eq!(body["total"], 1);

        // Without a repo the page is cut, and `total` says how many matched.
        let resp = router(state)
            .oneshot(get_req("/api/vaults/test-team/notes?q=warmup"))
            .await
            .unwrap();
        let body = json_body(resp).await;
        assert_eq!(
            body["notes"].as_array().unwrap().len(),
            super::DEFAULT_LIST_K
        );
        assert_eq!(body["total"], super::DEFAULT_LIST_K + 2);
    }

    #[tokio::test]
    async fn list_notes_search_spans_every_repo_unless_one_is_chosen() {
        let (state, store) = test_state_seeded("t");
        let repo = |name: &str| RepoScope::Repo(name.to_owned());
        seed_repo(&store, NoteType::Decision, repo("api"), "cache warmup api").await;
        seed_repo(&store, NoteType::Gotcha, repo("web"), "cache warmup web").await;
        seed(&store, NoteType::Reference, "cache warmup global").await;

        let summaries = |body: serde_json::Value| -> BTreeSet<String> {
            body["notes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|n| n["summary"].as_str().unwrap().to_owned())
                .collect()
        };

        let everywhere = router(state.clone())
            .oneshot(get_req("/api/vaults/test-team/notes?q=warmup"))
            .await
            .unwrap();
        assert_eq!(
            summaries(json_body(everywhere).await),
            BTreeSet::from([
                "cache warmup api".to_owned(),
                "cache warmup web".to_owned(),
                "cache warmup global".to_owned(),
            ]),
            "no repo filter searches the whole vault"
        );

        let one_repo = router(state)
            .oneshot(get_req("/api/vaults/test-team/notes?q=warmup&repo=api"))
            .await
            .unwrap();
        assert_eq!(
            summaries(json_body(one_repo).await),
            BTreeSet::from(["cache warmup api".to_owned()]),
            "a repo filter keeps only that repo, like the same browse"
        );
    }

    #[tokio::test]
    async fn list_notes_search_and_type_filter_compose() {
        // Search and the type filter must compose: `q` matches the note, but a
        // non-matching `type` excludes it (empty); the matching `type` keeps it.
        // Shares one seeded store across two requests via a `DashboardState` clone
        // (the clone shares the same `stores` map Arc, so the pre-seeded vault and
        // its notes are visible to both requests).
        let (state, store) = test_state_seeded("t");
        seed(&store, NoteType::Decision, "composable filter probe").await;

        let wrong_type = router(state.clone())
            .oneshot(get_req(
                "/api/vaults/test-team/notes?t=t&q=probe&type=gotcha",
            ))
            .await
            .unwrap();
        assert_eq!(wrong_type.status(), StatusCode::OK);
        let body = json_body(wrong_type).await;
        assert_eq!(
            body["notes"].as_array().unwrap().len(),
            0,
            "a matching search hit is dropped by a non-matching type filter"
        );

        let right_type = router(state)
            .oneshot(get_req(
                "/api/vaults/test-team/notes?t=t&q=probe&type=decision",
            ))
            .await
            .unwrap();
        assert_eq!(right_type.status(), StatusCode::OK);
        let body = json_body(right_type).await;
        assert_eq!(
            body["notes"].as_array().unwrap().len(),
            1,
            "the same hit survives when the type filter matches"
        );
    }

    #[tokio::test]
    async fn get_note_malformed_id_is_400() {
        let state = test_state("t");
        let app = router(state);

        // Not a `mem_...` ULID: the vault resolves (pre-seeded), then the id fails to
        // parse, so `get_note` returns BadRequest -> 400, distinct from the
        // absent-but-valid id -> 404 path.
        let resp = app
            .oneshot(get_req("/api/vaults/test-team/notes/not-a-valid-id?t=t"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn vaults_lists_configured_profiles() {
        // The landing list is a pure config projection: the test config's sole
        // profile appears as a vault, flagged current because `current_vault` was
        // set to it. No store is built to serve this.
        let app = router(test_state("t"));
        let resp = app.oneshot(get_req("/api/vaults?t=t")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;

        let vaults = body.as_array().unwrap();
        let test_vault = vaults
            .iter()
            .find(|vault| vault["name"] == "test-team")
            .expect("the configured profile is listed as a vault");
        assert_eq!(
            test_vault["is_current"], true,
            "the vault this cwd resolves to is flagged current"
        );
    }

    #[tokio::test]
    async fn unknown_vault_is_404() {
        let app = router(test_state("t"));
        // A vault name absent from the config: `store_for` finds no matching profile
        // and returns NotFound -> 404, WITHOUT attempting any store build.
        let resp = app
            .oneshot(get_req("/api/vaults/nope/overview?t=t"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn unknown_vault_beats_malformed_id() {
        let app = router(test_state("t"));
        // Unknown vault AND malformed id: `get_note` resolves the vault first, so the
        // vault-not-found 404 wins over the id-parse 400. Locks the precedence the
        // handler implements (vault is the outer resource).
        let resp = app
            .oneshot(get_req("/api/vaults/nope/notes/not-a-valid-id?t=t"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn vault_build_failure_is_500() {
        // A config whose "broken" vault is present (so `store_for` finds the profile
        // and attempts a build) but INVALID (empty bucket/keys). `build_store` runs
        // `validate()` synchronously before any network I/O, so this exercises the
        // store_for -> build_store validate-fail -> VaultUnavailable -> 500 path with
        // no S3. "broken" is NOT pre-seeded, forcing the build.
        let mut stores = HashMap::new();
        stores.insert(
            "test-team".to_owned(),
            BoundVault {
                store: test_store(),
                _liveness: None,
            },
        );
        let mut broken = TeamProfile::default();
        broken.name = "broken".to_owned();
        let mut cfg = Config::default();
        cfg.team = "test-team".to_owned();
        cfg.teams = vec![broken];
        let state = DashboardState {
            cfg: Arc::new(std::sync::RwLock::new(Some(cfg))),
            token: Arc::from("t"),
            bootstrap: Arc::new(Mutex::new(None)),
            last_active: Arc::new(Mutex::new(Instant::now())),
            stores: Arc::new(tokio::sync::Mutex::new(stores)),
            current_vault: Arc::new(std::sync::RwLock::new(Some("test-team".to_owned()))),
            prefer_setup_mode: false,
            handoff: Arc::new(Mutex::new(None)),
            last_setup: Arc::new(Mutex::new(None)),
            shutdown: Arc::new(tokio::sync::Notify::new()),
        };
        let app = router(state);

        let resp = app
            .oneshot(get_req("/api/vaults/broken/health?t=t"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// A `storage = "local"` single-profile config over `root` under a
    /// per-run UNIQUE team name. Unique because the op-log `WriterLock`
    /// shared tip and head watermarks are machine-global state keyed on the
    /// team NAME (see `TeamProfile::writer_lock`), so a reused fixture name
    /// would adopt stale cross-run state.
    fn local_vault_cfg(root: &std::path::Path) -> (Config, String) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after the epoch")
            .subsec_nanos();
        let team = format!("dashlive{nanos}{}", std::process::id());
        let mut cfg = Config::default();
        cfg.team.clone_from(&team);
        cfg.team_key_hex = "ab".repeat(32);
        cfg.author_seed_hex = "cd".repeat(32);
        cfg.storage = StorageBackend::Local;
        cfg.local_root = Some(root.to_path_buf());
        (cfg, team)
    }

    /// A state with NO pre-seeded stores over `cfg`, so `store_for` takes
    /// its real miss path (profile lookup, liveness lock, build).
    fn unseeded_state(cfg: Config) -> DashboardState {
        DashboardState {
            cfg: Arc::new(std::sync::RwLock::new(Some(cfg))),
            token: Arc::from("t"),
            bootstrap: Arc::new(Mutex::new(None)),
            last_active: Arc::new(Mutex::new(Instant::now())),
            stores: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            current_vault: Arc::new(std::sync::RwLock::new(None)),
            prefer_setup_mode: false,
            handoff: Arc::new(Mutex::new(None)),
            last_setup: Arc::new(Mutex::new(None)),
            shutdown: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// The long-running `dashboard` builds and syncs LOCAL vault stores, so it
    /// must register as a live session — the shared liveness flock —
    /// alongside the cached store, or `upgrade` cannot see it and will
    /// migrate the vault out from under an open browser tab. Gated off
    /// `embeddings` because the real `build_store` under that feature
    /// downloads an ONNX model (mirrors
    /// `config::tests::build_store_uses_fs_backend_for_local_profiles`).
    #[cfg(not(feature = "embeddings"))]
    #[tokio::test]
    async fn a_local_vault_bind_registers_liveness_so_upgrade_can_see_it() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let (cfg, team) = local_vault_cfg(dir.path());
        let profile = cfg
            .all_profiles()
            .into_iter()
            .find(|profile| profile.name == team)
            .expect("the single local profile must be listed");
        let state = unseeded_state(cfg);

        assert!(
            state.store_for(&team).await.is_ok(),
            "binding an uncontended local vault must succeed"
        );

        // `upgrade`'s live-session probe must now be defeated for as long as
        // the dashboard caches this vault's store.
        assert!(
            matches!(
                profile.try_lock_vault_liveness_exclusive()?,
                VaultLockAttempt::Held
            ),
            "upgrade's exclusive liveness probe must see the dashboard's live bind"
        );

        // And the registration lives exactly as long as the cached store
        // map: dropping the state frees the vault for `upgrade`. EVENTUALLY,
        // not instantly — the same fork+exec fd-window tolerance as
        // `main.rs::tests::a_second_bind_over_the_same_local_vault_boots_read_only`
        // (see the full platform note there).
        drop(state);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let released = loop {
            match profile.try_lock_vault_liveness_exclusive()? {
                VaultLockAttempt::Acquired(_) => break true,
                _ if std::time::Instant::now() >= deadline => break false,
                _ => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        };
        assert!(
            released,
            "the dashboard's liveness hold must free once its store cache is gone"
        );
        Ok(())
    }

    /// While an `upgrade` holds the liveness lock EXCLUSIVELY (mid-migration),
    /// the dashboard must refuse to bind that vault — with the dedicated
    /// conflict error, before any store build — rather than serve objects that
    /// are being copied out. No `embeddings` gate needed: the refusal happens
    /// before `build_store` runs.
    #[tokio::test]
    async fn a_local_vault_mid_migration_refuses_to_bind() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let (cfg, team) = local_vault_cfg(dir.path());
        let profile = cfg
            .all_profiles()
            .into_iter()
            .find(|profile| profile.name == team)
            .expect("the single local profile must be listed");
        let state = unseeded_state(cfg);

        // Simulate `hippius-mem upgrade` mid-migration.
        let migrating = match profile.try_lock_vault_liveness_exclusive()? {
            VaultLockAttempt::Acquired(lock) => lock,
            VaultLockAttempt::Held | VaultLockAttempt::NotLocal => {
                anyhow::bail!("a fresh local vault's liveness lock must be acquirable")
            }
        };

        assert!(
            matches!(state.store_for(&team).await, Err(ApiError::VaultMigrating)),
            "the dashboard must refuse to bind a vault mid-migration"
        );

        drop(migrating);
        Ok(())
    }

    #[tokio::test]
    async fn index_serves_html() {
        // Proves `include_str!` wired `dashboard.html` into the binary and the
        // token-gated `/` route serves it: a stable id from the page markup must
        // survive the round-trip. If the file were missing the crate would not
        // compile, so reaching this assertion already means the include resolved.
        let app = router(test_state("t"));
        let resp = app.oneshot(get_req("/")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let html = std::str::from_utf8(&bytes).unwrap();
        assert!(
            html.contains("id=\"notes-table\""),
            "served page must be the real dashboard, not a stub"
        );
        assert!(html.contains("<title>Hippius Memory"));
    }

    #[tokio::test]
    async fn assets_are_served_with_their_content_type() {
        let cases: [(&str, &str, &[u8]); 4] = [
            ("hippius-logo.svg", "image/svg+xml", b"<svg"),
            ("geist.woff2", "font/woff2", b"wOF2"),
            ("geist-mono.woff2", "font/woff2", b"wOF2"),
            ("unbounded.woff2", "font/woff2", b"wOF2"),
        ];
        for (file, content_type, magic) in cases {
            let app = router(test_state("t"));
            let resp = app
                .oneshot(get_req(&format!("/assets/{file}")))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "{file}");
            assert_eq!(resp.headers().get("content-type").unwrap(), content_type);
            let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .unwrap();
            assert!(bytes.starts_with(magic), "{file} has the wrong contents");
        }
    }

    #[tokio::test]
    async fn unknown_asset_is_not_found() {
        for path in [
            "/assets/missing.woff2",
            "/assets/..%2Fmod.rs",
            "/assets/OFL-Geist.txt",
        ] {
            let app = router(test_state("t"));
            let resp = app.oneshot(get_req(path)).await.unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{path}");
        }
    }

    #[tokio::test]
    async fn assets_require_the_session_token() {
        let app = router(test_state("t"));
        let req = Request::builder()
            .uri("/assets/geist.woff2")
            .header("host", "127.0.0.1")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // --- argument parsing + browser-launch decision (the auto-open feature) ---

    #[test]
    fn parse_args_defaults_to_ephemeral_port_and_auto_open() {
        let parsed = parse_args(&[]).unwrap();
        assert_eq!(parsed.port, 0);
        assert!(!parsed.no_open);
    }

    #[test]
    fn parse_args_reads_no_open_flag() {
        let parsed = parse_args(&["--no-open".to_owned()]).unwrap();
        assert!(parsed.no_open);
        assert_eq!(parsed.port, 0);
    }

    #[test]
    fn parse_args_accepts_port_and_no_open_in_either_order() {
        let a = parse_args(&[
            "--port".to_owned(),
            "8899".to_owned(),
            "--no-open".to_owned(),
        ])
        .unwrap();
        let b = parse_args(&[
            "--no-open".to_owned(),
            "--port".to_owned(),
            "8899".to_owned(),
        ])
        .unwrap();
        let c = parse_args(&["--port=8899".to_owned(), "-h".to_owned()]).unwrap();
        let d = parse_args(&["--help".to_owned()]).unwrap();
        assert_eq!((a.port, a.no_open, a.help), (8899, true, false));
        assert_eq!((b.port, b.no_open, b.help), (8899, true, false));
        assert_eq!((c.port, c.no_open, c.help), (8899, false, true));
        assert!(d.help);
    }

    #[test]
    fn parse_args_rejects_bad_port_and_unknown_flags() {
        assert!(parse_args(&["--port".to_owned()]).is_err(), "missing value");
        assert!(parse_args(&["--port=".to_owned()]).is_err(), "empty =value");
        assert!(
            parse_args(&["--port".to_owned(), "notaport".to_owned()]).is_err(),
            "unparseable value"
        );
        assert!(
            parse_args(&["--port=notaport".to_owned()]).is_err(),
            "unparseable =value"
        );
        assert!(parse_args(&["--no-opn".to_owned()]).is_err(), "typo'd flag");
    }

    #[tokio::test]
    async fn incoming_typed_relations_surface_on_summary_and_detail_dtos() {
        use hippius_mem_core::LinkRel;

        let (state, store) = test_state_seeded("t");
        let old_note = seed(&store, NoteType::Decision, "old caching strategy").await;
        let new_note = seed(&store, NoteType::Decision, "new caching strategy").await;
        let conflicting = seed(&store, NoteType::Gotcha, "conflicting cache timeout").await;

        store
            .relate(new_note, old_note, LinkRel::Supersedes)
            .await
            .unwrap();
        store
            .relate(conflicting, new_note, LinkRel::Contradicts)
            .await
            .unwrap();

        let list_resp = router(state.clone())
            .oneshot(get_req("/api/vaults/test-team/notes"))
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_json = json_body(list_resp).await;
        let rows = list_json["notes"].as_array().unwrap();
        let old_row = rows
            .iter()
            .find(|r| r["id"] == old_note.to_string())
            .expect("old note row");
        assert_eq!(
            old_row["relations"],
            serde_json::json!([{ "rel": "supersedes", "from": new_note.to_string() }])
        );
        // Contradicts is mutual on both endpoints.
        let conflict_row = rows
            .iter()
            .find(|r| r["id"] == conflicting.to_string())
            .expect("conflicting row");
        assert_eq!(
            conflict_row["relations"],
            serde_json::json!([{ "rel": "contradicts", "from": new_note.to_string() }])
        );

        let detail_resp = router(state)
            .oneshot(get_req(&format!("/api/vaults/test-team/notes/{old_note}")))
            .await
            .unwrap();
        assert_eq!(detail_resp.status(), StatusCode::OK);
        let detail_json = json_body(detail_resp).await;
        assert_eq!(
            detail_json["relations"],
            serde_json::json!([{ "rel": "supersedes", "from": new_note.to_string() }])
        );
    }

    #[cfg(not(feature = "embeddings"))]
    #[tokio::test]
    async fn store_for_bootstraps_rotated_epochs_from_author_seed_without_mnemonic()
    -> anyhow::Result<()> {
        use hippius_mem_core::Identity;
        use zeroize::Zeroizing;

        let dir = tempfile::tempdir()?;
        let (cfg, team) = local_vault_cfg(dir.path());
        let profile = cfg.primary_profile();
        let seed_identity =
            Identity::from_seed(Zeroizing::new([0xcd; 32]), NetworkPrefix::HIPPIUS)?;

        // Rotate the vault to epoch 1 wrapped to `author_seed_hex`'s X25519 key
        // and write an epoch-1 note, then drop the writer store (releasing locks).
        let rotated_note_id = {
            let writer = profile
                .build_store(&cfg)
                .await?
                .with_confirmed_roster(hippius_mem_core::ConfirmedRosterConfig::in_state_dir(
                    dir.path().join("state"),
                ))
                .with_head_watermarks(None)
                .with_writer_lock(None);
            writer.join_as_member(&seed_identity).await?;
            let rotated = writer.rotate_key(0).await?;
            assert_eq!(rotated.new_epoch, 1);
            writer
                .remember(RememberInput {
                    force: true,
                    note_type: NoteType::Decision,
                    repo: RepoScope::Global,
                    tags: BTreeSet::new(),
                    summary: "post-rotation headless note".to_owned(),
                    body: "decrypted via author_seed_hex".to_owned(),
                })
                .await?
        };

        let state = unseeded_state(cfg);
        let resp = router(state)
            .oneshot(get_req(&format!(
                "/api/vaults/{team}/notes/{rotated_note_id}"
            )))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let detail = json_body(resp).await;
        assert_eq!(detail["summary"], "post-rotation headless note");
        assert_eq!(detail["body"], "decrypted via author_seed_hex");
        Ok(())
    }

    #[test]
    fn browser_command_targets_the_platform_opener_with_url_last() {
        let url = "http://127.0.0.1:8899/?t=abc&x=1";
        let (program, args) = browser_command(url);
        // The URL must be the final argv element on every platform, and the empty
        // Windows title must never displace it.
        assert!(!program.is_empty());
        assert_eq!(args.last().map(String::as_str), Some(url));
        #[cfg(target_os = "macos")]
        assert_eq!(program, "open");
        #[cfg(target_os = "linux")]
        assert_eq!(program, "xdg-open");
    }

    #[test]
    fn ssh_session_is_headless_even_with_a_display() {
        let env = BrowserEnv {
            ssh_connection: Some("10.0.0.1 22 10.0.0.2 22".to_owned()),
            ssh_tty: None,
            display: Some(":0".to_owned()),
            wayland_display: None,
        };
        assert!(is_headless(&env), "SSH dominates the display heuristic");
    }

    #[test]
    fn empty_ssh_var_is_not_a_session() {
        // `std::env::var` yields `Ok("")` for a set-but-empty variable; an empty
        // SSH_CONNECTION/SSH_TTY must not read as a session. On Linux the present
        // display keeps it non-headless; on macOS/Windows the display is irrelevant —
        // both resolve to not-headless, so the assertion holds on every target.
        let env = BrowserEnv {
            ssh_connection: Some(String::new()),
            ssh_tty: Some(String::new()),
            display: Some(":0".to_owned()),
            wayland_display: None,
        };
        assert!(!is_headless(&env));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn linux_without_any_display_is_headless() {
        let env = BrowserEnv {
            ssh_connection: None,
            ssh_tty: None,
            display: None,
            wayland_display: None,
        };
        assert!(is_headless(&env));
    }

    #[test]
    #[cfg(not(target_os = "linux"))]
    fn desktop_without_display_var_is_not_headless() {
        let env = BrowserEnv {
            ssh_connection: None,
            ssh_tty: None,
            display: None,
            wayland_display: None,
        };
        assert!(!is_headless(&env), "macOS/Windows need no display var");
    }

    // --- global config path resolution (the "see all namespaces" fix) ---

    #[test]
    fn global_config_path_prefers_xdg_over_home() {
        let p = global_config_path(Some(OsStr::new("/xdg")), Some(OsStr::new("/home/u"))).unwrap();
        assert_eq!(p, PathBuf::from("/xdg/hippius-mem/hippius-mem.toml"));
    }

    #[test]
    fn global_config_path_falls_back_to_home_dot_config() {
        let p = global_config_path(None, Some(OsStr::new("/home/u"))).unwrap();
        assert_eq!(
            p,
            PathBuf::from("/home/u/.config/hippius-mem/hippius-mem.toml")
        );
    }

    #[test]
    fn global_config_path_treats_empty_as_unset() {
        // Mirrors the installer's `${XDG_CONFIG_HOME:-$HOME/.config}`: an empty XDG
        // value falls through to HOME, and empty-everywhere yields None so the caller
        // drops to the cwd-local default.
        let via_home =
            global_config_path(Some(OsStr::new("")), Some(OsStr::new("/home/u"))).unwrap();
        assert_eq!(
            via_home,
            PathBuf::from("/home/u/.config/hippius-mem/hippius-mem.toml")
        );
        assert!(global_config_path(Some(OsStr::new("")), Some(OsStr::new(""))).is_none());
        assert!(global_config_path(None, None).is_none());
    }

    #[test]
    fn parse_args_accepts_setup_flag() {
        let parsed = parse_args(&["--setup".to_owned(), "--no-open".to_owned()]).unwrap();
        assert!(parsed.setup_mode);
        assert!(parsed.no_open);
        assert_eq!(parsed.port, 0);
    }

    #[tokio::test]
    async fn zero_config_dashboard_serves_empty_vaults_and_setup_status() {
        let state = DashboardState {
            cfg: Arc::new(std::sync::RwLock::new(None)),
            token: Arc::from("t"),
            bootstrap: Arc::new(Mutex::new(None)),
            last_active: Arc::new(Mutex::new(Instant::now())),
            stores: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            current_vault: Arc::new(std::sync::RwLock::new(None)),
            prefer_setup_mode: true,
            handoff: Arc::new(Mutex::new(None)),
            last_setup: Arc::new(Mutex::new(None)),
            shutdown: Arc::new(tokio::sync::Notify::new()),
        };
        let app = router(state);

        let resp = app
            .clone()
            .oneshot(get_req("/api/vaults?t=t"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let vaults = json_body(resp).await;
        assert_eq!(vaults.as_array().unwrap().len(), 0);

        let status_resp = app.oneshot(get_req("/api/status?t=t")).await.unwrap();
        assert_eq!(status_resp.status(), StatusCode::OK);
        let status = json_body(status_resp).await;
        assert_eq!(status["initial_mode"], "setup");
        assert_eq!(status["handoff_active"], false);
    }

    #[tokio::test]
    async fn setup_complete_signals_handoff_channel_and_enforces_loopback_origin() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let state = DashboardState {
            cfg: Arc::new(std::sync::RwLock::new(None)),
            token: Arc::from("t"),
            bootstrap: Arc::new(Mutex::new(None)),
            last_active: Arc::new(Mutex::new(Instant::now())),
            stores: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            current_vault: Arc::new(std::sync::RwLock::new(None)),
            prefer_setup_mode: true,
            handoff: Arc::new(Mutex::new(Some(tx))),
            last_setup: Arc::new(Mutex::new(Some(crate::setup_cmd::SetupOutcome {
                ok: true,
                mode: "invite".to_owned(),
                team: "acme".to_owned(),
                bucket: Some("acme-bucket".to_owned()),
                author_ss58: Some("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY".to_owned()),
                config_path: Some("/tmp/hippius-mem.toml".to_owned()),
                agents_wired: false,
                repo_initialized: false,
                trust_notice: None,
            }))),
            shutdown: Arc::new(tokio::sync::Notify::new()),
        };
        let app = router(state);

        // Missing Origin on POST must still be rejected (CSRF gate).
        let no_origin = Request::builder()
            .method("POST")
            .uri("/api/setup/complete")
            .header("host", "127.0.0.1:4100")
            .header("x-dashboard-token", "t")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(no_origin).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Cross-port loopback Origin must ALSO be rejected even without Sec-Fetch-Site.
        let cross_port = Request::builder()
            .method("POST")
            .uri("/api/setup/complete")
            .header("host", "127.0.0.1:4100")
            .header("origin", "http://127.0.0.1:3000")
            .header("x-dashboard-token", "t")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(cross_port).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Valid same-origin loopback Origin + session token succeeds and resolves handoff.
        let ok_req = Request::builder()
            .method("POST")
            .uri("/api/setup/complete")
            .header("host", "127.0.0.1:4100")
            .header("origin", "http://127.0.0.1:4100")
            .header("x-dashboard-token", "t")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(ok_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;
        assert_eq!(body["completed"], true);

        let outcome = rx.await.expect("handoff outcome must be delivered");
        assert!(outcome.ok);
        assert_eq!(outcome.team, "acme");
    }

    #[tokio::test]
    async fn team_endpoints_reject_unknown_invite_format_and_local_confirm_roster() {
        let dir = tempfile::tempdir().unwrap();
        let key = "11".repeat(32);
        let seed = "22".repeat(32);
        let local_root = toml::Value::String(dir.path().display().to_string());
        let cfg = Config::from_toml_str(&format!(
            "team = \"solo\"\nstorage = \"local\"\nlocal_root = {local_root}\nteam_key_hex = \"{key}\"\nauthor_seed_hex = \"{seed}\"\nsemantic_embeddings = false\n"
        ))
        .unwrap();
        let state = DashboardState {
            cfg: Arc::new(std::sync::RwLock::new(Some(cfg))),
            token: Arc::from("t"),
            bootstrap: Arc::new(Mutex::new(None)),
            last_active: Arc::new(Mutex::new(Instant::now())),
            stores: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            current_vault: Arc::new(std::sync::RwLock::new(Some("solo".to_owned()))),
            prefer_setup_mode: false,
            handoff: Arc::new(Mutex::new(None)),
            last_setup: Arc::new(Mutex::new(None)),
            shutdown: Arc::new(tokio::sync::Notify::new()),
        };
        let app = router(state);

        // Local trial vault cannot confirm a team roster.
        let confirm_req = Request::builder()
            .method("POST")
            .uri("/api/vaults/solo/team/confirm-roster")
            .header("host", "127.0.0.1:4100")
            .header("origin", "http://127.0.0.1:4100")
            .header("content-type", "application/json")
            .header("x-dashboard-token", "t")
            .body(Body::from(r#"{"roster_code":"ABCD-EFGH"}"#))
            .unwrap();
        let resp = app.clone().oneshot(confirm_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Invalid invite format must be rejected cleanly with 400 (not silently defaulted).
        let invite_req = Request::builder()
            .method("POST")
            .uri("/api/vaults/solo/team/invite")
            .header("host", "127.0.0.1:4100")
            .header("origin", "http://127.0.0.1:4100")
            .header("content-type", "application/json")
            .header("x-dashboard-token", "t")
            .body(Body::from(
                r#"{"name":"alice","mnemonic":"word1 word2","format":"yaml"}"#,
            ))
            .unwrap();
        let resp = app.oneshot(invite_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    fn solo_dashboard_app(dir: &tempfile::TempDir) -> axum::Router {
        let key = "11".repeat(32);
        let seed = "22".repeat(32);
        let local_root = toml::Value::String(dir.path().display().to_string());
        // No semantic model: an `embeddings` build would otherwise download
        // one from the network to open the store.
        let cfg = Config::from_toml_str(&format!(
            "team = \"solo\"\nstorage = \"local\"\nlocal_root = {local_root}\nteam_key_hex = \"{key}\"\nauthor_seed_hex = \"{seed}\"\nsemantic_embeddings = false\n"
        ))
        .unwrap();
        router(DashboardState {
            cfg: Arc::new(std::sync::RwLock::new(Some(cfg))),
            token: Arc::from("t"),
            bootstrap: Arc::new(Mutex::new(None)),
            last_active: Arc::new(Mutex::new(Instant::now())),
            stores: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            current_vault: Arc::new(std::sync::RwLock::new(Some("solo".to_owned()))),
            prefer_setup_mode: false,
            handoff: Arc::new(Mutex::new(None)),
            last_setup: Arc::new(Mutex::new(None)),
            shutdown: Arc::new(tokio::sync::Notify::new()),
        })
    }

    fn taste_post(body: impl Into<String>) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/api/vaults/solo/taste")
            .header("host", "127.0.0.1:4100")
            .header("origin", "http://127.0.0.1:4100")
            .header("content-type", "application/json")
            .header("x-dashboard-token", "t")
            .body(Body::from(body.into()))
            .unwrap()
    }

    #[tokio::test]
    async fn taste_endpoints_create_list_update_and_detect_version_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let app = solo_dashboard_app(&dir);

        let resp = app
            .clone()
            .oneshot(taste_post(
                r#"{"topic":"rs","summary":"Rust taste","body":"- Prefer enums over bool flags\n"}"#,
            ))
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        let created: super::DashboardTasteDto = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(created.topic, "rust");
        assert_eq!(created.repo, "global");
        assert!(!created.version.is_empty());

        let list_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/vaults/solo/taste")
                    .header("host", "127.0.0.1:4100")
                    .header("x-dashboard-token", "t")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let listed: Vec<super::DashboardTasteDto> = serde_json::from_slice(
            &axum::body::to_bytes(list_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);

        let update_resp = app
            .clone()
            .oneshot(taste_post(format!(
                r#"{{"topic":"rust","body":"- Prefer enums\n- No unwrap\n","expected_version":"{}"}}"#,
                created.version
            )))
            .await
            .unwrap();
        assert_eq!(update_resp.status(), StatusCode::OK);

        // "Check profile": the read-only consolidation report.
        let get = |uri: &str| {
            Request::builder()
                .method("GET")
                .uri(uri)
                .header("host", "127.0.0.1:4100")
                .header("x-dashboard-token", "t")
                .body(Body::empty())
                .unwrap()
        };
        let check_resp = app
            .clone()
            .oneshot(get("/api/vaults/solo/taste/consolidate?topic=rs"))
            .await
            .unwrap();
        assert_eq!(check_resp.status(), StatusCode::OK);
        let check: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(check_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(check["action"], "consolidate");
        assert_eq!(check["consolidation"]["rule_count"], 2);
        assert_eq!(check["consolidation"]["over_budget"], false);
        let no_topic = app
            .clone()
            .oneshot(get("/api/vaults/solo/taste/consolidate"))
            .await
            .unwrap();
        assert_eq!(no_topic.status(), StatusCode::BAD_REQUEST);

        let conflict_resp = app
            .clone()
            .oneshot(taste_post(format!(
                r#"{{"topic":"rust","body":"- stale write\n","expected_version":"{}"}}"#,
                created.version
            )))
            .await
            .unwrap();
        assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);

        // Replacing an existing profile without the version it was read at is
        // refused rather than silently overwriting it.
        let blind_resp = app
            .oneshot(taste_post(r#"{"topic":"rust","body":"- blind write\n"}"#))
            .await
            .unwrap();
        assert_eq!(blind_resp.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn taste_endpoints_layer_repo_overrides_validate_inputs_and_render_tab() {
        let dir = tempfile::tempdir().unwrap();
        let app = solo_dashboard_app(&dir);

        let resp = app
            .clone()
            .oneshot(taste_post(r#"{"topic":"rust","body":"- Global rule\n"}"#))
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        assert_eq!(
            app.clone()
                .oneshot(taste_post(
                    r#"{"topic":"rust","repo":"widget","body":"- Workspace rule\n"}"#,
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            app.clone()
                .oneshot(taste_post(r#"{"topic":"bad topic!","body":"- x\n"}"#))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            app.clone()
                .oneshot(taste_post(r#"{"topic":"rust","body":"   "}"#))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );

        let list_all = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/vaults/solo/taste")
                    .header("host", "127.0.0.1:4100")
                    .header("x-dashboard-token", "t")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let all_items: Vec<super::DashboardTasteDto> = serde_json::from_slice(
            &axum::body::to_bytes(list_all.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(all_items.len(), 2);
        assert_eq!(all_items[0].repo, "global");
        assert_eq!(all_items[1].repo, "widget");

        let html_resp = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/")
                    .header("host", "127.0.0.1:4100")
                    .header("x-dashboard-token", "t")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let html = String::from_utf8(
            axum::body::to_bytes(html_resp.into_body(), 512 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains("id=\"tab-taste\""));
    }

    #[test]
    fn dashboard_taste_dto_deserializes_daemon_profile_with_omitted_zero_duplicates() {
        // `TasteProfileDto` omits `duplicates` on the wire when it is 0
        // (`skip_serializing_if = "is_zero"`). `DashboardTasteDto` must still
        // deserialize it cleanly.
        let daemon_profile = hippius_mem::server::TasteProfileDto {
            id: "mem_01J00000000000000000000000".to_owned(),
            topic: "rust".to_owned(),
            repo: "global".to_owned(),
            summary: "Rust taste".to_owned(),
            body: Some("- Prefer enums\n".to_owned()),
            version: Some("aa".repeat(32)),
            author: "5".repeat(48),
            updated: 1_700_000_000_000,
            duplicates: 0,
            estimated_tokens: None,
        };
        let wire = serde_json::to_value(&daemon_profile).unwrap();
        assert!(wire.get("duplicates").is_none());
        let decoded: super::DashboardTasteDto = serde_json::from_value(wire).unwrap();
        assert_eq!(decoded.topic, "rust");
        assert_eq!(decoded.duplicates, 0);
    }

    /// End to end against a real `serve` router on a loopback port: the
    /// Dashboard's probe recognises the vault from the real `GET /teams` reply,
    /// the save lands in the daemon's own store, and a vault the daemon does
    /// not serve falls back to a direct write (`Ok(None)`).
    #[cfg(feature = "http-mcp")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dashboard_taste_save_goes_through_a_running_daemon() {
        use std::collections::BTreeMap;

        use hippius_mem::server::MemoryServer;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let daemon_store = test_store();
        let (_warm_tx, warm_rx) = tokio::sync::watch::channel(true);
        let server =
            MemoryServer::with_warmup(Arc::clone(&daemon_store), warm_rx).with_shared_http();
        let teams = BTreeMap::from([("acme".to_owned(), server)]);
        let app = crate::http_mcp::router_multi(
            crate::http_mcp::DaemonServers::new(teams, None),
            "secret",
            port,
        );
        let serving = tokio::spawn(axum::serve(listener, app).into_future());

        let target = || super::DaemonTarget {
            port,
            token: "secret".to_owned(),
        };
        let write = |body: &str, expected_version: Option<&str>, create_only: bool| {
            serde_json::json!({
                "action": "set",
                "topic": "rs",
                "repo": "global",
                "body": body,
                "expected_version": expected_version,
                "create_only": create_only,
            })
        };
        let saved = super::try_taste_call_via_daemon(
            target(),
            "acme",
            &write("- Prefer enums over bool flags\n", None, true),
        )
        .await
        .ok()
        .flatten()
        .expect("the daemon serves `acme`, so it must take the write");
        let profile = &saved["profile"];
        assert_eq!(profile["topic"], "rust");
        assert_eq!(profile["repo"], "global");
        assert_eq!(profile["body"], "- Prefer enums over bool flags\n");

        // The note was written by the daemon's store, not by a second writer.
        let records = daemon_store.list_records().unwrap();
        let in_daemon = hippius_mem_core::taste_records_in_scope(&records, &RepoScope::Global);
        assert_eq!(in_daemon.len(), 1);
        assert_eq!(
            in_daemon[0].record.note_id.to_string(),
            profile["id"].as_str().unwrap()
        );

        // A stale version through the daemon is a conflict, never a fallback.
        let stale_version = "0".repeat(64);
        let stale = super::try_taste_call_via_daemon(
            target(),
            "acme",
            &write("- overwritten\n", Some(&stale_version), false),
        )
        .await;
        assert!(matches!(stale, Err(ApiError::Conflict(_))));

        // Creating a profile that already exists is a conflict, not a replace.
        let recreate =
            super::try_taste_call_via_daemon(target(), "acme", &write("- one rule\n", None, true))
                .await;
        assert!(matches!(recreate, Err(ApiError::Conflict(_))));

        // A malformed version is bad input, not a conflict.
        let malformed = super::try_taste_call_via_daemon(
            target(),
            "acme",
            &write("- x\n", Some("not-hex"), false),
        )
        .await;
        assert!(matches!(malformed, Err(ApiError::BadRequest(_))));

        // A vault the daemon does not serve is left to the direct write path.
        let other =
            super::try_taste_call_via_daemon(target(), "other-vault", &write("- x\n", None, false))
                .await;
        assert!(matches!(other, Ok(None)));

        serving.abort();
    }

    #[tokio::test]
    async fn dashboard_taste_save_refuses_when_another_writer_holds_local_vault_lock() {
        let dir = tempfile::tempdir().unwrap();
        let key = "11".repeat(32);
        let seed = "22".repeat(32);
        let local_root = toml::Value::String(dir.path().display().to_string());
        let cfg = Config::from_toml_str(&format!(
            "team = \"solo\"\nstorage = \"local\"\nlocal_root = {local_root}\nteam_key_hex = \"{key}\"\nauthor_seed_hex = \"{seed}\"\nsemantic_embeddings = false\n"
        ))
        .unwrap();
        let profile = cfg.all_profiles().into_iter().next().unwrap();
        let held = match profile.try_lock_vault_writer().unwrap() {
            VaultLockAttempt::Acquired(lock) => Some(lock),
            VaultLockAttempt::Held | VaultLockAttempt::NotLocal => None,
        };
        assert!(held.is_some(), "expected fresh local vault writer lock");
        let app = solo_dashboard_app(&dir);
        let resp = app
            .oneshot(taste_post(r#"{"topic":"rust","body":"- Blocked\n"}"#))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    /// A removal result for the dashboard remove-route tests, with `failed`
    /// as its uncarried hides.
    fn removed(failed: Vec<crate::admin::FailedCarry>) -> crate::team_cmd::RemoveMemberResult {
        crate::team_cmd::RemoveMemberResult {
            team: "test-team".to_owned(),
            removed_ss58: "5DfhGyQdFobKM8NsWvEeAKk5EQQgYe9AydgJ7rMB6E1EqRzV".to_owned(),
            name: None,
            token_label: None,
            access_key_id: None,
            output: String::new(),
            failed_carries: failed,
            revocation_candidates: Vec::new(),
        }
    }

    /// Run the remove route's body for `request` with a removal that checks
    /// it got `expected` and answers `outcome`; returns the response body (or
    /// the error) and whether the vault's cached store survived.
    async fn remove_route(
        request: serde_json::Value,
        expected: Option<crate::admin::LifecycleChoice>,
        outcome: anyhow::Result<crate::team_cmd::RemoveMemberResult>,
    ) -> (Result<serde_json::Value, ApiError>, bool) {
        let state = test_state("t");
        let req = serde_json::from_value(request).unwrap();
        let called = std::sync::atomic::AtomicBool::new(false);
        let response = super::manage::remove_member_with(
            &state,
            "test-team",
            req,
            async |member, _code, lifecycle| {
                called.store(true, std::sync::atomic::Ordering::SeqCst);
                assert_eq!(member, "alice");
                assert_eq!(Some(lifecycle), expected.clone());
                outcome
            },
        )
        .await
        .map(|json| serde_json::to_value(&json.0).unwrap());
        assert_eq!(
            called.load(std::sync::atomic::Ordering::SeqCst),
            expected.is_some(),
            "the removal runs only for a well-formed request"
        );
        let cached = state.stores.lock().await.contains_key("test-team");
        (response, cached)
    }

    #[tokio::test]
    async fn the_remove_route_passes_the_lifecycle_choice_through() {
        use crate::admin::LifecycleChoice;
        let id = NoteId::new();
        let cases = [
            (
                serde_json::json!({"member": "alice"}),
                LifecycleChoice::Unset,
            ),
            (
                serde_json::json!({"member": "alice", "carry_lifecycle": false}),
                LifecycleChoice::NoCarry,
            ),
            (
                serde_json::json!({
                    "member": "alice",
                    "carry_lifecycle": true,
                    "exclude_notes": [id.to_string()],
                }),
                LifecycleChoice::Carry {
                    exclude: BTreeSet::from([id]),
                },
            ),
        ];
        for (request, expected) in cases {
            let (response, cached) =
                remove_route(request, Some(expected), Ok(removed(Vec::new()))).await;
            assert!(response.is_ok(), "the removal went ahead");
            let body = response.unwrap_or_default();
            assert_eq!(body["failed_carries"], serde_json::json!([]));
            assert!(!cached, "a removal evicts the cached store");
        }

        for bad in [
            serde_json::json!({"member": "alice", "exclude_notes": [id.to_string()]}),
            serde_json::json!({"member": "alice", "carry_lifecycle": false, "exclude_notes": [id.to_string()]}),
            serde_json::json!({"member": "alice", "carry_lifecycle": true, "exclude_notes": ["mem_bad"]}),
        ] {
            let (response, cached) = remove_route(bad, None, Ok(removed(Vec::new()))).await;
            assert!(matches!(response, Err(ApiError::BadRequest(_))));
            assert!(cached, "nothing was removed");
        }
    }

    /// A removal that went ahead with a hide it could not carry answers 200,
    /// lists the failure, and still evicts the cached store.
    #[tokio::test]
    async fn the_remove_route_reports_a_failed_carry_and_still_evicts() {
        let failed = crate::admin::FailedCarry {
            note_id: NoteId::new().to_string(),
            kind: "redact".to_owned(),
            member: "5DfhGyQdFobKM8NsWvEeAKk5EQQgYe9AydgJ7rMB6E1EqRzV".to_owned(),
            reason: "no key for epoch 7".to_owned(),
        };
        let (response, cached) = remove_route(
            serde_json::json!({"member": "alice", "carry_lifecycle": true}),
            Some(crate::admin::LifecycleChoice::Carry {
                exclude: BTreeSet::new(),
            }),
            Ok(removed(vec![failed.clone()])),
        )
        .await;
        assert!(response.is_ok(), "the removal went ahead");
        let body = response.unwrap_or_default();
        assert_eq!(
            body["failed_carries"][0]["note_id"],
            failed.note_id.as_str()
        );
        assert_eq!(body["failed_carries"][0]["member"], failed.member.as_str());
        assert_eq!(body["failed_carries"][0]["kind"], "redact");
        assert!(!cached, "the membership changed: evict");

        let (response, cached) = remove_route(
            serde_json::json!({"member": "alice"}),
            Some(crate::admin::LifecycleChoice::Unset),
            Err(anyhow::anyhow!("refused: choose")),
        )
        .await;
        assert!(
            matches!(response, Err(ApiError::BadRequest(message)) if message.contains("refused"))
        );
        assert!(cached, "a removal that did not happen keeps the cache");
    }
}
