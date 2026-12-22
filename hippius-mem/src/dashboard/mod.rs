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
use std::sync::atomic::{AtomicBool, Ordering};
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
    NoteId, ParseNoteIdError, RepoScope, TasteTopic, TeamReport, build_report, taste_topic_of,
};
use serde::{Deserialize, Serialize};

use crate::config::{
    Config, ConfigError, DEFAULT_CONFIG_PATH, TeamProfile, VaultLock, VaultLockAttempt,
};
use crate::resolver::{self, GitRemoteReader, RemoteReader, Resolution};
use crate::setup_cmd::SetupOutcome;

/// Sliding idle lifetime of the session: refreshed on every authenticated
/// request.
const SESSION_TTL: Duration = Duration::from_mins(30);

/// Absolute lifetime of a session, counted from launch: however active the
/// browser is, the session ends this long after the dashboard started.
const SESSION_MAX: Duration = Duration::from_hours(12);

/// How long the one-shot bootstrap token may wait for its exchange. An
/// unused token is dead after this, so a URL copied from a scrollback or a
/// process listing later is worth nothing.
const BOOTSTRAP_TTL: Duration = Duration::from_mins(10);

/// Cookie that carries the session token after the one-shot bootstrap exchange.
const SESSION_COOKIE: &str = "hippius_dashboard";

/// Header that carries the per-launch API key on every `/api/*` request. The
/// page receives the key once, in the answer to the bootstrap exchange, and
/// keeps it in its own origin's storage: unlike the cookie, which a browser
/// also sends to every other port of `127.0.0.1`, it never leaves this
/// origin.
const API_KEY_HEADER: &str = "x-hippius-dashboard-key";

/// How long the first sync of a vault may delay the request that opened it.
/// Past it the request is answered from what is indexed and the sync goes on
/// in the background.
const FIRST_SYNC_WAIT: Duration = Duration::from_secs(20);

/// How long a dashboard taste write waits for the trial vault's writer lock
/// before reporting another session as its holder.
///
/// A process spawn anywhere in this process (the dashboard runs `git` to
/// resolve repositories, opens the browser, wires agents) briefly duplicates
/// every open descriptor into the child until it executes, and a lock file
/// released in that window stays locked until then. Measured on macOS, a
/// fresh `try_lock` right after a release finds it held about 2% of the time
/// while other threads spawn processes. A genuine holder (a `serve` session)
/// holds it for its whole life, so waiting this long changes nothing for it.
const VAULT_WRITER_WAIT: Duration = Duration::from_secs(2);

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

/// Load the dashboard config: `None` when nothing is set up yet (no config
/// file, and no `HIPPIUS_MEM_CONFIG`), so the dashboard can launch straight
/// into the Setup Wizard.
///
/// # Errors
///
/// When a config file exists (or `HIPPIUS_MEM_CONFIG` names one) but cannot
/// be loaded. An invalid config is not "no config": serving the wizard over
/// it would hide the problem and invite a second setup on top of it.
fn load_optional_config() -> Result<Option<Config>, ConfigError> {
    let default = dashboard_config_default();
    let named_path = std::env::var_os("HIPPIUS_MEM_CONFIG").filter(|v| !v.is_empty());
    let file_present = match named_path {
        Some(path) => std::fs::symlink_metadata(path).is_ok(),
        None => std::fs::symlink_metadata(&default).is_ok(),
    };
    config_or_none(
        Config::from_env_and_file_with_default(&default),
        file_present,
    )
}

/// The outcome of a config load: the config, `None` when it failed with no
/// config file to blame (nothing was set up), or the failure.
fn config_or_none(
    loaded: Result<Config, ConfigError>,
    file_present: bool,
) -> Result<Option<Config>, ConfigError> {
    match loaded {
        Ok(cfg) => Ok(Some(cfg)),
        Err(_) if !file_present => Ok(None),
        Err(err) => Err(err),
    }
}

/// Bind the dashboard's loopback listener, refusing anything but loopback.
async fn bind_loopback(port: u16) -> anyhow::Result<tokio::net::TcpListener> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .with_context(|| format!("failed to bind loopback dashboard port {port}"))?;
    let bound = listener
        .local_addr()
        .context("resolving the bound dashboard address")?;
    if !is_loopback_addr(bound) {
        anyhow::bail!("dashboard refused to serve on non-loopback {bound}; bind 127.0.0.1 only");
    }
    Ok(listener)
}

/// Serve `state` on `listener` until `shutdown` resolves.
///
/// The listener carries the daemon's connection limits (`crate::conn`): a
/// connection counts as proven once a request on it presents the session,
/// and until then it is held to short deadlines and a cap, so a local
/// process that opens connections and sends nothing cannot exhaust the
/// descriptor table or hold the server.
async fn serve(
    listener: tokio::net::TcpListener,
    state: DashboardState,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let limits = crate::conn::Limits::for_open_files(hippius_mem_core::open_files::raise_limit());
    serve_with_limits(listener, state, limits, shutdown).await
}

/// [`serve`] under the given connection limits.
async fn serve_with_limits(
    listener: tokio::net::TcpListener,
    state: DashboardState,
    limits: crate::conn::Limits,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    axum::serve(
        crate::conn::GuardedListener::with_limits(listener, limits),
        router(state).into_make_service_with_connect_info::<crate::conn::ConnHandle>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
    .context("dashboard HTTP server error")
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

    let cfg = load_optional_config().context(
        "the dashboard could not load your config; fix it (`hippius-mem doctor` names the \
         problem) or point HIPPIUS_MEM_CONFIG at another file",
    )?;
    let current_vault = cfg.as_ref().and_then(resolve_current_vault);
    let listener = bind_loopback(port).await?;
    let bound = listener
        .local_addr()
        .context("resolving the bound dashboard address")?;

    let vault_label = current_vault
        .clone()
        .unwrap_or_else(|| "(none — choose a vault or complete Setup in the UI)".to_owned());
    let state = DashboardState::launch(cfg, current_vault, setup_mode)?;
    sweep_stale_openers_in_background();

    log_listening(&vault_label, bound.port());
    let opened = if !no_open && !is_headless(&BrowserEnv::from_process()) {
        state.open_browser(bound.port())
    } else {
        None
    };
    match opened {
        Some(page) => tracing::info!("{}", opener_fallback(&page)),
        None => {
            if let Some(url) = state.bootstrap_url(bound.port()) {
                log_bootstrap_needed(&url);
            }
        }
    }

    // Ctrl-C ends the dashboard gracefully, removing the opener page first:
    // a process killed by the signal would leave its directory behind. The
    // drain is bounded: a second Ctrl-C, or SHUTDOWN_GRACE, ends it.
    let page_slot = Arc::clone(&state.opener);
    let (began, stopping) = tokio::sync::oneshot::channel();
    let server = serve(listener, state, async move {
        drop_opener_after(page_slot, async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;
        let _ = began.send(());
    });
    match drain_bounded(server, stopping, second_ctrl_c(), SHUTDOWN_GRACE).await {
        Some(result) => result,
        None => stop_now(),
    }
}

/// How long a graceful shutdown may wait for requests still running (a slow
/// bucket, a daemon call) before the process ends anyway.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// Drive `server` to its end, but once `stopping` fires (a graceful
/// shutdown began) wait for it only until `again` fires or `grace` passes,
/// whichever comes first. `None` when it stopped waiting. A `stopping`
/// whose sender is dropped unfired leaves `server` unbounded.
async fn drain_bounded<T>(
    server: impl Future<Output = T>,
    stopping: tokio::sync::oneshot::Receiver<()>,
    again: impl Future<Output = ()>,
    grace: Duration,
) -> Option<T> {
    tokio::pin!(server);
    tokio::select! {
        out = &mut server => return Some(out),
        Ok(()) = stopping => {}
    }
    tokio::select! {
        out = &mut server => Some(out),
        () = again => None,
        () = tokio::time::sleep(grace) => None,
    }
}

/// The next Ctrl-C. Only polled once the first one started the shutdown, so
/// it never takes that one.
async fn second_ctrl_c() {
    let _ = tokio::signal::ctrl_c().await;
}

/// End the process now, without waiting for requests still running: the
/// opener page is already gone, and every secret lives only in memory.
fn stop_now() -> ! {
    tracing::warn!(
        "stopped without waiting for the requests still running (a second Ctrl-C, or {} \
         seconds passed)",
        SHUTDOWN_GRACE.as_secs()
    );
    crate::exit_process(130)
}

/// Wait for `signal`, then delete the opener page in `slot`: the shutdown
/// future of `run`, which removes the page before the server drains.
async fn drop_opener_after(slot: Arc<Mutex<Option<OpenerFile>>>, signal: impl Future<Output = ()>) {
    signal.await;
    slot.lock().unwrap_or_else(PoisonError::into_inner).take();
}

/// Launch the loopback dashboard in **setup-handoff mode** for
/// `hippius-mem setup --web`: opens the browser to the Setup Wizard so the
/// human enters secrets directly into `127.0.0.1` (never touching an agent's
/// context or shell history), waits until setup completes in the browser, and
/// returns the secret-free [`SetupOutcome`].
///
/// # Errors
///
/// Returns an error if the config cannot be loaded, the loopback port cannot
/// be bound, CSPRNG fails, or the server exits before setup completes.
pub(crate) async fn run_setup_handoff(port: u16, no_open: bool) -> anyhow::Result<SetupOutcome> {
    let cfg = load_optional_config().context(
        "the setup dashboard could not load your config; fix it (`hippius-mem doctor` names \
         the problem) or point HIPPIUS_MEM_CONFIG at another file",
    )?;
    let current_vault = cfg.as_ref().and_then(resolve_current_vault);
    let listener = bind_loopback(port).await?;
    let bound = listener
        .local_addr()
        .context("resolving the bound setup dashboard address")?;

    let (tx, mut rx) = tokio::sync::oneshot::channel::<SetupOutcome>();
    let state = DashboardState::launch(cfg, current_vault, true)?;
    sweep_stale_openers_in_background();
    *state.handoff.lock().unwrap_or_else(PoisonError::into_inner) = Some(tx);
    let shutdown = Arc::clone(&state.shutdown);

    let listen = listen_url(bound.port());
    let opened = if !no_open && !is_headless(&BrowserEnv::from_process()) {
        state.open_browser(bound.port())
    } else {
        None
    };
    {
        use std::io::Write as _;
        let mut err = std::io::stderr();
        if let Some(page) = &opened {
            let _ = writeln!(
                err,
                "Opened local setup wizard at {listen} — complete setup in your browser (secrets stay local to 127.0.0.1).\n{}",
                opener_fallback(page)
            );
        } else if let Some(url) = state.bootstrap_url(bound.port()) {
            let _ = writeln!(
                err,
                "Open this one-shot local setup URL in your browser within {} minutes (secrets stay local to 127.0.0.1):\n  {url}",
                BOOTSTRAP_TTL.as_secs() / 60
            );
        }
        let _ = writeln!(
            err,
            "Waiting for setup to finish in browser (Ctrl-C to cancel)..."
        );
        let _ = err.flush();
    }

    // Setup finishing or Ctrl-C starts a graceful shutdown; as in `run`, a
    // second Ctrl-C or SHUTDOWN_GRACE ends the wait for requests still
    // running.
    let (began, stopping) = tokio::sync::oneshot::channel();
    let page_slot = Arc::clone(&state.opener);
    let server = serve(listener, state, async move {
        drop_opener_after(page_slot, async {
            tokio::select! {
                () = shutdown.notified() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        })
        .await;
        let _ = began.send(());
    });
    match drain_bounded(server, stopping, second_ctrl_c(), SHUTDOWN_GRACE).await {
        Some(ended) => ended.context("setup dashboard HTTP server error")?,
        // The outcome is sent before the shutdown starts: a setup that
        // finished is still reported.
        None => match rx.try_recv() {
            Ok(outcome) => return Ok(outcome),
            Err(_) => stop_now(),
        },
    }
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

/// The platform command that opens `target` (a local file) in the default
/// browser, as `(program, args)`. Pure — spawning is [`open_in_browser`]'s job
/// — so the per-OS mapping is unit-testable. The Windows form is
/// `cmd /C start "" <target>`: `start` treats a first quoted argument as the
/// window title, so the empty `""` title keeps the path from being read as
/// one.
fn browser_command(target: &std::path::Path) -> (&'static str, Vec<std::ffi::OsString>) {
    let target = target.as_os_str().to_owned();
    if cfg!(target_os = "macos") {
        ("open", vec![target])
    } else if cfg!(target_os = "windows") {
        ("cmd", vec!["/C".into(), "start".into(), "".into(), target])
    } else {
        ("xdg-open", vec![target])
    }
}

/// Best-effort: open `target` in the default browser. Returns whether the
/// opener started. The opener is reaped on a thread of its own so it never
/// lingers as a zombie, and the dashboard never waits on the browser.
fn open_in_browser(target: &std::path::Path) -> bool {
    let (program, args) = browser_command(target);
    match std::process::Command::new(program).args(&args).spawn() {
        Ok(mut child) => {
            let reaped = std::thread::Builder::new()
                .name("dashboard-opener".to_owned())
                .spawn(move || {
                    let _ = child.wait();
                });
            if let Err(error) = reaped {
                tracing::debug!(%error, "could not start a thread to reap the browser opener");
            }
            log_browser_opened();
            true
        }
        Err(error) => {
            tracing::warn!(%error, program, "could not launch a browser automatically");
            false
        }
    }
}

/// A private page that sends the browser to the one-shot bootstrap URL.
///
/// The browser is opened on this file rather than on the URL itself so the
/// token never appears in a process's arguments, which every local user can
/// list (`ps`). The file is owner-only in an owner-only directory of its own,
/// and both are deleted once the token is exchanged or expires (or when this
/// value drops). A process killed before then leaves them behind; the token
/// in them dies with the process.
struct OpenerFile {
    dir: PathBuf,
    path: PathBuf,
}

impl OpenerFile {
    /// Write the page for `url` into a fresh directory under
    /// [`opener_base`].
    fn create(url: &str) -> anyhow::Result<Self> {
        Self::create_in(&opener_base(), url)
    }

    /// Write the page for `url` into a fresh directory under `base`.
    fn create_in(base: &std::path::Path, url: &str) -> anyhow::Result<Self> {
        Self::create_at(
            base.join(format!("hippius-mem-dashboard-{}", generate_token()?)),
            url,
        )
    }

    /// Write the page for `url` into the new directory `dir`, refusing one
    /// that already exists (or is a link).
    fn create_at(dir: PathBuf, url: &str) -> anyhow::Result<Self> {
        use std::io::Write as _;

        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        // `create`, not `create_all`: a name that already exists (planted)
        // is refused instead of written into.
        builder
            .create(&dir)
            .with_context(|| format!("creating {}", dir.display()))?;
        let opener = Self {
            path: dir.join(OPENER_FILE),
            dir,
        };
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options
            .open(&opener.path)
            .with_context(|| format!("creating {}", opener.path.display()))?;
        file.write_all(opener_page(url).as_bytes())
            .with_context(|| format!("writing {}", opener.path.display()))?;
        Ok(opener)
    }
}

impl Drop for OpenerFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// The opener page's file name inside its directory.
const OPENER_FILE: &str = "open-dashboard.html";

/// The prefix of an opener directory's name; 32 lowercase hex follow it.
const OPENER_DIR_PREFIX: &str = "hippius-mem-dashboard-";

/// [`sweep_stale_openers`] over [`opener_base`], on the blocking pool, with
/// what it removed logged.
fn sweep_stale_openers_in_background() {
    tokio::task::spawn_blocking(|| {
        let removed = sweep_stale_openers(&opener_base(), std::time::SystemTime::now());
        if removed > 0 {
            tracing::info!(
                removed,
                "removed opener pages an earlier dashboard left behind"
            );
        }
    });
}

/// Remove opener directories under `base` that an earlier dashboard left
/// behind (it was killed before it could remove them; the token in them
/// died with it). Returns how many it removed.
///
/// Only a directory that is exactly what [`OpenerFile`] makes is touched:
/// named [`OPENER_DIR_PREFIX`] plus 32 lowercase hex, a real directory (a
/// link is never followed), owned by this user, mode 0700, holding nothing
/// but a regular [`OPENER_FILE`], and older than [`BOOTSTRAP_TTL`] (a
/// younger one may belong to a dashboard still running). Unix only: off
/// unix there is no owner or mode to check, so nothing is removed.
fn sweep_stale_openers(base: &std::path::Path, now: std::time::SystemTime) -> usize {
    let Ok(entries) = std::fs::read_dir(base) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| is_stale_opener(&entry.path(), now))
        .filter(|entry| remove_opener_dir(&entry.path()))
        .count()
}

/// Whether `dir` is an opener directory [`sweep_stale_openers`] may remove.
#[cfg(unix)]
fn is_stale_opener(dir: &std::path::Path, now: std::time::SystemTime) -> bool {
    use std::os::unix::fs::PermissionsExt as _;

    let named = dir
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix(OPENER_DIR_PREFIX))
        .is_some_and(|rest| {
            rest.len() == 32 && rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        });
    if !named {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    let old = meta
        .modified()
        .ok()
        .and_then(|at| now.duration_since(at).ok())
        .is_some_and(|age| age >= BOOTSTRAP_TTL);
    if !meta.file_type().is_dir()
        || !hippius_mem_core::fs_owner::owned_by_this_user(&meta)
        || meta.permissions().mode() & 0o7777 != 0o700
        || !old
    {
        return false;
    }
    let Ok(contents) = std::fs::read_dir(dir) else {
        return false;
    };
    let mut only_the_page = true;
    for entry in contents {
        let expected = entry.is_ok_and(|entry| {
            entry.file_name() == OPENER_FILE
                && std::fs::symlink_metadata(entry.path())
                    .is_ok_and(|meta| meta.file_type().is_file())
        });
        only_the_page &= expected;
    }
    only_the_page
}

/// Off unix nothing is removed (see [`sweep_stale_openers`]).
#[cfg(not(unix))]
fn is_stale_opener(_dir: &std::path::Path, _now: std::time::SystemTime) -> bool {
    false
}

/// Remove an opener directory found stale: its page, then the directory
/// itself, which fails (and is left) if anything else appeared in it.
fn remove_opener_dir(dir: &std::path::Path) -> bool {
    let page = dir.join(OPENER_FILE);
    if std::fs::symlink_metadata(&page).is_ok() && std::fs::remove_file(&page).is_err() {
        return false;
    }
    std::fs::remove_dir(dir).is_ok()
}

/// Where the opener page's directory goes. On Linux, the user's home
/// directory: a snap browser (Ubuntu's default Firefox) has a private
/// `/tmp` and reads only non-hidden files under the home directory, so a
/// page in the system temporary directory would open as "file not found".
/// Elsewhere, and on Linux without a home directory, the system's temporary
/// directory.
fn opener_base() -> PathBuf {
    opener_base_for(crate::config::user_home_dir(), std::env::temp_dir())
}

/// [`opener_base`] over a given home and temporary directory.
fn opener_base_for(home: Option<PathBuf>, temp: PathBuf) -> PathBuf {
    if cfg!(target_os = "linux") {
        home.unwrap_or(temp)
    } else {
        temp
    }
}

/// The line printed after the browser was asked to open the dashboard, for
/// when the system opened the page in another app (an editor registered for
/// `.html` files) or a browser that cannot read it. It names the page's
/// path, never the token inside it: the page is owner-only.
fn opener_fallback(page: &std::path::Path) -> String {
    format!(
        "If no dashboard tab opened, open {} in your browser, or re-run with \
         `--no-open` to get a link to paste",
        file_url(page)
    )
}

/// `path` as a `file://` URL, every byte outside the unreserved set and
/// `/` percent-encoded, so a home directory with spaces still gives one
/// URL a terminal can recognise.
fn file_url(path: &std::path::Path) -> String {
    use std::fmt::Write as _;

    let raw = path.to_string_lossy();
    let normalized = raw.replace('\\', "/");
    let has_drive = normalized.len() >= 2
        && normalized.as_bytes()[0].is_ascii_alphabetic()
        && normalized.as_bytes()[1] == b':';
    let mut url = String::from("file://");
    if !normalized.starts_with('/') {
        url.push('/');
    }
    for (idx, byte) in normalized.bytes().enumerate() {
        let drive_colon = has_drive && idx == 1 && byte == b':';
        if drive_colon
            || byte.is_ascii_alphanumeric()
            || matches!(byte, b'/' | b'-' | b'_' | b'.' | b'~')
        {
            url.push(char::from(byte));
        } else {
            let _ = write!(url, "%{byte:02X}");
        }
    }
    url
}

/// The opener page for `url`, which is built here from a port and a hex
/// token, so it holds nothing to escape.
fn opener_page(url: &str) -> String {
    format!(
        "<!doctype html>\n<meta charset=\"utf-8\">\n<meta name=\"referrer\" content=\"no-referrer\">\n\
         <meta http-equiv=\"refresh\" content=\"0;url={url}\">\n<title>Hippius Memory</title>\n\
         <a href=\"{url}\">Open the Hippius Memory dashboard</a>\n"
    )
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
    tracing::info!(
        %bootstrap_url,
        minutes = BOOTSTRAP_TTL.as_secs() / 60,
        "open this one-shot URL in a browser before it expires"
    );
}

/// Generate a per-launch dashboard secret (the bootstrap token, the session
/// token, the API key, a CSP nonce): 16 CSPRNG bytes as 32 lowercase hex
/// characters.
///
/// The secrets MUST come from a CSPRNG: they are the dashboard's only
/// authentication, so a predictable or low-entropy value would let any local
/// process, or a drive-by request from a malicious browser tab, guess one and
/// read the team's decrypted memory. 128 bits of OS entropy makes that guess
/// computationally infeasible. Lowercase hex is non-empty (satisfying
/// `router`'s `debug_assert!`) and URL-safe (so the raw, un-percent-decoded
/// `?t=` value compares correctly).
///
/// # Errors
///
/// Returns an error if the OS CSPRNG is unavailable (`getrandom::fill` fails). The
/// failure is never downgraded to a weaker source: no token is safer than a
/// guessable one.
fn generate_token() -> anyhow::Result<String> {
    crate::secret_token::generate()
}

/// The one-shot bootstrap token's lifecycle.
enum Bootstrap {
    /// Not exchanged yet; dead once `issued` is [`BOOTSTRAP_TTL`] old.
    Pending { token: Arc<str>, issued: Instant },
    /// Exchanged: presenting it again is a replay.
    Consumed { token: Arc<str> },
    /// Never issued (tests), or expired unused.
    Gone,
}

/// The dashboard's credentials and their clocks.
///
/// Three secrets, each with one job:
/// - the **bootstrap** token, accepted once on `GET /?t=…` and exchanged for
///   the other two;
/// - the **session** token, sent back as the `HttpOnly` cookie;
/// - the **API key**, handed to the page once in the answer to the exchange
///   and required in [`API_KEY_HEADER`] on every `/api/*` request.
///
/// The cookie alone is not enough for the API because browsers send it to
/// every port of `127.0.0.1`, so any local web server the browser visits
/// receives it. The API key never leaves this origin.
pub(crate) struct Auth {
    session: Arc<str>,
    api_key: Arc<str>,
    bootstrap: Mutex<Bootstrap>,
    /// Last authenticated activity; the session expires after
    /// [`SESSION_TTL`] without one.
    last_active: Mutex<Instant>,
    /// The session ends [`SESSION_MAX`] after this, active or not.
    launched: Instant,
    /// Set when a consumed bootstrap token comes back without the session:
    /// someone else has seen it, so the session is ended for everyone.
    revoked: std::sync::atomic::AtomicBool,
}

impl Auth {
    fn new(session: &str, api_key: &str, bootstrap: Option<&str>) -> Self {
        let now = Instant::now();
        Self {
            session: Arc::from(session),
            api_key: Arc::from(api_key),
            bootstrap: Mutex::new(
                bootstrap.map_or(Bootstrap::Gone, |token| Bootstrap::Pending {
                    token: Arc::from(token),
                    issued: now,
                }),
            ),
            last_active: Mutex::new(now),
            launched: now,
            revoked: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn is_revoked(&self) -> bool {
        self.revoked.load(std::sync::atomic::Ordering::Acquire)
    }

    fn revoke(&self) {
        self.revoked
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Whether the session is still alive at `now`: not revoked, used within
    /// [`SESSION_TTL`], and younger than [`SESSION_MAX`].
    fn session_alive(&self, now: Instant) -> bool {
        let idle = {
            let last = self
                .last_active
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            now.saturating_duration_since(*last)
        };
        !self.is_revoked()
            && idle < SESSION_TTL
            && now.saturating_duration_since(self.launched) < SESSION_MAX
    }

    /// Slide the idle clock forward to `now`.
    fn touch(&self, now: Instant) {
        let mut last = self
            .last_active
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if now > *last {
            *last = now;
        }
    }

    /// The pending bootstrap token, if it is still usable at `now`.
    fn pending_bootstrap(&self, now: Instant) -> Option<Arc<str>> {
        match &*self
            .bootstrap
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            Bootstrap::Pending { token, issued }
                if now.saturating_duration_since(*issued) < BOOTSTRAP_TTL =>
            {
                Some(Arc::clone(token))
            }
            _ => None,
        }
    }
}

/// Shared handler state for the multi-vault dashboard. Every field is cheap to
/// `Clone` (axum requires `State: Clone`): reference counts, a flag, and a short
/// owned label.
#[derive(Clone)]
pub(crate) struct DashboardState {
    /// Live resolved configuration (`None` when launched before any config
    /// exists yet; reloaded in place after setup/join/create/upgrade/route).
    cfg: Arc<RwLock<Option<Config>>>,
    /// The per-launch credentials checked by `require_token`.
    auth: Arc<Auth>,
    /// The page the browser was opened on, deleted once the bootstrap token
    /// is exchanged or expires.
    opener: Arc<Mutex<Option<OpenerFile>>>,
    /// Lazily-built vault bindings keyed by vault name. The map lock is held
    /// only to find or insert a vault's cell; building and syncing happen in
    /// the cell, so one slow vault never holds up another.
    stores: Arc<Mutex<HashMap<String, VaultCell>>>,
    /// Held for writing by a trial-vault upgrade from mint to migration, and
    /// for reading by every vault bind, so no vault is bound mid-upgrade.
    bind_gate: Arc<tokio::sync::RwLock<()>>,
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

/// One vault's binding, built once by whichever request first needs it.
type VaultCell = Arc<tokio::sync::OnceCell<BoundVault>>;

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
    /// True while [`bind_vault`]'s initial background sync is still running,
    /// so read handlers skip `refresh_if_stale()` instead of blocking on
    /// `MemoryStore::sync_gate` past `FIRST_SYNC_WAIT`.
    first_sync_in_flight: Arc<AtomicBool>,
    /// Shared liveness hold for a `storage = "local"` vault; `None` for S3
    /// profiles, which have no local vault directory to lock. Held, never
    /// read. Shared with the first sync's task, so the hold lasts until both
    /// the cache entry is dropped and that sync has finished.
    _liveness: Option<Arc<VaultLock>>,
}

impl DashboardState {
    /// A state over `cfg` with the given credentials and nothing bound yet.
    fn new(cfg: Option<Config>, auth: Auth, current_vault: Option<String>) -> Self {
        Self {
            cfg: Arc::new(RwLock::new(cfg)),
            auth: Arc::new(auth),
            opener: Arc::new(Mutex::new(None)),
            stores: Arc::new(Mutex::new(HashMap::new())),
            bind_gate: Arc::new(tokio::sync::RwLock::new(())),
            current_vault: Arc::new(RwLock::new(current_vault)),
            prefer_setup_mode: false,
            handoff: Arc::new(Mutex::new(None)),
            last_setup: Arc::new(Mutex::new(None)),
            shutdown: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// A fresh launch: three new secrets from the CSPRNG.
    ///
    /// # Errors
    ///
    /// When the OS CSPRNG is unavailable.
    fn launch(
        cfg: Option<Config>,
        current_vault: Option<String>,
        prefer_setup_mode: bool,
    ) -> anyhow::Result<Self> {
        let auth = Auth::new(
            &generate_token()?,
            &generate_token()?,
            Some(&generate_token()?),
        );
        let mut state = Self::new(cfg, auth, current_vault);
        state.prefer_setup_mode = prefer_setup_mode;
        Ok(state)
    }

    /// The one-shot URL, while its token is still pending.
    fn bootstrap_url(&self, port: u16) -> Option<String> {
        let token = self.auth.pending_bootstrap(Instant::now())?;
        Some(format!("{}?t={token}", listen_url(port)))
    }

    /// Open the browser on a private page that forwards to the one-shot URL
    /// (see [`OpenerFile`]). The page is deleted at the exchange, or when the
    /// token expires unused. Returns whether a browser was launched.
    fn open_browser(&self, port: u16) -> Option<PathBuf> {
        let url = self.bootstrap_url(port)?;
        let opener = match OpenerFile::create(&url) {
            Ok(opener) => opener,
            Err(error) => {
                tracing::warn!(%error, "could not write the page that opens the dashboard");
                return None;
            }
        };
        if !open_in_browser(&opener.path) {
            return None;
        }
        let page = opener.path.clone();
        *self.opener.lock().unwrap_or_else(PoisonError::into_inner) = Some(opener);
        let slot = Arc::clone(&self.opener);
        tokio::spawn(async move {
            tokio::time::sleep(BOOTSTRAP_TTL).await;
            slot.lock().unwrap_or_else(PoisonError::into_inner).take();
        });
        Some(page)
    }

    /// Delete the opener page, if it is still there.
    fn drop_opener(&self) {
        self.opener
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }

    /// Snapshot the currently loaded [`Config`], if any.
    pub(super) fn current_config(&self) -> Option<Config> {
        self.cfg
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Reload configuration from disk after a setup/join/create/upgrade/route
    /// mutation and clear cached stores so subsequent requests reflect the new config.
    /// A config that no longer loads is reported and the previous one is kept.
    pub(super) async fn reload_config(&self) {
        // Both the config load and the vault resolution (which runs `git`)
        // are blocking work.
        let loaded = tokio::task::spawn_blocking(|| {
            load_optional_config().map(|reloaded| {
                let current = reloaded.as_ref().and_then(resolve_current_vault);
                (reloaded, current)
            })
        });
        let (reloaded, next_current) = match loaded.await {
            Ok(Ok(reloaded)) => reloaded,
            Ok(Err(error)) => {
                tracing::error!(%error, "the config no longer loads; the dashboard keeps the one it had");
                return;
            }
            Err(error) => {
                tracing::error!(%error, "reloading the config did not finish");
                return;
            }
        };
        *self.cfg.write().unwrap_or_else(PoisonError::into_inner) = reloaded;
        *self
            .current_vault
            .write()
            .unwrap_or_else(PoisonError::into_inner) = next_current;
        self.release_all_cached_stores();
    }

    /// Drop every cached store (and any local trial vault liveness flocks).
    /// A bind still in progress finishes into a cell no longer listed and is
    /// released when its request ends.
    pub(super) fn release_all_cached_stores(&self) {
        self.stores
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Drop one cached store (e.g. after key rotation).
    pub(super) fn evict_cached_store(&self, vault: &str) {
        self.stores
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vault);
    }

    /// Hold every vault bind off until the returned guard drops, once the
    /// binds in progress have finished. For the trial-vault upgrade, which
    /// must not find its vault bound between its checks and its migration.
    pub(super) async fn hold_binds(&self) -> tokio::sync::OwnedRwLockWriteGuard<()> {
        Arc::clone(&self.bind_gate).write_owned().await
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
    pub(super) async fn finish_handoff(&self) -> bool {
        if !self.has_pending_handoff() {
            return false;
        }
        let status = tokio::task::spawn_blocking(|| {
            crate::status::collect_status_with_default(&dashboard_config_default())
        })
        .await;
        let tx = self
            .handoff
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let (Some(tx), Ok(status)) = (tx, status) else {
            return false;
        };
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

    /// The store of `vault`, built, epoch-bootstrapped and synced by the
    /// first request that needs it, then cached.
    async fn store_for(&self, vault: &str) -> Result<Arc<MemoryStore>, ApiError> {
        self.store_for_with_flag(vault)
            .await
            .map(|(store, _)| store)
    }

    /// [`Self::store_for`], then `refresh_if_stale` unless the initial
    /// background sync from [`bind_vault`] is still running.
    async fn store_and_refresh(&self, vault: &str) -> Result<Arc<MemoryStore>, ApiError> {
        let (store, first_sync_in_flight) = self.store_for_with_flag(vault).await?;
        if !first_sync_in_flight.load(Ordering::Acquire) {
            let _ = store.refresh_if_stale().await;
        }
        Ok(store)
    }

    async fn store_for_with_flag(
        &self,
        vault: &str,
    ) -> Result<(Arc<MemoryStore>, Arc<AtomicBool>), ApiError> {
        let cfg = self.current_config().ok_or(ApiError::NotFound)?;
        let profile = cfg
            .all_profiles()
            .into_iter()
            .find(|profile| profile.name == vault)
            .ok_or(ApiError::NotFound)?;
        // Only configured vaults get a cell, so a request naming random
        // vaults cannot grow the map.
        let cell = Arc::clone(
            self.stores
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(vault.to_owned())
                .or_default(),
        );
        if let Some(bound) = cell.get() {
            return Ok((
                Arc::clone(&bound.store),
                Arc::clone(&bound.first_sync_in_flight),
            ));
        }
        let _bind = self
            .bind_gate
            .try_read()
            .map_err(|_| ApiError::VaultMigrating)?;
        let bound = cell
            .get_or_try_init(|| bind_vault(vault, &cfg, &profile))
            .await?;
        Ok((
            Arc::clone(&bound.store),
            Arc::clone(&bound.first_sync_in_flight),
        ))
    }
}

/// Build, epoch-bootstrap and first-sync `profile`'s store.
async fn bind_vault(
    vault: &str,
    cfg: &Config,
    profile: &TeamProfile,
) -> Result<BoundVault, ApiError> {
    // Liveness BEFORE build (see `BoundVault`): a vault being migrated
    // must refuse here, and an uncontended one must be registered as
    // in-use before this process starts reading it.
    let liveness = match profile.try_lock_vault_liveness_shared() {
        Ok(VaultLockAttempt::NotLocal) => None,
        Ok(VaultLockAttempt::Acquired(lock)) => Some(Arc::new(lock)),
        // A SHARED take only fails against an EXCLUSIVE holder, and the
        // only exclusive taker of the liveness file is `upgrade`
        // mid-migration.
        Ok(VaultLockAttempt::Held) => return Err(ApiError::VaultMigrating),
        Err(err) => return Err(ApiError::VaultUnavailable(err)),
    };
    let store = Arc::new(
        profile
            .build_store(cfg)
            .await
            .map_err(ApiError::VaultUnavailable)?,
    );
    // Parity with the server boot: unwrap rotated epoch keys from
    // `HIPPIUS_MEM_MNEMONIC` when set, else from `author_seed_hex` so
    // headless machines read post-rotation notes without a mnemonic.
    bootstrap_vault_epochs(&store, profile, cfg.max_epoch).await;
    // Best-effort freshen so the first view reflects teammates' latest
    // notes; a sync error is non-fatal (the op-log is durable and reads
    // self-heal). It runs on its own task: a slow bucket answers this
    // request from what is indexed after [`FIRST_SYNC_WAIT`] and the sync
    // carries on, holding the liveness lock itself: an upgrade evicting the
    // cache entry must still wait for it before migrating the vault.
    let syncing = Arc::clone(&store);
    let name = vault.to_owned();
    let first_sync_in_flight = Arc::new(AtomicBool::new(true));
    let clear_flag = Arc::clone(&first_sync_in_flight);
    let sync = spawn_holding(liveness.clone(), async move {
        struct ClearOnDrop(Arc<AtomicBool>);
        impl Drop for ClearOnDrop {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _clear = ClearOnDrop(clear_flag);
        match syncing.sync_recording_watermark().await {
            Ok(count) => tracing::info!(vault = %name, count, "synced vault index from op-log"),
            Err(err) => {
                tracing::warn!(vault = %name, error = %err, "vault sync failed; serving whatever is indexed");
            }
        }
    });
    if tokio::time::timeout(FIRST_SYNC_WAIT, sync).await.is_err() {
        tracing::warn!(
            vault,
            "the first sync is still running; serving what is indexed while it finishes"
        );
    }
    Ok(BoundVault {
        store,
        first_sync_in_flight,
        _liveness: liveness,
    })
}

/// Run `work` on its own task and keep `hold` alive until it has finished.
fn spawn_holding<H: Send + Sync + 'static>(
    hold: Option<Arc<H>>,
    work: impl Future<Output = ()> + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        work.await;
        drop(hold);
    })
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
        !state.auth.session.is_empty() && !state.auth.api_key.is_empty(),
        "dashboard launch tokens must be non-empty"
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
        .route(
            "/api/vaults/{vault}/team/members/remove-plan",
            post(manage::remove_member_plan),
        )
        .layer(from_fn(require_origin))
        .layer(from_fn_with_state(state.clone(), require_token))
        .layer(from_fn(security_headers))
        // Outermost: the connection's request is tracked (its idle clock
        // stopped) for as long as any layer below works on it.
        .layer(from_fn(crate::conn::track_requests))
        .with_state(state)
}

/// See [`crate::secret_token::constant_time_eq`].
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
    let origin = sole_header(&req, &header::ORIGIN);
    let host = sole_header(&req, &header::HOST);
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

/// The value of the header `name`, or `""` when it is missing, repeated or not
/// text. Two readers of a repeated `Host` or `Origin` could each trust another
/// one, so the daemon refuses them too.
fn sole_header<'a>(req: &'a Request, name: &header::HeaderName) -> &'a str {
    let mut values = req.headers().get_all(name).iter();
    match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().unwrap_or(""),
        _ => "",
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

/// Whether `req` carries `expected` in `name`.
fn header_matches(req: &Request, name: &str, expected: &str) -> bool {
    req.headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| tokens_equal(value, expected))
}

/// Whether `path` is an API route, which needs the API key besides the
/// session.
fn is_api_path(path: &str) -> bool {
    path == "/api" || path.starts_with("/api/")
}

/// Reject any request that does not present the session, before it reaches
/// a handler.
///
/// The browser presents the session as the `hippius_dashboard` cookie, and
/// on `/api/*` also the API key in [`API_KEY_HEADER`]: the cookie reaches
/// every local port the browser talks to, the key only this page. Unit tests
/// may present the session alone in `x-dashboard-token`, a path compiled
/// only into tests. `?t=` is NOT accepted here — that query is the one-shot
/// bootstrap on `/` only, checked in [`index_html`].
///
/// `Host` must be loopback first: a DNS-rebind tab with a stolen cookie still
/// fails the Host check. Valid session authentication slides `last_active`
/// forward by [`SESSION_TTL`], up to [`SESSION_MAX`] after launch, and proves
/// the connection to the listener's limits.
async fn require_token(State(state): State<DashboardState>, req: Request, next: Next) -> Response {
    let host = sole_header(&req, &header::HOST);
    if !host_is_loopback(host) {
        return (StatusCode::FORBIDDEN, "loopback host required").into_response();
    }
    if req.headers().get_all(header::ORIGIN).iter().count() > 1 {
        return (StatusCode::FORBIDDEN, "repeated Origin header").into_response();
    }

    // One-shot bootstrap on GET /?t=… is validated in `index_html`, not here.
    if req.method() == axum::http::Method::GET
        && req.uri().path() == "/"
        && query_t(req.uri().query()).is_some()
    {
        return next.run(req).await;
    }

    let now = Instant::now();
    if !state.auth.session_alive(now) {
        return (
            StatusCode::UNAUTHORIZED,
            "dashboard session expired or ended; re-run hippius-mem dashboard",
        )
            .into_response();
    }

    let session = state.auth.session.as_ref();
    let cookie_authed = session_cookie(&req, session).is_some();
    let key_present = header_matches(&req, API_KEY_HEADER, &state.auth.api_key);
    let browser_authed = cookie_authed && (key_present || !is_api_path(req.uri().path()));
    #[cfg(test)]
    let test_authed = header_matches(&req, "x-dashboard-token", session);
    #[cfg(not(test))]
    let test_authed = false;

    if !browser_authed && !test_authed {
        let message = if cookie_authed {
            "missing or invalid dashboard key; reload the dashboard tab it was opened in, or \
             re-run hippius-mem dashboard"
        } else {
            "missing or invalid dashboard token"
        };
        return (StatusCode::UNAUTHORIZED, message).into_response();
    }

    if let Some(conn) = crate::conn::ConnHandle::of(&req)
        && !conn.mark_proven()
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "connection closed to make room; retry",
        )
            .into_response();
    }
    state.auth.touch(now);

    let mut resp = next.run(req).await;
    if cookie_authed && let Ok(cookie) = session_cookie_header(session) {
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
    // A fixed nonce would let injected markup name it too.
    let nonce = match generate_token() {
        Ok(nonce) => nonce,
        Err(err) => {
            tracing::error!(%err, "no random nonce for the page's security policy");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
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

/// What a `GET /?t=…` gets.
enum Exchange {
    /// The pending token: the page with the API key, and the session cookie.
    Granted,
    /// The consumed token from a browser that holds the session (a reload or
    /// a re-click): sent on to `/`, with nothing new.
    Reloaded,
    /// The consumed token from a browser without the session: the session
    /// has been ended.
    Replayed,
    /// Anything else.
    Refused,
}

/// The 401 body for a used link presented without the session. It may be
/// the user's own browser (the link opened again from another app, or a
/// cross-site navigation, which carries no `SameSite=Strict` cookie), so
/// it says so rather than only blaming an onlooker.
const REPLAYED_LINK: &str = "this dashboard link was already used. If you opened it again \
    yourself (from another app or tab, or a browser that did not send the dashboard's \
    cookie), that second use ended the session as a precaution, because a link used twice \
    may have been seen by someone else. Re-run `hippius-mem dashboard` for a fresh link";

/// Consume the one-shot bootstrap token.
///
/// A consumed token presented again without the session may mean someone
/// else has seen it (a process listing, a scrollback, a shared screen), or
/// that the user's own browser arrived without the cookie: either way the
/// session is ended for everyone and the event is logged, so the user
/// re-runs the dashboard and gets fresh secrets. If an onlooker used the
/// link first, this is what ends the onlooker's session. An unused token expires
/// [`BOOTSTRAP_TTL`] after launch.
fn bootstrap_exchange(state: &DashboardState, req: &Request, presented: &str) -> Exchange {
    let now = Instant::now();
    let mut slot = state
        .auth
        .bootstrap
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    match &*slot {
        Bootstrap::Pending { token, issued } if tokens_equal(presented, token) => {
            if now.saturating_duration_since(*issued) >= BOOTSTRAP_TTL {
                *slot = Bootstrap::Gone;
                drop(slot);
                state.drop_opener();
                tracing::warn!("the dashboard's one-shot URL expired unused; re-run it");
                return Exchange::Refused;
            }
            *slot = Bootstrap::Consumed {
                token: Arc::clone(token),
            };
            drop(slot);
            state.drop_opener();
            if state.auth.is_revoked() {
                return Exchange::Refused;
            }
            *state
                .auth
                .last_active
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = now;
            Exchange::Granted
        }
        Bootstrap::Consumed { token } if tokens_equal(presented, token) => {
            drop(slot);
            if state.auth.session_alive(now)
                && session_cookie(req, state.auth.session.as_ref()).is_some()
            {
                state.auth.touch(now);
                return Exchange::Reloaded;
            }
            if !state.auth.is_revoked() {
                state.auth.revoke();
                let fetch_site = req
                    .headers()
                    .get("sec-fetch-site")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("absent");
                tracing::error!(
                    sec_fetch_site = fetch_site,
                    "the dashboard's one-shot URL was used a second time, by a browser without \
                     the session. Either someone else has seen it, or it was you opening it again \
                     from another app or tab (a cross-site arrival carries no session cookie). \
                     The session is ended as a precaution; re-run `hippius-mem dashboard` for \
                     fresh secrets"
                );
            }
            Exchange::Replayed
        }
        _ => Exchange::Refused,
    }
}

/// `303` to `/`, refreshing the session cookie.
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
    /// 500 — a management action failed for a reason that is not the
    /// request's input (a store, bucket, console or file error). Carries the
    /// error's own text, which names no secret.
    Failed(String),
    /// 502 — the bucket (or another upstream service) failed or could not be
    /// reached.
    Upstream(String),
    /// 409 — a LOCAL trial vault whose liveness lock is held EXCLUSIVELY: a
    /// `hippius-mem upgrade` is migrating it right now, so binding it — even
    /// for reads — would serve objects being copied out of a vault whose
    /// config is about to flip. The same refusal `serve` gives at boot
    /// (`main.rs::acquire_serve_vault_lock`), surfaced per-vault here because
    /// the dashboard binds vaults lazily. Conflict (not 500) because nothing
    /// is broken: the resource is transiently owned by the migration and the
    /// request can be retried once it finishes.
    VaultMigrating,
    /// 403 — the action is the team owner's alone and this machine does not
    /// sign as the owner.
    Forbidden(String),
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

impl From<anyhow::Error> for ApiError {
    /// A failed management action: classified by the first store or config
    /// error in its chain, else a 500 with the whole chain's text. Never a
    /// 400: input is validated before the action runs, so a failure after
    /// that is not the request's fault.
    fn from(err: anyhow::Error) -> Self {
        let text = format!("{err:#}");
        for cause in err.chain() {
            // Nothing failed: the removal needs the caller's decision on what
            // the departing member alone hides.
            if cause.is::<crate::admin::LifecycleChoiceRequired>() {
                return ApiError::Conflict(text);
            }
            if let Some(mem) = cause.downcast_ref::<MemError>() {
                return match mem {
                    MemError::Conflict { .. } | MemError::WriterLockBusy { .. } => {
                        ApiError::Conflict(text)
                    }
                    MemError::Storage(_) | MemError::CreateOnlyUnsupported(_) => {
                        ApiError::Upstream(text)
                    }
                    _ => ApiError::Failed(text),
                };
            }
        }
        ApiError::Failed(text)
    }
}

impl From<ConfigError> for ApiError {
    fn from(err: ConfigError) -> Self {
        ApiError::VaultUnavailable(err)
    }
}

impl ApiError {
    /// The status this error answers with, and its secret-free message.
    fn status_and_message(self) -> (StatusCode, String) {
        match self {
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
            ApiError::Failed(detail) => (StatusCode::INTERNAL_SERVER_ERROR, detail),
            ApiError::Upstream(detail) => (StatusCode::BAD_GATEWAY, detail),
            ApiError::Forbidden(detail) => (StatusCode::FORBIDDEN, detail),
            #[cfg(feature = "http-mcp")]
            ApiError::DaemonError(detail) => (StatusCode::SERVICE_UNAVAILABLE, detail),
            ApiError::VaultMigrating => (
                StatusCode::CONFLICT,
                "this trial vault is being migrated by a running `hippius-mem upgrade` \
                 (its liveness lock is held exclusively); wait for the upgrade to \
                 finish, then reload"
                    .to_owned(),
            ),
        }
    }

    /// The error's message alone, for an answer that reports it in a field.
    pub(super) fn message(self) -> String {
        self.status_and_message().1
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = self.status_and_message();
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

/// The page. With `?t=` it is the bootstrap exchange (see
/// [`bootstrap_exchange`]): granted, the page carries the API key, which it
/// keeps in its own origin's storage, and the session cookie is set; the
/// page then drops the token from its address. Without, the page carries no
/// key and uses the one it kept.
async fn index_html(State(state): State<DashboardState>, req: Request) -> Response {
    let api_key = match query_t(req.uri().query()) {
        None => None,
        Some(presented) => match bootstrap_exchange(&state, &req, presented) {
            Exchange::Granted => Some(Arc::clone(&state.auth.api_key)),
            Exchange::Reloaded => return session_redirect_response(&state.auth.session),
            Exchange::Replayed => {
                return (StatusCode::UNAUTHORIZED, REPLAYED_LINK).into_response();
            }
            Exchange::Refused => {
                return (
                    StatusCode::UNAUTHORIZED,
                    "missing, expired or already used dashboard link; re-run hippius-mem dashboard",
                )
                    .into_response();
            }
        },
    };
    let nonce = req
        .extensions()
        .get::<CspNonce>()
        .map_or("", |n| n.0.as_str());
    let html = include_str!("dashboard.html")
        .replace("__CSP_NONCE__", nonce)
        .replace("__API_KEY__", api_key.as_deref().unwrap_or(""));
    let mut resp = Html(html).into_response();
    if api_key.is_some()
        && let Ok(cookie) = session_cookie_header(&state.auth.session)
    {
        resp.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    resp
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
    let store = state.store_and_refresh(&vault).await?;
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
    let store = state.store_and_refresh(&vault).await?;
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
    let store = state.store_and_refresh(&vault).await?;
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
            .is_none_or(|want| hippius_mem_core::index::repo_scope_eq(&record.scope.repo, want))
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
    let (store, first_sync_in_flight) = state.store_for_with_flag(&vault).await?;
    let note_id: NoteId = id
        .parse()
        .map_err(|err: ParseNoteIdError| ApiError::BadRequest(err.to_string()))?;
    if !first_sync_in_flight.load(Ordering::Acquire) {
        let _ = store.refresh_if_stale().await;
    }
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
    let store = state.store_and_refresh(&vault).await?;
    let records = store.list_records()?;
    let view = match store.taste_authority().await {
        Ok(view) => view,
        Err(err) => {
            // The same fallback as the `taste` tool's: an owner this
            // machine has not determined is not an open team, so no team
            // taste is listed rather than everyone's.
            tracing::warn!(%err, "dashboard taste view unavailable; using the index alone");
            Arc::new(store.taste_fallback())
        }
    };
    let taste = view.taste_records(&records);

    // Scope-aware superseding: a Global note is demoted only by a Global
    // superseder, and a Repo(r) note is demoted by a superseder in Repo(r) or
    // Global (matching `taste_records_in_scope` and `render_brief`, ignoring
    // ASCII case on repository names).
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
                        .entry(name.to_ascii_lowercase())
                        .or_default()
                        .insert(link.to);
                }
            }
        }
    }

    // Group by (topic, is_repo_override, folded_repo_label) so topics sort
    // alphabetically with team-global first and repo overrides right beneath,
    // and case-variant repo profiles merge instead of showing duplicates.
    let mut grouped: BTreeMap<(TasteTopic, bool, String), Vec<&IndexRecord>> = BTreeMap::new();
    for record in taste {
        let is_replaced = match &record.scope.repo {
            RepoScope::Global => global_replaced.contains(&record.note_id),
            RepoScope::Repo(name) => {
                global_replaced.contains(&record.note_id)
                    || repo_replaced
                        .get(&name.to_ascii_lowercase())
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
        let label = repo_to_dto(&record.scope.repo).to_ascii_lowercase();
        grouped
            .entry((topic, is_repo, label))
            .or_default()
            .push(record);
    }

    let mut winners = Vec::with_capacity(grouped.len());
    for ((topic, _, _), mut group) in grouped {
        group.sort_by(|a, b| {
            b.updated
                .as_millis()
                .cmp(&a.updated.as_millis())
                .then(a.note_id.cmp(&b.note_id))
        });
        if let Some(&winner) = group.first() {
            winners.push((topic, winner.clone(), group.len().saturating_sub(1)));
        }
    }
    Ok(Json(hydrate_taste_rows(&store, winners).await))
}

/// Profiles hydrated at once (each one bucket GET): enough to hide the
/// latency of a few, bounded because teammates choose how many there are.
const TASTE_HYDRATE_PARALLEL: usize = 8;

/// Hydrate each `(topic, record, duplicates)` into its row, a few at a time,
/// keeping the input order and skipping (with a warning) a profile that
/// cannot be read.
async fn hydrate_taste_rows(
    store: &Arc<MemoryStore>,
    winners: Vec<(TasteTopic, IndexRecord, usize)>,
) -> Vec<DashboardTasteDto> {
    let mut rows: Vec<Option<DashboardTasteDto>> = Vec::new();
    rows.resize_with(winners.len(), || None);
    let mut pending = winners.into_iter().enumerate();
    let mut running = tokio::task::JoinSet::new();
    loop {
        while running.len() < TASTE_HYDRATE_PARALLEL
            && let Some((slot, (topic, record, duplicates))) = pending.next()
        {
            let store = Arc::clone(store);
            running.spawn(async move {
                let row = match store.hydrate_record(&record).await {
                    Ok(note) => Some(DashboardTasteDto {
                        id: note.id.to_string(),
                        topic: topic.to_string(),
                        repo: repo_to_dto(&note.scope.repo),
                        summary: note.summary,
                        body: note.body,
                        version: record.cid.to_hex(),
                        author: note.author.as_str().to_owned(),
                        updated: note.updated.as_millis(),
                        duplicates,
                    }),
                    Err(err) => {
                        tracing::warn!(
                            note_id = %record.note_id,
                            topic = %topic,
                            %err,
                            "dashboard taste hydration skipped unreadable profile"
                        );
                        None
                    }
                };
                (slot, row)
            });
        }
        let Some(done) = running.join_next().await else {
            break;
        };
        match done {
            Ok((slot, row)) => {
                if let Some(cell) = rows.get_mut(slot) {
                    *cell = row;
                }
            }
            Err(err) => tracing::warn!(%err, "a taste profile read did not finish"),
        }
    }
    rows.into_iter().flatten().collect()
}

/// The taste governance state for the Taste tab: who the owner is, whether
/// this vault's identity is it, the changes waiting for review, recent
/// decisions, and the taste versions no owner signed.
async fn taste_proposals(
    State(state): State<DashboardState>,
    Path(vault): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let store = state.store_and_refresh(&vault).await?;
    let server = taste_server(&store, &vault);
    let mut out = call_taste(&server, serde_json::json!({ "action": "proposals" })).await?;
    let list = call_taste(&server, serde_json::json!({ "action": "list" })).await?;
    let names = member_names(&vault).await;
    if let Some(map) = out.as_object_mut() {
        for key in ["unsanctioned", "redacted", "former_founders"] {
            if let Some(value) = list.get(key) {
                map.insert(key.to_owned(), value.clone());
            }
        }
        map.insert(
            "identity".to_owned(),
            serde_json::Value::String(store.author().as_str().to_owned()),
        );
        map.insert("names".to_owned(), serde_json::json!(names));
    }
    Ok(Json(out))
}

/// The names this machine's founder gave the team's members
/// (`member-labels.json`), by full address: local data, never a teammate's,
/// so the Taste tab can say who an address is next to the address itself.
async fn member_names(vault: &str) -> BTreeMap<String, String> {
    let vault = vault.to_owned();
    tokio::task::spawn_blocking(move || {
        named_members(crate::labels::MemberDirectory::load_for_team(&vault))
    })
    .await
    .unwrap_or_default()
}

/// The members of `dir` that have a name, address to name.
fn named_members(dir: crate::labels::MemberDirectory) -> BTreeMap<String, String> {
    dir.members
        .into_iter()
        .filter(|(_, label)| !label.name.is_empty())
        .map(|(ss58, label)| (ss58, label.name))
        .collect()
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
    let store = state.store_and_refresh(&vault).await?;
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

/// The `taste` tool in-process over `store`, the way the `serve` daemon
/// runs it, so a dashboard read or a daemon-less write gets the same owner
/// governance an agent does.
fn taste_server(store: &Arc<MemoryStore>, vault: &str) -> hippius_mem::server::MemoryServer {
    let (_tx, warm) = tokio::sync::watch::channel(true);
    let server = hippius_mem::server::MemoryServer::with_warmup(Arc::clone(store), warm);
    // Personal taste is listed and layered exactly as through the daemon.
    // Unit tests leave it unbound so they never touch this machine's state.
    if !cfg!(test)
        && let Some(personal) = crate::config::personal_taste_for(vault)
    {
        return server.with_personal_taste(personal);
    }
    server
}

/// Call the `taste` tool on `server`.
async fn call_taste(
    server: &hippius_mem::server::MemoryServer,
    arguments: serde_json::Value,
) -> Result<serde_json::Value, ApiError> {
    server
        .call_plain("taste", arguments)
        .await
        .map_err(|err| match err {
            hippius_mem::server::PlainCallError::Conflict(msg) => ApiError::Conflict(msg),
            hippius_mem::server::PlainCallError::Failed(msg) => taste_tool_failure(msg),
            hippius_mem::server::PlainCallError::UnknownTool => {
                ApiError::Failed("the taste tool is unavailable".to_owned())
            }
        })
}

/// Classify a failed `taste` call by the message the tool returned, which
/// is all the plain call (and the daemon's 422 answer) carries. The tool's
/// input refusals all read `invalid <field>: ...` (and an unparseable
/// argument object `invalid arguments: ...`), and an owner-only action
/// refused to another member reads `only the team owner ...`; anything else
/// is a store, bucket or file failure, which is not the request's fault.
fn taste_tool_failure(message: String) -> ApiError {
    if message.starts_with("invalid ") {
        ApiError::BadRequest(message)
    } else if message.starts_with("only the team owner") {
        ApiError::Forbidden(message)
    } else {
        ApiError::Failed(message)
    }
}

/// [`call_taste`] on a fresh [`taste_server`] over `store`.
async fn local_taste_call(
    store: &Arc<MemoryStore>,
    vault: &str,
    arguments: serde_json::Value,
) -> Result<serde_json::Value, ApiError> {
    call_taste(&taste_server(store, vault), arguments).await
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
        && let Some(target) = tokio::task::spawn_blocking(local_daemon_target)
            .await
            .ok()
            .flatten()
        && let Some(out) = try_taste_call_via_daemon(target, vault, &arguments).await?
    {
        let _ = store.refresh_now().await;
        return Ok(out);
    }

    // Acquire the exclusive writer lock for local trial vaults before writing
    // directly, upholding the single-writer invariant against any concurrent
    // stdio MCP session.
    let profile = state
        .current_config()
        .and_then(|c| c.all_profiles().into_iter().find(|p| p.name == vault));
    let _writer_lock = match profile {
        Some(profile) => lock_vault_writer(&profile, VAULT_WRITER_WAIT).await?,
        None => None,
    };
    local_taste_call(&store, vault, arguments).await
}

/// Take a trial vault's writer lock, trying again for up to `wait` before
/// reporting another session as its holder (see [`VAULT_WRITER_WAIT`] for
/// why a free lock can look held for a moment). `None` for a vault that is
/// not local.
///
/// # Errors
///
/// [`ApiError::Conflict`] when another session holds it for the whole wait;
/// [`ApiError::VaultUnavailable`] when the lock file cannot be used.
async fn lock_vault_writer(
    profile: &TeamProfile,
    wait: Duration,
) -> Result<Option<VaultLock>, ApiError> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match profile.try_lock_vault_writer()? {
            VaultLockAttempt::Acquired(lock) => return Ok(Some(lock)),
            VaultLockAttempt::NotLocal => return Ok(None),
            VaultLockAttempt::Held if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            VaultLockAttempt::Held => {
                return Err(ApiError::Conflict(
                    "another local hippius-mem session holds the write lock for this vault; \
                     close it or start `hippius-mem serve` to edit taste profiles"
                        .to_owned(),
                ));
            }
        }
    }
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

/// Probe read-only `GET /teams` on the loopback daemon: `Ok(true)` when it
/// serves `vault`, `Ok(false)` when it provably does not (it answered
/// without `vault`, or nothing listens on the port at all).
///
/// # Errors
///
/// [`ApiError::DaemonError`] for anything in between: a listener that is
/// silent (a daemon still starting), slow, answers an error, does not prove
/// it holds the token, or answers something unreadable. Any of those may be
/// a daemon of this user's that will write for `vault` (an older `serve`
/// does not answer the token challenge), so a direct write must not go
/// ahead. Any local process holding the port can therefore refuse these
/// writes; it never receives the token, and the user repairs it by stopping
/// that process or moving the daemon to another port.
#[cfg(feature = "http-mcp")]
async fn daemon_serves_vault(port: u16, token: String, vault: String) -> Result<bool, ApiError> {
    let answer = tokio::task::spawn_blocking(move || {
        let req = crate::daemon_client::Request {
            port,
            target: "/teams",
            body: None,
            read_timeout: Duration::from_secs(2),
        };
        // "Nothing listens" lets the write skip the daemon, so the connect
        // waits long enough for the platform to report a refusal.
        crate::daemon_client::send_within(
            &req,
            &token,
            crate::daemon_client::REFUSAL_CONNECT_TIMEOUT,
        )
    })
    .await
    .map_err(|_| ApiError::Recall)?;
    let unsure = |detail: String| {
        ApiError::DaemonError(format!(
            "could not tell whether the `hippius-mem serve` daemon on port {port} writes for \
             this vault ({detail}), so the dashboard did not write directly; retry once it \
             answers, or stop the process holding the port{MOVE_THE_PORT}"
        ))
    };
    match answer {
        Ok((200, body)) => crate::daemon_client::parse_teams(&body)
            .map(|teams| teams.contains(&vault))
            .map_err(|err| unsure(format!("unreadable team list: {err}"))),
        Ok((status, _)) => Err(unsure(format!("it answered HTTP {status}"))),
        Err(err) if nothing_listens(&err) => Ok(false),
        // It may be an older `serve` of this user's, which would write, so
        // this refuses too; the message says what the user can do about a
        // process that is not theirs.
        Err(err) if fails_the_token_proof(&err) => Err(ApiError::DaemonError(format!(
            "port {port} is held by a process that does not prove it holds your daemon token \
             (an older `hippius-mem serve` of yours, another user's daemon, or another \
             program), so the dashboard did not write beside it and did not send it the \
             token. Stop that process{MOVE_THE_PORT}"
        ))),
        Err(err) => Err(unsure(format!("{err:#}"))),
    }
}

/// Whether `err` says a listener answered the token challenge without
/// proving it holds the token.
#[cfg(feature = "http-mcp")]
fn fails_the_token_proof(err: &anyhow::Error) -> bool {
    err.chain()
        .any(<dyn std::error::Error>::is::<crate::daemon_client::DaemonUnproven>)
}

/// The repair for a daemon port held by a process that is not this user's
/// daemon (or cannot be stopped): run the daemon on another port.
#[cfg(feature = "http-mcp")]
const MOVE_THE_PORT: &str = ", or, if you cannot, run your daemon on another port \
    (`hippius-mem serve --port <n>`) and start the dashboard with \
    HIPPIUS_MEM_DAEMON_PORT=<n>";

/// Whether `err` says no process listens on the port: the only daemon
/// failure that proves no daemon will write.
#[cfg(feature = "http-mcp")]
fn nothing_listens(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::ConnectionRefused)
    })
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
/// 1. First probes read-only `GET /teams`. Only when nothing listens on the
///    daemon's port, or the daemon answers a team list without `vault`, does
///    this return `Ok(None)` to permit direct store fallback; a daemon that is
///    silent, slow or answers badly is an error (see [`daemon_serves_vault`]).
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
        422 => Err(taste_tool_failure(resp_body.trim().to_owned())),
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
                .map_err(|err| ApiError::Failed(format!("malformed taste profile: {err}")))?;
            let value = serde_json::to_value(dto)
                .map_err(|err| ApiError::Failed(format!("malformed taste profile: {err}")))?;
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
    let store = state.store_and_refresh(&vault).await?;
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
    use std::sync::atomic::AtomicBool;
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
        API_KEY_HEADER, ApiError, Auth, BOOTSTRAP_TTL, Bootstrap, BoundVault, BrowserEnv,
        DashboardState, SESSION_MAX, SESSION_TTL, VaultCell, browser_command, generate_token,
        global_config_path, host_is_loopback, is_headless, is_loopback_addr, listen_url,
        log_browser_opened, log_listening, origin_is_loopback, parse_args, router, tokens_equal,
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
        test_store_as(blob, [5u8; 32])
    }

    /// A store over `blob` signing as the member with author seed `seed`.
    fn test_store_as(blob: Arc<dyn BlobStore>, seed: [u8; 32]) -> Arc<MemoryStore> {
        let index = Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default())));
        let key = SecretKey::from_bytes([7u8; 32]);
        let oplog = OpLogStore::new(blob.clone());
        let signer: Arc<dyn Signer> = Arc::new(
            Sr25519Signer::from_seed_with_prefix(&seed, NetworkPrefix::HIPPIUS)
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

    /// Test credentials: session `token`, API key `{token}-key`, no
    /// bootstrap token.
    fn test_auth(token: &str) -> Auth {
        Auth::new(token, &format!("{token}-key"), None)
    }

    /// Ready vault cells holding `vaults`, as if each had been bound.
    fn vault_cells(vaults: HashMap<String, BoundVault>) -> HashMap<String, VaultCell> {
        vaults
            .into_iter()
            .map(|(name, bound)| (name, Arc::new(tokio::sync::OnceCell::new_with(Some(bound)))))
            .collect()
    }

    /// Bind `store` as `vault` in `state`, replacing any binding.
    fn seed_vault(state: &DashboardState, vault: &str, store: Arc<MemoryStore>) {
        state.stores.lock().unwrap().insert(
            vault.to_owned(),
            Arc::new(tokio::sync::OnceCell::new_with(Some(BoundVault {
                store,
                first_sync_in_flight: Arc::new(AtomicBool::new(false)),
                _liveness: None,
            }))),
        );
    }

    /// Whether `vault` has a binding (bound or being bound) in `state`.
    fn has_binding(state: &DashboardState, vault: &str) -> bool {
        state.stores.lock().unwrap().contains_key(vault)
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
                first_sync_in_flight: Arc::new(AtomicBool::new(false)),
                // In-memory fixture, not a local vault on disk: no liveness
                // flock to hold.
                _liveness: None,
            },
        );
        let state = DashboardState {
            cfg: Arc::new(std::sync::RwLock::new(Some(test_cfg()))),
            auth: Arc::new(test_auth(token)),
            opener: Arc::new(Mutex::new(None)),
            stores: Arc::new(Mutex::new(vault_cells(stores))),
            bind_gate: Arc::new(tokio::sync::RwLock::new(())),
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

    /// A repeated `Host` or `Origin` is refused, as the daemon does, even when
    /// every copy is fine on its own.
    #[tokio::test]
    async fn a_repeated_host_or_origin_is_refused() {
        let app = router(test_state("secret-token"));
        let ask = |method: &str, hosts: usize, origins: usize| {
            let mut request = Request::builder()
                .method(method)
                .uri(if method == "POST" {
                    "/api/setup/complete"
                } else {
                    "/api/vaults"
                })
                .header("x-dashboard-token", "secret-token");
            for _ in 0..hosts {
                request = request.header("host", "127.0.0.1:4100");
            }
            for _ in 0..origins {
                request = request.header("origin", "http://127.0.0.1:4100");
            }
            app.clone().oneshot(request.body(Body::empty()).unwrap())
        };
        for (method, hosts, origins, refused) in [
            ("POST", 1, 1, false),
            ("POST", 2, 1, true),
            ("POST", 1, 2, true),
            ("POST", 1, 0, true),
            ("GET", 1, 1, false),
            ("GET", 1, 0, false),
            ("GET", 2, 0, true),
            ("GET", 1, 2, true),
        ] {
            let status = ask(method, hosts, origins).await.unwrap().status();
            assert_eq!(
                status == StatusCode::FORBIDDEN,
                refused,
                "{method}, {hosts} hosts, {origins} origins: {status}"
            );
        }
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
        state.auth = Arc::new(Auth::new(session, &format!("{session}-key"), Some(boot)));
        state
    }

    /// A browser request: the session cookie and the API key header.
    fn browser_get(uri: &str, session: &str) -> Request<Body> {
        Request::builder()
            .uri(uri)
            .header("host", "127.0.0.1")
            .header("cookie", format!("hippius_dashboard={session}"))
            .header(API_KEY_HEADER, format!("{session}-key"))
            .body(Body::empty())
            .unwrap()
    }

    async fn body_text(resp: Response) -> String {
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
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
    async fn bootstrap_sets_session_cookie_and_hands_the_page_its_api_key() {
        let state = test_state_with_bootstrap("session-tok", "boot-tok");
        let resp = router(state)
            .oneshot(host_get("/?t=boot-tok"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
        let cookie = resp
            .headers()
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        assert!(cookie.contains("hippius_dashboard=session-tok"));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(
            !cookie.contains("boot-tok"),
            "bootstrap must not become the cookie"
        );
        let html = body_text(resp).await;
        assert!(html.contains(r#"<meta name="hippius-dashboard-key" content="session-tok-key">"#));
        assert!(!html.contains("__API_KEY__"));
    }

    #[tokio::test]
    async fn the_page_without_the_bootstrap_carries_no_api_key() {
        let state = test_state_with_bootstrap("session-tok", "boot-tok");
        let resp = router(state)
            .oneshot(host_get_cookie("/", "hippius_dashboard=session-tok"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html = body_text(resp).await;
        assert!(html.contains(r#"<meta name="hippius-dashboard-key" content="">"#));
        assert!(!html.contains("session-tok-key"));
    }

    #[tokio::test]
    async fn bootstrap_reclicked_in_the_session_browser_redirects_home() {
        let state = test_state_with_bootstrap("session-tok", "boot-tok");
        let first = router(state.clone())
            .oneshot(host_get("/?t=boot-tok"))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);

        let reclick = router(state.clone())
            .oneshot(host_get_cookie(
                "/?t=boot-tok",
                "hippius_dashboard=session-tok",
            ))
            .await
            .unwrap();
        assert_eq!(reclick.status(), StatusCode::SEE_OTHER);
        assert_eq!(reclick.headers().get("location").unwrap(), "/");
        let still = router(state)
            .oneshot(browser_get("/api/vaults", "session-tok"))
            .await
            .unwrap();
        assert_eq!(still.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn bootstrap_replayed_without_the_session_ends_the_session() {
        let state = test_state_with_bootstrap("session-tok", "boot-tok");
        let first = router(state.clone())
            .oneshot(host_get("/?t=boot-tok"))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);

        // Someone else saw the token: the replay is refused, and the session
        // it was exchanged for is ended too.
        let replay = router(state.clone())
            .oneshot(host_get("/?t=boot-tok"))
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
        let text = body_text(replay).await;
        assert!(!text.contains("session-tok-key"));
        // It may have been the user's own second arrival: the answer says so.
        assert!(text.contains("already used"), "{text}");
        assert!(text.contains("If you opened it again yourself"), "{text}");
        let after = router(state.clone())
            .oneshot(browser_get("/api/vaults", "session-tok"))
            .await
            .unwrap();
        assert_eq!(after.status(), StatusCode::UNAUTHORIZED);
        let reclick = router(state)
            .oneshot(host_get_cookie(
                "/?t=boot-tok",
                "hippius_dashboard=session-tok",
            ))
            .await
            .unwrap();
        assert_eq!(reclick.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_wrong_bootstrap_token_changes_nothing() {
        let state = test_state_with_bootstrap("session-tok", "boot-tok");
        let wrong = router(state.clone())
            .oneshot(host_get("/?t=not-the-token"))
            .await
            .unwrap();
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
        assert!(!body_text(wrong).await.contains("If you opened it again"));
        let first = router(state)
            .oneshot(host_get("/?t=boot-tok"))
            .await
            .unwrap();
        assert_eq!(first.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn an_unused_bootstrap_token_expires() {
        let state = test_state_with_bootstrap("session-tok", "boot-tok");
        *state.auth.bootstrap.lock().unwrap() = Bootstrap::Pending {
            token: Arc::from("boot-tok"),
            issued: Instant::now()
                .checked_sub(BOOTSTRAP_TTL + Duration::from_secs(1))
                .expect("fits in Instant"),
        };
        let resp = router(state.clone())
            .oneshot(host_get("/?t=boot-tok"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(matches!(
            *state.auth.bootstrap.lock().unwrap(),
            Bootstrap::Gone
        ));
    }

    #[tokio::test]
    async fn the_session_ends_at_its_absolute_cap_even_when_active() {
        let mut auth = Auth::new("t", "t-key", None);
        auth.launched = Instant::now()
            .checked_sub(SESSION_MAX + Duration::from_secs(1))
            .expect("fits in Instant");
        let mut state = test_state("t");
        state.auth = Arc::new(auth);
        let resp = router(state)
            .oneshot(browser_get("/api/vaults", "t"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn the_api_refuses_the_cookie_without_the_api_key() {
        // Browsers send the cookie to every 127.0.0.1 port, so another local
        // server can learn it; alone it must not open the API.
        let state = test_state("session-tok");
        let cookie_only = router(state.clone())
            .oneshot(host_get_cookie(
                "/api/vaults",
                "hippius_dashboard=session-tok",
            ))
            .await
            .unwrap();
        assert_eq!(cookie_only.status(), StatusCode::UNAUTHORIZED);
        let wrong_key = router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/api/vaults")
                    .header("host", "127.0.0.1")
                    .header("cookie", "hippius_dashboard=session-tok")
                    .header(API_KEY_HEADER, "guess")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_key.status(), StatusCode::UNAUTHORIZED);
        let key_only = router(state.clone())
            .oneshot(
                Request::builder()
                    .uri("/api/vaults")
                    .header("host", "127.0.0.1")
                    .header(API_KEY_HEADER, "session-tok-key")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(key_only.status(), StatusCode::UNAUTHORIZED);
        let both = router(state)
            .oneshot(browser_get("/api/vaults", "session-tok"))
            .await
            .unwrap();
        assert_eq!(both.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn cookie_authenticates_after_bootstrap() {
        let state = test_state_with_bootstrap("session-tok", "boot-tok");
        let app = router(state);
        let resp = app
            .oneshot(browser_get("/api/vaults", "session-tok"))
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
        *state.auth.last_active.lock().unwrap() = Instant::now()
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
        *state.auth.last_active.lock().unwrap() = older_active;

        // Unauthenticated requests must NOT refresh `last_active`.
        let unauth = router(state.clone())
            .oneshot(host_get("/api/vaults"))
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(*state.auth.last_active.lock().unwrap(), older_active);

        // Authenticated request slides `last_active` forward and refreshes cookie Max-Age.
        let ok = router(state.clone())
            .oneshot(browser_get("/api/vaults", "t"))
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert!(
            *state.auth.last_active.lock().unwrap() > older_active,
            "authenticated request must slide last_active forward"
        );
        let set_cookie = ok.headers().get("set-cookie").unwrap().to_str().unwrap();
        assert!(set_cookie.contains("Max-Age=1800"));
    }

    #[tokio::test]
    async fn cookie_auth_succeeds_even_when_shadowed_by_stale_cross_port_cookie() {
        let state = test_state("session-tok");
        let resp = router(state)
            .oneshot(
                Request::builder()
                    .uri("/api/vaults")
                    .header("host", "127.0.0.1")
                    .header(
                        "cookie",
                        "hippius_dashboard=stale-other-port; other=1; hippius_dashboard=session-tok",
                    )
                    .header(API_KEY_HEADER, "session-tok-key")
                    .body(Body::empty())
                    .unwrap(),
            )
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
        seed_vault(&state, "test-team", store);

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
        // Ops written in one millisecond are stamped up to a few ahead of the
        // clock, and the report's window ends now.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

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
                first_sync_in_flight: Arc::new(AtomicBool::new(false)),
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
            auth: Arc::new(test_auth("t")),
            opener: Arc::new(Mutex::new(None)),
            stores: Arc::new(Mutex::new(vault_cells(stores))),
            bind_gate: Arc::new(tokio::sync::RwLock::new(())),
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
            auth: Arc::new(test_auth("t")),
            opener: Arc::new(Mutex::new(None)),
            stores: Arc::new(Mutex::new(vault_cells(HashMap::new()))),
            bind_gate: Arc::new(tokio::sync::RwLock::new(())),
            current_vault: Arc::new(std::sync::RwLock::new(None)),
            prefer_setup_mode: false,
            handoff: Arc::new(Mutex::new(None)),
            last_setup: Arc::new(Mutex::new(None)),
            shutdown: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// A taste save through the dashboard into a real on-disk local vault:
    /// the real bind (`build_store`), the vault writer lock, the op-log and
    /// the store's own state files. Run by
    /// [`a_taste_save_reaches_a_real_local_vault`] in a child process whose
    /// `HIPPIUS_MEM_STATE_DIR` is a scratch directory, because a test cannot
    /// set the variable for itself (the environment is shared by every test
    /// in this binary) and the store writes its state files under it.
    #[tokio::test]
    #[ignore = "run by a_taste_save_reaches_a_real_local_vault with a scratch state directory"]
    async fn taste_save_into_a_real_local_vault_child() -> anyhow::Result<()> {
        let scratch = std::env::var_os("HIPPIUS_MEM_STATE_DIR").unwrap_or_default();
        anyhow::ensure!(
            !scratch.is_empty(),
            "set HIPPIUS_MEM_STATE_DIR to a scratch directory: this test writes state files"
        );
        let root = tempfile::tempdir()?;
        let (mut cfg, team) = local_vault_cfg(root.path());
        cfg.semantic_embeddings = false;
        let app = router(unseeded_state(cfg.clone()));
        let save = Request::builder()
            .method("POST")
            .uri(format!("/api/vaults/{team}/taste"))
            .header("host", "127.0.0.1:4100")
            .header("origin", "http://127.0.0.1:4100")
            .header("content-type", "application/json")
            .header("x-dashboard-token", "t")
            .body(Body::from(
                r#"{"topic":"rust","summary":"Rust taste","body":"- Prefer enums\n"}"#,
            ))?;
        let resp = app.oneshot(save).await?;
        let status = resp.status();
        let text = body_text(resp).await;
        anyhow::ensure!(status == StatusCode::OK, "save answered {status}: {text}");

        // The write is on disk in the vault, and the store kept its state in
        // the scratch directory, not the user's.
        let files = walkdir_count(root.path());
        anyhow::ensure!(files > 0, "nothing was written under the vault root");
        let state = crate::config::state_dir_for(&team)
            .ok_or_else(|| anyhow::anyhow!("no state directory"))?;
        anyhow::ensure!(
            state.starts_with(&scratch),
            "state went to {}",
            state.display()
        );
        anyhow::ensure!(
            state.exists(),
            "the store kept no state in the scratch directory"
        );

        // A fresh dashboard over the same vault reads the profile back.
        let list = Request::builder()
            .uri(format!("/api/vaults/{team}/taste"))
            .header("host", "127.0.0.1:4100")
            .header("x-dashboard-token", "t")
            .body(Body::empty())?;
        let resp = router(unseeded_state(cfg)).oneshot(list).await?;
        let status = resp.status();
        let text = body_text(resp).await;
        anyhow::ensure!(status == StatusCode::OK, "list answered {status}: {text}");
        let listed: Vec<super::DashboardTasteDto> = serde_json::from_str(&text)?;
        anyhow::ensure!(
            listed.iter().any(|profile| profile.topic == "rust"),
            "the saved profile was not read back: {text}"
        );
        Ok(())
    }

    /// Files under `dir`, recursively.
    fn walkdir_count(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir).map_or(0, |entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| {
                    let path = entry.path();
                    if path.is_dir() {
                        walkdir_count(&path)
                    } else {
                        1
                    }
                })
                .sum()
        })
    }

    /// Runs [`taste_save_into_a_real_local_vault_child`] in a child process
    /// of this test binary with a scratch `HIPPIUS_MEM_STATE_DIR`.
    #[test]
    fn a_taste_save_reaches_a_real_local_vault() -> anyhow::Result<()> {
        let scratch = tempfile::tempdir()?;
        let out = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "dashboard::tests::taste_save_into_a_real_local_vault_child",
                "--ignored",
                "--nocapture",
            ])
            .env("HIPPIUS_MEM_STATE_DIR", scratch.path())
            .output()?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        anyhow::ensure!(out.status.success(), "child failed:\n{text}");
        anyhow::ensure!(
            text.contains("1 passed"),
            "the child test did not run:\n{text}"
        );
        anyhow::ensure!(
            scratch.path().join("hippius-mem").join("state").exists(),
            "the child kept its state somewhere other than the scratch directory"
        );
        Ok(())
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

    /// The first sync runs on its own task and holds the vault's liveness
    /// lock until it finishes, even after the cache entry that took it is
    /// gone: an upgrade must not migrate a vault a sync is still writing.
    #[tokio::test]
    async fn the_first_sync_keeps_the_liveness_lock_until_it_finishes() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let (cfg, team) = local_vault_cfg(dir.path());
        let profile = cfg
            .all_profiles()
            .into_iter()
            .find(|profile| profile.name == team)
            .expect("the single local profile must be listed");
        let lock = match profile.try_lock_vault_liveness_shared()? {
            VaultLockAttempt::Acquired(lock) => Arc::new(lock),
            VaultLockAttempt::Held | VaultLockAttempt::NotLocal => {
                anyhow::bail!("a fresh local vault's liveness lock must be acquirable")
            }
        };
        let (finish, finished) = tokio::sync::oneshot::channel::<()>();
        let sync = super::spawn_holding(Some(Arc::clone(&lock)), async move {
            let _ = finished.await;
        });
        // The cache entry goes (an upgrade evicted it); the sync still runs.
        drop(lock);
        tokio::task::yield_now().await;
        assert!(
            matches!(
                profile.try_lock_vault_liveness_exclusive()?,
                VaultLockAttempt::Held
            ),
            "a running first sync must keep the vault live"
        );
        let _ = finish.send(());
        sync.await?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let released = loop {
            match profile.try_lock_vault_liveness_exclusive()? {
                VaultLockAttempt::Acquired(_) => break true,
                _ if std::time::Instant::now() >= deadline => break false,
                _ => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        };
        assert!(released, "a finished sync must release the vault");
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
    fn browser_command_targets_the_platform_opener_with_the_file_last() {
        let page = std::path::Path::new("/tmp/hippius-mem-dashboard-x/open.html");
        let (program, args) = browser_command(page);
        // The page must be the final argv element on every platform, and the
        // empty Windows title must never displace it. No URL (and so no
        // token) is on the command line at all.
        assert!(!program.is_empty());
        assert_eq!(
            args.last().map(std::ffi::OsString::as_os_str),
            Some(page.as_os_str())
        );
        assert!(
            args.iter()
                .all(|arg| !arg.to_string_lossy().contains("?t="))
        );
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
            auth: Arc::new(test_auth("t")),
            opener: Arc::new(Mutex::new(None)),
            stores: Arc::new(Mutex::new(vault_cells(HashMap::new()))),
            bind_gate: Arc::new(tokio::sync::RwLock::new(())),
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
            auth: Arc::new(test_auth("t")),
            opener: Arc::new(Mutex::new(None)),
            stores: Arc::new(Mutex::new(vault_cells(HashMap::new()))),
            bind_gate: Arc::new(tokio::sync::RwLock::new(())),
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
            auth: Arc::new(test_auth("t")),
            opener: Arc::new(Mutex::new(None)),
            stores: Arc::new(Mutex::new(vault_cells(HashMap::new()))),
            bind_gate: Arc::new(tokio::sync::RwLock::new(())),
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

    /// A dashboard over a local trial vault "solo" in `dir`. Its store is
    /// built here, over memory, rather than by the real `build_store`, which
    /// keeps the team's writer lock, head marks and taste state in the
    /// user's state directory: with `HIPPIUS_MEM_STATE_DIR` unset that is the
    /// developer's real one, shared by every test using the team name.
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
        let state = DashboardState {
            cfg: Arc::new(std::sync::RwLock::new(Some(cfg))),
            auth: Arc::new(test_auth("t")),
            opener: Arc::new(Mutex::new(None)),
            stores: Arc::new(Mutex::new(vault_cells(HashMap::new()))),
            bind_gate: Arc::new(tokio::sync::RwLock::new(())),
            current_vault: Arc::new(std::sync::RwLock::new(Some("solo".to_owned()))),
            prefer_setup_mode: false,
            handoff: Arc::new(Mutex::new(None)),
            last_setup: Arc::new(Mutex::new(None)),
            shutdown: Arc::new(tokio::sync::Notify::new()),
        };
        seed_vault(
            &state,
            "solo",
            test_store_as(Arc::new(MemoryBlobStore::default()), [0x22; 32]),
        );
        router(state)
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

    /// A Hippius (prefix 42) address, as the remove route's tests name it.
    const ALICE: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";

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
                assert_eq!(member.as_str(), ALICE);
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
        let cached = has_binding(&state, "test-team");
        (response, cached)
    }

    #[tokio::test]
    async fn the_remove_route_passes_the_lifecycle_choice_through() {
        use crate::admin::LifecycleChoice;
        let id = NoteId::new();
        let cases = [
            (serde_json::json!({"member": ALICE}), LifecycleChoice::Unset),
            (
                serde_json::json!({"member": ALICE, "carry_lifecycle": false}),
                LifecycleChoice::NoCarry,
            ),
            (
                serde_json::json!({
                    "member": ALICE,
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
            serde_json::json!({"member": ALICE, "exclude_notes": [id.to_string()]}),
            serde_json::json!({"member": ALICE, "carry_lifecycle": false, "exclude_notes": [id.to_string()]}),
            serde_json::json!({"member": ALICE, "carry_lifecycle": true, "exclude_notes": ["mem_bad"]}),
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
            serde_json::json!({"member": ALICE, "carry_lifecycle": true}),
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
            serde_json::json!({"member": ALICE}),
            Some(crate::admin::LifecycleChoice::Unset),
            Err(
                anyhow::Error::new(crate::admin::LifecycleChoiceRequired { notes: 3 })
                    .context("removing the member"),
            ),
        )
        .await;
        // Not a 400 and not a 500: the request was well formed and nothing
        // failed; the removal needs the caller's decision first.
        assert!(
            matches!(&response, Err(ApiError::Conflict(message)) if message.contains("3 note")),
            "{:?}",
            response.map_err(ApiError::message)
        );
        assert!(cached, "a removal that did not happen keeps the cache");
    }

    // --- launch, session and connection hardening ---

    #[test]
    fn the_opener_page_is_private_and_removed_when_dropped() {
        let url = "http://127.0.0.1:4100/?t=0123abcd";
        let base = tempfile::tempdir().unwrap();
        let opener = super::OpenerFile::create_in(base.path(), url).unwrap();
        assert_eq!(opener.dir.parent(), Some(base.path()));
        let page = std::fs::read_to_string(&opener.path).unwrap();
        assert!(page.contains(&format!("content=\"0;url={url}\"")));
        assert!(page.contains(r#"<meta name="referrer" content="no-referrer">"#));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let file_mode = std::fs::metadata(&opener.path)
                .unwrap()
                .permissions()
                .mode();
            let dir_mode = std::fs::metadata(&opener.dir).unwrap().permissions().mode();
            assert_eq!(file_mode & 0o777, 0o600);
            assert_eq!(dir_mode & 0o777, 0o700);
        }
        let dir = opener.dir.clone();
        drop(opener);
        assert!(
            !dir.exists(),
            "the page and its directory go with the opener"
        );
    }

    /// A planted directory or link where the opener's directory goes is
    /// refused, never written into.
    #[cfg(unix)]
    #[test]
    fn the_opener_refuses_a_planted_directory() {
        let base = tempfile::tempdir().unwrap();
        let url = "http://127.0.0.1:1/?t=a";
        let planted = base.path().join("planted");
        std::fs::create_dir(&planted).unwrap();
        assert!(super::OpenerFile::create_at(planted.clone(), url).is_err());
        assert!(!planted.join("open-dashboard.html").exists());
        let link = base.path().join("link");
        std::os::unix::fs::symlink(&planted, &link).unwrap();
        assert!(super::OpenerFile::create_at(link, url).is_err());
        assert!(!planted.join("open-dashboard.html").exists());
    }

    /// After the first stop signal, the drain ends at a second signal even
    /// while a request is still running; before it, nothing is bounded.
    #[tokio::test(start_paused = true)]
    async fn a_second_signal_ends_the_drain() {
        let (began, stopping) = tokio::sync::oneshot::channel();
        let (again, second) = tokio::sync::oneshot::channel::<()>();
        let drain = tokio::spawn(super::drain_bounded(
            std::future::pending::<()>(),
            stopping,
            async {
                let _ = second.await;
            },
            Duration::from_secs(3600),
        ));
        // No stop yet: however long it runs, the server is waited for.
        tokio::time::sleep(Duration::from_secs(7200)).await;
        assert!(
            !drain.is_finished(),
            "nothing ends the server before a stop"
        );
        began.send(()).unwrap();
        tokio::task::yield_now().await;
        assert!(
            !drain.is_finished(),
            "the drain waits after the first signal"
        );
        again.send(()).unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(1), drain).await;
        assert!(
            matches!(ended, Ok(Ok(None))),
            "the second signal ends the wait at once"
        );
    }

    /// After the first stop signal, the drain ends once the grace period
    /// passes, without a second signal; a server that finishes in time is
    /// waited for.
    #[tokio::test(start_paused = true)]
    async fn the_drain_ends_after_the_grace_period() {
        let (began, stopping) = tokio::sync::oneshot::channel();
        let drain = tokio::spawn(super::drain_bounded(
            std::future::pending::<()>(),
            stopping,
            std::future::pending::<()>(),
            super::SHUTDOWN_GRACE,
        ));
        began.send(()).unwrap();
        tokio::time::sleep(
            super::SHUTDOWN_GRACE
                .checked_sub(Duration::from_secs(1))
                .unwrap(),
        )
        .await;
        assert!(!drain.is_finished(), "the grace period is not over");
        tokio::time::sleep(Duration::from_secs(2)).await;
        let ended = tokio::time::timeout(Duration::from_secs(1), drain).await;
        assert!(
            matches!(ended, Ok(Ok(None))),
            "the grace period ended the wait"
        );

        let (began, stopping) = tokio::sync::oneshot::channel();
        let quick = tokio::spawn(super::drain_bounded(
            async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                7
            },
            stopping,
            std::future::pending::<()>(),
            super::SHUTDOWN_GRACE,
        ));
        began.send(()).unwrap();
        assert_eq!(
            quick.await.unwrap(),
            Some(7),
            "a server that drains in time"
        );
    }

    /// Ctrl-C (here, a stand-in signal) deletes the opener page before the
    /// dashboard shuts down.
    #[tokio::test]
    async fn the_shutdown_signal_removes_the_opener_page() {
        let base = tempfile::tempdir().unwrap();
        let opener = super::OpenerFile::create_in(base.path(), "http://127.0.0.1:1/?t=a").unwrap();
        let dir = opener.dir.clone();
        let slot = Arc::new(Mutex::new(Some(opener)));
        let (signal, signalled) = tokio::sync::oneshot::channel::<()>();
        let shutdown = tokio::spawn(super::drop_opener_after(Arc::clone(&slot), async {
            let _ = signalled.await;
        }));
        tokio::task::yield_now().await;
        assert!(dir.exists(), "the page stays until the signal");
        signal.send(()).unwrap();
        shutdown.await.unwrap();
        assert!(!dir.exists(), "the signal removed the page");
    }

    /// Startup removes opener directories an earlier dashboard left behind,
    /// and nothing else: not a young one (a dashboard still running), not a
    /// near miss on the name, the mode or the contents, and never through a
    /// link.
    #[cfg(unix)]
    #[test]
    fn startup_sweeps_only_stale_opener_directories() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let hex = |c: char| c.to_string().repeat(32);
        let make = |parent: &std::path::Path, name: &str, mode: u32| {
            let dir = parent.join(name);
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join(super::OPENER_FILE), "page").unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            dir
        };
        let stale = make(
            base.path(),
            &format!("hippius-mem-dashboard-{}", hex('a')),
            0o700,
        );
        let empty = base
            .path()
            .join(format!("hippius-mem-dashboard-{}", hex('e')));
        std::fs::create_dir(&empty).unwrap();
        std::fs::set_permissions(&empty, std::fs::Permissions::from_mode(0o700)).unwrap();
        let open_mode = make(
            base.path(),
            &format!("hippius-mem-dashboard-{}", hex('b')),
            0o755,
        );
        let short = make(
            base.path(),
            &format!("hippius-mem-dashboard-{}", "c".repeat(31)),
            0o700,
        );
        let upper = make(
            base.path(),
            &format!("hippius-mem-dashboard-{}", hex('C')),
            0o700,
        );
        let other = make(base.path(), &format!("other-{}", hex('d')), 0o700);
        let extra = make(
            base.path(),
            &format!("hippius-mem-dashboard-{}", hex('1')),
            0o700,
        );
        std::fs::write(extra.join("notes.txt"), "mine").unwrap();
        let linked_page = base
            .path()
            .join(format!("hippius-mem-dashboard-{}", hex('2')));
        std::fs::create_dir(&linked_page).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("target.html"),
            linked_page.join(super::OPENER_FILE),
        )
        .unwrap();
        std::fs::set_permissions(&linked_page, std::fs::Permissions::from_mode(0o700)).unwrap();
        let target = make(
            outside.path(),
            &format!("hippius-mem-dashboard-{}", hex('3')),
            0o700,
        );
        let link = base
            .path()
            .join(format!("hippius-mem-dashboard-{}", hex('4')));
        std::os::unix::fs::symlink(&target, &link).unwrap();

        // Everything was just made: nothing is old enough yet.
        assert_eq!(
            super::sweep_stale_openers(base.path(), std::time::SystemTime::now()),
            0
        );
        assert!(stale.exists());

        let later = std::time::SystemTime::now() + super::BOOTSTRAP_TTL + Duration::from_secs(60);
        assert_eq!(super::sweep_stale_openers(base.path(), later), 2);
        assert!(!stale.exists() && !empty.exists());
        for kept in [
            &open_mode,
            &short,
            &upper,
            &other,
            &extra,
            &linked_page,
            &target,
        ] {
            assert!(kept.exists(), "{} was removed", kept.display());
        }
        assert!(extra.join("notes.txt").exists());
        assert!(
            extra.join(super::OPENER_FILE).exists(),
            "a mixed directory is left whole"
        );
        assert!(target.join(super::OPENER_FILE).exists());
        assert!(
            std::fs::symlink_metadata(&link).is_ok(),
            "the link itself is left"
        );
    }

    /// The opener's page goes where the platform's browsers can read it:
    /// the home directory on Linux (snap browsers have a private `/tmp`),
    /// the temporary directory elsewhere or without a home.
    #[test]
    fn the_opener_page_goes_where_the_browser_can_read_it() {
        let home = PathBuf::from("/home/someone");
        let temp = PathBuf::from("/tmp");
        let base = super::opener_base_for(Some(home.clone()), temp.clone());
        if cfg!(target_os = "linux") {
            assert_eq!(base, home);
        } else {
            assert_eq!(base, temp);
        }
        assert_eq!(super::opener_base_for(None, temp.clone()), temp);
    }

    /// After the browser was asked to open the dashboard, a fallback that
    /// names the page (never the token) is printed.
    #[test]
    fn the_opener_fallback_names_the_page_and_never_the_token() {
        let line = super::opener_fallback(std::path::Path::new(
            "/home/u/hippius-mem-dashboard-abc/open-dashboard.html",
        ));
        assert!(line.contains("file:///home/u/hippius-mem-dashboard-abc/open-dashboard.html"));
        assert!(line.contains("--no-open"));
        assert_eq!(
            super::file_url(std::path::Path::new(
                "/Users/Jane Doe/hippius-mem-dashboard-ab/open-dashboard.html"
            )),
            "file:///Users/Jane%20Doe/hippius-mem-dashboard-ab/open-dashboard.html"
        );
        assert_eq!(
            super::file_url(std::path::Path::new(
                r"C:\Users\Alice Smith\hippius-mem-dashboard-ab\open-dashboard.html"
            )),
            "file:///C:/Users/Alice%20Smith/hippius-mem-dashboard-ab/open-dashboard.html"
        );
        assert!(!line.contains("?t="));
    }

    #[test]
    fn an_invalid_config_file_is_an_error_not_a_fresh_setup() {
        let broken = || Config::from_toml_str("team = [");
        assert!(broken().is_err());
        assert!(matches!(super::config_or_none(broken(), false), Ok(None)));
        assert!(super::config_or_none(broken(), true).is_err());
        assert!(matches!(
            super::config_or_none(Ok(test_cfg()), true),
            Ok(Some(_))
        ));
    }

    /// The dashboard's listener closes a connection that never sends a
    /// request, and keeps one whose request presented the session.
    #[tokio::test]
    async fn the_listener_closes_silent_connections_and_keeps_authenticated_ones() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        async fn exchange(stream: &mut tokio::net::TcpStream) -> Option<String> {
            let request = "GET /api/vaults HTTP/1.1\r\nHost: 127.0.0.1\r\n\
                           Cookie: hippius_dashboard=t\r\nx-hippius-dashboard-key: t-key\r\n\r\n";
            stream.write_all(request.as_bytes()).await.ok()?;
            let mut seen = Vec::new();
            let mut buf = [0_u8; 4096];
            loop {
                let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf))
                    .await
                    .ok()?
                    .ok()?;
                if n == 0 {
                    return None;
                }
                seen.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&seen).into_owned();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let length = head
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if body.len() >= length {
                        return Some(head.to_owned());
                    }
                }
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let limits = crate::conn::Limits {
            unproven_soft_cap: 64,
            unproven_grace: Duration::from_secs(60),
            unproven_hard_cap: 64,
            unproven_keep_alive: Duration::from_millis(300),
            proven_idle: Duration::from_secs(60),
            request_head: Duration::from_millis(300),
        };
        let serving = tokio::spawn(super::serve_with_limits(
            listener,
            test_state("t"),
            limits,
            std::future::pending(),
        ));

        let mut silent = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut proven = tokio::net::TcpStream::connect(addr).await.unwrap();
        let first = exchange(&mut proven).await.expect("answered");
        assert!(first.starts_with("HTTP/1.1 200"), "{first}");

        tokio::time::sleep(Duration::from_millis(900)).await;
        let mut buf = [0_u8; 16];
        let closed = tokio::time::timeout(Duration::from_secs(5), silent.read(&mut buf))
            .await
            .expect("the silent connection is closed in time");
        assert!(
            matches!(closed, Ok(0) | Err(_)),
            "the silent connection was closed"
        );
        let again = exchange(&mut proven)
            .await
            .expect("the authenticated connection stays open past the unproven deadline");
        assert!(again.starts_with("HTTP/1.1 200"), "{again}");
        serving.abort();
    }

    // --- vault binding ---

    /// A vault whose bucket never answers does not hold up a request for
    /// another vault.
    #[tokio::test]
    async fn a_vault_that_hangs_binding_does_not_block_another_vault() {
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = silent.local_addr().unwrap().port();
        let mut cfg = Config::from_toml_str(&format!(
            "team = \"slow\"\nbucket = \"slow-bucket\"\naccess_key_id = \"AK\"\nsecret = \"SK\"\n\
             s3_endpoint = \"https://127.0.0.1:{port}\"\nteam_key_hex = \"{}\"\n\
             author_seed_hex = \"{}\"\nsemantic_embeddings = false\n",
            "11".repeat(32),
            "22".repeat(32)
        ))
        .unwrap();
        let mut fast = TeamProfile::default();
        fast.name = "test-team".to_owned();
        cfg.teams = vec![fast];
        let state = unseeded_state(cfg);
        seed_vault(&state, "test-team", test_store());

        let slow = {
            let state = state.clone();
            tokio::spawn(async move { state.store_for("slow").await.map(|_| ()) })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !slow.is_finished(),
            "the silent bucket keeps the bind waiting"
        );
        let other = tokio::time::timeout(Duration::from_secs(2), state.store_for("test-team"))
            .await
            .expect("another vault answers while one is binding");
        assert!(other.is_ok());
        slow.abort();
        drop(silent);
    }

    #[tokio::test]
    async fn binds_wait_out_an_upgrade_and_cached_vaults_keep_serving() {
        let dir = tempfile::tempdir().unwrap();
        let (cfg, team) = local_vault_cfg(dir.path());
        let state = unseeded_state(cfg);
        seed_vault(&state, "test-team-cached", test_store());
        let gate = state.hold_binds().await;
        assert!(matches!(
            state.store_for(&team).await,
            Err(ApiError::VaultMigrating)
        ));
        drop(gate);
        assert!(
            !has_binding(&state, "unconfigured"),
            "an unconfigured vault never gets a binding"
        );
        assert!(matches!(
            state.store_for("unconfigured").await,
            Err(ApiError::NotFound)
        ));
        assert!(!has_binding(&state, "unconfigured"));
    }

    // --- error classification ---

    #[test]
    fn management_failures_are_classified_by_their_cause() {
        let classify = |err: anyhow::Error| ApiError::from(err).status_and_message().0;
        assert_eq!(
            classify(anyhow::anyhow!("console said no")),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            classify(anyhow::Error::new(MemError::Storage(
                "bucket down".to_owned()
            ))),
            StatusCode::BAD_GATEWAY
        );
        assert_eq!(
            classify(
                anyhow::Error::new(MemError::Storage("bucket down".to_owned()))
                    .context("publishing the manifest")
            ),
            StatusCode::BAD_GATEWAY
        );
        assert_eq!(
            classify(anyhow::Error::new(MemError::Malformed("x".to_owned()))),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            classify(
                anyhow::Error::new(crate::admin::LifecycleChoiceRequired { notes: 1 })
                    .context("removing")
            ),
            StatusCode::CONFLICT
        );
        // The taste tool's own failures: only an input refusal is a 400.
        let tool = |message: &str| {
            super::taste_tool_failure(message.to_owned())
                .status_and_message()
                .0
        };
        assert_eq!(tool("invalid topic: `x y`"), StatusCode::BAD_REQUEST);
        assert_eq!(
            tool("invalid arguments: missing field `action`"),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            tool("only the team owner (5Abc) can accept taste proposals"),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            tool("storage error: bucket down"),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            tool("io error: disk full"),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        let (status, message) =
            ApiError::from(anyhow::anyhow!("inner").context("outer")).status_and_message();
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(message, "outer: inner");
    }

    // --- the daemon probe before a direct taste write ---

    #[cfg(feature = "http-mcp")]
    #[tokio::test]
    async fn only_a_refused_connection_lets_a_taste_write_skip_the_daemon() {
        // Nothing listens: no daemon can write, so the direct path may run.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let none = super::daemon_serves_vault(port, "t".to_owned(), "v".to_owned()).await;
        assert!(matches!(none, Ok(false)), "refused means no daemon");

        // A listener that never answers may be a daemon starting: refuse.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = silent.local_addr().unwrap().port();
        let holding = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = silent.accept().await {
                held.push(stream);
            }
        });
        let unsure = super::daemon_serves_vault(port, "t".to_owned(), "v".to_owned()).await;
        assert!(
            matches!(unsure, Err(ApiError::DaemonError(_))),
            "a silent listener must not be read as no daemon"
        );
        holding.abort();
    }

    /// A listener that answers the token challenge without proving the
    /// token may be an older `serve` of this user's: the write is refused,
    /// and the answer names the repair (stop it, or move the port).
    #[cfg(feature = "http-mcp")]
    #[tokio::test]
    async fn a_listener_failing_the_token_proof_refuses_the_write_and_names_the_repair() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let squatter = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = squatter.local_addr().unwrap().port();
        let answering = tokio::spawn(async move {
            while let Ok((mut stream, _)) = squatter.accept().await {
                let mut buf = [0_u8; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nno")
                    .await;
            }
        });
        let refused = super::daemon_serves_vault(port, "t".to_owned(), "v".to_owned()).await;
        answering.abort();
        assert!(
            matches!(&refused, Err(ApiError::DaemonError(_))),
            "an unproven listener must refuse the write"
        );
        let message = refused.err().map(ApiError::message).unwrap_or_default();
        assert!(
            message.contains("does not prove it holds your daemon token"),
            "{message}"
        );
        assert!(message.contains("Stop that process"), "{message}");
        assert!(
            message.contains("hippius-mem serve --port <n>"),
            "{message}"
        );
        assert!(message.contains("HIPPIUS_MEM_DAEMON_PORT=<n>"), "{message}");
    }

    // --- taste writes and the writer lock ---

    /// A writer lock that is released shortly after the save arrives (what a
    /// freshly closed session, or the fd-inheritance window of a concurrent
    /// process spawn, looks like) is waited for, not reported as a conflict.
    #[tokio::test]
    async fn a_taste_save_waits_out_a_briefly_held_writer_lock() {
        let dir = tempfile::tempdir().unwrap();
        let key = "11".repeat(32);
        let seed = "22".repeat(32);
        let local_root = toml::Value::String(dir.path().display().to_string());
        let cfg = Config::from_toml_str(&format!(
            "team = \"solo\"\nstorage = \"local\"\nlocal_root = {local_root}\nteam_key_hex = \"{key}\"\nauthor_seed_hex = \"{seed}\"\nsemantic_embeddings = false\n"
        ))
        .unwrap();
        let profile = cfg.all_profiles().into_iter().next().unwrap();
        let app = solo_dashboard_app(&dir);
        // Bind the vault first so the save's own time is the lock wait.
        let warm = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/vaults/solo/taste")
                    .header("host", "127.0.0.1")
                    .header("x-dashboard-token", "t")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(warm.status(), StatusCode::OK);
        let held = match profile.try_lock_vault_writer().unwrap() {
            VaultLockAttempt::Acquired(lock) => Some(lock),
            VaultLockAttempt::Held | VaultLockAttempt::NotLocal => None,
        };
        assert!(held.is_some(), "expected a fresh local vault writer lock");
        let releasing = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            drop(held);
        });
        let resp = app
            .oneshot(taste_post(r#"{"topic":"rust","body":"- Waited\n"}"#))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        releasing.await.unwrap();
    }

    // --- the page ---

    #[test]
    fn the_page_sends_the_api_key_and_survives_hostile_values() {
        let html = include_str!("dashboard.html");
        assert!(html.contains(r#"<meta name="hippius-dashboard-key" content="__API_KEY__">"#));
        assert!(html.contains(r#"const API_KEY_HEADER = "x-hippius-dashboard-key";"#));
        assert_eq!(super::API_KEY_HEADER, "x-hippius-dashboard-key");
        // Both fetch helpers send it.
        assert_eq!(html.matches("[API_KEY_HEADER]: apiKey").count(), 2);
        assert_eq!(
            html.matches("fetch(").count(),
            2,
            "every API call goes through the helpers"
        );
        // The spent one-shot token leaves the address bar.
        assert!(html.contains("history.replaceState(null, \"\", \"/\" + location.hash)"));
        // A malformed hash cannot throw out of routing.
        assert!(!html.contains("vault: decodeURIComponent("));
        assert!(html.contains("function safeDecode("));
        // Governance never slices a teammate-written field directly.
        assert!(!html.contains(".owner.slice("));
        assert!(!html.contains(".proposer.slice("));
        assert!(!html.contains(".author.slice("));
        assert!(html.contains("function memberTag("));
        // Removal asks first, and shows what happened.
        assert!(html.contains("/team/members/remove-plan"));
        assert!(html.contains("payload.carry_lifecycle"));
        assert!(html.contains("payload.exclude_notes"));
        // A failed read sends no choice (the server refuses if anything
        // would come back), can be retried, and carrying none always asks.
        assert!(html.contains("if (!plan.error && carry) {"));
        assert!(!html.contains(
            "if (plan.error) {\n                        payload.carry_lifecycle = false;"
        ));
        assert!(html.contains("retry.addEventListener(\"click\", () => openRemove(m));"));
        assert!(
            html.contains("if (payload.carry_lifecycle === false && !confirmCarryNone()) return;")
        );
        assert!(html.contains("if (!confirmCarryNone()) return;\n                        submitRemove({ member: m.ss58, carry_lifecycle: false });"));
        assert_eq!(
            html.matches("carry_lifecycle: false").count(),
            1,
            "carry none is sent from the confirmed button only"
        );
        assert!(html.contains("rm.failed_carries"));
        assert!(html.contains("admin repair-lifecycle --member "));
        // The invite form exposes both deadlines and the full safety code.
        assert!(html.contains("expires: expiresIn.value"));
        assert!(html.contains("token_expires: tokenExpCb.checked"));
        assert!(html.contains("inv.safety_code"));
        assert!(html.contains("inv.requested_prefix"));
        // Browsing without a search needs no server round trip.
        assert!(html.contains("state.rows = browseRows(state.all, params);"));
        assert!(!html.contains(r#"apiGet(vaultPath(name, "/repos"))"#));
    }

    // --- the remove form's plan ---

    fn json_post(uri: &str, body: &serde_json::Value) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(uri)
            .header("host", "127.0.0.1:4100")
            .header("origin", "http://127.0.0.1:4100")
            .header("content-type", "application/json")
            .header("x-dashboard-token", "t")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    #[tokio::test]
    async fn the_remove_plan_lists_what_only_the_member_hides() {
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let founder = test_store_as(Arc::clone(&blob), [5u8; 32]);
        let leaving = test_store_as(Arc::clone(&blob), [9u8; 32]);
        let leaving_ss58 = leaving.author().as_str().to_owned();
        let forgotten = seed(&founder, NoteType::Decision, "forgotten by the leaver").await;
        let redacted = seed(&founder, NoteType::Gotcha, "redacted by the leaver").await;
        leaving.sync().await.unwrap();
        leaving.forget(forgotten).await.unwrap();
        leaving.redact(redacted).await.unwrap();

        let state = test_state("t");
        seed_vault(&state, "test-team", Arc::clone(&founder));
        let resp = router(state.clone())
            .oneshot(json_post(
                "/api/vaults/test-team/team/members/remove-plan",
                &serde_json::json!({ "member": leaving_ss58 }),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let plan = json_body(resp).await;
        assert_eq!(plan["member"], leaving_ss58.as_str());
        assert_eq!(plan["total"], 2);
        assert!(plan.get("error").is_none());
        let entries = plan["entries"].as_array().unwrap();
        let forget = entries
            .iter()
            .find(|e| e["note_id"] == forgotten.to_string().as_str())
            .unwrap();
        assert_eq!(forget["kind"], "forget");
        assert_eq!(forget["signed_by"], leaving_ss58.as_str());
        assert_eq!(forget["summary"], "forgotten by the leaver");
        let redact = entries
            .iter()
            .find(|e| e["note_id"] == redacted.to_string().as_str())
            .unwrap();
        assert_eq!(redact["kind"], "redact");
        assert!(
            redact.get("summary").is_none(),
            "a redaction's withdrawn text is never shown"
        );

        // An address of another network, or no address at all, is refused
        // before anything is read.
        for member in [
            "15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5",
            "nobody-by-this-name",
        ] {
            let resp = router(state.clone())
                .oneshot(json_post(
                    "/api/vaults/test-team/team/members/remove-plan",
                    &serde_json::json!({ "member": member }),
                ))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{member}");
        }

        // A plan that cannot be read still answers, so the form can say why
        // and offer a retry: here, the member is this machine.
        let own = founder.author().as_str().to_owned();
        let resp = router(state)
            .oneshot(json_post(
                "/api/vaults/test-team/team/members/remove-plan",
                &serde_json::json!({ "member": own }),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let plan = json_body(resp).await;
        assert!(plan["error"].is_string());
        assert_eq!(plan["total"], 0);
    }

    #[tokio::test]
    async fn the_remove_route_refuses_an_address_of_another_network_before_removing() {
        let (response, cached) = remove_route(
            serde_json::json!({"member": "15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5", "carry_lifecycle": false}),
            None,
            Ok(removed(Vec::new())),
        )
        .await;
        assert!(matches!(response, Err(ApiError::BadRequest(_))));
        assert!(cached);
    }

    /// When the taste owner cannot be read, the Taste tab lists no team
    /// taste instead of every member's: an undetermined owner is not an open
    /// team (the `taste` tool's fallback).
    #[tokio::test]
    async fn the_taste_list_shows_no_team_taste_when_the_owner_cannot_be_read() {
        /// A bucket whose listing fails while reads still work: the op-log
        /// (and so the owner) cannot be read, but a profile body can.
        struct ListOutage {
            inner: MemoryBlobStore,
            down: std::sync::atomic::AtomicBool,
        }

        #[async_trait::async_trait]
        impl BlobStore for ListOutage {
            async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
                self.inner.put(key, bytes).await
            }

            async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
                self.inner.get(key).await
            }

            async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
                if self.down.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(MemError::Storage("simulated listing outage".to_owned()));
                }
                self.inner.list(prefix).await
            }

            async fn delete(&self, key: &str) -> Result<(), MemError> {
                self.inner.delete(key).await
            }
        }

        let blob = Arc::new(ListOutage {
            inner: MemoryBlobStore::default(),
            down: std::sync::atomic::AtomicBool::new(false),
        });
        let writer = test_store_over(Arc::clone(&blob) as Arc<dyn BlobStore>);
        let state = test_state("t");
        seed_vault(&state, "test-team", writer);
        let saved = router(state)
            .oneshot(json_post(
                "/api/vaults/test-team/taste",
                &serde_json::json!({"topic": "rust", "body": "- Prefer enums\n"}),
            ))
            .await
            .unwrap();
        assert_eq!(saved.status(), StatusCode::OK);

        let list = |store: Arc<MemoryStore>| async move {
            let state = test_state("t");
            seed_vault(&state, "test-team", store);
            let resp = router(state)
                .oneshot(get_req("/api/vaults/test-team/taste"))
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            json_body(resp).await.as_array().unwrap().len()
        };
        let reachable = test_store_over(Arc::clone(&blob) as Arc<dyn BlobStore>);
        reachable.sync().await.unwrap();
        assert_eq!(list(reachable).await, 1, "the saved profile is listed");

        let cut_off = test_store_over(Arc::clone(&blob) as Arc<dyn BlobStore>);
        cut_off.sync().await.unwrap();
        blob.down.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(list(cut_off).await, 0, "no owner known: nothing is listed");
    }

    #[test]
    fn governance_names_members_by_the_labels_this_machine_gave() {
        let mut dir = crate::labels::MemberDirectory::default();
        dir.set_label(ALICE, "alice");
        dir.set_label("5DfhGyQdFobKM8NsWvEeAKk5EQQgYe9AydgJ7rMB6E1EqRzV", "bob");
        if let Some(label) = dir
            .members
            .get_mut("5DfhGyQdFobKM8NsWvEeAKk5EQQgYe9AydgJ7rMB6E1EqRzV")
        {
            label.name.clear();
        }
        let names = super::named_members(dir);
        assert_eq!(names.get(ALICE).map(String::as_str), Some("alice"));
        assert_eq!(names.len(), 1, "an unnamed member is not listed");
    }
}
