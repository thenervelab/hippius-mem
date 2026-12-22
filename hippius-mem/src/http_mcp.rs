//! Loopback streamable-HTTP MCP daemon (`hippius-mem serve`).
//!
//! Compiled only under `http-mcp`. N agent sessions share one process, one
//! ONNX embedder, and one op-log writer. The security boundary is loopback
//! bind, an outer gate (`require_loopback_host`) across every route
//! (`/health`, `/token-proof`, `/path-notes`, `/taste-for-file`, `/brief`,
//! `/call/{tool}`, and `/mcp`) that requires a loopback `Host` and refuses a
//! web page's `Origin`, to block DNS-rebinding and cross-site requests, and a
//! standing bearer token (file next to the config, 0600) on every route but
//! `/health` and `/token-proof`,
//! alongside `rmcp`'s own `Host` allow-list on `/mcp`. Connections that have
//! not yet sent this user's token are few and short-lived ([`conn`]), so a
//! process without the token cannot hold the daemon's connections. The dashboard is a different HTTP surface (browse UI); this
//! module is the MCP data plane.
use std::collections::BTreeMap;
use std::future::IntoFuture as _;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use hippius_mem::server::{MemoryServer, PlainCallError, TOO_MANY_CALLS, ToolFailure};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use zeroize::Zeroizing;

use crate::conn::{self, ConnHandle, GuardedListener};
use crate::secret_token::constant_time_eq;
use crate::setup::mcp::{
    DEFAULT_HTTP_PORT, HEALTH_BODY, default_token_path, http_listen_url, load_or_create_token,
    response_proves_token, token_proof_request,
};

/// How long a token-proof probe may block before we treat the occupant as not us.
const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// Retries after `AddrInUse` so a dying previous job can release the port
/// before we take the exit-0 "already listening" shortcut.
const BIND_ATTEMPTS: u32 = 8;
const BIND_RETRY_PAUSE: Duration = Duration::from_millis(150);
/// Idle window before rmcp evicts a session. rmcp defaults to 5 minutes, which
/// an agent window left alone over a coffee exceeds: the next tool call then
/// carries a dead `Mcp-Session-Id` and 404s. A day still reaps the zombies a
/// vanished client leaves behind, which `None` would keep forever.
const SESSION_IDLE_KEEP_ALIVE: Duration = Duration::from_hours(24);

/// Maximum bytes read from a port occupant during a `/token-proof` probe.
const MAX_PROBE_RESPONSE_BYTES: u64 = 4_096;

/// Usage text printed for `hippius-mem serve -h` / `--help`.
const SERVE_USAGE: &str = "Usage: hippius-mem serve [--port <n>] [--token-file <path>]\n";

/// Parsed `hippius-mem serve` arguments.
#[derive(Debug, PartialEq, Eq)]
struct ServeArgs {
    /// Loopback bind port. `0` asks the OS for an ephemeral port.
    port: u16,
    /// Bearer-token file. `None` means the sibling of the loaded config.
    token_file: Option<PathBuf>,
}

/// A bound loopback listener plus the token it will require.
///
/// Produced by [`bind`] BEFORE the store boots, so a second `serve`, a typo'd
/// flag, or a foreign occupant of the port fails in milliseconds instead of
/// after an ONNX load, a vault-lock contest, and an op-log sync.
pub(crate) struct BoundListener {
    listener: tokio::net::TcpListener,
    token: Zeroizing<String>,
    port: u16,
    limits: conn::Limits,
}

/// Parse `serve` arguments, load the bearer token, and bind loopback.
///
/// `Ok(None)` means `--help` was printed or a daemon holding this token
/// already owns the port: the caller exits 0 so the user service
/// (`SuccessfulExit=false`) does not crash-loop.
///
/// # Errors
///
/// Returns an error if arguments are unknown, the token cannot be loaded, or
/// the loopback socket cannot be bound, including when the process holding the
/// port does not prove it holds this token (another user's daemon on a shared
/// host, an older `serve`, or another program).
pub(crate) async fn bind(args: &[String]) -> anyhow::Result<Option<BoundListener>> {
    let Some(ServeArgs { port, token_file }) = parse_args(args)? else {
        return Ok(None);
    };
    let token_path = match token_file {
        Some(path) => path,
        None => default_token_path_from_env(),
    };
    let token = Zeroizing::new(load_or_create_token(&token_path)?);

    let Some(listener) = bind_loopback(port, &token).await? else {
        tracing::info!(
            url = %http_listen_url(port),
            "hippius-mem MCP already listening"
        );
        return Ok(None);
    };
    let bound = listener
        .local_addr()
        .context("resolving the bound MCP address")?;
    if !is_loopback_addr(bound) {
        anyhow::bail!("MCP daemon refused to serve on non-loopback {bound}; bind 127.0.0.1 only");
    }

    crate::logging::bound_stderr_log(&daemon_err_log_path());
    // Before the stores open: they, the bucket's connections and every
    // client share one descriptor table, and launchd starts agents at 256.
    let open_files = hippius_mem_core::open_files::raise_limit();
    let limits = conn::Limits::for_open_files(open_files);
    let url = http_listen_url(bound.port());
    tracing::info!(
        %url,
        token_path = %token_path.display(),
        open_files = ?open_files,
        unproven_connections = limits.unproven_hard_cap,
        "hippius-mem MCP bound"
    );

    Ok(Some(BoundListener {
        listener,
        token,
        port: bound.port(),
        limits,
    }))
}

/// The set of booted team servers hosted by one `hippius-mem serve` process.
///
/// Every profile in the config shares ONE ONNX embedder inside this process.
/// When a single catch-all profile is configured (`default_team = Some(...)`),
/// bare `/mcp`, `/call/{tool}`, and `/path-notes` without `?team=` route to it
/// directly (backward compatible with direct HTTP MCP clients). When multiple
/// profiles or org-routed profiles are configured (`default_team = None`),
/// callers must pass `?team=<name>` so no session can ever hit the wrong vault.
#[derive(Clone)]
pub(crate) struct DaemonServers {
    teams: Arc<BTreeMap<String, MemoryServer>>,
    default_team: Option<String>,
}

impl DaemonServers {
    /// Build a daemon router table from `teams` and an optional `default_team`.
    pub(crate) fn new(teams: BTreeMap<String, MemoryServer>, default_team: Option<String>) -> Self {
        Self {
            teams: Arc::new(teams),
            default_team,
        }
    }

    /// Convenience constructor for a sole catch-all server (used by tests).
    #[cfg(test)]
    pub(crate) fn single(name: impl Into<String>, server: MemoryServer) -> Self {
        let name = name.into();
        let mut teams = BTreeMap::new();
        teams.insert(name.clone(), server);
        Self::new(teams, Some(name))
    }

    /// Every loaded team profile name, sorted deterministically.
    fn team_names(&self) -> Vec<String> {
        self.teams.keys().cloned().collect()
    }

    /// Resolve a request's optional `team` query parameter to its server.
    fn resolve(&self, team: Option<&str>) -> Result<MemoryServer, TeamRouteError> {
        if let Some(name) = team.filter(|t| !t.is_empty()) {
            return self
                .teams
                .get(name)
                .cloned()
                .ok_or_else(|| TeamRouteError::Unknown(name.to_owned()));
        }
        let Some(default_name) = self.default_team.as_deref() else {
            return Err(TeamRouteError::Ambiguous);
        };
        self.teams
            .get(default_name)
            .cloned()
            .ok_or_else(|| TeamRouteError::Unknown(default_name.to_owned()))
    }

    /// The sole catch-all server for direct `/mcp`, when one exists.
    fn default_server(&self) -> Option<MemoryServer> {
        let name = self.default_team.as_deref()?;
        self.teams.get(name).cloned()
    }
}

enum TeamRouteError {
    Ambiguous,
    Unknown(String),
}

impl IntoResponse for TeamRouteError {
    fn into_response(self) -> Response {
        match self {
            Self::Ambiguous => (
                StatusCode::BAD_REQUEST,
                "multiple or org-routed team profiles are configured; pass ?team=<name>",
            )
                .into_response(),
            Self::Unknown(name) => {
                (StatusCode::NOT_FOUND, format!("unknown team `{name}`")).into_response()
            }
        }
    }
}

/// Serve streamable HTTP MCP and plain `/call`/`/path-notes` endpoints over
/// `servers` on an already-bound listener.
///
/// Each HTTP session clones its team's [`MemoryServer`] (sharing the single
/// daemon's ONNX embedder and op-log writers). The caller's vault locks must
/// stay alive for the listen lifetime — this function does not hold them.
///
/// Returns once `shutdown` resolves and the open connections have finished.
///
/// # Errors
///
/// Returns an error if the HTTP server itself fails.
pub(crate) async fn serve(
    bound: BoundListener,
    servers: DaemonServers,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let BoundListener {
        listener,
        token,
        port,
        limits,
    } = bound;

    let inflight = InflightCalls::default();
    let team_servers: Vec<MemoryServer> = servers.teams.values().cloned().collect();
    let (router, close_sessions) =
        router_with_inflight(servers, &token, port, Arc::clone(&inflight));
    drop(token);
    let (drain, drained) = tokio::sync::oneshot::channel::<()>();
    let serving = axum::serve(
        GuardedListener::with_limits(listener, limits),
        router.into_make_service_with_connect_info::<ConnHandle>(),
    )
    .with_graceful_shutdown(async move {
        let _ = drained.await;
    })
    .into_future();
    tokio::pin!(serving);
    tokio::select! {
        finished = &mut serving => {
            drain_inflight_calls(&inflight, tokio::time::Instant::now() + SHUTDOWN_DRAIN).await;
            return finished.context("MCP HTTP server error");
        }
        () = shutdown => {}
    }
    // Close the MCP sessions first: an open SSE stream otherwise holds the
    // connection drain below for its whole window. The tool calls those
    // sessions started run in their own tasks and are waited for below.
    close_sessions();
    let _ = drain.send(());
    // A long-lived SSE stream would hold the graceful drain open past the
    // supervisor's patience, and its SIGKILL would skip the caller's exit work
    // (anchoring the last ops). So the drain is bounded, and the connection
    // drain and the wait for in-flight `/call` tasks share ONE deadline: two
    // back-to-back windows plus the exit flush would outlast launchd's default
    // 20 s ExitTimeOut.
    let deadline = tokio::time::Instant::now() + SHUTDOWN_DRAIN;
    let serve_result = if let Ok(drained) = tokio::time::timeout_at(deadline, serving).await {
        drained.context("MCP HTTP server error")
    } else {
        tracing::warn!("open MCP connections did not close within the shutdown window");
        Ok(())
    };
    drain_inflight_calls(&inflight, deadline).await;
    for server in &team_servers {
        if tokio::time::timeout_at(deadline, server.finish_calls())
            .await
            .is_err()
        {
            tracing::warn!("MCP tool calls did not finish within the shutdown window");
            break;
        }
    }
    serve_result
}

/// Detached `/call/{tool}` tasks tracked so graceful shutdown waits for them
/// before exiting and anchoring buffered ops.
type InflightCalls = Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>;

#[derive(Clone)]
struct PlainState {
    servers: DaemonServers,
    inflight: InflightCalls,
}

/// Wait for the tracked `/call` tasks until `deadline`; any still running
/// then are left to the runtime's shutdown.
async fn drain_inflight_calls(inflight: &InflightCalls, deadline: tokio::time::Instant) {
    let handles = std::mem::take(
        &mut *inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    if handles.is_empty() {
        return;
    }
    let drain = async {
        for handle in handles {
            if let Err(err) = handle.await {
                tracing::warn!(%err, "an in-flight /call task panicked during shutdown");
            }
        }
    };
    if tokio::time::timeout_at(deadline, drain).await.is_err() {
        tracing::warn!(
            timeout = ?SHUTDOWN_DRAIN,
            "in-flight /call tasks did not finish within the shutdown window"
        );
    }
}

/// How long `serve` waits, in total, for open connections and in-flight
/// `/call` tasks after a shutdown signal. Together with the exit anchor flush
/// (`EXIT_FLUSH_TIMEOUT`, 4 s) it stays under launchd's default 20 s
/// `ExitTimeOut` and well under systemd's default 90 s stop timeout.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(10);

/// The bearer-token file `serve` and its clients use when `--token-file` is
/// not given: the file `HIPPIUS_MEM_TOKEN_FILE` names when it is set and not
/// empty, else the sibling of the config `serve` loads.
///
/// The variable exists for the clients nobody passes a flag to: the edit hook
/// runs `path-notes` with neither `--token-file` nor a way to learn the path
/// `serve` was started with, so a daemon with its token elsewhere was
/// unreachable from it.
pub(crate) fn default_token_path_from_env() -> PathBuf {
    if let Some(path) = std::env::var_os("HIPPIUS_MEM_TOKEN_FILE").filter(|path| !path.is_empty()) {
        return PathBuf::from(path);
    }
    default_token_path(&daemon_config_path())
}

/// The config file `serve` loads: a non-blank `HIPPIUS_MEM_CONFIG`, else the
/// user-global one. A blank variable counts as unset, so the token and log
/// paths never land in the working directory.
fn daemon_config_path() -> PathBuf {
    crate::config::explicit_config_path()
        .or_else(crate::setup::mcp::resolved_global_config_path)
        .unwrap_or_else(|| PathBuf::from("hippius-mem.toml"))
}

/// The stderr log the user service gives the daemon (see
/// `setup::daemon::err_log_path`): `serve.err.log` beside the config.
fn daemon_err_log_path() -> PathBuf {
    daemon_config_path().parent().map_or_else(
        || PathBuf::from("serve.err.log"),
        |dir| dir.join("serve.err.log"),
    )
}

fn parse_args(args: &[String]) -> anyhow::Result<Option<ServeArgs>> {
    let mut port = DEFAULT_HTTP_PORT;
    let mut token_file = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if crate::cli::is_help_flag(arg) {
            std::io::stdout().write_all(SERVE_USAGE.as_bytes())?;
            return Ok(None);
        }
        if let Some(value) = crate::cli::split_flag_value(arg, &mut iter, "--port")? {
            anyhow::ensure!(!value.is_empty(), "--port requires a value");
            port = value
                .parse::<u16>()
                .with_context(|| format!("invalid --port value `{value}`"))?;
            continue;
        }
        if let Some(value) = crate::cli::split_flag_value(arg, &mut iter, "--token-file")? {
            anyhow::ensure!(!value.is_empty(), "--token-file requires a path");
            token_file = Some(PathBuf::from(value));
            continue;
        }
        let scrubbed = crate::cli::scrub_flag_value(arg);
        anyhow::bail!(
            "unknown serve argument `{scrubbed}`; usage: serve [--port <n>] [--token-file <path>]"
        );
    }
    Ok(Some(ServeArgs { port, token_file }))
}

fn is_loopback_addr(addr: SocketAddr) -> bool {
    addr.ip().is_loopback()
}

/// Bind `127.0.0.1:port`. `None` means a peer holding `token` already owns the
/// port (exit 0 so the user service `SuccessfulExit=false` does not
/// crash-loop). Any other occupant is an error: exiting 0 there would leave
/// this user's clients sending their token and tool calls to it, and stop the
/// service from retrying the port.
async fn bind_loopback(port: u16, token: &str) -> anyhow::Result<Option<tokio::net::TcpListener>> {
    let mut attempt = 1;
    loop {
        let err = match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            Ok(listener) => return Ok(Some(listener)),
            Err(err) => err,
        };
        if err.kind() != std::io::ErrorKind::AddrInUse || port == 0 {
            return Err(err).with_context(|| format!("failed to bind loopback MCP port {port}"));
        }
        if attempt < BIND_ATTEMPTS {
            attempt += 1;
            tokio::time::sleep(BIND_RETRY_PAUSE).await;
            continue;
        }
        if peer_holds_token(port, token).await {
            return Ok(None);
        }
        return Err(err).with_context(|| {
            format!(
                "loopback MCP port {port} is held by a process that does not prove it holds \
                 this user's token: a hippius-mem serve still shutting down (try again in a \
                 few seconds), another user's, an older one, or another program; stop it, or \
                 keep this user's clients on stdio"
            )
        });
    }
}

/// True when something already bound to `port` answers a fresh
/// `/token-proof` challenge with the proof of `token` within
/// [`HEALTH_PROBE_TIMEOUT`].
///
/// `/health` is not enough: every user's daemon on a shared host answers it
/// alike, and an unrelated service can copy it.
async fn peer_holds_token(port: u16, token: &str) -> bool {
    matches!(
        tokio::time::timeout(HEALTH_PROBE_TIMEOUT, probe_token(port, token)).await,
        Ok(true)
    )
}

async fn probe_token(port: u16, token: &str) -> bool {
    let Ok(mut stream) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else {
        return false;
    };
    let nonce = hippius_mem_core::Ulid::new().to_string();
    let request = token_proof_request(port, &nonce);
    if stream.write_all(request.as_bytes()).await.is_err() {
        return false;
    }
    let mut buf = Vec::new();
    let _ = (&mut stream)
        .take(MAX_PROBE_RESPONSE_BYTES)
        .read_to_end(&mut buf)
        .await;
    response_proves_token(&buf, token, &nonce)
}

/// The router of [`router_with_inflight`] for in-process tests, which send
/// requests with no `Host` header: this adds the one a client on `port`
/// sends, so they pass the loopback gate as a real request does.
#[cfg(test)]
fn router(server: MemoryServer, token: &str, port: u16) -> Router {
    router_multi(DaemonServers::single("team", server), token, port)
}

/// [`router`] over several teams.
#[cfg(test)]
pub(crate) fn router_multi(servers: DaemonServers, token: &str, port: u16) -> Router {
    let (router, _close_sessions) =
        router_with_inflight(servers, token, port, InflightCalls::default());
    router.layer(from_fn(
        move |mut request: Request, next: Next| async move {
            if !request.headers().contains_key(header::HOST)
                && let Ok(host) = axum::http::HeaderValue::from_str(&format!("127.0.0.1:{port}"))
            {
                request.headers_mut().insert(header::HOST, host);
            }
            next.run(request).await
        },
    ))
}

/// The daemon's routes, and the function that closes every open MCP session
/// (rmcp's cancellation token), for shutdown.
fn router_with_inflight(
    servers: DaemonServers,
    token: &str,
    port: u16,
    inflight: InflightCalls,
) -> (Router, Box<dyn FnOnce() + Send>) {
    let default_server = servers.default_server();
    let mcp_config = StreamableHttpServerConfig::default()
        .with_allowed_hosts([
            "127.0.0.1".to_owned(),
            "localhost".to_owned(),
            "[::1]".to_owned(),
            format!("127.0.0.1:{port}"),
            format!("localhost:{port}"),
            format!("[::1]:{port}"),
        ])
        // Keep-alive pings would hold the POST SSE stream open; clients
        // that read to EOF (and our tests) would hang. Grok reconnects
        // via GET + Last-Event-ID when it needs a long-lived stream.
        .with_sse_keep_alive(None);
    let sessions = mcp_config.cancellation_token.clone();
    let close_sessions: Box<dyn FnOnce() + Send> = Box::new(move || sessions.cancel());
    let plain_state = PlainState { servers, inflight };
    let token: Arc<str> = Arc::from(token);
    let proof_token = Arc::clone(&token);
    let base_mcp_router = Router::new()
        .route("/teams", get(list_teams))
        .route("/path-notes", get(path_notes))
        .route("/taste-for-file", get(taste_for_file))
        .route("/brief", get(session_brief))
        .route("/call/{tool}", post(call_tool))
        .with_state(plain_state);
    let mcp_router = if let Some(server) = default_server {
        let mcp = StreamableHttpService::new(
            move || Ok(server.clone()),
            Arc::new(session_manager()),
            mcp_config,
        );
        base_mcp_router.nest_service("/mcp", mcp)
    } else {
        base_mcp_router.route("/mcp", any(multi_team_mcp_refused))
    }
    .layer(from_fn_with_state(token, require_bearer));
    let router = Router::new()
        .route("/health", get(health))
        // Unauthenticated: it answers with a proof of the token, never the
        // token, so `install` can tell this user's daemon from another's.
        .route(
            "/token-proof",
            get(move |Query(query): Query<TokenProofQuery>| {
                let token = Arc::clone(&proof_token);
                async move {
                    if query.nonce.len() > MAX_PROOF_NONCE {
                        return Err((StatusCode::BAD_REQUEST, "nonce too long"));
                    }
                    Ok(hippius_mem_core::token_proof(&token, &query.nonce))
                }
            }),
        )
        .merge(mcp_router)
        .layer(from_fn(require_loopback_host))
        .layer(from_fn(conn::track_requests));
    (router, close_sessions)
}

fn session_manager() -> LocalSessionManager {
    let mut manager = LocalSessionManager::default();
    manager.session_config.keep_alive = Some(SESSION_IDLE_KEEP_ALIVE);
    manager
}

async fn health() -> impl IntoResponse {
    (StatusCode::OK, HEALTH_BODY)
}

async fn list_teams(State(state): State<PlainState>) -> impl IntoResponse {
    Json(state.servers.team_names())
}

async fn multi_team_mcp_refused() -> impl IntoResponse {
    (
        StatusCode::BAD_REQUEST,
        "this daemon serves multiple or org-routed team profiles; connect through the stdio \
         proxy (`hippius-mem`) or call `/call/{tool}?team=<name>`",
    )
}

/// The longest challenge `GET /token-proof` answers, in bytes. The clients here
/// send a 26-character ULID; the route needs no token, so it does no more work
/// than that calls for.
const MAX_PROOF_NONCE: usize = 128;

/// Query of `GET /token-proof`: the challenge the caller picked.
#[derive(Debug, serde::Deserialize)]
struct TokenProofQuery {
    nonce: String,
}

/// Query of `GET /path-notes`.
#[derive(Debug, serde::Deserialize)]
struct PathNotesQuery {
    /// Bare repository name, as notes are scoped.
    repo: String,
    /// File path relative to the repository root.
    path: String,
    /// Optional team profile name (required on multi-team or org-routed daemons).
    #[serde(default)]
    team: Option<String>,
}

/// Query of `POST /call/{tool}`.
#[derive(Debug, Default, serde::Deserialize)]
struct CallToolQuery {
    /// Optional team profile name (required on multi-team or org-routed daemons).
    #[serde(default)]
    team: Option<String>,
    /// The caller's `SYNC_WAIT_META`, forwarded by the stdio proxy.
    #[serde(default)]
    sync_wait_ms: Option<u64>,
    /// `json` to get a tool's failure as a [`ToolFailure`] instead of its
    /// message alone. A daemon that predates this ignores it.
    #[serde(default)]
    errors: Option<String>,
}

/// Query of `GET /taste-for-file`.
#[derive(Debug, serde::Deserialize)]
struct TasteForFileQuery {
    /// Repository name (or `"global"` when the repo has no recognizable remote).
    #[serde(default)]
    repo: Option<String>,
    /// File path (relative to repo root or basename) whose language is detected.
    path: String,
    /// Whether to include built-in cross-cutting categories alongside the
    /// detected language (defaults to `true`).
    #[serde(default = "default_true")]
    include_cross_cutting: bool,
    /// Optional token budget for the rendered context block.
    #[serde(default)]
    tokens: Option<usize>,
    /// Optional team profile name (required on multi-team or org-routed daemons).
    #[serde(default)]
    team: Option<String>,
}

const fn default_true() -> bool {
    true
}

/// The taste profiles applicable to one file, for `hippius-mem taste for-file`
/// (an edit hook). Behind the same bearer token as `/mcp`.
async fn taste_for_file(
    State(state): State<PlainState>,
    Query(query): Query<TasteForFileQuery>,
) -> Response {
    let server = match state.servers.resolve(query.team.as_deref()) {
        Ok(server) => server,
        Err(err) => return err.into_response(),
    };
    let repo = query.repo.as_deref().unwrap_or("global");
    match server
        .taste_for_file(repo, &query.path, query.include_cross_cutting, query.tokens)
        .await
    {
        Ok(Some(dto)) => Json(dto).into_response(),
        // Still syncing: an empty answer here would suppress taste for the whole session.
        Ok(None) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Err(err) => {
            tracing::warn!(%err, "taste-for-file lookup failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Query of `GET /brief`.
#[derive(Debug, serde::Deserialize)]
struct BriefQuery {
    /// Repository name, or `"global"` (also the default) for team-wide notes only.
    #[serde(default)]
    repo: Option<String>,
    /// Optional token budget for the brief.
    #[serde(default)]
    tokens: Option<usize>,
    /// Optional team profile name (required on multi-team or org-routed daemons).
    #[serde(default)]
    team: Option<String>,
}

/// The session-start brief, for `hippius-mem brief` (a session-start hook).
/// Behind the same bearer token as `/mcp`: summaries are team data.
///
/// `200` with `{"brief": "..."}` (empty when there is nothing to inject) and
/// `503` while the server is still on its first sync.
async fn session_brief(
    State(state): State<PlainState>,
    Query(query): Query<BriefQuery>,
) -> Response {
    let server = match state.servers.resolve(query.team.as_deref()) {
        Ok(server) => server,
        Err(err) => return err.into_response(),
    };
    let repo = query.repo.as_deref().unwrap_or("global");
    match server.session_brief(repo, query.tokens).await {
        Ok(Some(brief)) => Json(serde_json::json!({ "brief": brief })).into_response(),
        Ok(None) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Err(err) => {
            tracing::warn!(%err, "session brief failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// The notes tied to one file, for `hippius-mem path-notes` (an edit hook).
/// Behind the same bearer token as `/mcp`: summaries are team data.
async fn path_notes(
    State(state): State<PlainState>,
    Query(query): Query<PathNotesQuery>,
) -> Response {
    let server = match state.servers.resolve(query.team.as_deref()) {
        Ok(server) => server,
        Err(err) => return err.into_response(),
    };
    match server.path_notes(&query.repo, &query.path) {
        Ok(Some(notes)) => Json(notes).into_response(),
        // Still syncing: an empty answer here would tell the hook this file
        // has no notes for the whole session.
        Ok(None) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Err(err) => {
            tracing::warn!(%err, "path-notes lookup failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Run one memory tool outside an MCP session, for `hippius-mem call` and the
/// thin stdio daemon proxy. The body is the tool's JSON arguments.
///
/// `200` with the tool's JSON result, `400` when `team` is required and
/// omitted, `404` for an unknown team or tool, `409` when a write's target
/// changed or already exists, `422` when the arguments or the tool fail, and
/// `503` when the profile already runs [`MAX_RUNNING_CALLS`] calls (the call was
/// not started). The last three carry the tool's own message, or a
/// [`ToolFailure`] with `errors=json`.
///
/// [`MAX_RUNNING_CALLS`]: hippius_mem::server::MAX_RUNNING_CALLS
async fn call_tool(
    State(state): State<PlainState>,
    Path(tool): Path<String>,
    Query(query): Query<CallToolQuery>,
    body: axum::body::Bytes,
) -> Response {
    let server = match state.servers.resolve(query.team.as_deref()) {
        Ok(server) => server,
        Err(err) => return err.into_response(),
    };
    let json_errors = query.errors.as_deref() == Some("json");
    let arguments = match serde_json::from_slice(&body) {
        Ok(arguments) => arguments,
        Err(err) => {
            let failure = ToolFailure {
                code: "bad_input".to_owned(),
                message: format!("invalid JSON: {err}"),
            };
            return failure_response(StatusCode::UNPROCESSABLE_ENTITY, failure, json_errors);
        }
    };
    let Some(slot) = server.call_slot(&tool) else {
        let failure = ToolFailure {
            code: "busy".to_owned(),
            message: TOO_MANY_CALLS.to_owned(),
        };
        return failure_response(StatusCode::SERVICE_UNAVAILABLE, failure, json_errors);
    };
    // The tool runs in its own task, not in this handler's future. hyper drops
    // the handler when the client disconnects (Ctrl-C, or the command's read
    // timeout), and a write dropped between its op PUT and its bookkeeping
    // forks the author's chain: the store's append must never run in a future
    // that can be cancelled (see `MemoryStore::mint_and_append`). Tracking the
    // handle ensures graceful shutdown waits for disconnected writes too.
    let name = tool.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        let _slot = slot;
        let result = server
            .call_plain_within(&name, arguments, query.sync_wait_ms)
            .await;
        let _ = tx.send(result);
    });
    {
        let mut inflight = state
            .inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inflight.retain(|h| !h.is_finished());
        inflight.push(handle);
    }
    match rx.await {
        Ok(Ok(result)) => Json(result).into_response(),
        Ok(Err(PlainCallError::UnknownTool)) => {
            (StatusCode::NOT_FOUND, format!("unknown tool `{tool}`")).into_response()
        }
        Ok(Err(PlainCallError::Failed(failure))) => {
            failure_response(StatusCode::UNPROCESSABLE_ENTITY, failure, json_errors)
        }
        Ok(Err(PlainCallError::Conflict(failure))) => {
            failure_response(StatusCode::CONFLICT, failure, json_errors)
        }
        Err(err) => {
            tracing::error!(%err, %tool, "a tool call panicked or was aborted");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// A tool's failure as `status`: the whole of it as JSON when the caller asked
/// for that, else its message as plain text.
fn failure_response(status: StatusCode, failure: ToolFailure, json: bool) -> Response {
    if json {
        (status, Json(failure)).into_response()
    } else {
        (status, failure.message).into_response()
    }
}

fn valid_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

/// Whether `host` names a loopback authority (`127.0.0.1`, `localhost`, or
/// `[::1]`, with an optional `:<u16>` port).
fn is_loopback_host(host: &str) -> bool {
    if host == "[::1]" {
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

/// Whether `origin` (an `Origin` header value) is a page served from this
/// machine's loopback: `http` or `https` with a loopback authority.
fn is_loopback_origin(origin: &str) -> bool {
    origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        .is_some_and(is_loopback_host)
}

/// Reject any request whose `Host` header is missing, repeated or does not
/// name a loopback authority, blocking DNS-rebinding requests on
/// `/token-proof` and `/health` and adding defense-in-depth to `/path-notes`,
/// `/call/{tool}`, and `/mcp`; and any request with an `Origin` that is not a
/// loopback page, which is what a web page's request carries (MCP clients
/// send none). Normalizes an uppercase `LOCALHOST` authority to lowercase so
/// `rmcp`'s exact-match `allowed_hosts` check on `/mcp` agrees with RFC 9110's
/// case-insensitive hostnames.
async fn require_loopback_host(mut request: Request, next: Next) -> Response {
    let refused = || (StatusCode::FORBIDDEN, "loopback host required").into_response();
    let normalized = {
        let mut hosts = request.headers().get_all(header::HOST).iter();
        let Some(first) = hosts.next() else {
            return refused();
        };
        let Ok(raw) = first.to_str() else {
            return refused();
        };
        if hosts.next().is_some() || !is_loopback_host(raw) {
            return refused();
        }
        raw.bytes()
            .any(|b| b.is_ascii_uppercase())
            .then(|| raw.to_ascii_lowercase())
    };
    let mut origins = request.headers().get_all(header::ORIGIN).iter();
    if let Some(origin) = origins.next() {
        let loopback = origin
            .to_str()
            .is_ok_and(|origin| is_loopback_origin(&origin.to_ascii_lowercase()));
        if !loopback || origins.next().is_some() {
            return (StatusCode::FORBIDDEN, "cross-origin requests are refused").into_response();
        }
    }
    if let Some(lower) = normalized
        && let Ok(val) = axum::http::HeaderValue::from_str(&lower)
    {
        request.headers_mut().insert(header::HOST, val);
    }
    next.run(request).await
}

/// The bearer-token gate in front of every private route; a request that
/// passes it marks its connection proven (see [`crate::conn`]).
pub(crate) async fn require_bearer(
    State(token): State<Arc<str>>,
    request: Request,
    next: Next,
) -> Response {
    let presented = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    match presented {
        Some(got) if constant_time_eq(got, token.as_ref()) => {
            if let Some(conn) = ConnHandle::of(&request)
                && !conn.mark_proven()
            {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "connection closed to make room; retry",
                )
                    .into_response();
            }
            next.run(request).await
        }
        _ => (StatusCode::UNAUTHORIZED, "unauthorized").into_response(),
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        clippy::unwrap_used,
        reason = "tests assert on fixtures where construction cannot fail"
    )]

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::response::IntoResponse as _;
    use tower::ServiceExt;

    use super::{SESSION_IDLE_KEEP_ALIVE, health, parse_args, require_bearer, session_manager};
    use crate::setup::mcp::DEFAULT_HTTP_PORT;

    #[test]
    fn parse_args_defaults_and_rejects_unknown() {
        let empty = parse_args(&[]).expect("empty").expect("not help");
        assert_eq!(empty.port, DEFAULT_HTTP_PORT);
        assert!(empty.token_file.is_none());

        let args = [
            "--port".into(),
            "0".into(),
            "--token-file".into(),
            "/t".into(),
        ];
        let parsed = parse_args(&args).expect("flags").expect("not help");
        assert_eq!(parsed.port, 0);
        assert_eq!(
            parsed.token_file.as_deref(),
            Some(std::path::Path::new("/t"))
        );

        let eq_args = ["--port=18000".into(), "--token-file=/tmp/tok".into()];
        let eq_parsed = parse_args(&eq_args).expect("eq flags").expect("not help");
        assert_eq!(eq_parsed.port, 18000);
        assert_eq!(
            eq_parsed.token_file.as_deref(),
            Some(std::path::Path::new("/tmp/tok"))
        );

        assert!(parse_args(&["-h".into()]).expect("-h").is_none());
        assert!(parse_args(&["--help".into()]).expect("--help").is_none());

        assert!(parse_args(&["--port=".into()]).is_err());
        assert!(parse_args(&["--token-file=".into()]).is_err());

        let err = parse_args(&["--nope=SENTINEL_HTTP".into()]).expect_err("unknown");
        let rendered = format!("{err:#}");
        assert!(rendered.contains("unknown serve argument"));
        assert!(rendered.contains("--nope"));
        assert!(!rendered.contains("SENTINEL_HTTP"));
        assert!(parse_args(&["--token-file".into(), "--port".into()]).is_err());
    }

    #[test]
    fn sessions_outlive_rmcps_five_minute_idle_default() {
        let keep_alive = session_manager().session_config.keep_alive;

        assert_eq!(keep_alive, Some(SESSION_IDLE_KEEP_ALIVE));
        assert!(
            SESSION_IDLE_KEEP_ALIVE > std::time::Duration::from_hours(1),
            "an agent window idle over lunch must keep its MCP session"
        );
    }

    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::Duration;

    use hippius_mem::server::MemoryServer;
    use hippius_mem_core::{
        BlobStore, HashEmbedder, InMemoryIndex, MemError, MemoryBlobStore, MemoryStore,
        NetworkPrefix, NoopAnchor, OpLogStore, SecretKey, Signer, Sr25519Signer,
    };

    fn store_over(blob: Arc<dyn BlobStore>) -> Arc<MemoryStore> {
        let signer: Arc<dyn Signer> = Arc::new(
            Sr25519Signer::from_seed_with_prefix(&[3_u8; 32], NetworkPrefix::HIPPIUS).unwrap(),
        );
        Arc::new(MemoryStore::new(
            Arc::clone(&blob),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(blob),
            Arc::new(NoopAnchor),
            signer,
            BTreeMap::from([(0_u64, SecretKey::from_bytes([7_u8; 32]))]),
            0,
            "team".to_owned(),
            usize::MAX,
        ))
    }

    /// A warm server over `blob`, behind the bearer token `secret`, wired with
    /// `with_shared_http()` just like `ServeKind::Daemon` in `main.rs`.
    fn warm_app(blob: Arc<dyn BlobStore>) -> (axum::Router, MemoryServer) {
        let (_warm_tx, warm_rx) = tokio::sync::watch::channel(true);
        let server = MemoryServer::with_warmup(store_over(blob), warm_rx).with_shared_http();
        (super::router(server.clone(), "secret", 17432), server)
    }

    fn remember_request(token: Option<&str>) -> Request<Body> {
        let mut request = Request::builder()
            .method("POST")
            .uri("/call/remember")
            .header("Content-Type", "application/json");
        if let Some(token) = token {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
        request
            .body(Body::from(
                r#"{"note_type":"gotcha","repo":"global","summary":"quokka gate note","body":"b"}"#,
            ))
            .unwrap()
    }

    async fn recalled(server: &MemoryServer) -> u64 {
        let found = server
            .call_plain(
                "recall",
                serde_json::json!({ "text": "quokka gate", "repo": "global" }),
            )
            .await
            .unwrap();
        found["returned"].as_u64().unwrap()
    }

    /// With every slot taken a call is refused and does not run; a finished
    /// call gives its slot back.
    #[tokio::test]
    async fn a_call_over_the_limit_is_refused_and_not_run() {
        let (app, server) = warm_app(Arc::new(MemoryBlobStore::default()));
        let remember = || app.clone().oneshot(remember_request(Some("secret")));
        // Finished calls hold nothing.
        assert_eq!(remember().await.unwrap().status(), StatusCode::OK);
        let mut slots: Vec<_> = std::iter::from_fn(|| server.call_slot("edit")).collect();
        assert_eq!(slots.len(), hippius_mem::server::MAX_RUNNING_CALLS);
        assert!(server.call_slot("recall").is_some(), "reads keep their own");
        let refused = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/call/forget")
                    .header("Authorization", "Bearer secret")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            remember().await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            recalled(&server).await,
            1,
            "the refused note was not stored"
        );
        slots.pop();
        // Runs again: refused as a duplicate by the tool, not by the limit.
        assert_eq!(
            remember().await.unwrap().status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    #[tokio::test]
    async fn a_long_token_challenge_is_refused() {
        let (app, _server) = warm_app(Arc::new(MemoryBlobStore::default()));
        for (length, expected) in [(128, StatusCode::OK), (129, StatusCode::BAD_REQUEST)] {
            let asked = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/token-proof?nonce={}", "n".repeat(length)))
                        .header("Host", "127.0.0.1")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(asked.status(), expected, "{length}");
        }
    }

    /// While the first sync runs the index is empty, and `/path-notes` must
    /// say so (503), not answer an empty list: the edit hook remembers "no
    /// notes" for the whole session. Once warm, the same request is a 200.
    #[tokio::test]
    async fn path_notes_answers_503_until_the_first_sync_ends() {
        let (warm_tx, warm_rx) = tokio::sync::watch::channel(false);
        let store = store_over(Arc::new(MemoryBlobStore::default()));
        let app = super::router(MemoryServer::with_warmup(store, warm_rx), "secret", 0);
        let ask = || {
            Request::builder()
                .uri("/path-notes?repo=widget&path=src%2Flib.rs")
                .header("Authorization", "Bearer secret")
                .body(Body::empty())
                .unwrap()
        };

        let warming = app.clone().oneshot(ask()).await.unwrap();
        assert_eq!(warming.status(), StatusCode::SERVICE_UNAVAILABLE);

        warm_tx.send(true).unwrap();
        let warm = app.oneshot(ask()).await.unwrap();
        assert_eq!(warm.status(), StatusCode::OK);
    }

    /// `/call/{tool}` can run every tool, `forget` and `redact` included, so it
    /// must sit behind the bearer token. Catches the route being mounted
    /// outside the layer: without or with a wrong token nothing is written.
    #[tokio::test]
    async fn the_call_route_requires_the_bearer_token() {
        let (app, server) = warm_app(Arc::new(MemoryBlobStore::default()));
        for token in [None, Some("wrong")] {
            let response = app.clone().oneshot(remember_request(token)).await.unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{token:?}");
        }
        assert_eq!(
            recalled(&server).await,
            0,
            "an unauthenticated call wrote a note"
        );

        let ok = app.oneshot(remember_request(Some("secret"))).await.unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(recalled(&server).await, 1);
    }

    /// A blob store whose `put` waits until the test opens the gate.
    struct GatedBlob {
        inner: MemoryBlobStore,
        entered: tokio::sync::Notify,
        gate: tokio::sync::Semaphore,
    }

    #[async_trait::async_trait]
    impl BlobStore for GatedBlob {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.entered.notify_one();
            let _permit = self.gate.acquire().await;
            self.inner.put(key, bytes).await
        }
        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            self.inner.get(key).await
        }
        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            self.inner.list(prefix).await
        }
        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.inner.delete(key).await
        }
    }

    /// A client that disconnects mid-call does not cancel the write. hyper
    /// drops the handler future then, and a store append dropped half way
    /// forks the author's op chain. The request is aborted while its first
    /// `put` is parked; the write must still finish once the gate opens.
    #[tokio::test]
    async fn a_disconnected_client_does_not_cancel_the_write() {
        let blob = Arc::new(GatedBlob {
            inner: MemoryBlobStore::default(),
            entered: tokio::sync::Notify::new(),
            gate: tokio::sync::Semaphore::new(0),
        });
        let (app, server) = warm_app(Arc::<GatedBlob>::clone(&blob));

        let mut request = tokio::spawn(app.oneshot(remember_request(Some("secret"))));
        // A request that ends before its first `put` never parks; it fails the
        // test here instead of leaving it waiting for the gate.
        let parked = tokio::select! {
            ended = &mut request => Err(ended),
            () = blob.entered.notified() => Ok(()),
        };
        parked.expect("the request parks at its first put");
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        let free: Vec<_> = std::iter::from_fn(|| server.call_slot("remember")).collect();
        assert_eq!(
            free.len(),
            hippius_mem::server::MAX_RUNNING_CALLS - 1,
            "the write still counts as running"
        );
        drop(free);

        blob.gate.add_permits(1_000);
        let written = async {
            while recalled(&server).await == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), written)
            .await
            .expect("the write was cancelled with its client");
    }

    #[tokio::test]
    async fn health_is_unauthenticated() {
        let response = health().await.into_response();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn bearer_middleware_rejects_missing_and_wrong_tokens() {
        use axum::middleware::from_fn_with_state;
        use axum::routing::get;
        use std::sync::Arc;

        let app = axum::Router::new()
            .route("/mcp", get(|| async { "ok" }))
            .layer(from_fn_with_state(Arc::from("secret"), require_bearer));

        let missing = app
            .clone()
            .oneshot(Request::builder().uri("/mcp").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

        let wrong = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/mcp")
                    .header("Authorization", "Bearer other")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

        let ok = app
            .oneshot(
                Request::builder()
                    .uri("/mcp")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn peer_probe_times_out_on_a_silent_listener() {
        use std::time::Instant;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            drop(stream);
        });
        let started = Instant::now();
        assert!(
            !super::peer_holds_token(port, "mine").await,
            "a listener that never answers must not count as our daemon"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "the token probe must time out instead of hanging serve"
        );
    }

    #[tokio::test]
    async fn non_loopback_host_is_rejected_with_403_across_routes() {
        let (app, _) = warm_app(Arc::new(MemoryBlobStore::default()));

        for bad_host in [
            "evil.example",
            "evil.example:17432",
            "127.0.0.1.evil.example",
            "localhost.evil.example",
            "127.0.0.1:99999",
            "127.0.0.1:+80",
            "[::1]:99999",
            "::1",
            "",
        ] {
            let proof = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/token-proof?nonce=n0nce")
                        .header("Host", bad_host)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(proof.status(), StatusCode::FORBIDDEN, "host={bad_host:?}");

            let recall = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/call/recall")
                        .header("Host", bad_host)
                        .header("Authorization", "Bearer secret")
                        .header("Content-Type", "application/json")
                        .body(Body::from(r#"{"text":"q","repo":"global"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(recall.status(), StatusCode::FORBIDDEN, "host={bad_host:?}");
        }

        for good_host in [
            "127.0.0.1",
            "127.0.0.1:17432",
            "localhost",
            "localhost:17432",
            "LOCALHOST",
            "LOCALHOST:17432",
            "[::1]",
            "[::1]:17432",
        ] {
            let proof = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/token-proof?nonce=n0nce")
                        .header("Host", good_host)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(proof.status(), StatusCode::OK, "host={good_host:?}");

            let recall = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/call/recall")
                        .header("Host", good_host)
                        .header("Authorization", "Bearer secret")
                        .header("Content-Type", "application/json")
                        .body(Body::from(r#"{"text":"q","repo":"global"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(recall.status(), StatusCode::OK, "host={good_host:?}");

            let mcp_init = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/mcp")
                        .header("Host", good_host)
                        .header("Authorization", "Bearer secret")
                        .header("Content-Type", "application/json")
                        .header("Accept", "application/json, text/event-stream")
                        .body(Body::from(
                            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#,
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(mcp_init.status(), StatusCode::OK, "mcp host={good_host:?}");
        }
    }

    /// A request with no `Host`, or from a web page (`Origin` that is not a
    /// loopback page, `null` included), is refused before any route runs.
    #[tokio::test]
    async fn a_missing_host_or_a_web_origin_is_refused() {
        let (_warm_tx, warm_rx) = tokio::sync::watch::channel(true);
        let server =
            MemoryServer::with_warmup(store_over(Arc::new(MemoryBlobStore::default())), warm_rx)
                .with_shared_http();
        let (app, _close) = super::router_with_inflight(
            super::DaemonServers::single("team", server),
            "secret",
            17432,
            super::InflightCalls::default(),
        );
        let proof = |host: Option<&str>, origin: Option<&str>| {
            let mut request = Request::builder().uri("/token-proof?nonce=n0nce");
            if let Some(host) = host {
                request = request.header("Host", host);
            }
            if let Some(origin) = origin {
                request = request.header("Origin", origin);
            }
            request.body(Body::empty()).unwrap()
        };
        let status = |request: Request<Body>| {
            let app = app.clone();
            async move { app.oneshot(request).await.unwrap().status() }
        };

        assert_eq!(status(proof(None, None)).await, StatusCode::FORBIDDEN);
        for origin in [
            "https://evil.example",
            "http://127.0.0.1.evil.example",
            "null",
            "file://",
            "chrome-extension://abc",
        ] {
            assert_eq!(
                status(proof(Some("127.0.0.1:17432"), Some(origin))).await,
                StatusCode::FORBIDDEN,
                "origin={origin:?}"
            );
        }
        let mut two_hosts = proof(Some("127.0.0.1"), None);
        two_hosts
            .headers_mut()
            .append("Host", axum::http::HeaderValue::from_static("evil.example"));
        assert_eq!(status(two_hosts).await, StatusCode::FORBIDDEN);

        for origin in [
            "http://127.0.0.1:17432",
            "http://localhost:5173",
            "HTTPS://[::1]",
        ] {
            assert_eq!(
                status(proof(Some("127.0.0.1:17432"), Some(origin))).await,
                StatusCode::OK,
                "origin={origin:?}"
            );
        }
        assert_eq!(
            status(proof(Some("127.0.0.1:17432"), None)).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn omitted_repo_returns_422_over_call_recall() {
        let (app, _) = warm_app(Arc::new(MemoryBlobStore::default()));
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/call/recall")
                    .header("Authorization", "Bearer secret")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"text":"q"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    /// Every refusal of a call is JSON for a caller that asks for it, and text
    /// for one that does not.
    #[tokio::test]
    async fn a_refused_call_answers_in_the_form_asked_for() {
        let answer = async |target: &str, body: &'static str| {
            let (app, _) = warm_app(Arc::new(MemoryBlobStore::default()));
            let request = Request::builder()
                .method("POST")
                .uri(target)
                .header("Authorization", "Bearer secret")
                .body(Body::from(body))
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 16)
                .await
                .unwrap();
            String::from_utf8(bytes.to_vec()).unwrap()
        };
        for body in ["{", r#"{"text":"q"}"#] {
            let failure: super::ToolFailure =
                serde_json::from_str(&answer("/call/recall?errors=json", body).await).unwrap();
            assert_eq!(failure.code, "bad_input");
            assert_eq!(answer("/call/recall", body).await, failure.message);
        }
    }

    #[tokio::test]
    async fn peer_probe_bounds_a_flooding_listener() {
        use tokio::io::AsyncWriteExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let chunk = [b'A'; 8192];
            for _ in 0..8 {
                if stream.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        });
        assert!(!super::peer_holds_token(port, "mine").await);
    }

    #[tokio::test]
    async fn multi_team_router_isolates_vaults_and_requires_team_query() {
        let (_tx_a, rx_a) = tokio::sync::watch::channel(true);
        let (_tx_b, rx_b) = tokio::sync::watch::channel(true);
        let server_a =
            MemoryServer::with_warmup(store_over(Arc::new(MemoryBlobStore::default())), rx_a)
                .with_shared_http();
        let server_b =
            MemoryServer::with_warmup(store_over(Arc::new(MemoryBlobStore::default())), rx_b)
                .with_shared_http();
        let mut teams = BTreeMap::new();
        teams.insert("alpha".to_owned(), server_a.clone());
        teams.insert("beta".to_owned(), server_b.clone());
        let app = super::router_multi(super::DaemonServers::new(teams, None), "secret", 17432);

        // `/teams` requires bearer auth and lists every loaded team.
        let unauth_teams = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/teams")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_teams.status(), StatusCode::UNAUTHORIZED);

        let teams_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/teams")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(teams_resp.status(), StatusCode::OK);
        let teams_bytes = axum::body::to_bytes(teams_resp.into_body(), 4096)
            .await
            .unwrap();
        // Parse with the same helper the stdio proxy and the dashboard's
        // daemon probe use, so a reply-shape change breaks this test.
        let names =
            crate::daemon_client::parse_teams(std::str::from_utf8(&teams_bytes).unwrap()).unwrap();
        assert_eq!(names, vec!["alpha", "beta"]);

        // Untagged `/call/recall`, `/path-notes`, and `/mcp` refuse with 400.
        let untagged_call = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/call/recall")
                    .header("Authorization", "Bearer secret")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"text":"q","repo":"global"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(untagged_call.status(), StatusCode::BAD_REQUEST);

        let untagged_mcp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(untagged_mcp.status(), StatusCode::BAD_REQUEST);

        let unknown_team = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/call/recall?team=gamma")
                    .header("Authorization", "Bearer secret")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"text":"q","repo":"global"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unknown_team.status(), StatusCode::NOT_FOUND);

        // Writing to `alpha` lands ONLY in `alpha`, never `beta`.
        let write_a = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/call/remember?team=alpha")
                    .header("Authorization", "Bearer secret")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        r#"{"note_type":"gotcha","repo":"global","summary":"quokka gate note","body":"b"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(write_a.status(), StatusCode::OK);
        assert_eq!(recalled(&server_a).await, 1);
        assert_eq!(recalled(&server_b).await, 0);
    }

    #[tokio::test]
    async fn taste_for_file_returns_rendered_profiles_and_respects_cross_cutting_flag() {
        let (app, _server) = warm_app(Arc::new(MemoryBlobStore::default()));

        // Create global rust + global comments taste via `/call/taste`.
        for body in [
            r#"{"action":"append","topic":"rust","rule":"Prefer enums over bool flags"}"#,
            r#"{"action":"append","topic":"comments","rule":"Explain why, not what"}"#,
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/call/taste")
                        .header("Authorization", "Bearer secret")
                        .header("Content-Type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::OK);
        }

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/taste-for-file?repo=widget&path=src%2Flib.rs")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(res.into_body(), 64 * 1024)
            .await
            .unwrap();
        let dto: hippius_mem::server::TasteForFileDto = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(dto.language.as_deref(), Some("rust"));
        let rendered = dto.rendered.unwrap();
        assert!(rendered.contains("Prefer enums over bool flags"));
        assert!(rendered.contains("Explain why, not what"));

        // With include_cross_cutting=false, only rust is returned.
        let res_no_cc = app
            .oneshot(
                Request::builder()
                    .uri(
                        "/taste-for-file?repo=widget&path=src%2Flib.rs&include_cross_cutting=false",
                    )
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_no_cc.status(), StatusCode::OK);
        let bytes_no_cc = axum::body::to_bytes(res_no_cc.into_body(), 64 * 1024)
            .await
            .unwrap();
        let dto_no_cc: hippius_mem::server::TasteForFileDto =
            serde_json::from_slice(&bytes_no_cc).unwrap();
        let rendered_no_cc = dto_no_cc.rendered.unwrap();
        assert!(rendered_no_cc.contains("Prefer enums over bool flags"));
        assert!(!rendered_no_cc.contains("Explain why, not what"));
    }

    #[tokio::test]
    async fn taste_for_file_answers_503_until_warm_and_401_without_bearer() {
        let (warm_tx, warm_rx) = tokio::sync::watch::channel(false);
        let store = store_over(Arc::new(MemoryBlobStore::default()));
        let app = super::router(MemoryServer::with_warmup(store, warm_rx), "secret", 0);

        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/taste-for-file?repo=widget&path=src%2Flib.rs")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let warming = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/taste-for-file?repo=widget&path=src%2Flib.rs")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(warming.status(), StatusCode::SERVICE_UNAVAILABLE);

        warm_tx.send(true).unwrap();
        let warm = app
            .oneshot(
                Request::builder()
                    .uri("/taste-for-file?repo=widget&path=src%2Flib.rs")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(warm.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn taste_for_file_isolates_multi_team_vaults_and_requires_team_query() {
        let (_tx_a, rx_a) = tokio::sync::watch::channel(true);
        let (_tx_b, rx_b) = tokio::sync::watch::channel(true);
        let server_a =
            MemoryServer::with_warmup(store_over(Arc::new(MemoryBlobStore::default())), rx_a)
                .with_shared_http();
        let server_b =
            MemoryServer::with_warmup(store_over(Arc::new(MemoryBlobStore::default())), rx_b)
                .with_shared_http();
        let mut teams = BTreeMap::new();
        teams.insert("alpha".to_owned(), server_a);
        teams.insert("beta".to_owned(), server_b);
        let app = super::router_multi(super::DaemonServers::new(teams, None), "secret", 0);

        let untagged = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/taste-for-file?repo=widget&path=src%2Flib.rs")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(untagged.status(), StatusCode::BAD_REQUEST);

        let write_a = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/call/taste?team=alpha")
                    .header("Authorization", "Bearer secret")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        r#"{"action":"append","topic":"rust","rule":"Alpha-only rust rule"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(write_a.status(), StatusCode::OK);

        let got_a = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/taste-for-file?repo=widget&path=src%2Flib.rs&team=alpha")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let dto_a: hippius_mem::server::TasteForFileDto = serde_json::from_slice(
            &axum::body::to_bytes(got_a.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(dto_a.rendered.unwrap().contains("Alpha-only rust rule"));

        let got_b = app
            .oneshot(
                Request::builder()
                    .uri("/taste-for-file?repo=widget&path=src%2Flib.rs&team=beta")
                    .header("Authorization", "Bearer secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let dto_b: hippius_mem::server::TasteForFileDto = serde_json::from_slice(
            &axum::body::to_bytes(got_b.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(dto_b.rendered.is_none());
    }
}
