//! Thin stdio MCP proxy that forwards tool calls to the shared loopback daemon.
//!
//! When bare `hippius-mem` starts as a stdio MCP server (for multi-team configs
//! or stdio-only agents like Antigravity/Gemini/Zed), it resolves the launch
//! repository's team profile and probes the loopback `hippius-mem serve` daemon
//! BEFORE loading the ONNX embedder or building a local store. When the daemon
//! proves it holds this user's token and serves that team profile, this proxy
//! handles the stdio MCP session (~6 MB RAM) and forwards every tool call over
//! loopback to `/call/{tool}?team=<profile>`, sharing the daemon's single ONNX
//! embedder and synced op-log index across all agent sessions.

use std::borrow::Cow;
use std::time::Duration;

use hippius_mem::server::{MemoryServer, ToolFailure};
use rmcp::ErrorData as McpError;
use rmcp::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult,
    PaginatedRequestParams, ProtocolVersion, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{RequestContext, RoleServer};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::config::{StorageBackend, TeamProfile};
use crate::daemon_client::{self, Request, percent_encode};
use crate::http_mcp::default_token_path_from_env;
use crate::setup::mcp::DEFAULT_HTTP_PORT;

/// Longest wait on the boot-time `GET /teams` probe. Loopback connections
/// succeed in well under a millisecond or refuse immediately.
const PROBE_TIMEOUT: Duration = Duration::from_millis(800);

/// Longest wait on one proxied tool call. Matches `call.rs` (covers the
/// daemon's 90 s `WARMUP_READ_WAIT` plus gateway latency).
const CALL_TIMEOUT: Duration = Duration::from_secs(150);

/// How long the proxy waits for a daemon that has bound its port but does not
/// answer yet (it is still loading its config, model and stores), before it
/// boots a standalone server instead. Kept under the time MCP clients give a
/// stdio server to answer the handshake.
const DAEMON_BOOT_WAIT: Duration = Duration::from_secs(20);

/// Pause between two probes of a daemon that is still starting.
const DAEMON_BOOT_POLL: Duration = Duration::from_millis(250);

/// Stdio MCP [`ServerHandler`] backed by the shared loopback daemon.
#[derive(Clone)]
pub(crate) struct DaemonProxyServer {
    port: u16,
    token: Zeroizing<String>,
    team: String,
    launch_repo: Option<String>,
    /// The checkout is named `global`: no default repository, and an
    /// omitted `repo` is refused here (see `MemoryServer::with_default_repo`).
    reserved_launch_repo: bool,
    provisioning_nudge: Option<String>,
    tools: Vec<Tool>,
}

/// Probe the loopback daemon and return a [`DaemonProxyServer`] if the daemon
/// is healthy, proves it holds this user's bearer token, and serves `profile`.
///
/// Offloads the blocking loopback probe onto Tokio's blocking pool so it never
/// stalls a runtime worker. Returns `None` on any miss (daemon not running,
/// local trial vault without an explicit daemon port override,
/// `HIPPIUS_MEM_NO_DAEMON=1`, token missing, or the daemon does not serve
/// `profile.name`) so the caller falls back cleanly to standalone in-process
/// boot. A daemon that accepts connections but does not answer yet is still
/// starting: it is waited for, up to [`DAEMON_BOOT_WAIT`], because booting a
/// standalone server beside it would run a second writer for the same
/// identity. `redact` is left out of the advertised tools when `mcp_redact`
/// is `false` (the daemon refuses it either way when its own config says so).
pub(crate) async fn try_connect(
    profile: &TeamProfile,
    launch_repo: Option<String>,
    provisioning_nudge: Option<String>,
    mcp_redact: bool,
) -> Option<DaemonProxyServer> {
    if daemon_disabled_by_env() {
        tracing::debug!("stdio proxy skipped: HIPPIUS_MEM_NO_DAEMON is set");
        return None;
    }
    let port_override = daemon_port_override();
    if profile.storage == StorageBackend::Local && port_override.is_none() {
        return None;
    }
    let port = port_override.unwrap_or(DEFAULT_HTTP_PORT);
    let token_path = default_token_path_from_env();
    let team_name = profile.name.clone();

    let probe = tokio::task::spawn_blocking(move || {
        connect_when_booted(port, &token_path, &team_name, DAEMON_BOOT_WAIT)
    })
    .await
    .ok()??;
    let tools = MemoryServer::tool_definitions()
        .into_iter()
        .filter(|tool| mcp_redact || tool.name != "redact")
        .collect();

    let reserved_launch_repo = launch_repo
        .as_deref()
        .is_some_and(hippius_mem::server::is_reserved_repo_name);
    let launch_repo = launch_repo.filter(|_| !reserved_launch_repo);
    if reserved_launch_repo {
        tracing::warn!(
            "this repository is named `global`, which in `repo` means team-wide; recall, \
             brief and remember need an explicit `repo` in this session"
        );
    }
    tracing::info!(
        port,
        team = %profile.name,
        launch_repo = ?launch_repo,
        "proxying stdio MCP session through shared hippius-mem daemon"
    );
    Some(DaemonProxyServer {
        port,
        token: probe,
        team: profile.name.clone(),
        launch_repo,
        reserved_launch_repo,
        provisioning_nudge,
        tools,
    })
}

/// What one probe of the daemon found.
enum Probe {
    /// The daemon proved it holds the token and serves the team.
    Ready(Zeroizing<String>),
    /// The daemon accepted the connection and has not answered yet.
    Starting,
    /// No usable daemon: fall back to a standalone server.
    Absent,
}

/// Probe the daemon until it answers or `budget` runs out while it is still
/// starting; see [`try_connect`].
fn connect_when_booted(
    port: u16,
    token_path: &std::path::Path,
    team_name: &str,
    budget: Duration,
) -> Option<Zeroizing<String>> {
    let token = match daemon_client::token(token_path) {
        Ok(tok) => Zeroizing::new(tok),
        Err(err) => {
            tracing::debug!(error = %err, "stdio proxy skipped: no usable daemon token");
            return None;
        }
    };
    let deadline = std::time::Instant::now() + budget;
    loop {
        match probe_daemon_team(port, &token, team_name) {
            Probe::Ready(token) => return Some(token),
            Probe::Absent => return None,
            Probe::Starting if std::time::Instant::now() < deadline => {
                std::thread::sleep(DAEMON_BOOT_POLL);
            }
            Probe::Starting => {
                tracing::warn!(
                    port,
                    wait_secs = budget.as_secs(),
                    "the shared daemon accepted connections but did not answer in time; \
                     falling back to a standalone stdio server"
                );
                return None;
            }
        }
    }
}

fn probe_daemon_team(port: u16, token: &Zeroizing<String>, team_name: &str) -> Probe {
    let request = Request {
        port,
        target: "/teams",
        body: None,
        read_timeout: PROBE_TIMEOUT,
    };
    let (status, body) = match daemon_client::send(&request, token) {
        Ok(reply) => reply,
        Err(err) if err.downcast_ref::<daemon_client::DaemonSilent>().is_some() => {
            tracing::debug!(port, "the shared daemon is still starting; waiting for it");
            return Probe::Starting;
        }
        Err(err) => {
            tracing::debug!(
                port,
                error = %err,
                "stdio proxy skipped: shared daemon not reachable"
            );
            return Probe::Absent;
        }
    };
    if status != 200 {
        tracing::debug!(
            port,
            status,
            "stdio proxy skipped: daemon /teams returned non-200"
        );
        return Probe::Absent;
    }
    let teams = match daemon_client::parse_teams(&body) {
        Ok(teams) => teams,
        Err(err) => {
            tracing::debug!(
                port,
                error = %err,
                "stdio proxy skipped: daemon /teams response was not JSON"
            );
            return Probe::Absent;
        }
    };
    if !teams.iter().any(|name| name == team_name) {
        tracing::warn!(
            port,
            team = %team_name,
            loaded_teams = ?teams,
            "shared daemon does not serve this team profile (restart the daemon with \
             `hippius-mem install` after config changes); falling back to standalone stdio"
        );
        return Probe::Absent;
    }
    Probe::Ready(token.clone())
}

fn daemon_disabled_by_env() -> bool {
    std::env::var("HIPPIUS_MEM_NO_DAEMON").is_ok_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    })
}

fn daemon_port_override() -> Option<u16> {
    let raw = std::env::var("HIPPIUS_MEM_DAEMON_PORT").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.parse::<u16>() {
        Ok(port) if port > 0 => Some(port),
        _ => {
            tracing::warn!(
                value = trimmed,
                "ignoring invalid HIPPIUS_MEM_DAEMON_PORT; expected a non-zero u16 port"
            );
            None
        }
    }
}

/// Inject the session's bound `launch_repo` (or `"global"` when outside a repo)
/// when the caller omitted `repo` on `remember`, `recall`, `brief`, or a read
/// `taste` (`list` / `get`), matching standalone stdio's
/// `MemoryServer::resolve_scope`. `taste` writes (`append` / `set`) intentionally
/// keep an omitted `repo` as team-global.
fn inject_default_repo(tool: &str, args: &mut Map<String, Value>, launch_repo: Option<&str>) {
    if takes_default_repo(tool, args) {
        let scope = launch_repo.unwrap_or("global").to_owned();
        args.insert("repo".to_owned(), Value::String(scope));
    }
}

/// Whether `tool` called with `args` omits a `repo` the session's default
/// fills in (see [`inject_default_repo`]).
fn takes_default_repo(tool: &str, args: &Map<String, Value>) -> bool {
    let should_inject = match tool {
        "remember" | "recall" | "brief" => true,
        "taste" => args
            .get("action")
            .and_then(Value::as_str)
            .is_some_and(|a| matches!(a.trim().to_ascii_lowercase().as_str(), "list" | "get")),
        _ => false,
    };
    should_inject
        && match args.get("repo") {
            None | Some(Value::Null) => true,
            Some(Value::String(value)) => value.trim().is_empty(),
            Some(_) => false,
        }
}

/// The daemon route for one tool call. The client's request `_meta` ends at
/// this proxy, so its sync wait goes along in the query.
fn call_target(tool: &str, team: &str, sync_wait_ms: Option<u64>) -> String {
    let mut target = format!(
        "/call/{}?errors=json&team={}",
        percent_encode(tool),
        percent_encode(team)
    );
    if let Some(ms) = sync_wait_ms {
        target.push_str("&sync_wait_ms=");
        target.push_str(&ms.to_string());
    }
    target
}

impl ServerHandler for DaemonProxyServer {
    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(ProtocolVersion::known_up_to(
            &ProtocolVersion::LATEST_WITH_INITIALIZE,
        ))
    }

    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::default();
        let mut instructions =
            MemoryServer::handshake_instructions(self.provisioning_nudge.as_deref());
        if self.reserved_launch_repo {
            instructions
                .push_str(" This repository is named `global`, which in `repo` means team-wide: ");
            instructions.push_str(hippius_mem::server::RESERVED_LAUNCH_REPO);
            instructions.push('.');
        }
        info.instructions = Some(instructions);
        info.capabilities = ServerCapabilities::builder().enable_tools().build();
        info
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListToolsResult, McpError>> + Send + '_ {
        std::future::ready(Ok(ListToolsResult::with_all_items(self.tools.clone())))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.tools.iter().find(|tool| tool.name == name).cloned()
    }

    fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<CallToolResponse, McpError>> + Send + '_ {
        let tool = request.name.into_owned();
        let mut args = request.arguments.unwrap_or_default();
        let refusal = self
            .local_refusal(&tool)
            .or_else(|| self.reserved_repo_refusal(&tool, &args));
        inject_default_repo(&tool, &mut args, self.launch_repo.as_deref());
        let writes = may_write(&tool, &args);
        let body = Value::Object(args).to_string();
        let port = self.port;
        let token = self.token.clone();
        let target = call_target(
            &tool,
            &self.team,
            hippius_mem::server::requested_sync_wait_ms(&context.meta),
        );
        async move {
            if let Some(refusal) = refusal {
                let failure = ToolFailure {
                    code: "bad_input".to_owned(),
                    message: refusal,
                };
                return Ok(CallToolResponse::Complete(failure.into_call_result()));
            }
            let joined = tokio::task::spawn_blocking(move || {
                daemon_client::send(
                    &Request {
                        port,
                        target: &target,
                        body: Some(&body),
                        read_timeout: CALL_TIMEOUT,
                    },
                    &token,
                )
            })
            .await;

            let result = match joined {
                Ok(Ok((200, answer))) => CallToolResult::success(vec![ContentBlock::text(answer)]),
                Ok(Ok((status @ (409 | 422 | 503), answer))) => {
                    ToolFailure::from_daemon(status, &answer).into_call_result()
                }
                Ok(Ok((status, message))) => ToolFailure {
                    code: if status >= 500 { "internal" } else { "failed" }.to_owned(),
                    message: format!(
                        "shared hippius-mem daemon answered HTTP {status}: {}",
                        message.trim()
                    ),
                }
                .into_call_result(),
                Ok(Err(err)) => ToolFailure {
                    code: lost_answer_code(writes, &err).to_owned(),
                    message: format!("shared hippius-mem daemon call failed: {err:#}"),
                }
                .into_call_result(),
                Err(err) => ToolFailure {
                    code: "internal".to_owned(),
                    message: format!("daemon proxy task failed: {err}"),
                }
                .into_call_result(),
            };
            Ok(CallToolResponse::Complete(result))
        }
    }
}

/// Whether a call to `tool` can store something.
fn may_write(tool: &str, args: &Map<String, Value>) -> bool {
    match tool {
        "recall" | "get" | "brief" | "history" | "reconcile" | "refresh" => false,
        "taste" => {
            let action = args.get("action").and_then(Value::as_str);
            !["list", "get", "consolidate", "proposals"]
                .iter()
                .any(|read| action.is_some_and(|action| action.trim().eq_ignore_ascii_case(read)))
        }
        _ => true,
    }
}

/// The code of a call that got no answer: the daemon finishes a call whose
/// client is gone, so a write it was sent may have landed.
fn lost_answer_code(writes: bool, err: &anyhow::Error) -> &'static str {
    if writes && err.downcast_ref::<daemon_client::CallSent>().is_some() {
        "outcome_unknown"
    } else {
        "failed"
    }
}

impl DaemonProxyServer {
    /// Why `tool` is refused here without asking the daemon: a tool this
    /// proxy does not offer (`redact` with `mcp_redact = false`) is not run
    /// when a client calls it by name anyway.
    /// In a checkout named `global`, a `recall`, `brief` or `remember`
    /// without `repo` is refused rather than sent as team-wide.
    fn reserved_repo_refusal(&self, tool: &str, args: &Map<String, Value>) -> Option<String> {
        (self.reserved_launch_repo
            && matches!(tool, "recall" | "brief" | "remember")
            && takes_default_repo(tool, args))
        .then(|| hippius_mem::server::RESERVED_LAUNCH_REPO.to_owned())
    }

    fn local_refusal(&self, tool: &str) -> Option<String> {
        if self.tools.iter().any(|offered| offered.name == tool) {
            return None;
        }
        Some(if tool == "redact" {
            "`redact` is turned off on this machine (`mcp_redact = false` in the hippius-mem \
             config); ask the human to scrub the note, or use `forget` to hide it"
                .to_owned()
        } else {
            format!("unknown tool `{}`", hippius_mem_core::single_line(tool))
        })
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests assert on fixtures where construction cannot fail"
    )]

    use serde_json::{Map, Value, json};

    use super::{DaemonProxyServer, connect_when_booted, inject_default_repo};
    use crate::daemon_client::tests::{FakeDaemon, HANG_UP};
    use crate::daemon_client::{self, Request};

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn token_file(dir: &tempfile::TempDir) -> std::path::PathBuf {
        let path = dir.path().join("mcp-token");
        std::fs::write(&path, format!("{TOKEN}\n")).expect("seed");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        path
    }

    /// Only a write the daemon may have received is reported as one that may
    /// have landed.
    #[test]
    fn a_lost_answer_to_a_write_says_it_may_have_landed() {
        let error_of = |port: u16, target: &str, token: &str| {
            let request = Request {
                port,
                target,
                body: Some("{}"),
                read_timeout: std::time::Duration::from_secs(2),
            };
            daemon_client::send(&request, token).expect_err("no answer")
        };
        let daemon = FakeDaemon::start(TOKEN, std::time::Duration::ZERO);
        let sent = error_of(daemon.port, HANG_UP, TOKEN);
        assert_eq!(super::lost_answer_code(true, &sent), "outcome_unknown");
        assert_eq!(super::lost_answer_code(false, &sent), "failed");

        // A listener that does not prove the token is never sent the call, and
        // one that accepts nothing yet does not answer the challenge.
        let unproven = error_of(daemon.port, HANG_UP, "another token");
        let booting = FakeDaemon::start(TOKEN, std::time::Duration::from_secs(30));
        let silent = error_of(booting.port, HANG_UP, TOKEN);
        for err in [unproven, silent] {
            assert_eq!(super::lost_answer_code(true, &err), "failed", "{err:#}");
        }
    }

    #[test]
    fn only_calls_that_store_something_count_as_writes() {
        let writes =
            |tool: &str, args: Value| super::may_write(tool, args.as_object().expect("an object"));
        assert!(writes("remember", json!({})));
        assert!(writes("taste", json!({ "action": "append" })));
        assert!(writes("taste", json!({})));
        assert!(!writes("taste", json!({ "action": " List " })));
        assert!(!writes("recall", json!({})));
    }

    /// A daemon that has bound its port but is still booting is waited for,
    /// rather than taken for no daemon (which booted a second, standalone
    /// writer next to it). With no wait, the old single probe, it is missed.
    #[test]
    fn a_daemon_that_is_still_starting_is_waited_for() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let token = token_file(&dir);
        let booting = FakeDaemon::start(TOKEN, std::time::Duration::from_millis(1500));
        assert!(
            connect_when_booted(booting.port, &token, "team", std::time::Duration::ZERO).is_none()
        );
        let found = connect_when_booted(
            booting.port,
            &token,
            "team",
            std::time::Duration::from_secs(10),
        );
        assert_eq!(found.as_deref().map(String::as_str), Some(TOKEN));
    }

    /// No listener at all is no daemon: the proxy falls back at once.
    #[test]
    fn no_listener_falls_back_without_waiting() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let token = token_file(&dir);
        let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = closed.local_addr().expect("addr").port();
        drop(closed);
        let started = std::time::Instant::now();
        assert!(
            connect_when_booted(port, &token, "team", std::time::Duration::from_secs(10)).is_none()
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn inject_default_repo_fills_only_scoped_tools_when_omitted() {
        let mut remember = Map::new();
        inject_default_repo("remember", &mut remember, Some("widget"));
        assert_eq!(remember.get("repo"), Some(&json!("widget")));

        let mut global = Map::new();
        inject_default_repo("recall", &mut global, None);
        assert_eq!(global.get("repo"), Some(&json!("global")));

        let mut blank = Map::from_iter([("repo".to_owned(), Value::String("   ".to_owned()))]);
        inject_default_repo("brief", &mut blank, Some("widget"));
        assert_eq!(blank.get("repo"), Some(&json!("widget")));

        let mut explicit = Map::from_iter([("repo".to_owned(), json!("other"))]);
        inject_default_repo("recall", &mut explicit, Some("widget"));
        assert_eq!(explicit.get("repo"), Some(&json!("other")));

        let mut get_args = Map::new();
        inject_default_repo("get", &mut get_args, Some("widget"));
        assert!(!get_args.contains_key("repo"));

        let mut taste_get = Map::from_iter([("action".to_owned(), json!("get"))]);
        inject_default_repo("taste", &mut taste_get, Some("widget"));
        assert_eq!(taste_get.get("repo"), Some(&json!("widget")));

        let mut taste_list = Map::from_iter([("action".to_owned(), json!("list"))]);
        inject_default_repo("taste", &mut taste_list, Some("widget"));
        assert_eq!(taste_list.get("repo"), Some(&json!("widget")));

        // `taste` writes default to team-global, never the launch repo.
        for write_action in ["append", "set"] {
            let mut taste_write = Map::from_iter([("action".to_owned(), json!(write_action))]);
            inject_default_repo("taste", &mut taste_write, Some("widget"));
            assert!(!taste_write.contains_key("repo"));
        }
    }

    /// With `mcp_redact = false` the proxy neither lists `redact` nor
    /// forwards a call to it made by name.
    #[test]
    fn a_tool_switched_off_is_refused_by_name() {
        let tools = hippius_mem::server::MemoryServer::tool_definitions()
            .into_iter()
            .filter(|tool| tool.name != "redact")
            .collect();
        let proxy = DaemonProxyServer {
            port: 1,
            token: zeroize::Zeroizing::new(TOKEN.to_owned()),
            team: "team".to_owned(),
            launch_repo: None,
            reserved_launch_repo: false,
            provisioning_nudge: None,
            tools,
        };
        let refused = proxy.local_refusal("redact").expect("refused");
        assert!(refused.contains("mcp_redact"), "{refused}");
        assert!(proxy.local_refusal("recall").is_none());
        assert!(proxy.local_refusal("forget").is_none());
    }

    /// In a checkout named `global`, a call that omits `repo` is refused with
    /// the reason; an explicit `repo`, `"global"` included, goes through.
    #[test]
    fn a_checkout_named_global_needs_an_explicit_repo() {
        let proxy = DaemonProxyServer {
            port: 1,
            token: zeroize::Zeroizing::new(TOKEN.to_owned()),
            team: "team".to_owned(),
            launch_repo: None,
            reserved_launch_repo: true,
            provisioning_nudge: None,
            tools: hippius_mem::server::MemoryServer::tool_definitions(),
        };
        for tool in ["remember", "recall", "brief"] {
            let refused = proxy
                .reserved_repo_refusal(tool, &Map::new())
                .expect("refused");
            assert!(refused.contains("`global`"), "{refused}");
            for repo in ["global", "widget"] {
                let args = Map::from_iter([("repo".to_owned(), json!(repo))]);
                assert!(
                    proxy.reserved_repo_refusal(tool, &args).is_none(),
                    "{tool} {repo}"
                );
            }
        }
        assert!(proxy.reserved_repo_refusal("get", &Map::new()).is_none());
    }

    #[test]
    fn the_daemon_call_carries_the_clients_sync_wait() {
        assert_eq!(
            super::call_target("recall", "a team", Some(3000)),
            "/call/recall?errors=json&team=a%20team&sync_wait_ms=3000"
        );
        assert_eq!(
            super::call_target("get", "t", None),
            "/call/get?errors=json&team=t"
        );
    }
}
