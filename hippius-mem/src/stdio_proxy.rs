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

use hippius_mem::server::MemoryServer;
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

/// Stdio MCP [`ServerHandler`] backed by the shared loopback daemon.
#[derive(Clone)]
pub(crate) struct DaemonProxyServer {
    port: u16,
    token: Zeroizing<String>,
    team: String,
    launch_repo: Option<String>,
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
/// boot.
pub(crate) async fn try_connect(
    profile: &TeamProfile,
    launch_repo: Option<String>,
    provisioning_nudge: Option<String>,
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

    let probe =
        tokio::task::spawn_blocking(move || probe_daemon_team(port, &token_path, &team_name))
            .await
            .ok()??;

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
        provisioning_nudge,
        tools: MemoryServer::tool_definitions(),
    })
}

fn probe_daemon_team(
    port: u16,
    token_path: &std::path::Path,
    team_name: &str,
) -> Option<Zeroizing<String>> {
    let token = match daemon_client::token(token_path) {
        Ok(tok) => Zeroizing::new(tok),
        Err(err) => {
            tracing::debug!(error = %err, "stdio proxy skipped: no daemon token");
            return None;
        }
    };

    let request = Request {
        port,
        target: "/teams",
        body: None,
        read_timeout: PROBE_TIMEOUT,
    };
    let (status, body) = match daemon_client::send(&request, &token) {
        Ok(reply) => reply,
        Err(err) => {
            tracing::debug!(
                port,
                error = %err,
                "stdio proxy skipped: shared daemon not reachable"
            );
            return None;
        }
    };
    if status != 200 {
        tracing::debug!(
            port,
            status,
            "stdio proxy skipped: daemon /teams returned non-200"
        );
        return None;
    }
    let teams: Vec<String> = match serde_json::from_str(&body) {
        Ok(teams) => teams,
        Err(err) => {
            tracing::debug!(
                port,
                error = %err,
                "stdio proxy skipped: daemon /teams response was not JSON"
            );
            return None;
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
        return None;
    }
    Some(token)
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
    let should_inject = match tool {
        "remember" | "recall" | "brief" => true,
        "taste" => args
            .get("action")
            .and_then(Value::as_str)
            .is_some_and(|a| matches!(a.trim().to_ascii_lowercase().as_str(), "list" | "get")),
        _ => false,
    };
    if !should_inject {
        return;
    }
    let omitted = match args.get("repo") {
        None | Some(Value::Null) => true,
        Some(Value::String(value)) => value.trim().is_empty(),
        Some(_) => false,
    };
    if omitted {
        let scope = launch_repo.unwrap_or("global").to_owned();
        args.insert("repo".to_owned(), Value::String(scope));
    }
}

impl ServerHandler for DaemonProxyServer {
    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(ProtocolVersion::known_up_to(
            &ProtocolVersion::LATEST_WITH_INITIALIZE,
        ))
    }

    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::default();
        info.instructions = Some(MemoryServer::handshake_instructions(
            self.provisioning_nudge.as_deref(),
        ));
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
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<CallToolResponse, McpError>> + Send + '_ {
        let tool = request.name.into_owned();
        let mut args = request.arguments.unwrap_or_default();
        inject_default_repo(&tool, &mut args, self.launch_repo.as_deref());
        let body = Value::Object(args).to_string();
        let port = self.port;
        let token = self.token.clone();
        let target = format!(
            "/call/{}?team={}",
            percent_encode(&tool),
            percent_encode(&self.team)
        );
        async move {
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
                Ok(Ok((422, message))) => CallToolResult::error(vec![ContentBlock::text(message)]),
                Ok(Ok((status, message))) => {
                    CallToolResult::error(vec![ContentBlock::text(format!(
                        "shared hippius-mem daemon answered HTTP {status}: {}",
                        message.trim()
                    ))])
                }
                Ok(Err(err)) => CallToolResult::error(vec![ContentBlock::text(format!(
                    "shared hippius-mem daemon call failed: {err:#}"
                ))]),
                Err(err) => CallToolResult::error(vec![ContentBlock::text(format!(
                    "daemon proxy task failed: {err}"
                ))]),
            };
            Ok(CallToolResponse::Complete(result))
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    use super::inject_default_repo;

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
}
