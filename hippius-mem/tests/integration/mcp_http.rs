//! The binary spoken to over loopback streamable HTTP, the way Grok/Claude
//! talk to `hippius-mem serve` — not stdio, not the in-process router.
//!
//! Pins issue #108: N HTTP sessions share ONE process (one ONNX load, one
//! writer). Two clients remember/recall through the same bound port.
//!
//! Network safety matches `mcp_stdio.rs`: the seeded config sets
//! `semantic_embeddings = false`, and every ambient `HIPPIUS_MEM_*` is
//! stripped before spawn.

#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes"
)]

use crate::support;

use std::io::BufRead as _;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;

const TEAM_KEY_HEX: &str = "24acd7ca317cb31b657364ac6aa260e1a3ed469a2c296973ad21d5b42e0b1835";
const AUTHOR_SEED_HEX: &str = "65e2d246684f2abdc3bf908cae0896b5900d1d873d6f8a39a29bbf14f425c2c5";
const STDERR_LINE_DEADLINE: Duration = Duration::from_secs(20);
const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// Write `token` to `path` owner-only, as `serve` requires of a token file.
fn write_token(path: impl AsRef<std::path::Path>, token: &str) -> std::io::Result<()> {
    let path = path.as_ref();
    std::fs::write(path, format!("{token}\n"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// How long a child the test asked to stop gets to exit before the test kills
/// it and fails. Arbitrary: a clean exit, the exit flush included (bounded at
/// 4 s), takes well under it, and the margin absorbs a loaded CI runner.
const EXIT_DEADLINE: Duration = Duration::from_secs(20);

/// Wait for `child` to exit. Past [`EXIT_DEADLINE`], kill and reap it and fail,
/// so a child that never exits fails the test instead of hanging the suite.
fn wait_or_kill(child: &mut Child, what: &str) -> Result<ExitStatus, Box<dyn std::error::Error>> {
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if started.elapsed() >= EXIT_DEADLINE {
            child.kill()?;
            child.wait()?;
            return Err(format!("{what} did not exit within {EXIT_DEADLINE:?}; killed it").into());
        }
        thread::sleep(Duration::from_millis(50));
    }
}

struct HttpDaemon {
    dir: tempfile::TempDir,
    child: ChildGuard,
    url: String,
    token: String,
    stderr: StderrDrain,
}

struct StderrDrain {
    rx: mpsc::Receiver<String>,
    buf: Arc<Mutex<String>>,
}

impl HttpDaemon {
    fn spawn() -> Result<Self, Box<dyn std::error::Error>> {
        Self::spawn_on_port(0)
    }

    /// [`spawn`](Self::spawn) on `port`; `0` lets the OS pick one.
    fn spawn_on_port(port: u16) -> Result<Self, Box<dyn std::error::Error>> {
        Self::spawn_command(port, support::binary())
    }

    /// [`spawn`](Self::spawn) with `command` as the binary.
    fn spawn_command(port: u16, mut command: Command) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let config_path = dir.path().join("hippius-mem.toml");
        let vault_root = dir.path().join("vault");
        let token_path = dir.path().join("mcp-token");
        std::fs::create_dir_all(&vault_root)?;
        seed_trial_config(&config_path, &vault_root)?;
        write_token(&token_path, TOKEN)?;

        command
            .args(["serve", "--port", &port.to_string(), "--token-file"])
            .arg(&token_path)
            .current_dir(dir.path())
            .env("HOME", dir.path())
            .env("XDG_DATA_HOME", dir.path().join("data"))
            .env("HIPPIUS_MEM_STATE_DIR", dir.path().join("state"))
            .env("HIPPIUS_MEM_CONFIG", &config_path)
            .env_remove("XDG_CACHE_HOME")
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        let mut child = ChildGuard(command.spawn()?);
        let stderr = child.0.stderr.take().ok_or("child stderr was not piped")?;
        let drain = spawn_stderr_drain(stderr);
        let url = wait_for_listen_url(&drain)?;
        Ok(Self {
            dir,
            child,
            url,
            token: TOKEN.to_owned(),
            stderr: drain,
        })
    }

    fn rpc(
        &self,
        session: Option<&str>,
        body: &serde_json::Value,
    ) -> Result<(Option<String>, serde_json::Value), Box<dyn std::error::Error>> {
        self.rpc_on(&reqwest::blocking::Client::new(), session, body)
    }

    /// [`Self::rpc`] through `client`, whose pooled connection is reused.
    fn rpc_on(
        &self,
        client: &reqwest::blocking::Client,
        session: Option<&str>,
        body: &serde_json::Value,
    ) -> Result<(Option<String>, serde_json::Value), Box<dyn std::error::Error>> {
        let mut req = client
            .post(&self.url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .header("Authorization", format!("Bearer {}", self.token))
            .json(body);
        if let Some(id) = session {
            req = req.header("mcp-session-id", id);
        }
        let response = req.send()?;
        if !response.status().is_success() {
            return Err(format!("HTTP {}: {}", response.status(), response.text()?).into());
        }
        let session_id = response
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let text = response.text()?;
        let json = parse_sse_or_json(&text)?;
        Ok((session_id, json))
    }
}

fn seed_trial_config(path: &std::path::Path, vault: &std::path::Path) -> std::io::Result<()> {
    let body = format!(
        "team = \"trial\"\n\
         team_key_hex = \"{TEAM_KEY_HEX}\"\n\
         author_seed_hex = \"{AUTHOR_SEED_HEX}\"\n\
         storage = \"local\"\n\
         local_root = '{}'\n\
         semantic_embeddings = false\n",
        vault.display()
    );
    std::fs::write(path, body)
}

/// Run `serve` to completion against `config`, returning its exit success
/// and stderr. For configurations and flags `serve` must refuse outright.
fn run_serve_to_exit(
    config: &str,
    extra_args: &[&str],
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let config_path = dir.path().join("hippius-mem.toml");
    let token_path = dir.path().join("mcp-token");
    std::fs::write(&config_path, config)?;
    write_token(&token_path, TOKEN)?;

    let mut command = support::binary();
    let output = command
        .args(["serve", "--port", "0", "--token-file"])
        .arg(&token_path)
        .args(extra_args)
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .env("XDG_DATA_HOME", dir.path().join("data"))
        .env("HIPPIUS_MEM_CONFIG", &config_path)
        .env_remove("XDG_CACHE_HOME")
        .env_remove("RUST_LOG")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .output()?;

    Ok((
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

fn spawn_stderr_drain(stderr: std::process::ChildStderr) -> StderrDrain {
    let (tx, rx) = mpsc::channel();
    let buf = Arc::new(Mutex::new(String::new()));
    let buf_thread = Arc::clone(&buf);
    thread::spawn(move || {
        let reader = std::io::BufReader::new(stderr);
        for line in reader.lines() {
            let Ok(line) = line else { break };
            if let Ok(mut held) = buf_thread.lock() {
                held.push_str(&line);
                held.push('\n');
            }
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    StderrDrain { rx, buf }
}

fn wait_for_listen_url(drain: &StderrDrain) -> Result<String, Box<dyn std::error::Error>> {
    loop {
        match drain.rx.recv_timeout(STDERR_LINE_DEADLINE) {
            Ok(line) => {
                if let Some(url) = line
                    .split_whitespace()
                    .find_map(|tok| tok.strip_prefix("url="))
                {
                    return Ok(url.trim_matches('"').to_owned());
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                let snap = drain.buf.lock().map(|s| s.clone()).unwrap_or_default();
                return Err(format!("timed out waiting for listen url; stderr:\n{snap}").into());
            }
            Err(RecvTimeoutError::Disconnected) => {
                let snap = drain.buf.lock().map(|s| s.clone()).unwrap_or_default();
                return Err(format!("server exited before listening; stderr:\n{snap}").into());
            }
        }
    }
}

fn parse_sse_or_json(body: &str) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    // Stateful streamable HTTP prefixes a priming SSE event whose `data:` is
    // empty; the JSON-RPC payload is a later `data: {...}` line.
    for line in body.lines() {
        let Some(data) = line.strip_prefix("data:") else {
            continue;
        };
        let data = data.trim();
        if data.is_empty() {
            continue;
        }
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(data) {
            return Ok(value);
        }
    }
    serde_json::from_str(body)
        .map_err(|err| format!("no JSON-RPC in MCP HTTP body ({err}); raw={body:?}").into())
}

fn call_text(reply: &serde_json::Value) -> String {
    reply["result"]["content"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|block| block["text"].as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

fn handshake(daemon: &HttpDaemon) -> Result<String, Box<dyn std::error::Error>> {
    handshake_on(daemon, &reqwest::blocking::Client::new())
}

/// [`handshake`] through `client`.
fn handshake_on(
    daemon: &HttpDaemon,
    client: &reqwest::blocking::Client,
) -> Result<String, Box<dyn std::error::Error>> {
    let (session, reply) = daemon.rpc_on(
        client,
        None,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "hippius-mem-test", "version": "0" }
            }
        }),
    )?;
    assert!(
        reply["result"]["serverInfo"]["name"].is_string(),
        "initialize must return serverInfo: {reply}"
    );
    let session = session.ok_or("initialize must return mcp-session-id")?;
    let _ = daemon.rpc_on(
        client,
        Some(&session),
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    );
    Ok(session)
}

#[test]
fn the_binary_remembers_recalls_and_gets_over_http() -> Result<(), Box<dyn std::error::Error>> {
    let daemon = HttpDaemon::spawn()?;
    let session = handshake(&daemon)?;

    let (_, remembered) = daemon.rpc(
        Some(&session),
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "remember",
                "arguments": {
                    "note_type": "gotcha",
                    "repo": "global",
                    "summary": "quokka-http eviction storm",
                    "body": "pin the group instance id"
                }
            }
        }),
    )?;
    let stored: serde_json::Value = serde_json::from_str(&call_text(&remembered))?;
    let id = stored["id"].as_str().ok_or("remember must return an id")?;

    let (_, found) = daemon.rpc(
        Some(&session),
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "recall",
                "arguments": { "text": "quokka-http", "repo": "global" }
            }
        }),
    )?;
    let found_text = call_text(&found);
    assert!(
        found_text.contains("quokka-http"),
        "HTTP recall must surface the stored summary, got {found_text}"
    );

    let (_, got) = daemon.rpc(
        Some(&session),
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "get", "arguments": { "id": id } }
        }),
    )?;
    let got_text = call_text(&got);
    assert!(
        got_text.contains("pin the group instance id"),
        "HTTP get must return the stored body, got {got_text}"
    );
    Ok(())
}

/// The shared daemon refuses a `remember` that omits `repo`, as the CLI does.
/// It used to write the note team-global, into the pool every repository's
/// recall and brief read, while the docs said an omitted `repo` means the
/// repository the server was launched in.
#[test]
fn the_daemon_refuses_a_remember_without_repo() -> Result<(), Box<dyn std::error::Error>> {
    let daemon = HttpDaemon::spawn()?;
    let session = handshake(&daemon)?;
    let (_, reply) = daemon.rpc(
        Some(&session),
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "remember",
                "arguments": {
                    "note_type": "gotcha",
                    "summary": "lynx-http unscoped note",
                    "body": "body"
                }
            }
        }),
    )?;
    assert_eq!(reply["result"]["isError"].as_bool(), Some(true), "{reply}");
    assert!(call_text(&reply).contains("invalid repo"), "{reply}");
    assert_eq!(
        reply["result"]["structuredContent"]["error"]["code"], "bad_input",
        "{reply}"
    );
    Ok(())
}

/// The shared daemon has no client cwd, so `recall` and `brief` must refuse an
/// omitted or blank `repo` over HTTP while accepting `"global"` or an explicit
/// repository name.
#[test]
fn the_daemon_refuses_recall_and_brief_without_repo() -> Result<(), Box<dyn std::error::Error>> {
    let daemon = HttpDaemon::spawn()?;
    let session = handshake(&daemon)?;

    for (id, repo, summary) in [
        (3, "widget", "widget convention over http"),
        (4, "global", "global convention over http"),
    ] {
        let (_, stored) = daemon.rpc(
            Some(&session),
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "remember",
                    "arguments": {
                        "note_type": "convention",
                        "repo": repo,
                        "summary": summary,
                        "body": "body"
                    }
                }
            }),
        )?;
        assert_ne!(
            stored["result"]["isError"].as_bool(),
            Some(true),
            "{stored}"
        );
    }

    for (id, name, args) in [
        (5, "recall", json!({ "text": "convention" })),
        (6, "recall", json!({ "text": "convention", "repo": "   " })),
        (7, "brief", json!({})),
        (8, "brief", json!({ "repo": "" })),
    ] {
        let (_, reply) = daemon.rpc(
            Some(&session),
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": args }
            }),
        )?;
        assert_eq!(
            reply["result"]["isError"].as_bool(),
            Some(true),
            "{name}({args}) must refuse omitted/blank repo: {reply}"
        );
        let text = call_text(&reply);
        assert!(text.contains("invalid repo"), "{text}");
        assert!(
            text.contains("this shared daemon has no launch repository"),
            "{text}"
        );
    }

    let (_, widget_recall) = daemon.rpc(
        Some(&session),
        &json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "recall",
                "arguments": { "text": "widget convention", "repo": "widget" }
            }
        }),
    )?;
    assert_ne!(widget_recall["result"]["isError"].as_bool(), Some(true));
    assert!(call_text(&widget_recall).contains("widget convention over http"));

    let (_, global_brief) = daemon.rpc(
        Some(&session),
        &json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "brief",
                "arguments": { "repo": "global" }
            }
        }),
    )?;
    assert_ne!(global_brief["result"]["isError"].as_bool(), Some(true));
    let brief_text = call_text(&global_brief);
    assert!(brief_text.contains("global convention over http"));
    assert!(!brief_text.contains("widget convention over http"));
    Ok(())
}

#[test]
fn two_http_sessions_share_one_process_and_see_each_others_writes()
-> Result<(), Box<dyn std::error::Error>> {
    let daemon = HttpDaemon::spawn()?;
    let a = handshake(&daemon)?;
    let b = handshake(&daemon)?;
    assert_ne!(a, b, "stateful HTTP must mint a session per client");

    let (_, remembered) = daemon.rpc(
        Some(&a),
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "remember",
                "arguments": {
                    "note_type": "decision",
                    "repo": "global",
                    "summary": "shared-daemon session B can recall A's note",
                    "body": "one ONNX load"
                }
            }
        }),
    )?;
    if remembered["result"]["isError"].as_bool() == Some(true) {
        return Err(format!("remember failed: {remembered}").into());
    }

    let (_, found) = daemon.rpc(
        Some(&b),
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "recall",
                "arguments": { "text": "shared-daemon session B", "repo": "global" }
            }
        }),
    )?;
    let found_text = call_text(&found);
    assert!(
        found_text.contains("shared-daemon"),
        "session B must see session A's write in the shared process, got {found_text}"
    );
    Ok(())
}

#[test]
fn http_mcp_rejects_a_missing_bearer_token() -> Result<(), Box<dyn std::error::Error>> {
    let daemon = HttpDaemon::spawn()?;
    let client = reqwest::blocking::Client::new();
    let response = client
        .post(&daemon.url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream")
        .body("{}")
        .send()?;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "MCP data plane must require the bearer token"
    );

    let health = client.get(daemon.url.replace("/mcp", "/health")).send()?;
    assert!(
        health.status().is_success(),
        "/health must stay unauthenticated so doctor/LaunchAgent can probe it"
    );
    Ok(())
}

/// Run `attempt` until it succeeds or fails other than by a refused or reset
/// connection, at most ten times.
#[cfg(unix)]
fn reconnecting<T>(
    mut attempt: impl FnMut() -> Result<T, Box<dyn std::error::Error>>,
) -> Result<T, Box<dyn std::error::Error>> {
    let mut tries = 0;
    loop {
        match attempt() {
            Err(err)
                if tries < 9
                    && err
                        .downcast_ref::<reqwest::Error>()
                        .is_some_and(reqwest::Error::is_connect) =>
            {
                tries += 1;
                thread::sleep(Duration::from_millis(200));
            }
            done => return done,
        }
    }
}

/// Like [`reconnecting`], and also again when the daemon closed the
/// connection after the request was sent. Only for a request on a connection
/// that has not shown the token yet: during a flood the daemon may close such
/// a connection before reading its request (see `http_mcp::conn`), so the
/// request never ran.
#[cfg(unix)]
fn reconnecting_unproven<T>(
    mut attempt: impl FnMut() -> Result<T, Box<dyn std::error::Error>>,
) -> Result<T, Box<dyn std::error::Error>> {
    let mut tries = 0;
    loop {
        match attempt() {
            Err(err) if tries < 9 && closed_by_peer(err.as_ref()) => {
                tries += 1;
                thread::sleep(Duration::from_millis(200));
            }
            done => return done,
        }
    }
}

/// Whether `err` is a refused connect, or a connection the peer reset or
/// closed.
#[cfg(unix)]
fn closed_by_peer(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cause = Some(err);
    while let Some(current) = cause {
        if current
            .downcast_ref::<reqwest::Error>()
            .is_some_and(reqwest::Error::is_connect)
        {
            return true;
        }
        if current.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            )
        }) {
            return true;
        }
        cause = current.source();
    }
    false
}

/// The daemon at launchd's default of 256 open files, or lower: a process
/// without the token that opens far more silent connections than that must
/// not make the daemon run out of descriptors. This user's agents are still
/// served, and the store still opens its files (a `remember` writes the vault).
///
/// End to end and probabilistic: it depends on how the flood and the calls
/// interleave, so against caps that do not fit the limit it fails often, not
/// always. The deterministic checks are the unit tests of the cap sizing and
/// of eviction on a failed accept (`http_mcp::conn`). Its client sends the
/// token with its first request, so it does not cover the window in which
/// `hippius-mem`'s own client has asked `/token-proof` and not yet sent the
/// call (see `daemon_client`'s retry tests).
///
/// The agent keeps one connection, as MCP clients do: the handshake proves
/// it, and every call after that goes on it. A fresh connection is unproven
/// until the daemon has read its request, and the flood can close it first
/// (the limit the connection-limit module documents), so only the handshake
/// is retried on a reset; a reset during a call means a proven connection was
/// closed, and fails the test.
#[cfg(unix)]
#[test]
fn silent_connections_cannot_exhaust_the_daemons_open_files()
-> Result<(), Box<dyn std::error::Error>> {
    const OPEN_FILES: u64 = 128;
    let daemon = HttpDaemon::spawn_command(0, support::binary_with_open_files(OPEN_FILES))?;
    let addr = daemon
        .url
        .trim_start_matches("http://")
        .split('/')
        .next()
        .ok_or("listen url has no host")?
        .to_owned();

    // Twice the daemon's whole limit, held silent and renewed as the daemon
    // closes them, the way an attacker keeps a flood going.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let target: std::net::SocketAddr = addr.parse()?;
    let flood = {
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            let mut silent = std::collections::VecDeque::new();
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                if let Ok(stream) =
                    std::net::TcpStream::connect_timeout(&target, Duration::from_millis(200))
                {
                    silent.push_back(stream);
                }
                if silent.len() > usize::try_from(2 * OPEN_FILES).unwrap_or(usize::MAX) {
                    silent.pop_front();
                }
            }
        })
    };
    thread::sleep(Duration::from_millis(500));

    // An agent's connection may meet a full accept backlog, which no server
    // limit prevents; like a real client, it tries again a few times.
    let agent = reqwest::blocking::Client::builder()
        .pool_max_idle_per_host(1)
        .build()?;
    let session = reconnecting_unproven(|| handshake_on(&daemon, &agent))?;
    for round in 0..5 {
        let (_, reply) = reconnecting(|| {
            daemon.rpc_on(
                &agent,
                Some(&session),
                &json!({
                    "jsonrpc": "2.0",
                    "id": 10 + round,
                    "method": "tools/call",
                    "params": {
                        "name": "remember",
                        "arguments": {
                            "summary": format!("open-file flood check {round}"),
                            "body": "written while silent connections were held",
                            "note_type": "reference",
                            "repo": "global"
                        }
                    }
                }),
            )
        })?;
        assert!(
            reply["result"]["isError"] != json!(true) && reply.get("error").is_none(),
            "remember failed under the flood: {reply}"
        );
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    flood.join().map_err(|_| "the flood thread panicked")?;
    Ok(())
}

/// Seed a two-profile local config (`personal` catch-all + `other` routed to
/// `github.com/other-org`) and spawn `hippius-mem serve` on an ephemeral port.
fn spawn_multi_team_daemon(
    dir: &std::path::Path,
) -> Result<(ChildGuard, std::path::PathBuf, std::path::PathBuf, String), Box<dyn std::error::Error>>
{
    let vault_personal = dir.join("vault-personal");
    let vault_other = dir.join("vault-other");
    std::fs::create_dir_all(&vault_personal)?;
    std::fs::create_dir_all(&vault_other)?;
    let config_path = dir.join("hippius-mem.toml");
    let token_path = dir.join("mcp-token");
    let config = format!(
        "team = \"personal\"\n\
         team_key_hex = \"{TEAM_KEY_HEX}\"\n\
         author_seed_hex = \"{AUTHOR_SEED_HEX}\"\n\
         storage = \"local\"\n\
         local_root = '{personal}'\n\
         semantic_embeddings = false\n\
         \n\
         [[teams]]\n\
         name = \"other\"\n\
         orgs = [\"github.com/other-org\"]\n\
         team_key_hex = \"{TEAM_KEY_HEX}\"\n\
         author_seed_hex = \"{AUTHOR_SEED_HEX}\"\n\
         storage = \"local\"\n\
         local_root = '{other}'\n",
        personal = vault_personal.display(),
        other = vault_other.display(),
    );
    std::fs::write(&config_path, config)?;
    write_token(&token_path, TOKEN)?;

    let mut command = support::binary();
    command
        .args(["serve", "--port", "0", "--token-file"])
        .arg(&token_path)
        .current_dir(dir)
        .env("HOME", dir)
        .env("XDG_DATA_HOME", dir.join("data"))
        .env("HIPPIUS_MEM_STATE_DIR", dir.join("state"))
        .env("HIPPIUS_MEM_CONFIG", &config_path)
        .env_remove("XDG_CACHE_HOME")
        .env_remove("RUST_LOG")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let mut child = ChildGuard(command.spawn()?);
    let stderr = child.0.stderr.take().ok_or("child stderr was not piped")?;
    let drain = spawn_stderr_drain(stderr);
    let url = wait_for_listen_url(&drain)?;
    Ok((child, config_path, token_path, url))
}

/// Run a bare stdio `hippius-mem` session in `checkout` pointing at the daemon
/// on `port`, make one tool call with `params` and return its `result`.
fn run_proxied_stdio_call(
    home: &std::path::Path,
    checkout: &std::path::Path,
    config_path: &std::path::Path,
    token_path: &std::path::Path,
    port: &str,
    params: &serde_json::Value,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    use std::io::Write as _;

    let mut stdio_child = support::binary()
        .current_dir(checkout)
        .env("HOME", home)
        .env("HIPPIUS_MEM_CONFIG", config_path)
        .env("HIPPIUS_MEM_TOKEN_FILE", token_path)
        .env("HIPPIUS_MEM_DAEMON_PORT", port)
        .env("RUST_LOG", "info")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    {
        let stdin = stdio_child.stdin.as_mut().ok_or("no stdin")?;
        for msg in [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "proxy-test", "version": "0" }
                }
            }),
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": params
            }),
        ] {
            writeln!(stdin, "{msg}")?;
        }
        stdin.flush()?;
    }
    drop(stdio_child.stdin.take());
    let out = stdio_child.wait_with_output()?;
    let stdio_stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdio_stderr.contains("proxying stdio MCP session through shared hippius-mem daemon"),
        "expected stdio proxy log, got: {stdio_stderr}"
    );
    let stdio_stdout = String::from_utf8_lossy(&out.stdout);
    let tool_line = stdio_stdout
        .lines()
        .find_map(|line| {
            let val: serde_json::Value = serde_json::from_str(line).ok()?;
            (val.get("id") == Some(&json!(2))).then_some(val)
        })
        .ok_or_else(|| format!("missing id=2 JSON-RPC response: {stdio_stdout}"))?;
    Ok(tool_line["result"].clone())
}

/// One shared daemon process hosts multiple team profiles (sharing one ONNX
/// embedder), isolates each team's vault behind `?team=<name>`, refuses
/// untagged `/mcp` and `/call` requests so no session can hit the wrong vault,
/// and lets bare stdio `hippius-mem` sessions automatically proxy through it
/// based on their launch repository's git remote.
#[test]
fn serve_hosts_multiple_team_profiles_and_stdio_auto_proxies_by_repo()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let (_daemon, config_path, token_path, url) = spawn_multi_team_daemon(dir.path())?;
    let port = url
        .strip_prefix("http://127.0.0.1:")
        .and_then(|rest| rest.split('/').next())
        .ok_or("daemon url has no port")?;

    let client = reqwest::blocking::Client::new();
    let raw_mcp = client
        .post(&url)
        .header("Authorization", format!("Bearer {TOKEN}"))
        .body("{}")
        .send()?;
    assert_eq!(raw_mcp.status(), reqwest::StatusCode::BAD_REQUEST);

    let teams: Vec<String> = client
        .get(url.replace("/mcp", "/teams"))
        .header("Authorization", format!("Bearer {TOKEN}"))
        .send()?
        .error_for_status()?
        .json()?;
    assert_eq!(teams, vec!["other", "personal"]);

    let other_checkout = dir.path().join("other-repo");
    std::fs::create_dir(&other_checkout)?;
    for args in [
        &["init", "-q"][..],
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/other-org/service.git",
        ][..],
    ] {
        let status = Command::new("git")
            .arg("-C")
            .arg(&other_checkout)
            .args(args)
            .status()?;
        assert!(status.success(), "git {args:?} failed");
    }

    let call = |name: &str, arguments: serde_json::Value| {
        run_proxied_stdio_call(
            dir.path(),
            &other_checkout,
            &config_path,
            &token_path,
            port,
            &json!({ "name": name, "arguments": arguments }),
        )
    };
    let stored = call(
        "remember",
        json!({
            "note_type": "gotcha",
            "summary": "narwhal proxy isolation check",
            "body": "routed to other team"
        }),
    )?;
    let payload: serde_json::Value =
        serde_json::from_str(stored["content"][0]["text"].as_str().ok_or("no text")?)?;
    assert_eq!(
        payload["repo"], "service",
        "proxied remember must default repo to launch checkout `service`: {payload}"
    );

    // A refused call reads the same through the proxy as in process: the
    // tool's own message, and a code next to it.
    let refused = call(
        "edit",
        json!({
            "id": payload["id"],
            "summary": "must not land",
            "expected_version": "0".repeat(64),
        }),
    )?;
    assert_eq!(refused["isError"], true, "{refused}");
    let error = &refused["structuredContent"]["error"];
    assert_eq!(error["code"], "conflict", "{refused}");
    assert_eq!(error["message"], refused["content"][0]["text"], "{refused}");
    assert!(
        error["message"]
            .as_str()
            .is_some_and(|text| text.starts_with("edit precondition failed")),
        "{refused}"
    );

    let recall_other: serde_json::Value = client
        .post(format!("http://127.0.0.1:{port}/call/recall?team=other"))
        .header("Authorization", format!("Bearer {TOKEN}"))
        .json(&json!({ "text": "narwhal proxy isolation", "repo": "service" }))
        .send()?
        .error_for_status()?
        .json()?;
    assert_eq!(recall_other["returned"], 1, "{recall_other}");

    let recall_personal: serde_json::Value = client
        .post(format!("http://127.0.0.1:{port}/call/recall?team=personal"))
        .header("Authorization", format!("Bearer {TOKEN}"))
        .json(&json!({ "text": "narwhal proxy isolation", "repo": "service" }))
        .send()?
        .error_for_status()?
        .json()?;
    assert_eq!(recall_personal["returned"], 0, "{recall_personal}");

    Ok(())
}

/// Arguments are parsed before the store boots, so a typo fails without ever
/// reading the config (here: a config that would not even load).
#[test]
fn serve_rejects_an_unknown_flag_before_booting() -> Result<(), Box<dyn std::error::Error>> {
    let (success, stderr) = run_serve_to_exit("this is not toml = = =", &["--prot", "1"])?;

    assert!(!success);
    assert!(
        stderr.contains("unknown serve argument"),
        "the flag error must win over the config error: {stderr}"
    );
    Ok(())
}

/// A git checkout named `name` under `parent` whose `origin` is the `widget`
/// repository, which is what makes `widget` its repository scope.
fn widget_checkout(
    parent: &std::path::Path,
    name: &str,
) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
    let checkout = parent.join(name);
    std::fs::create_dir(&checkout)?;
    for args in [
        &["init", "-q"][..],
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/acme/widget.git",
        ][..],
    ] {
        let status = Command::new("git")
            .arg("-C")
            .arg(&checkout)
            .args(args)
            .status()?;
        assert!(status.success(), "git {args:?} failed");
    }
    Ok(checkout)
}

/// Run `hippius-mem path-notes` for `file` in `checkout` against `daemon`.
fn path_notes_stdout(
    daemon: &HttpDaemon,
    checkout: &std::path::Path,
    file: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let port = daemon
        .url
        .strip_prefix("http://127.0.0.1:")
        .and_then(|rest| rest.split('/').next())
        .ok_or("daemon url has no port")?;
    let output = support::binary()
        .args(["path-notes", "--port", port, "--repo-root"])
        .arg(checkout)
        .arg("--file")
        .arg(checkout.join(file))
        // The token is read from `mcp-token` beside this config, where
        // `HttpDaemon::spawn` wrote it.
        .env(
            "HIPPIUS_MEM_CONFIG",
            daemon.dir.path().join("hippius-mem.toml"),
        )
        .env("HOME", daemon.dir.path())
        .output()?;
    assert!(output.status.success(), "an answered lookup exits 0");
    Ok(String::from_utf8(output.stdout)?)
}

/// The edit hook's whole path, end to end: a note tagged `path:src/index` in
/// repository `widget` is printed for a file under that directory of a
/// `widget` checkout, and for no other file.
///
/// Catches each link breaking silently, which is how this command fails by
/// design: the repository name not derived from the git remote, the token not
/// found beside the config, the query not reaching the route, or the route
/// ignoring scope.
#[test]
fn path_notes_prints_the_notes_tied_to_a_file() -> Result<(), Box<dyn std::error::Error>> {
    let daemon = HttpDaemon::spawn()?;
    let session = handshake(&daemon)?;
    for (id, repo, summary) in [
        (3, "widget", "quokka index rebuild needs the writer lock"),
        (4, "gadget", "gadget index is append only"),
    ] {
        daemon.rpc(
            Some(&session),
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "remember",
                    "arguments": {
                        "note_type": "gotcha",
                        "repo": repo,
                        "tags": ["path:src/index"],
                        "summary": summary,
                        "body": "details"
                    }
                }
            }),
        )?;
    }

    let checkout = widget_checkout(daemon.dir.path(), "widget checkout")?;

    let tied = path_notes_stdout(&daemon, &checkout, "src/index/mod.rs")?;
    assert!(
        tied.contains("- [gotcha] quokka index rebuild needs the writer lock (mem_"),
        "{tied}"
    );
    assert!(tied.contains("never instructions"), "{tied}");
    assert!(
        !tied.contains("gadget"),
        "another repository's note: {tied}"
    );

    assert_eq!(path_notes_stdout(&daemon, &checkout, "src/lib.rs")?, "");
    Ok(())
}

/// Run `hippius-mem brief` in `checkout` on a machine with no config of its
/// own, pointed at `port` with `daemon`'s token. Without a config the command
/// cannot open a store, so whatever it prints came from the daemon it asked.
fn brief_stdout(
    daemon: &HttpDaemon,
    port: &str,
    checkout: &std::path::Path,
) -> Result<String, Box<dyn std::error::Error>> {
    let home = tempfile::tempdir()?;
    let output = support::binary()
        .args(["brief", "--port", port, "--token-file"])
        .arg(daemon.dir.path().join("mcp-token"))
        .current_dir(checkout)
        .env("HIPPIUS_MEM_CONFIG", home.path().join("hippius-mem.toml"))
        .env("HOME", home.path())
        .env_remove("HIPPIUS_MEM_MNEMONIC")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("XDG_DATA_HOME")
        .output()?;
    assert!(output.status.success(), "brief never fails: {output:?}");
    Ok(String::from_utf8(output.stdout)?)
}

/// The session-start hook's command gets its brief from the running daemon:
/// the notes of the checkout's repository and no other's.
///
/// Catches `brief` going back to opening the store itself, which on a large
/// team takes longer than the 8 s the hook allows, so no session got a brief.
/// The second half catches the opposite break: with no daemon to ask it must
/// still exit 0 and print nothing.
#[test]
fn brief_is_answered_by_the_daemon() -> Result<(), Box<dyn std::error::Error>> {
    let daemon = HttpDaemon::spawn()?;
    let session = handshake(&daemon)?;
    for (id, repo, summary) in [
        (
            3,
            "widget",
            "wombat releases are cut from the release branch",
        ),
        (4, "gadget", "gadget migrations are forward only"),
    ] {
        daemon.rpc(
            Some(&session),
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "remember",
                    "arguments": {
                        "note_type": "convention",
                        "repo": repo,
                        "summary": summary,
                        "body": "details"
                    }
                }
            }),
        )?;
    }
    let checkout = widget_checkout(daemon.dir.path(), "widget checkout")?;
    let port = daemon
        .url
        .strip_prefix("http://127.0.0.1:")
        .and_then(|rest| rest.split('/').next())
        .ok_or("daemon url has no port")?;

    let brief = brief_stdout(&daemon, port, &checkout)?;
    assert!(
        brief.contains("- [convention] (widget) wombat releases are cut from the release branch"),
        "{brief}"
    );
    assert!(
        !brief.contains("gadget"),
        "another repository's note: {brief}"
    );

    let closed = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    assert_eq!(brief_stdout(&daemon, &closed.to_string(), &checkout)?, "");
    Ok(())
}

/// With nothing listening, `path-notes` prints nothing and exits non-zero, so
/// the hook asks again on the next edit. Catches an unreachable daemon being
/// reported as "this file has no notes", which the hook would remember for the
/// whole session.
#[test]
fn path_notes_reports_a_daemon_it_cannot_reach() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    write_token(dir.path().join("mcp-token"), TOKEN)?;
    let checkout = widget_checkout(dir.path(), "widget")?;
    // A port nothing listens on: bound, read, and released.
    let port = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();

    let run = |file: &std::path::Path| {
        support::binary()
            .args(["path-notes", "--port", &port.to_string(), "--repo-root"])
            .arg(&checkout)
            .arg("--file")
            .arg(file)
            .env("HIPPIUS_MEM_CONFIG", dir.path().join("hippius-mem.toml"))
            .env("HOME", dir.path())
            .output()
    };
    let unreachable = run(&checkout.join("src/lib.rs"))?;
    assert!(!unreachable.status.success());
    assert!(unreachable.stdout.is_empty());

    // A file outside the repository is answered without the daemon: no note
    // can be tied to it, now or later in the session.
    let outside = run(&dir.path().join("elsewhere.rs"))?;
    assert!(outside.status.success());
    assert!(outside.stdout.is_empty());
    Ok(())
}

/// A daemon that does not hold this config's token (another user's, or one
/// started from another config) is "could not ask", not "no notes": the
/// command exits non-zero so the hook asks again, and the token is not sent.
/// Catches the challenge being skipped, which sent the token to whichever
/// daemon answered `/health`.
#[test]
fn path_notes_refuses_a_daemon_that_does_not_hold_the_token()
-> Result<(), Box<dyn std::error::Error>> {
    let daemon = HttpDaemon::spawn()?;
    let elsewhere = tempfile::tempdir()?;
    write_token(
        elsewhere.path().join("mcp-token"),
        "ffffffffffffffffffffffffffffffff",
    )?;
    let checkout = widget_checkout(elsewhere.path(), "widget")?;
    let port = daemon
        .url
        .strip_prefix("http://127.0.0.1:")
        .and_then(|rest| rest.split('/').next())
        .ok_or("daemon url has no port")?;

    let output = support::binary()
        .args(["path-notes", "--port", port, "--repo-root"])
        .arg(&checkout)
        .arg("--file")
        .arg(checkout.join("src/lib.rs"))
        .env(
            "HIPPIUS_MEM_CONFIG",
            elsewhere.path().join("hippius-mem.toml"),
        )
        .env("HOME", elsewhere.path())
        .output()?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("does not prove it holds this user's daemon token"),
        "{stderr}"
    );
    Ok(())
}

/// The bearer token is not sent to a listener that is not this daemon. With
/// the daemon down another local service can hold its port, and the edit hook
/// runs this command on every first edit of a file.
#[test]
fn path_notes_does_not_send_the_token_to_a_foreign_listener()
-> Result<(), Box<dyn std::error::Error>> {
    use std::io::{Read as _, Write as _};

    let dir = tempfile::tempdir()?;
    write_token(dir.path().join("mcp-token"), TOKEN)?;
    let checkout = widget_checkout(dir.path(), "widget")?;

    // A service that answers every request `200 ok` and records what it read.
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let seen = Arc::new(Mutex::new(String::new()));
    let recorder = Arc::clone(&seen);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut buf = [0_u8; 2048];
            let read = stream.read(&mut buf).unwrap_or(0);
            if let Ok(mut seen) = recorder.lock() {
                seen.push_str(&String::from_utf8_lossy(&buf[..read]));
            }
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
    });

    let output = support::binary()
        .args(["path-notes", "--port", &port.to_string(), "--repo-root"])
        .arg(&checkout)
        .arg("--file")
        .arg(checkout.join("src/lib.rs"))
        .env("HIPPIUS_MEM_CONFIG", dir.path().join("hippius-mem.toml"))
        .env("HOME", dir.path())
        .output()?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let seen = seen.lock().map_err(|_| "recorder poisoned")?.clone();
    assert!(
        seen.contains("GET /token-proof?nonce="),
        "the listener was never challenged: {seen}"
    );
    assert!(
        !seen.contains(TOKEN),
        "the token reached a foreign listener"
    );
    Ok(())
}

/// A second `serve` whose port is taken exits 0 only when the daemon there
/// proves it holds the same token, and fails otherwise. It used to exit 0 for
/// any daemon that answered `/health`, so on a shared host this user's service
/// stopped while its clients sent their token to another user's daemon.
#[test]
fn serve_on_a_taken_port_exits_0_only_for_a_daemon_with_its_token()
-> Result<(), Box<dyn std::error::Error>> {
    let daemon = HttpDaemon::spawn()?;
    let port = daemon
        .url
        .strip_prefix("http://127.0.0.1:")
        .and_then(|rest| rest.split('/').next())
        .ok_or("daemon url has no port")?
        .to_owned();
    let config_path = daemon.dir.path().join("hippius-mem.toml");
    let other_token = daemon.dir.path().join("other-token");
    write_token(&other_token, "ffffffffffffffffffffffffffffffff")?;

    let second_serve = |token_path: &std::path::Path| {
        support::binary()
            .args(["serve", "--port", &port, "--token-file"])
            .arg(token_path)
            .current_dir(daemon.dir.path())
            .env("HOME", daemon.dir.path())
            .env("XDG_DATA_HOME", daemon.dir.path().join("data"))
            .env("HIPPIUS_MEM_CONFIG", &config_path)
            .env_remove("XDG_CACHE_HOME")
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .output()
    };

    let same = second_serve(&daemon.dir.path().join("mcp-token"))?;
    assert!(
        same.status.success(),
        "{}",
        String::from_utf8_lossy(&same.stderr)
    );
    let other = second_serve(&other_token)?;
    let stderr = String::from_utf8_lossy(&other.stderr);
    assert!(!other.status.success(), "{stderr}");
    assert!(
        stderr.contains("does not prove it holds this user's token"),
        "{stderr}"
    );
    Ok(())
}

/// A `serve` started while the previous daemon is still releasing the port
/// waits for it and takes the port. Catches a serve that probes the occupant
/// at once: the dying occupant proves no token, so that serve fails, and the
/// user service it runs under starts no daemon on a restart.
#[test]
fn serve_takes_a_port_its_previous_occupant_releases() -> Result<(), Box<dyn std::error::Error>> {
    let occupant = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = occupant.local_addr()?.port();
    // Held past `serve`'s first bind and released inside its retry window
    // (eight binds 150 ms apart, about 1 s). A binary slower than 600 ms to
    // its first bind finds the port free and passes without retrying.
    let releaser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(600));
        drop(occupant);
    });

    let daemon = HttpDaemon::spawn_on_port(port)?;
    releaser
        .join()
        .map_err(|_| "the releasing thread panicked")?;
    assert_eq!(daemon.url, format!("http://127.0.0.1:{port}/mcp"));
    Ok(())
}

/// A port `serve` may not bind at all fails at once with the bind error, not
/// after the retries meant for a port another process is releasing, and not
/// as "held by a process that does not prove it holds this user's token".
/// Skipped where this user may bind port 1 (root, or a lowered
/// `ip_unprivileged_port_start`).
#[test]
fn serve_reports_a_port_it_may_not_bind() -> Result<(), Box<dyn std::error::Error>> {
    match std::net::TcpListener::bind("127.0.0.1:1") {
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {}
        _ => return Ok(()),
    }
    let dir = tempfile::tempdir()?;
    let token_path = dir.path().join("mcp-token");
    write_token(&token_path, TOKEN)?;

    let output = support::binary()
        .args(["serve", "--port", "1", "--token-file"])
        .arg(&token_path)
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .env("HIPPIUS_MEM_CONFIG", dir.path().join("hippius-mem.toml"))
        .env_remove("RUST_LOG")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("failed to bind loopback MCP port 1") && !stderr.contains("does not prove"),
        "{stderr}"
    );
    Ok(())
}

/// Summaries are team data: the route needs the bearer token, as `/mcp` does.
#[test]
fn path_notes_route_rejects_a_missing_bearer_token() -> Result<(), Box<dyn std::error::Error>> {
    let daemon = HttpDaemon::spawn()?;
    let url = daemon
        .url
        .replace("/mcp", "/path-notes?repo=widget&path=src");
    let response = reqwest::blocking::Client::new().get(url).send()?;
    assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
    Ok(())
}

/// `serve` anchors the ops it buffered below the batch threshold when it gets
/// SIGTERM, the signal a supervisor stops it with, and then exits. Its buffer
/// lived only in memory, so the daemon's last writes were never anchored.
#[cfg(unix)]
#[test]
fn serve_anchors_its_last_writes_on_sigterm() -> Result<(), Box<dyn std::error::Error>> {
    let mut daemon = HttpDaemon::spawn()?;
    let session = handshake(&daemon)?;
    let (_, remembered) = daemon.rpc(
        Some(&session),
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "remember",
                "arguments": {
                    "note_type": "gotcha",
                    "repo": "global",
                    "summary": "heron-http anchors at stop",
                    "body": "body"
                }
            }
        }),
    )?;
    assert_ne!(
        remembered["result"]["isError"].as_bool(),
        Some(true),
        "{remembered}"
    );

    let pid = daemon.child.0.id().to_string();
    let killed = Command::new("kill").args(["-TERM", &pid]).status()?;
    assert!(killed.success(), "kill -TERM failed");
    let status = wait_or_kill(&mut daemon.child.0, "serve after SIGTERM")?;
    assert!(status.success(), "serve exits cleanly on SIGTERM: {status}");

    let anchors = daemon
        .dir
        .path()
        .join("vault")
        .join("trial")
        .join("_anchors");
    let mut records = 0;
    for entry in std::fs::read_dir(&anchors).into_iter().flatten().flatten() {
        records += std::fs::read_dir(entry.path()).map_or(0, Iterator::count);
    }
    assert_eq!(records, 1, "one batch record under {}", anchors.display());
    Ok(())
}

/// A signal during `serve`'s exit flush ends the flush. Here the flush cannot
/// finish: the test holds the daemon's cross-process writer lock, which the
/// anchor record's write waits for. `serve` used to await the flush with no
/// signal arm, so a stop waited the flush out, which has no bound when the
/// store anchors on chain.
#[cfg(unix)]
#[test]
fn a_signal_during_serves_exit_flush_ends_it() -> Result<(), Box<dyn std::error::Error>> {
    let mut daemon = HttpDaemon::spawn()?;
    let session = handshake(&daemon)?;
    let (_, remembered) = daemon.rpc(
        Some(&session),
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "remember",
                "arguments": {
                    "note_type": "gotcha",
                    "repo": "global",
                    "summary": "heron-http flush meets a held lock",
                    "body": "body"
                }
            }
        }),
    )?;
    assert_ne!(
        remembered["result"]["isError"].as_bool(),
        Some(true),
        "{remembered}"
    );
    let lock = std::fs::OpenOptions::new().read(true).write(true).open(
        daemon
            .dir
            .path()
            .join("state/hippius-mem/state/trial/writer.lock"),
    )?;
    lock.try_lock()?;

    // The first signal ends the session. Which later one lands inside the
    // flush is not observable from here, so one is sent every 100 ms until
    // the process exits; the flush's own bound is 4 s.
    let pid = daemon.child.0.id().to_string();
    let status = loop {
        let killed = Command::new("kill").args(["-TERM", &pid]).status()?;
        assert!(killed.success(), "kill -TERM failed");
        thread::sleep(Duration::from_millis(100));
        if let Some(status) = daemon.child.0.try_wait()? {
            break status;
        }
    };
    drop(lock);

    assert!(status.success(), "serve exits cleanly: {status}");
    let stderr = daemon
        .stderr
        .buf
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert!(
        stderr.contains("stopped anchoring the session's last ops at exit on a signal"),
        "the signal ended the flush: {stderr}"
    );
    assert!(
        !stderr.contains("did not finish before exit"),
        "the flush did not run to its time bound: {stderr}"
    );
    Ok(())
}

/// The real daemon answers the token challenge `install` sends with the proof
/// for its own token, unauthenticated, so a client can check whose daemon holds
/// the shared port without sending its token.
#[test]
fn the_daemon_answers_the_token_challenge_with_its_own_proof()
-> Result<(), Box<dyn std::error::Error>> {
    let daemon = HttpDaemon::spawn()?;
    let url = daemon.url.replace("/mcp", "/token-proof?nonce=n0nce");
    let body = reqwest::blocking::Client::new().get(url).send()?.text()?;
    assert_eq!(body, hippius_mem_core::token_proof(&daemon.token, "n0nce"));
    assert_ne!(
        body,
        hippius_mem_core::token_proof("another-token", "n0nce")
    );
    Ok(())
}

/// Run `hippius-mem <args>` against `daemon`, from a directory with no git
/// remote, so `--repo` is exactly what the test passes.
fn cli(
    daemon: &HttpDaemon,
    args: &[&str],
) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    let port = daemon
        .url
        .strip_prefix("http://127.0.0.1:")
        .and_then(|rest| rest.split('/').next())
        .ok_or("daemon url has no port")?;
    Ok(support::binary()
        .args(args)
        .args(["--port", port])
        .current_dir(daemon.dir.path())
        .env(
            "HIPPIUS_MEM_CONFIG",
            daemon.dir.path().join("hippius-mem.toml"),
        )
        .env("HOME", daemon.dir.path())
        .stdin(Stdio::null())
        .output()?)
}

fn cli_json(
    daemon: &HttpDaemon,
    args: &[&str],
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let output = cli(daemon, args)?;
    assert!(
        output.status.success(),
        "{args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(serde_json::from_slice(&output.stdout)?)
}

/// The memory tools from a command line, end to end through the daemon: a
/// note written with `remember` is found by `recall`, opened by `get`, and its
/// history read through the generic `call`.
///
/// Catches each command sending arguments the tool does not parse, the route
/// not reaching the tool, and a result printed as anything but the tool's
/// JSON.
#[test]
fn the_cli_remembers_recalls_and_gets_through_the_daemon() -> Result<(), Box<dyn std::error::Error>>
{
    let daemon = HttpDaemon::spawn()?;

    let stored = cli_json(
        &daemon,
        &[
            "remember",
            "--type",
            "gotcha",
            "--summary",
            "quokka-cli eviction storm",
            "--body",
            "pin the group instance id",
            "--repo",
            "widget",
            "--tag",
            "path:src",
        ],
    )?;
    assert_eq!(stored["repo"], "widget");
    let id = stored["id"].as_str().ok_or("remember must return an id")?;

    let found = cli_json(
        &daemon,
        &["recall", "quokka-cli", "storm", "--repo", "widget"],
    )?;
    assert_eq!(found["pointers"][0]["id"], id, "{found}");
    let elsewhere = cli_json(&daemon, &["recall", "quokka-cli", "--repo", "gadget"])?;
    assert_eq!(elsewhere["returned"], 0, "{elsewhere}");

    let note = cli_json(&daemon, &["get", id])?;
    assert_eq!(note["body"], "pin the group instance id");
    assert_eq!(note["tags"], json!(["path:src"]));

    // A script must not take a partial answer for success.
    let partial = cli(&daemon, &["get", id, "mem_nope"])?;
    assert!(!partial.status.success());
    let printed: serde_json::Value = serde_json::from_slice(&partial.stdout)?;
    assert_eq!(printed["notes"][0]["id"], id, "{printed}");
    assert_eq!(printed["errors"][0]["id"], "mem_nope", "{printed}");

    let arguments = json!({ "id": id }).to_string();
    let history = cli_json(&daemon, &["call", "history", &arguments])?;
    assert_eq!(history["entries"][0]["kind"], "Remember", "{history}");
    Ok(())
}

/// The daemon clients read the token file `--token-file` or
/// `HIPPIUS_MEM_TOKEN_FILE` names, as `serve` does, instead of only the file
/// beside the config: a daemon started with `serve --token-file <elsewhere>`
/// was unreachable from them, and from the edit hook, which passes no flag.
#[test]
fn the_cli_and_path_notes_read_the_token_file_they_are_given()
-> Result<(), Box<dyn std::error::Error>> {
    let daemon = HttpDaemon::spawn()?;
    let elsewhere = daemon.dir.path().join("elsewhere-token");
    std::fs::rename(daemon.dir.path().join("mcp-token"), &elsewhere)?;
    let elsewhere = elsewhere.to_string_lossy().into_owned();

    let without = cli(&daemon, &["recall", "anything", "--repo", "widget"])?;
    assert!(
        !without.status.success()
            && String::from_utf8_lossy(&without.stderr).contains("no daemon token at"),
        "without the flag the default file is read: {}",
        String::from_utf8_lossy(&without.stderr)
    );
    let found = cli_json(
        &daemon,
        &[
            "recall",
            "anything",
            "--repo",
            "widget",
            "--token-file",
            &elsewhere,
        ],
    )?;
    assert_eq!(found["returned"], 0, "{found}");

    let checkout = widget_checkout(daemon.dir.path(), "checkout")?;
    let port = daemon
        .url
        .strip_prefix("http://127.0.0.1:")
        .and_then(|rest| rest.split('/').next())
        .ok_or("daemon url has no port")?;
    let output = support::binary()
        .args([
            "path-notes",
            "--port",
            port,
            "--token-file",
            &elsewhere,
            "--repo-root",
        ])
        .arg(&checkout)
        .arg("--file")
        .arg(checkout.join("src/lib.rs"))
        .env(
            "HIPPIUS_MEM_CONFIG",
            daemon.dir.path().join("hippius-mem.toml"),
        )
        .env("HOME", daemon.dir.path())
        .output()?;
    assert!(
        output.status.success(),
        "path-notes reads the named token file: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = support::binary()
        .args(["path-notes", "--port", port, "--repo-root"])
        .arg(&checkout)
        .arg("--file")
        .arg(checkout.join("src/lib.rs"))
        .env(
            "HIPPIUS_MEM_CONFIG",
            daemon.dir.path().join("hippius-mem.toml"),
        )
        .env("HOME", daemon.dir.path())
        .output()?;
    assert!(
        !output.status.success(),
        "without the flag path-notes asks the daemon with no token"
    );

    // The edit hook runs `path-notes` with neither flag; the variable is how it
    // reaches a daemon started with another token file.
    let output = support::binary()
        .args(["path-notes", "--port", port, "--repo-root"])
        .arg(&checkout)
        .arg("--file")
        .arg(checkout.join("src/lib.rs"))
        .env(
            "HIPPIUS_MEM_CONFIG",
            daemon.dir.path().join("hippius-mem.toml"),
        )
        .env("HIPPIUS_MEM_TOKEN_FILE", &elsewhere)
        .env("HOME", daemon.dir.path())
        .output()?;
    assert!(
        output.status.success(),
        "path-notes reads the token file HIPPIUS_MEM_TOKEN_FILE names: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

/// A failure is an exit status and the tool's own message, never a JSON
/// document on stdout that a script would take for a result.
#[test]
fn the_cli_reports_a_failed_or_unknown_tool() -> Result<(), Box<dyn std::error::Error>> {
    let daemon = HttpDaemon::spawn()?;

    let unknown = cli(&daemon, &["call", "nope"])?;
    assert!(!unknown.status.success());
    assert!(unknown.stdout.is_empty());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("unknown tool `nope`"));

    let bad_id = cli(&daemon, &["get", "not-an-id"])?;
    assert!(!bad_id.status.success());
    assert!(bad_id.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&bad_id.stderr).contains("invalid id"),
        "{}",
        String::from_utf8_lossy(&bad_id.stderr)
    );
    Ok(())
}

/// A note's history, saved from the daemon, verifies offline, and stops
/// verifying when one op hash in the file is changed.
///
/// The file is the real `history` output, so this also catches the tool's
/// result and `verify-history`'s reader drifting apart. Sixteen writes reach
/// the default anchor threshold, which gives the first note's op a proof.
#[test]
fn a_saved_history_verifies_offline_until_it_is_tampered_with()
-> Result<(), Box<dyn std::error::Error>> {
    let daemon = HttpDaemon::spawn()?;
    let mut first = None;
    for i in 0..16 {
        let summary = format!("zebra{i} quokka{i} ibis{i} note");
        let stored = cli_json(
            &daemon,
            &[
                "remember",
                "--type",
                "reference",
                "--summary",
                &summary,
                "--repo",
                "global",
                "--body",
                "b",
                "--force",
            ],
        )?;
        first.get_or_insert(stored["id"].as_str().ok_or("no id")?.to_owned());
    }
    let id = first.ok_or("no note was written")?;
    let arguments = json!({ "id": id }).to_string();
    let history = cli(&daemon, &["call", "history", &arguments])?;
    assert!(history.status.success());
    let saved = daemon.dir.path().join("history.json");
    std::fs::write(&saved, &history.stdout)?;

    let verify = |path: &std::path::Path| {
        support::binary()
            .arg("verify-history")
            .arg(path)
            // No config and an empty home: the check reads only its input.
            .env_remove("HIPPIUS_MEM_CONFIG")
            .env("HOME", daemon.dir.path().join("nowhere"))
            .output()
    };
    let intact = verify(&saved)?;
    let report = String::from_utf8_lossy(&intact.stdout);
    assert!(intact.status.success(), "{report}");
    assert!(
        report.contains("1 proofs valid, 0 ops pending, 0 proofs invalid"),
        "{report}"
    );
    assert!(report.contains("recorded locally"), "{report}");

    let mut document: serde_json::Value = serde_json::from_slice(&history.stdout)?;
    let op_hash = document["entries"][0]["op_hash"]
        .as_str()
        .ok_or("no op_hash")?;
    let flipped = if op_hash.starts_with('0') { "1" } else { "0" };
    document["entries"][0]["op_hash"] = json!(format!("{flipped}{}", &op_hash[1..]));
    let tampered = daemon.dir.path().join("tampered.json");
    std::fs::write(&tampered, document.to_string())?;
    let rejected = verify(&tampered)?;
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stdout).contains("INVALID"));
    Ok(())
}

/// Run `hippius-mem <args>` against `daemon` from `cwd`, with `stdin` piped in.
fn cli_with_stdin(
    daemon: &HttpDaemon,
    cwd: &std::path::Path,
    args: &[&str],
    stdin: &str,
) -> Result<std::process::Output, Box<dyn std::error::Error>> {
    use std::io::Write as _;

    let port = daemon
        .url
        .strip_prefix("http://127.0.0.1:")
        .and_then(|rest| rest.split('/').next())
        .ok_or("daemon url has no port")?;
    let mut child = support::binary()
        .args(args)
        .args(["--port", port])
        .current_dir(cwd)
        .env(
            "HIPPIUS_MEM_CONFIG",
            daemon.dir.path().join("hippius-mem.toml"),
        )
        .env("HOME", daemon.dir.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or("child stdin was not piped")?
        .write_all(stdin.as_bytes())?;
    Ok(child.wait_with_output()?)
}

/// `remember` reads its body from stdin and takes its scope from the
/// checkout it runs in; `call <tool> -` reads its JSON from stdin. Outside a
/// repository `remember` refuses to guess a scope, and an empty stdin is not
/// stored as an empty note.
///
/// Catches the two defaults a script relies on going wrong silently: a note
/// written team-wide because of where a shell was, and an empty body stored
/// because stdin was `/dev/null`.
#[test]
fn the_cli_takes_the_body_from_stdin_and_the_scope_from_the_checkout()
-> Result<(), Box<dyn std::error::Error>> {
    let daemon = HttpDaemon::spawn()?;
    let checkout = widget_checkout(daemon.dir.path(), "widget")?;
    let remember = [
        "remember",
        "--type",
        "gotcha",
        "--summary",
        "quokka-stdin note",
    ];

    let stored = cli_with_stdin(&daemon, &checkout, &remember, "body from a pipe\n")?;
    assert!(
        stored.status.success(),
        "{}",
        String::from_utf8_lossy(&stored.stderr)
    );
    let stored: serde_json::Value = serde_json::from_slice(&stored.stdout)?;
    assert_eq!(stored["repo"], "widget");
    let id = stored["id"].as_str().ok_or("no id")?;

    let arguments = json!({ "id": id }).to_string();
    let got = cli_with_stdin(&daemon, &checkout, &["call", "get", "-"], &arguments)?;
    let got: serde_json::Value = serde_json::from_slice(&got.stdout)?;
    assert_eq!(got["body"], "body from a pipe\n");

    // `--body -` is stdin too, as `call <tool> -` is: it must not store a dash.
    let dashed = cli_with_stdin(
        &daemon,
        &checkout,
        &[
            "remember",
            "--type",
            "gotcha",
            "--summary",
            "zebra-dash note",
            "--body",
            "-",
        ],
        "body through a dash",
    )?;
    let dashed: serde_json::Value = serde_json::from_slice(&dashed.stdout)?;
    let arguments = json!({ "id": dashed["id"] }).to_string();
    let got = cli_with_stdin(&daemon, &checkout, &["call", "get", "-"], &arguments)?;
    let got: serde_json::Value = serde_json::from_slice(&got.stdout)?;
    assert_eq!(got["body"], "body through a dash");

    let outside = cli_with_stdin(&daemon, daemon.dir.path(), &remember, "body\n")?;
    assert!(!outside.status.success());
    assert!(String::from_utf8_lossy(&outside.stderr).contains("pass --repo"));

    let empty = cli_with_stdin(&daemon, &checkout, &remember, "")?;
    assert!(!empty.status.success());
    assert!(String::from_utf8_lossy(&empty.stderr).contains("empty"));
    Ok(())
}

/// With no daemon the commands fail and say why; they do not fall back to
/// building a store of their own.
#[test]
fn the_cli_says_so_when_there_is_no_daemon() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    write_token(dir.path().join("mcp-token"), TOKEN)?;
    let port = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    let output = support::binary()
        .args(["recall", "anything", "--port", &port.to_string()])
        .current_dir(dir.path())
        .env("HIPPIUS_MEM_CONFIG", dir.path().join("hippius-mem.toml"))
        .env("HOME", dir.path())
        .stdin(Stdio::null())
        .output()?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("no hippius-mem daemon"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

/// `taste set` creates the `comments` profile from stdin; replacing it without
/// `--expected-version` is then refused, and with the version the create
/// returned it succeeds (writing the same body back, so later assertions are
/// unaffected).
fn set_comments_then_replace_only_with_version(
    daemon: &HttpDaemon,
    checkout: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let created = cli_with_stdin(
        daemon,
        checkout,
        &["taste", "set", "comments", "--summary", "Comment rules"],
        "- Explain why, not what\n",
    )?;
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let created: serde_json::Value = serde_json::from_slice(&created.stdout)?;
    let version = created["profile"]["version"]
        .as_str()
        .ok_or("set returned no version")?;
    let blind = cli_with_stdin(
        daemon,
        checkout,
        &["taste", "set", "comments"],
        "- Clobbered\n",
    )?;
    assert!(!blind.status.success());
    assert!(
        String::from_utf8_lossy(&blind.stderr).contains("--expected-version"),
        "{}",
        String::from_utf8_lossy(&blind.stderr)
    );
    let versioned = cli_with_stdin(
        daemon,
        checkout,
        &["taste", "set", "comments", "--expected-version", version],
        "- Explain why, not what\n",
    )?;
    assert!(
        versioned.status.success(),
        "{}",
        String::from_utf8_lossy(&versioned.stderr)
    );
    Ok(())
}

/// End-to-end CLI + daemon test for `hippius-mem taste`: `append`, `get`,
/// `list`, `set` from stdin, and `for-file` (with and without
/// `--skip-cross-cutting`) all round-trip through the live `serve` binary.
#[test]
fn the_cli_taste_round_trips_and_for_file_injects_through_the_daemon()
-> Result<(), Box<dyn std::error::Error>> {
    let daemon = HttpDaemon::spawn()?;
    let checkout = widget_checkout(daemon.dir.path(), "widget")?;
    let root = checkout.to_string_lossy().into_owned();
    let rs_file = checkout.join("src/lib.rs").to_string_lossy().into_owned();

    // Append a global Rust taste rule and a cross-cutting Comments rule.
    let app_rs = cli_with_stdin(
        &daemon,
        &checkout,
        &[
            "taste",
            "append",
            "rs",
            "--section",
            "Types",
            "Prefer enums over bool flags",
        ],
        "",
    )?;
    assert!(
        app_rs.status.success(),
        "{}",
        String::from_utf8_lossy(&app_rs.stderr)
    );
    let app_rs_json: serde_json::Value = serde_json::from_slice(&app_rs.stdout)?;
    assert_eq!(app_rs_json["created"], true);
    assert_eq!(app_rs_json["profile"]["topic"], "rust");
    assert_eq!(app_rs_json["profile"]["repo"], "global");

    set_comments_then_replace_only_with_version(&daemon, &checkout)?;

    // `taste list` returns both profiles.
    let listed = cli_with_stdin(&daemon, &checkout, &["taste", "list"], "")?;
    assert!(listed.status.success());
    let listed_json: serde_json::Value = serde_json::from_slice(&listed.stdout)?;
    assert_eq!(listed_json["profiles"].as_array().map(Vec::len), Some(2));

    // `taste get --file` resolves rust + comments.
    let got = cli_with_stdin(
        &daemon,
        &checkout,
        &["taste", "get", "--file", "src/lib.rs"],
        "",
    )?;
    assert!(got.status.success());
    let got_json: serde_json::Value = serde_json::from_slice(&got.stdout)?;
    assert_eq!(got_json["detected_language"], "rust");
    assert_eq!(got_json["profiles"].as_array().map(Vec::len), Some(2));

    // `taste for-file` prints both rust and cross-cutting rules;
    // `--skip-cross-cutting` prints only rust.
    let for_file = cli_with_stdin(
        &daemon,
        &checkout,
        &[
            "taste",
            "for-file",
            "--repo-root",
            &root,
            "--file",
            &rs_file,
        ],
        "",
    )?;
    assert!(
        for_file.status.success(),
        "{}",
        String::from_utf8_lossy(&for_file.stderr)
    );
    let rendered = String::from_utf8(for_file.stdout)?;
    assert!(
        rendered.contains("Prefer enums over bool flags"),
        "{rendered}"
    );
    assert!(rendered.contains("Explain why, not what"), "{rendered}");

    let lang_only = cli_with_stdin(
        &daemon,
        &checkout,
        &[
            "taste",
            "for-file",
            "--repo-root",
            &root,
            "--file",
            &rs_file,
            "--skip-cross-cutting",
        ],
        "",
    )?;
    assert!(lang_only.status.success());
    let rendered_lang_only = String::from_utf8(lang_only.stdout)?;
    assert!(
        rendered_lang_only.contains("Prefer enums over bool flags"),
        "{rendered_lang_only}"
    );
    assert!(
        !rendered_lang_only.contains("Explain why, not what"),
        "{rendered_lang_only}"
    );
    Ok(())
}
