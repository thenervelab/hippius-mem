//! User-level service that keeps `hippius-mem serve` running.
//!
//! Streamable-HTTP MCP clients (Claude / Grok / Codex / Cursor / VS Code) are
//! registered against a loopback MCP URL. That URL is only useful if one
//! long-lived process is listening, so `install` writes a per-user service (a
//! macOS Launch Agent, systemd user unit on Linux) and best-effort starts it.
//! Uninstall reverses both. Windows has no user-service unit writer: `install`
//! still writes the HTTP MCP entry and tells the operator to run `hippius-mem serve`.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::Context;

use super::mcp::{
    DEFAULT_HTTP_PORT, McpLaunch, health_response_is_ours, token_proof_body, token_proof_request,
};

/// Label / unit name. Stable so a re-install updates rather than duplicates.
const SERVICE_NAME: &str = "ai.hippius.mem";

const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const HEALTH_WAIT: Duration = Duration::from_secs(8);
const HEALTH_POLL: Duration = Duration::from_millis(100);
/// How long a restart waits for the old daemon to let go of the port and of
/// its launchd label. A stopping daemon drains connections and tool calls for
/// up to 10 s and then flushes reinforcements for up to 4 s, so the wait must
/// outlast both, or the new job starts while the old one still holds the port.
const STOP_WAIT: Duration = Duration::from_secs(25);

/// Write the user service and start it. Returns `Ok` only when `/health`
/// answers on the default loopback port and the daemon there proves it holds
/// `token`, so `install` can refuse to rewrite working stdio MCP entries onto a
/// dead URL or another user's daemon.
///
/// # Errors
///
/// Returns an error if the unit file cannot be written, the service command
/// fails, the daemon never becomes healthy, or it does not hold `token`.
pub(crate) fn install_and_start(
    home: &Path,
    launch: &McpLaunch,
    token: &str,
) -> anyhow::Result<()> {
    // Before anything is written: the clean-up below would remove the unit this
    // home may already have.
    refuse_another_homes_service(home)?;
    write_unit(home, launch)?;

    let started = start(home).and_then(|()| require_daemon_holds_token(DEFAULT_HTTP_PORT, token));
    if started.is_err() {
        // A unit that cannot come up must not stay behind: launchd / systemd
        // would respawn it at every login (and on every non-zero exit) for a
        // URL no client was pointed at.
        let _ = uninstall(home);
    }
    started
}

/// Whether the `serve` user service is installed, not running from another
/// home's unit, and the daemon on its port proves it holds this user's token.
/// `/health` alone is answered by any user's daemon on the shared loopback port.
pub(crate) fn installed_and_running(home: &Path) -> bool {
    unit_path(home).exists()
        && another_homes_unit(home).is_none()
        && this_users_token(home)
            .is_some_and(|token| require_daemon_holds_token(DEFAULT_HTTP_PORT, &token).is_ok())
}

/// Whether the `serve` user service is installed and a daemon answers
/// `/health` on its port, but does not prove it holds this user's token (an
/// older daemon without `/token-proof`, one started with another token file,
/// or another user's): `self-update` leaves it alone and says so.
pub(crate) fn installed_but_unproven(home: &Path) -> bool {
    unit_path(home).exists()
        && loopback_health_ok(DEFAULT_HTTP_PORT)
        && !installed_and_running(home)
}

/// The token this user's daemon serves, when it can be read.
#[cfg(feature = "http-mcp")]
fn this_users_token(home: &Path) -> Option<String> {
    let env_token = std::env::var_os("HIPPIUS_MEM_TOKEN_FILE").is_some_and(|v| !v.is_empty());
    let env_cfg = std::env::var_os("HIPPIUS_MEM_CONFIG").is_some_and(|v| !v.is_empty());
    let path = if !env_token
        && !env_cfg
        && let Some(UnitConfig::Path(cfg)) = unit_config_path(home)
    {
        super::mcp::default_token_path(&cfg)
    } else {
        crate::http_mcp::default_token_path_from_env()
    };
    super::mcp::read_token_file(&path).ok()
}

/// Without `http-mcp` this binary runs no daemon.
#[cfg(not(feature = "http-mcp"))]
const fn this_users_token(_home: &Path) -> Option<String> {
    None
}

/// Restart the installed `serve` user service so it runs the binary now on
/// disk, and wait for it to answer `/health`.
///
/// # Errors
///
/// Returns an error if the service command fails or the daemon does not
/// become healthy again.
pub(crate) fn restart(home: &Path) -> anyhow::Result<()> {
    start(home)
}

/// Stop the user service if it is loaded and remove the unit file.
///
/// # Errors
///
/// Returns an error only if a present unit file cannot be removed.
pub(crate) fn uninstall(home: &Path) -> anyhow::Result<()> {
    let _ = stop(home);
    let path = unit_path(home);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("removing {} failed", path.display())),
    }
}

/// [`write_unit`] for other modules' tests, which need an installed unit
/// without starting a service.
#[cfg(test)]
pub(crate) fn write_unit_for_test(home: &Path, launch: &McpLaunch) -> anyhow::Result<()> {
    write_unit(home, launch)
}

fn write_unit(home: &Path, launch: &McpLaunch) -> anyhow::Result<()> {
    let path = unit_path(home);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {} failed", parent.display()))?;
    }
    precreate_private_log(&err_log_path(home, launch))?;
    let body = unit_body(home, launch);
    super::atomic::atomic_write(&path, body.as_bytes())
}

/// The config file the installed `serve` unit pins with `HIPPIUS_MEM_CONFIG`:
/// `None` when no unit is installed, it cannot be read, or it carries no such
/// setting in the form [`unit_body`] writes (a hand-edited unit).
///
/// For `doctor`, which compares it with the file this shell resolves: the
/// daemon pins its config, while hooks and bare commands find theirs through
/// the lookup, so a custom path in the unit may be one they never see. Only
/// this module's own writer format is read, the inverse of its escaping.
pub(crate) fn unit_config_path(home: &Path) -> Option<UnitConfig> {
    let body = read_small_regular_file(&unit_path(home), MAX_UNIT_BYTES)?;
    pinned_config_in(&body, cfg!(target_os = "macos"))
}

/// What the installed unit says about `HIPPIUS_MEM_CONFIG`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UnitConfig {
    /// The file the unit pins.
    Path(std::path::PathBuf),
    /// The value holds a systemd `%` specifier this module never writes: the
    /// unit was edited by hand, and the path it expands to is unknown here.
    HandEdited,
}

/// Largest unit file [`unit_config_path`] reads; the units this module writes
/// are well under 2 KiB.
const MAX_UNIT_BYTES: u64 = 64 * 1024;

/// The contents of `path` when it is a regular file (after following links)
/// of at most `cap` bytes, else `None`. Checked before opening, so a link to a
/// FIFO or a device never blocks the read, and read through the cap, so a
/// file that grows meanwhile cannot make it unbounded.
fn read_small_regular_file(path: &Path, cap: u64) -> Option<String> {
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > cap {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut body = String::new();
    file.take(cap.saturating_add(1))
        .read_to_string(&mut body)
        .ok()?;
    (u64::try_from(body.len()).ok()? <= cap).then_some(body)
}

/// The `HIPPIUS_MEM_CONFIG` value in a unit body [`macos_plist`] (`macos`) or
/// [`systemd_unit`] wrote, unescaped. For systemd the LAST matching
/// `Environment=` line wins, as it does for systemd itself, and CRLF line ends
/// are tolerated.
fn pinned_config_in(body: &str, macos: bool) -> Option<UnitConfig> {
    if macos {
        let after_key = body.split_once("<key>HIPPIUS_MEM_CONFIG</key>")?.1;
        let value = after_key
            .split_once("<string>")?
            .1
            .split_once("</string>")?
            .0;
        Some(UnitConfig::Path(std::path::PathBuf::from(
            value
                .replace("&quot;", "\"")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&"),
        )))
    } else {
        let quoted = body
            .lines()
            .rev()
            .find_map(|line| {
                line.trim_end_matches('\r')
                    .strip_prefix("Environment=\"HIPPIUS_MEM_CONFIG=")
            })?
            .strip_suffix('"')?;
        let mut value = String::with_capacity(quoted.len());
        let mut chars = quoted.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => value.extend(chars.next()),
                '%' => match chars.next() {
                    Some('%') => value.push('%'),
                    _ => return Some(UnitConfig::HandEdited),
                },
                other => value.push(other),
            }
        }
        Some(UnitConfig::Path(std::path::PathBuf::from(value)))
    }
}

/// Create the daemon's stderr log readable by this user only, before the
/// service manager opens it with its own default mode. An existing log is
/// narrowed to 0600. Anything but a regular file there (a symlink) is left
/// alone: the daemon reports it when it starts.
fn precreate_private_log(path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {} failed", parent.display()))?;
    }
    if std::fs::symlink_metadata(path).is_ok_and(|meta| !meta.file_type().is_file()) {
        return Ok(());
    }
    let mut options = std::fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options
        .open(path)
        .with_context(|| format!("creating {} failed", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("making {} private failed", path.display()))?;
    }
    drop(file);
    Ok(())
}

/// Where the user service sends the daemon's stderr.
fn err_log_path(home: &Path, launch: &McpLaunch) -> std::path::PathBuf {
    launch
        .config_path
        .parent()
        .map_or_else(|| home.join(".config/hippius-mem"), Path::to_path_buf)
        .join("serve.err.log")
}

fn unit_path(home: &Path) -> std::path::PathBuf {
    if cfg!(target_os = "macos") {
        home.join("Library/LaunchAgents")
            .join(format!("{SERVICE_NAME}.plist"))
    } else {
        home.join(".config/systemd/user")
            .join(format!("{SERVICE_NAME}.service"))
    }
}

fn unit_body(home: &Path, launch: &McpLaunch) -> String {
    let err_log = err_log_path(home, launch);
    if cfg!(target_os = "macos") {
        macos_plist(
            &launch.command,
            &launch.config_path.to_string_lossy(),
            &err_log.to_string_lossy(),
        )
    } else {
        systemd_unit(
            &launch.command,
            &launch.config_path.to_string_lossy(),
            &err_log.to_string_lossy(),
        )
    }
}

fn macos_plist(command: &str, config_path: &str, err_log: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{SERVICE_NAME}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string>
    <string>serve</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HIPPIUS_MEM_CONFIG</key>
    <string>{}</string>
    <key>RUST_LOG</key>
    <string>warn</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>StandardOutPath</key>
  <string>/dev/null</string>
  <key>StandardErrorPath</key>
  <string>{}</string>
</dict>
</plist>
"#,
        xml_escape(command),
        xml_escape(config_path),
        xml_escape(err_log),
    )
}

fn systemd_unit(command: &str, config_path: &str, err_log: &str) -> String {
    format!(
        "[Unit]\n\
         Description=Hippius Memory MCP daemon\n\
         \n\
         [Service]\n\
         ExecStart={command} serve\n\
         Environment={environment}\n\
         Environment=\"RUST_LOG=warn\"\n\
         Restart=on-failure\n\
         StandardOutput=null\n\
         StandardError=append:{err_log}\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n",
        command = systemd_quote(command, SystemdField::ExecStart),
        environment = systemd_quote(
            &format!("HIPPIUS_MEM_CONFIG={config_path}"),
            SystemdField::Environment
        ),
        err_log = err_log.replace('%', "%%"),
    )
}

/// Which unit-file setting a value is quoted for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SystemdField {
    /// `ExecStart=`: `$` additionally starts environment expansion.
    ExecStart,
    /// `Environment=`: no `$` expansion.
    Environment,
}

/// Double-quote `value` for a systemd unit so a path with a space (a home
/// directory like `/home/Jane Doe`) stays ONE word instead of splitting the
/// binary path from its tail. `%` is a specifier everywhere in a unit file.
fn systemd_quote(value: &str, field: SystemdField) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for ch in value.chars() {
        match (ch, field) {
            ('\\', _) => quoted.push_str("\\\\"),
            ('"', _) => quoted.push_str("\\\""),
            ('%', _) => quoted.push_str("%%"),
            ('$', SystemdField::ExecStart) => quoted.push_str("$$"),
            (other, _) => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The unit file the login service is loaded from, when that is another home's.
///
/// The service has one fixed name per user, but `HOME` can point elsewhere (a
/// test, a second profile): stopping or replacing the service by its name alone
/// would act on the one the user relies on. A service whose unit file is gone
/// belongs to nobody.
fn another_homes_unit(home: &Path) -> Option<PathBuf> {
    let output = if cfg!(target_os = "macos") {
        let label = format!("gui/{}/{SERVICE_NAME}", user_id().ok()?);
        Command::new("launchctl").args(["print", &label]).output()
    } else if cfg!(target_os = "linux") {
        let unit = format!("{SERVICE_NAME}.service");
        Command::new("systemctl")
            .args(["--user", "show", "-p", "FragmentPath", &unit])
            .output()
    } else {
        return None;
    };
    let loaded = loaded_unit(&String::from_utf8_lossy(&output.ok()?.stdout))?;
    // Resolves links, and fails for a unit file that is gone.
    let loaded = loaded.canonicalize().ok()?;
    (unit_path(home).canonicalize().ok().as_ref() != Some(&loaded)).then_some(loaded)
}

/// The login service runs from another home's unit, so nothing was changed.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct AnotherHomesService(String);

/// Fail with [`AnotherHomesService`] when the login service is another home's.
fn refuse_another_homes_service(home: &Path) -> anyhow::Result<()> {
    match another_homes_unit(home) {
        Some(other) => Err(AnotherHomesService(left_alone(&other)).into()),
        None => Ok(()),
    }
}

/// Says that the service loaded from `other` was not touched, and how to stop it.
fn left_alone(other: &Path) -> String {
    let stop = if cfg!(target_os = "macos") {
        format!("launchctl bootout gui/$(id -u)/{SERVICE_NAME}")
    } else {
        format!("systemctl --user disable --now {SERVICE_NAME}.service")
    };
    format!(
        "the {SERVICE_NAME} login service is already set up from {}, for another home directory, \
         and was left alone; if that home is no longer used, stop it with `{stop}` and run \
         install again",
        other.display()
    )
}

/// The unit file named by `launchctl print` (`path = …`) or `systemctl show`
/// (`FragmentPath=…`).
fn loaded_unit(description: &str) -> Option<PathBuf> {
    description
        .lines()
        .map(str::trim)
        .find_map(|line| {
            line.strip_prefix("path = ")
                .or_else(|| line.strip_prefix("FragmentPath="))
        })
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
}

fn start(home: &Path) -> anyhow::Result<()> {
    refuse_another_homes_service(home)?;
    if cfg!(target_os = "macos") {
        let path = unit_path(home);
        let uid = user_id()?;
        let domain = format!("gui/{uid}");
        let label = format!("{domain}/{SERVICE_NAME}");
        // bootout is best-effort: a first install has nothing loaded.
        let _ = quiet(Command::new("launchctl").args(["bootout", &label])).status();
        // Wait for a SIGTERM'd occupant to drop /health so the new job does
        // not see AddrInUse, exit 0, then leave the port empty.
        let _ = wait_for_health(DEFAULT_HTTP_PORT, false, STOP_WAIT);
        // `launchctl bootout` tears down asynchronously: even after `/health`
        // closes, launchd keeps the label registered while `flush_on_exit`
        // finishes, and `bootstrap` fails with exit status 5 (EIO) until
        // `launchctl print <label>` stops finding the old job.
        wait_for_launchd_unload(&label, STOP_WAIT);
        let bootstrap = || {
            Command::new("launchctl")
                .args(["bootstrap", &domain, &path.to_string_lossy()])
                .status()
                .context("launchctl bootstrap failed to start")
        };
        let mut status = bootstrap()?;
        if !status.success() {
            // An old job slower than `STOP_WAIT` to unload: wait once more.
            wait_for_launchd_unload(&label, STOP_WAIT);
            status = bootstrap()?;
        }
        if !status.success() {
            anyhow::bail!("launchctl bootstrap exited {status}");
        }
    } else if cfg!(target_os = "linux") {
        let unit = format!("{SERVICE_NAME}.service");
        let reload = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status()
            .context("systemctl --user daemon-reload failed")?;
        if !reload.success() {
            anyhow::bail!("systemctl --user daemon-reload exited {reload}");
        }
        let enable = Command::new("systemctl")
            .args(["--user", "enable", "--now", &unit])
            .status()
            .context("systemctl --user enable failed to start")?;
        if !enable.success() {
            anyhow::bail!("systemctl --user enable exited {enable}");
        }
        // `enable --now` is a no-op when the unit is already running; restart
        // picks up the binary `install` just wrote.
        let restart = Command::new("systemctl")
            .args(["--user", "restart", &unit])
            .status()
            .context("systemctl --user restart failed")?;
        if !restart.success() {
            anyhow::bail!("systemctl --user restart exited {restart}");
        }
    } else {
        anyhow::bail!("no user-service writer on this OS; run `hippius-mem serve`");
    }
    if !wait_for_health(DEFAULT_HTTP_PORT, true, HEALTH_WAIT) {
        anyhow::bail!(
            "hippius-mem serve did not become healthy on 127.0.0.1:{DEFAULT_HTTP_PORT} \
             within {}s",
            HEALTH_WAIT.as_secs()
        );
    }
    Ok(())
}

/// Poll `/health` until it matches `want_ok` or `budget` elapses.
fn wait_for_health(port: u16, want_ok: bool, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    loop {
        if loopback_health_ok(port) == want_ok {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(HEALTH_POLL);
    }
}

/// Poll `launchctl print <label>` until launchd finishes unloading the prior
/// job after `bootout`, or `budget` elapses.
fn wait_for_launchd_unload(label: &str, budget: Duration) {
    let deadline = Instant::now() + budget;
    loop {
        let still_loaded = quiet(Command::new("launchctl").args(["print", label]))
            .status()
            .is_ok_and(|status| status.success());
        if !still_loaded || Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(HEALTH_POLL);
    }
}

/// Fail unless the daemon on `port` holds this user's `token`.
///
/// `/health` is unauthenticated, and the port is one fixed loopback port for
/// every user of the host, so on a shared host another user's daemon answers
/// it too. Wiring this user's clients to it would send their bearer token and
/// every tool call to that user's process. The daemon instead answers a fresh
/// nonce with [`hippius_mem_core::token_proof`], which only a holder of the
/// token can compute, and the token itself never leaves this process.
fn require_daemon_holds_token(port: u16, token: &str) -> anyhow::Result<()> {
    let nonce = hippius_mem_core::Ulid::new().to_string();
    match loopback_token_proof(port, &nonce) {
        Some(proof) if proof == hippius_mem_core::token_proof(token, &nonce) => Ok(()),
        Some(_) => anyhow::bail!(
            "the process on 127.0.0.1:{port} does not hold this user's token: another \
             hippius-mem serve (another user's, or one started from another config) holds the \
             port; stop it, or keep this user's clients on stdio"
        ),
        None => anyhow::bail!(
            "the process on 127.0.0.1:{port} did not answer the token challenge (an older \
             hippius-mem serve, or not hippius-mem)"
        ),
    }
}

/// The body the daemon on `port` answers `GET /token-proof?nonce=` with, when
/// it answers 200; `None` otherwise.
fn loopback_token_proof(port: u16, nonce: &str) -> Option<String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, HEALTH_PROBE_TIMEOUT).ok()?;
    let _ = stream.set_read_timeout(Some(HEALTH_PROBE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HEALTH_PROBE_TIMEOUT));
    stream
        .write_all(token_proof_request(port, nonce).as_bytes())
        .ok()?;
    let mut buf = Vec::new();
    let _ = std::io::Read::take(&mut stream, 4096).read_to_end(&mut buf);
    token_proof_body(&buf)
}

/// Unauthenticated GET `/health` on the default loopback MCP port.
fn loopback_health_ok(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, HEALTH_PROBE_TIMEOUT) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(HEALTH_PROBE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HEALTH_PROBE_TIMEOUT));
    let req =
        format!("GET /health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = Vec::new();
    let _ = std::io::Read::take(&mut stream, 4096).read_to_end(&mut buf);
    health_response_is_ours(&buf)
}

fn stop(home: &Path) -> anyhow::Result<()> {
    if let Some(other) = another_homes_unit(home) {
        tracing::warn!("{}", left_alone(&other));
        return Ok(());
    }
    if cfg!(target_os = "macos") {
        let uid = user_id()?;
        let label = format!("gui/{uid}/{SERVICE_NAME}");
        let _ = quiet(Command::new("launchctl").args(["bootout", &label])).status();
        Ok(())
    } else if cfg!(target_os = "linux") {
        let _ = quiet(Command::new("systemctl").args([
            "--user",
            "disable",
            "--now",
            &format!("{SERVICE_NAME}.service"),
        ]))
        .status();
        Ok(())
    } else {
        Ok(())
    }
}

/// Silence a best-effort service command. `install` now retires the daemon
/// whenever no client uses it, so stopping a service that was never loaded is
/// routine, and launchctl's "Boot-out failed: 3: No such process" on the
/// operator's terminal would read as an install failure.
fn quiet(command: &mut Command) -> &mut Command {
    command
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
}

fn user_id() -> anyhow::Result<u32> {
    // `$UID` is not POSIX-guaranteed (bash sets it; dash does not), so `id -u`
    // is the portable userspace answer without pulling libc / unsafe.
    if let Ok(uid) = std::env::var("UID")
        && let Ok(parsed) = uid.parse()
    {
        return Ok(parsed);
    }
    let output = Command::new("id")
        .arg("-u")
        .output()
        .context("running `id -u` to resolve the launchctl domain")?;
    if !output.status.success() {
        anyhow::bail!("`id -u` exited {}", output.status);
    }
    let stdout = String::from_utf8(output.stdout).context("`id -u` stdout was not UTF-8")?;
    stdout
        .trim()
        .parse()
        .with_context(|| format!("`id -u` printed {stdout:?}, not a uid"))
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests assert on fixtures where construction cannot fail"
    )]

    use std::path::PathBuf;

    use super::{
        SERVICE_NAME, SystemdField, loaded_unit, loopback_health_ok, macos_plist,
        require_daemon_holds_token, systemd_quote, systemd_unit, unit_path, xml_escape,
    };
    use crate::setup::mcp::HEALTH_BODY;
    use crate::setup::mcp::McpLaunch;

    #[test]
    fn macos_plist_runs_serve_with_config_and_does_not_restart_on_success() {
        let body = macos_plist(
            "/opt/hippius-mem",
            "/cfg/hippius-mem.toml",
            "/cfg/serve.err.log",
        );
        assert!(body.contains("<string>serve</string>"));
        assert!(body.contains("/opt/hippius-mem"));
        assert!(body.contains("HIPPIUS_MEM_CONFIG"));
        assert!(body.contains("/cfg/hippius-mem.toml"));
        assert!(body.contains("<key>RUST_LOG</key>\n    <string>warn</string>"));
        assert!(body.contains("<key>StandardOutPath</key>\n  <string>/dev/null</string>"));
        assert!(
            body.contains("<key>StandardErrorPath</key>\n  <string>/cfg/serve.err.log</string>")
        );
        assert!(
            body.contains("SuccessfulExit"),
            "KeepAlive must not respawn an exit-0 already-running serve: {body}"
        );
        assert!(body.contains(SERVICE_NAME));
    }

    #[test]
    fn systemd_unit_restarts_on_failure_only() {
        let body = systemd_unit(
            "/opt/hippius-mem",
            "/cfg/hippius-mem.toml",
            "/cfg/serve.err.log",
        );
        assert!(body.contains("ExecStart=\"/opt/hippius-mem\" serve"));
        assert!(body.contains("Restart=on-failure"));
        assert!(body.contains("Environment=\"HIPPIUS_MEM_CONFIG=/cfg/hippius-mem.toml\""));
        assert!(body.contains("Environment=\"RUST_LOG=warn\""));
    }

    #[test]
    fn systemd_unit_keeps_a_spaced_binary_path_one_word() {
        let body = systemd_unit(
            "/home/Jane Doe/.local/bin/hippius-mem",
            "/home/Jane Doe/.config/hippius-mem/hippius-mem.toml",
            "/home/Jane Doe/.config/hippius-mem/serve.err.log",
        );

        assert!(
            body.contains("ExecStart=\"/home/Jane Doe/.local/bin/hippius-mem\" serve"),
            "an unquoted path would exec `/home/Jane`: {body}"
        );
    }

    #[test]
    fn systemd_quote_escapes_specifiers_and_expansion() {
        assert_eq!(
            systemd_quote("a\"b\\c%d$e", SystemdField::ExecStart),
            "\"a\\\"b\\\\c%%d$$e\""
        );
        assert_eq!(systemd_quote("K=$v", SystemdField::Environment), "\"K=$v\"");
    }

    /// The config path read back from a unit is exactly the one each writer
    /// was given, escaping included.
    #[test]
    fn the_pinned_config_path_round_trips_through_both_unit_writers() {
        for path in [
            "/home/Jane Doe/cfg & co/mem%.toml",
            "/a/\"q\"\\b<c>.toml",
            "/plain.toml",
        ] {
            let plist = macos_plist("/bin/hippius-mem", path, "/tmp/err.log");
            let want = Some(super::UnitConfig::Path(PathBuf::from(path)));
            assert_eq!(super::pinned_config_in(&plist, true), want);
            let unit = systemd_unit("/bin/hippius-mem", path, "/tmp/err.log");
            assert_eq!(super::pinned_config_in(&unit, false), want);
        }
        assert_eq!(super::pinned_config_in("[Service]\n", false), None);
    }

    /// systemd reads the last assignment of a variable, so does this; CRLF
    /// line ends are tolerated; a `%` specifier (never written here) marks a
    /// hand-edited unit whose path is not reported.
    #[test]
    fn the_systemd_pin_is_the_last_line_and_a_specifier_is_hand_edited() {
        let unit = "[Service]\r\nEnvironment=\"HIPPIUS_MEM_CONFIG=/first.toml\"\r\n\
                    Environment=\"HIPPIUS_MEM_CONFIG=/second.toml\"\r\n";
        assert_eq!(
            super::pinned_config_in(unit, false),
            Some(super::UnitConfig::Path(PathBuf::from("/second.toml")))
        );
        let edited = "[Service]\nEnvironment=\"HIPPIUS_MEM_CONFIG=%h/.config/mem.toml\"\n";
        assert_eq!(
            super::pinned_config_in(edited, false),
            Some(super::UnitConfig::HandEdited)
        );
    }

    /// The unit is read only when it is a small regular file: a FIFO (which
    /// would block an open), a directory and an oversized file all read as
    /// absent, also through a link.
    #[cfg(unix)]
    #[test]
    fn only_a_small_regular_unit_file_is_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let small = dir.path().join("small");
        std::fs::write(&small, "unit").expect("write");
        assert_eq!(
            super::read_small_regular_file(&small, 16).as_deref(),
            Some("unit")
        );
        let big = dir.path().join("big");
        std::fs::write(&big, vec![b'x'; 17]).expect("write");
        assert_eq!(super::read_small_regular_file(&big, 16), None);
        assert_eq!(super::read_small_regular_file(dir.path(), 16), None);
        let fifo = dir.path().join("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo runs");
        assert!(made.success());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&fifo, &link).expect("symlink");
        assert_eq!(super::read_small_regular_file(&fifo, 16), None);
        assert_eq!(super::read_small_regular_file(&link, 16), None);
    }

    #[test]
    fn the_loaded_unit_is_read_from_either_service_manager() {
        let print = "gui/501/ai.hippius.mem = {\n\tactive count = 1\n\tpath = /Users/a b/x.plist\n\ttype = LaunchAgent\n\tstdout path = /dev/null\n}";
        assert_eq!(loaded_unit(print), Some("/Users/a b/x.plist".into()));
        assert_eq!(
            loaded_unit("FragmentPath=/home/a/x.service\n"),
            Some("/home/a/x.service".into())
        );
        for none in ["", "FragmentPath=\n", "\tstdout path = /dev/null\n"] {
            assert_eq!(loaded_unit(none), None, "{none:?}");
        }
    }

    #[test]
    fn xml_escape_covers_the_three_markup_chars() {
        assert_eq!(xml_escape("a&b<c>\"d"), "a&amp;b&lt;c&gt;&quot;d");
    }

    #[test]
    fn unit_path_is_under_the_user_home() {
        let home = PathBuf::from("/home/u");
        let path = unit_path(&home);
        assert!(
            path.starts_with(&home),
            "unit must be a user-level file, got {}",
            path.display()
        );
        assert!(
            path.to_string_lossy().contains(SERVICE_NAME),
            "unit filename must be stable: {}",
            path.display()
        );
        let _ = McpLaunch {
            command: "x".into(),
            config_path: PathBuf::from("/cfg/hippius-mem.toml"),
            http: None,
        };
    }

    fn loopback_connect_permitted() -> bool {
        let Ok(probe) = std::net::TcpListener::bind("127.0.0.1:0") else {
            return false;
        };
        let Ok(addr) = probe.local_addr() else {
            return false;
        };
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(1)).is_ok()
    }

    fn accept_bounded(
        listener: &std::net::TcpListener,
        timeout: std::time::Duration,
    ) -> Option<std::net::TcpStream> {
        listener.set_nonblocking(true).expect("set_nonblocking");
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).expect("blocking stream");
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(2)));
                    return Some(stream);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        return None;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(_) => return None,
            }
        }
    }

    /// A daemon is accepted only when it proves this user's token, and the
    /// probe never sends the token. `install` judged the daemon by the
    /// unauthenticated `/health` alone, so it wired this user's clients and
    /// token to whichever process held the port.
    #[test]
    fn the_token_check_accepts_only_a_daemon_that_proves_the_token() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::time::Duration;

        if !loopback_connect_permitted() {
            return;
        }

        for (daemon_token, accepted) in [("mine", true), ("theirs", false)] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            let port = listener.local_addr().expect("addr").port();
            let handle = std::thread::spawn(move || {
                let mut stream = accept_bounded(&listener, Duration::from_secs(5))?;
                let mut buf = [0u8; 512];
                let read = stream.read(&mut buf).ok()?;
                let request = String::from_utf8_lossy(&buf[..read]).into_owned();
                let nonce = request
                    .split("nonce=")
                    .nth(1)
                    .and_then(|rest| rest.split(' ').next())?
                    .to_owned();
                let proof = hippius_mem_core::token_proof(daemon_token, &nonce);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{proof}",
                    proof.len()
                );
                stream.write_all(response.as_bytes()).ok()?;
                Some(request)
            });
            let checked = require_daemon_holds_token(port, "mine");
            let request = handle
                .join()
                .expect("stub thread")
                .expect("client connected within deadline");
            assert_eq!(checked.is_ok(), accepted, "{checked:?}");
            assert!(!request.contains("mine"), "the token was sent: {request}");
        }
        assert!(
            require_daemon_holds_token(1, "mine").is_err(),
            "nothing listens on port 1"
        );
    }

    #[test]
    fn loopback_health_ok_is_false_when_nothing_listens() {
        assert!(
            !loopback_health_ok(1),
            "port 1 is not a hippius-mem health endpoint"
        );
    }

    #[test]
    fn loopback_health_ok_accepts_the_daemon_health_body() {
        use std::io::{Read as _, Write as _};
        use std::net::TcpListener;
        use std::time::Duration;

        if !loopback_connect_permitted() {
            return;
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let handle = std::thread::spawn(move || {
            let mut stream = accept_bounded(&listener, Duration::from_secs(5))?;
            let mut buf = [0u8; 256];
            let _ = stream.read(&mut buf);
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{HEALTH_BODY}",
                HEALTH_BODY.len()
            );
            stream.write_all(response.as_bytes()).ok()?;
            Some(())
        });
        let ok = loopback_health_ok(port);
        let served = handle.join().expect("stub thread");
        assert!(served.is_some(), "client connected within deadline");
        assert!(ok, "the daemon's own health body must count as our daemon");
    }
}
