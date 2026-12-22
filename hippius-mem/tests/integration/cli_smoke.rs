//! Each user-facing subcommand no other integration test runs, once, through the
//! binary and offline: `setup`, `team`, `install`, `profile`, `self-update`,
//! `dashboard` and `import`.

#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes"
)]

use crate::support;

use std::path::Path;
use std::process::{Command, Output};

/// The binary with `args`, everything it reads and writes under `home`.
fn command(home: &Path, args: &[&str]) -> Command {
    let mut command = support::binary();
    command
        .args(args)
        .current_dir(home)
        .env("HOME", home)
        // An `embeddings` build would download the model.
        .env("HIPPIUS_MEM_SEMANTIC_EMBEDDINGS", "false");
    for name in ["CONFIG", "STATE", "DATA", "CACHE"] {
        command.env_remove(format!("XDG_{name}_HOME"));
    }
    command
}

/// Run the binary, which must succeed, and return its stdout.
fn ok(home: &Path, args: &[&str]) -> anyhow::Result<String> {
    let output = command(home, args).output()?;
    assert!(output.status.success(), "{args:?}: {}", stderr(&output));
    Ok(String::from_utf8(output.stdout)?)
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// `setup --solo` gives a working vault and a wired agent, which `team list`,
/// `profile` and `install --uninstall` then act on.
///
/// Never in an `http-mcp` build: there `install` stops the login service by its
/// fixed name, which is the developer's own whatever `HOME` says.
#[cfg(not(feature = "http-mcp"))]
#[test]
fn setup_solo_then_team_profile_and_install() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    let home = home.path();
    let setup = ok(home, &["setup", "--solo", "--agent", "cursor", "--json"])?;
    let setup: serde_json::Value = serde_json::from_str(&setup)?;
    assert_eq!(setup["ok"], true, "{setup}");
    assert_eq!(setup["agents_wired"], true, "{setup}");
    let wired = || std::fs::read_to_string(home.join(".cursor/mcp.json"));
    assert!(wired()?.contains("hippius-mem"));

    let teams = ok(home, &["team", "list", "--json"])?;
    let teams: serde_json::Value = serde_json::from_str(&teams)?;
    assert_eq!(teams[0]["name"], setup["team"], "{teams}");
    assert_eq!(teams[0]["storage"], "local", "{teams}");

    let profile = ok(home, &["profile"])?;
    assert!(profile.contains("sync, cold"), "{profile}");

    ok(home, &["install", "--agent", "cursor", "--uninstall"])?;
    assert!(!wired()?.contains("hippius-mem"), "unregistered");
    ok(home, &["install", "--agent", "cursor"])?;
    assert!(wired()?.contains("hippius-mem"), "registered again");
    Ok(())
}

/// `self-update` leaves a development build alone, before any network call.
#[test]
fn self_update_refuses_a_development_build() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    let output = command(home.path(), &["self-update", "--rollback"]).output()?;
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(err.contains("development build"), "{err}");
    Ok(())
}

/// `dashboard --no-open` logs a sign-in link that works, and refuses a request
/// without it.
#[cfg(feature = "dashboard")]
#[test]
fn dashboard_serves_its_sign_in_link() -> anyhow::Result<()> {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::process::Stdio;
    use std::time::Duration;

    struct Killed(std::process::Child);
    impl Drop for Killed {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let home = tempfile::tempdir()?;
    ok(home.path(), &["setup", "--solo", "--json"])?;
    let mut child = Killed(
        command(home.path(), &["dashboard", "--port", "0", "--no-open"])
            .stdin(Stdio::null())
            .env("RUST_LOG", "info")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let log = child
        .0
        .stderr
        .take()
        .ok_or_else(|| anyhow::anyhow!("no stderr"))?;
    let (found, link) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // Reads to the end, so the log never blocks the dashboard.
        for line in BufReader::new(log).lines().map_while(Result::ok) {
            if let Some((_, link)) = line.split_once("bootstrap_url=http://") {
                let _ = found.send(link.split(' ').next().unwrap_or_default().to_owned());
            }
        }
    });
    let link = link
        .recv_timeout(Duration::from_secs(30))
        .map_err(|err| anyhow::anyhow!("no sign-in link was logged: {err}"))?;
    let (host, path) = link
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("no path"))?;

    let status = |path: &str| -> anyhow::Result<u16> {
        let mut page = std::net::TcpStream::connect(host)?;
        page.set_read_timeout(Some(Duration::from_secs(10)))?;
        write!(
            page,
            "GET /{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        )?;
        let mut response = String::new();
        page.read_to_string(&mut response)?;
        Ok(response.split(' ').nth(1).unwrap_or_default().parse()?)
    };
    assert_eq!(status("")?, 401);
    let signed_in = status(path)?;
    assert!((200..400).contains(&signed_in), "{signed_in}");
    Ok(())
}

/// `import` answers `--help`, and names a source it cannot find.
#[cfg(feature = "import")]
#[test]
fn import_prints_help_and_refuses_a_missing_source() -> anyhow::Result<()> {
    let home = tempfile::tempdir()?;
    let help = ok(home.path(), &["import", "--help"])?;
    assert!(help.contains("hippius-mem import"), "{help}");
    ok(home.path(), &["setup", "--solo", "--json"])?;
    let output = command(
        home.path(),
        &[
            "import",
            "claude-mem",
            "--all-projects",
            "--db",
            "absent.db",
        ],
    )
    .output()?;
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(err.contains("absent.db"), "{err}");
    Ok(())
}
