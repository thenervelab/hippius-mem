//! Two real `hippius-mem` processes changing one config file at the same time:
//! neither may drop the other's change. A lost `[[teams]]` profile takes its
//! author seed and S3 secret with it.

#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
)]

use crate::support;

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use anyhow::Context as _;

fn command(config: &Path) -> Command {
    let mut command = support::binary();
    command
        .env("HIPPIUS_MEM_CONFIG", config)
        .env("HIPPIUS_MEM_ALLOW_INSECURE_ENDPOINT", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A config with a catch-all primary and `teams` extra profiles `t0`, `t1`, ...
fn config_text(endpoint: &str, teams: usize) -> String {
    use std::fmt::Write as _;
    let seed = "ab".repeat(32);
    let mut text = format!(
        "s3_endpoint = \"{endpoint}\"\nteam = \"personal\"\nbucket = \"b\"\n\
         access_key_id = \"ak\"\nsecret = \"s\"\nauthor_seed_hex = \"{seed}\"\n"
    );
    for index in 0..teams {
        let _ = write!(
            text,
            "\n[[teams]]\nname = \"t{index}\"\norgs = [\"github.com/old{index}\"]\n\
             bucket = \"b\"\naccess_key_id = \"ak\"\nsecret = \"s\"\nauthor_seed_hex = \"{seed}\"\n"
        );
    }
    text
}

fn refuse(mut stream: TcpStream) {
    let mut request = [0_u8; 4096];
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.read(&mut request);
    let _ = stream
        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
}

/// A gateway that refuses every request, and answers the first one only once
/// told to. Returns its URL, a receiver that fires when the first request has
/// arrived, and the sender that releases it.
fn stalling_gateway() -> anyhow::Result<(String, mpsc::Receiver<()>, mpsc::Sender<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    let (arrived, first_request) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    std::thread::spawn(move || {
        let mut released = Some(released);
        for stream in listener.incoming().flatten() {
            let hold = released.take();
            let arrived = arrived.clone();
            std::thread::spawn(move || {
                if let Some(released) = hold {
                    let _ = arrived.send(());
                    let _ = released.recv_timeout(Duration::from_secs(60));
                }
                refuse(stream);
            });
        }
    });
    Ok((endpoint, first_request, release))
}

fn join(config: &Path, endpoint: &str, team: &str) -> anyhow::Result<Output> {
    let mut child: Child = command(config)
        .args(["join", "--bundle", "-", "--orgs"])
        .arg(format!("github.com/{team}"))
        .stdin(Stdio::piped())
        .spawn()?;
    child.stdin.take().context("stdin is piped")?.write_all(
        format!(
            "s3_endpoint = \"{endpoint}\"\nbucket = \"b2\"\nteam = \"{team}\"\n\
             access_key_id = \"ak2\"\nsecret = \"s2\"\n"
        )
        .as_bytes(),
    )?;
    Ok(child.wait_with_output()?)
}

/// `team create` writes its profile, then checks the bucket over the network.
/// A team joined during that check must survive the rollback when it fails.
#[test]
fn a_team_joined_while_team_create_probes_survives_its_rollback() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("hippius-mem.toml");
    let secret = dir.path().join("secret");
    std::fs::write(&secret, "shh")?;
    let (endpoint, first_request, release) = stalling_gateway()?;
    std::fs::write(&config, config_text(&endpoint, 0))?;

    let create = command(&config)
        .args(["team", "create", "--name", "founded", "--bucket", "b1"])
        .args(["--orgs", "github.com/founded", "--endpoint", &endpoint])
        .args(["--access-key-id", "ak1", "--secret-file"])
        .arg(&secret)
        .spawn()?;
    first_request
        .recv_timeout(Duration::from_secs(60))
        .context("team create never reached the gateway")?;
    let joined = join(&config, &endpoint, "joined")?;
    assert!(joined.status.success(), "{}", stderr(&joined));
    release.send(())?;
    let create = create.wait_with_output()?;
    assert!(!create.status.success(), "the gateway refused the probe");

    let text = std::fs::read_to_string(&config)?;
    assert!(
        text.contains("name = \"joined\""),
        "the joined team was lost"
    );
    assert!(text.contains("team = \"personal\""));
    assert!(
        !text.contains("founded"),
        "the failed team must be taken back out: {}",
        stderr(&create)
    );
    Ok(())
}

/// Many route edits at once, each to another team: all of them must land.
#[test]
fn concurrent_route_edits_all_land() -> anyhow::Result<()> {
    const TEAMS: usize = 12;
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("hippius-mem.toml");
    std::fs::write(&config, config_text("https://s3.hippius.com", TEAMS))?;

    let edits = (0..TEAMS)
        .map(|index| {
            command(&config)
                .args(["team", "route", &format!("t{index}")])
                .args(["--orgs", &format!("github.com/new{index}")])
                .spawn()
        })
        .collect::<Result<Vec<_>, _>>()?;
    for edit in edits {
        let output = edit.wait_with_output()?;
        assert!(output.status.success(), "{}", stderr(&output));
    }

    let text = std::fs::read_to_string(&config)?;
    for index in 0..TEAMS {
        assert!(
            text.contains(&format!("\"github.com/new{index}\"")),
            "the edit of t{index} was lost"
        );
    }
    Ok(())
}

/// Every join reads the config, adds its team and writes the whole file back.
#[test]
fn teams_joined_at_the_same_time_are_all_kept() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("hippius-mem.toml");
    // Released at once: these joins need no answer from the gateway.
    let (endpoint, _first_request, release) = stalling_gateway()?;
    release.send(())?;
    std::fs::write(&config, config_text(&endpoint, 0))?;

    let teams: Vec<String> = (0..8).map(|index| format!("joined{index}")).collect();
    let outcomes: Vec<anyhow::Result<Output>> = std::thread::scope(|scope| {
        let running: Vec<_> = teams
            .iter()
            .map(|team| scope.spawn(|| join(&config, &endpoint, team)))
            .collect();
        running
            .into_iter()
            .map(|join| {
                join.join()
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("a join thread panicked")))
            })
            .collect()
    });
    for outcome in outcomes {
        let outcome = outcome?;
        assert!(outcome.status.success(), "{}", stderr(&outcome));
    }

    let text = std::fs::read_to_string(&config)?;
    for team in teams {
        assert!(
            text.contains(&format!("name = \"{team}\"")),
            "{team} was lost"
        );
    }
    Ok(())
}
