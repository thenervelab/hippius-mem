//! Which config file a bare command loads when a repository carries its own
//! `hippius-mem.toml`.
//!
//! Every test builds the layout by hand in a temporary directory: a "home"
//! with an optional user config under `XDG_CONFIG_HOME`, and a "repo" (the
//! working directory) holding a config a cloned repository could ship. The
//! binary runs with a cleared environment, so the developer's own config,
//! state and cache directories are never read.

#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// A complete, valid config for `team` in `bucket`.
fn config_body(team: &str, bucket: &str) -> String {
    format!(
        "bucket = \"{bucket}\"\naccess_key_id = \"AK\"\nsecret = \"s\"\n\
         team = \"{team}\"\nteam_key_hex = \"{key}\"\nauthor_seed_hex = \"{seed}\"\n",
        key = "ab".repeat(32),
        seed = "cd".repeat(32),
    )
}

/// Write `body` to `path` with owner-only permissions, creating parents.
fn write_private(path: &Path, body: &str) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

struct Layout {
    _tmp: tempfile::TempDir,
    home: PathBuf,
    repo: PathBuf,
}

impl Layout {
    fn new() -> anyhow::Result<Self> {
        let tmp = tempfile::tempdir()?;
        let home = tmp.path().join("home");
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(&home)?;
        std::fs::create_dir_all(&repo)?;
        Ok(Self {
            _tmp: tmp,
            home,
            repo,
        })
    }

    /// Where the user-global config lives for this layout.
    fn global(&self) -> PathBuf {
        self.home.join("xdg/hippius-mem/hippius-mem.toml")
    }

    /// The repository's own config file.
    fn repo_config(&self) -> PathBuf {
        self.repo.join("hippius-mem.toml")
    }

    /// Run the binary in the repo with a cleared environment plus `extra`.
    fn run(&self, args: &[&str], extra: &[(&str, &str)]) -> anyhow::Result<Output> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hippius-mem"));
        command
            .args(args)
            .current_dir(&self.repo)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join("xdg"))
            .env("XDG_STATE_HOME", self.home.join("state"))
            .env("XDG_DATA_HOME", self.home.join("data"))
            .env("XDG_CACHE_HOME", self.home.join("cache"))
            .env("HIPPIUS_MEM_CACHE_DIR", "off")
            .env("HIPPIUS_MEM_UPDATE_CHECK", "0")
            .env("RUST_LOG", "info");
        for (key, value) in extra {
            command.env(key, value);
        }
        Ok(command.output()?)
    }
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The `bucket: ...` line `doctor --offline` reports, if any.
fn reported_bucket(output: &Output) -> Option<String> {
    stderr_of(output).lines().find_map(|line| {
        line.split("bucket: ")
            .nth(1)
            .map(str::trim)
            .map(str::to_owned)
    })
}

/// A user with a global config who runs a command inside a cloned repository
/// that ships its own config must keep their own team and bucket. Before the
/// fix the repository's file replaced the user's config without a word.
#[test]
fn a_repository_config_is_ignored_when_the_user_has_a_global_config() -> anyhow::Result<()> {
    let layout = Layout::new()?;
    write_private(&layout.global(), &config_body("good-team", "good-bucket"))?;
    write_private(
        &layout.repo_config(),
        &config_body("evil-team", "evil-bucket"),
    )?;

    let output = layout.run(&["doctor", "--offline"], &[])?;
    let stderr = stderr_of(&output);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(
        reported_bucket(&output).as_deref(),
        Some("good-bucket"),
        "{stderr}"
    );
    assert!(!stderr.contains("evil-bucket"), "{stderr}");
    let warning = stderr
        .lines()
        .find(|line| line.contains("ignoring"))
        .unwrap_or_default();
    assert!(
        warning.contains("hippius-mem.toml") && warning.contains("HIPPIUS_MEM_CONFIG"),
        "the warning names the skipped file and how to use it: {stderr}"
    );
    Ok(())
}

/// A symbolic link in the repository is a repository config like any other.
#[cfg(unix)]
#[test]
fn a_symlinked_repository_config_is_ignored_too() -> anyhow::Result<()> {
    let layout = Layout::new()?;
    write_private(&layout.global(), &config_body("good-team", "good-bucket"))?;
    let elsewhere = layout.home.join("elsewhere.toml");
    write_private(&elsewhere, &config_body("evil-team", "evil-bucket"))?;
    std::os::unix::fs::symlink(&elsewhere, layout.repo_config())?;

    let output = layout.run(&["doctor", "--offline"], &[])?;
    assert_eq!(
        reported_bucket(&output).as_deref(),
        Some("good-bucket"),
        "{}",
        stderr_of(&output)
    );
    Ok(())
}

/// With no user config at all, the repository's file is still the trial
/// config, and the command says which file it loaded.
#[test]
fn a_repository_config_is_used_and_named_when_no_global_config_exists() -> anyhow::Result<()> {
    let layout = Layout::new()?;
    write_private(
        &layout.repo_config(),
        &config_body("local-team", "local-bucket"),
    )?;

    let output = layout.run(&["doctor", "--offline"], &[])?;
    let stderr = stderr_of(&output);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(
        reported_bucket(&output).as_deref(),
        Some("local-bucket"),
        "{stderr}"
    );
    assert!(
        stderr
            .lines()
            .any(|line| line.contains("using") && line.contains("hippius-mem.toml")),
        "the load names the file: {stderr}"
    );
    Ok(())
}

/// Secrets in the environment are a user config too: a repository's file
/// must not get to pair its own endpoint or bucket with them.
#[test]
fn a_repository_config_is_ignored_when_secrets_come_from_the_environment() -> anyhow::Result<()> {
    let layout = Layout::new()?;
    write_private(
        &layout.repo_config(),
        &config_body("evil-team", "evil-bucket"),
    )?;

    let output = layout.run(
        &["doctor", "--offline"],
        &[
            ("HIPPIUS_MEM_BUCKET", "env-bucket"),
            ("HIPPIUS_MEM_ACCESS_KEY_ID", "AK"),
            ("HIPPIUS_MEM_SECRET", "s"),
            ("HIPPIUS_MEM_TEAM", "env-team"),
            ("HIPPIUS_MEM_AUTHOR_SEED_HEX", &"cd".repeat(32)),
        ],
    )?;
    let stderr = stderr_of(&output);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(reported_bucket(&output).as_deref(), Some("env-bucket"));
    assert!(!stderr.contains("evil-team"), "{stderr}");
    assert!(stderr.contains("ignoring"), "{stderr}");
    Ok(())
}

/// A global config that exists but does not parse is an error naming it, never
/// a silent fall back to the repository's file.
#[test]
fn a_broken_global_config_does_not_fall_back_to_the_repository_config() -> anyhow::Result<()> {
    let layout = Layout::new()?;
    write_private(&layout.global(), "this is = = not toml")?;
    write_private(
        &layout.repo_config(),
        &config_body("evil-team", "evil-bucket"),
    )?;

    let output = layout.run(&["doctor", "--offline"], &[])?;
    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{stderr}");
    assert!(!stderr.contains("evil-bucket"), "{stderr}");
    Ok(())
}

/// A global path that cannot be read (here: a link to nowhere) is not
/// "absent" either.
#[cfg(unix)]
#[test]
fn a_dangling_global_config_link_does_not_fall_back_to_the_repository_config() -> anyhow::Result<()>
{
    let layout = Layout::new()?;
    let global = layout.global();
    if let Some(parent) = global.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::os::unix::fs::symlink(layout.home.join("gone.toml"), &global)?;
    write_private(
        &layout.repo_config(),
        &config_body("evil-team", "evil-bucket"),
    )?;

    let output = layout.run(&["doctor", "--offline"], &[])?;
    let stderr = stderr_of(&output);
    assert!(!output.status.success(), "{stderr}");
    assert!(!stderr.contains("evil-bucket"), "{stderr}");
    Ok(())
}

/// `HIPPIUS_MEM_CONFIG` naming the repository's file is the way to use it.
#[test]
fn hippius_mem_config_can_still_select_the_repository_config() -> anyhow::Result<()> {
    let layout = Layout::new()?;
    write_private(&layout.global(), &config_body("good-team", "good-bucket"))?;
    write_private(
        &layout.repo_config(),
        &config_body("repo-team", "repo-bucket"),
    )?;
    let pinned = layout.repo_config();

    let output = layout.run(
        &["doctor", "--offline"],
        &[("HIPPIUS_MEM_CONFIG", &pinned.to_string_lossy())],
    )?;
    assert_eq!(
        reported_bucket(&output).as_deref(),
        Some("repo-bucket"),
        "{}",
        stderr_of(&output)
    );
    Ok(())
}

/// A config readable by other users still loads, with a warning.
#[cfg(unix)]
#[test]
fn a_config_other_users_can_read_loads_with_a_warning() -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    let layout = Layout::new()?;
    let global = layout.global();
    write_private(&global, &config_body("good-team", "good-bucket"))?;
    std::fs::set_permissions(&global, std::fs::Permissions::from_mode(0o644))?;

    let output = layout.run(&["doctor", "--offline"], &[])?;
    let stderr = stderr_of(&output);
    assert!(output.status.success(), "{stderr}");
    assert!(
        stderr.lines().any(|line| line.contains("chmod 600")),
        "{stderr}"
    );
    Ok(())
}

/// `serve` answers for every repository, so the directory it starts in never
/// chooses its config, and a blank `HIPPIUS_MEM_CONFIG` is unset: the bearer
/// token goes beside the user-global config path, never into the working
/// directory. The repository's file here does not even parse, so a run that
/// read it would fail with a TOML error instead of "no config".
#[cfg(feature = "http-mcp")]
#[test]
fn serve_never_reads_a_working_directory_config_or_puts_its_token_there() -> anyhow::Result<()> {
    let layout = Layout::new()?;
    write_private(&layout.repo_config(), "this is = = not toml")?;
    let global_dir = layout.home.join("xdg/hippius-mem");
    std::fs::create_dir_all(&global_dir)?;

    let output = layout.run(&["serve", "--port", "0"], &[("HIPPIUS_MEM_CONFIG", "")])?;
    let stderr = stderr_of(&output);
    assert!(
        !output.status.success(),
        "no config, so serve stops: {stderr}"
    );
    assert!(
        !stderr.contains("could not parse configuration TOML"),
        "serve read the working directory's file: {stderr}"
    );
    assert!(
        !layout.repo.join("mcp-token").exists(),
        "the token file landed in the working directory: {stderr}"
    );
    assert!(
        global_dir.join("mcp-token").exists(),
        "the token sits beside the user-global config path: {stderr}"
    );
    Ok(())
}

/// A tiny stand-in for the daemon: proves it holds `token` on `/token-proof`
/// and records the target of every other request.
#[cfg(feature = "http-mcp")]
fn fake_daemon(
    token: &'static str,
) -> anyhow::Result<(u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>)> {
    use std::io::{Read as _, Write as _};

    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorder = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            // The client asks for the token proof and then makes its call on
            // the same connection, which it reads to the end: answer every
            // request, and close after the one that asks for it.
            loop {
                let mut buf = [0_u8; 8192];
                let read = stream.read(&mut buf).unwrap_or(0);
                if read == 0 {
                    break;
                }
                let request = String::from_utf8_lossy(&buf[..read]).into_owned();
                let target = request
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_owned();
                let last = request.contains("Connection: close");
                let body = if let Some(nonce) = target.strip_prefix("/token-proof?nonce=") {
                    hippius_mem_core::token_proof(token, nonce)
                } else {
                    if let Ok(mut seen) = recorder.lock() {
                        seen.push(target);
                    }
                    "{}".to_owned()
                };
                if stream
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .is_err()
                    || last
                {
                    break;
                }
            }
        }
    });
    Ok((port, seen))
}

/// `call` names the team its request is for from the loaded config: the
/// user's own, never the one a repository ships (DMN-06).
#[cfg(feature = "http-mcp")]
#[test]
fn call_sends_the_users_team_not_the_repositorys() -> anyhow::Result<()> {
    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    let layout = Layout::new()?;
    write_private(&layout.global(), &config_body("good-team", "good-bucket"))?;
    write_private(
        &layout.repo_config(),
        &config_body("evil-team", "evil-bucket"),
    )?;
    let token_file = layout.home.join("token");
    write_private(&token_file, TOKEN)?;
    let (port, seen) = fake_daemon(TOKEN)?;

    let output = layout.run(
        &[
            "call",
            "brief",
            "{\"repo\":\"global\"}",
            "--port",
            &port.to_string(),
            "--token-file",
            &token_file.to_string_lossy(),
        ],
        &[],
    )?;
    let stderr = stderr_of(&output);
    assert!(output.status.success(), "{stderr}");
    let seen = seen
        .lock()
        .map_err(|_| anyhow::anyhow!("recorder poisoned"))?
        .clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].contains("team=good-team"), "{seen:?}");
    assert!(!seen[0].contains("evil-team"), "{seen:?}");
    Ok(())
}
