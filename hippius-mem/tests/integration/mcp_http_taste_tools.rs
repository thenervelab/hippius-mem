//! `hippius-mem taste import` and `taste check` against a live `serve`
//! daemon over loopback HTTP: an import applied as the team owner lands in the
//! profile, one applied by a member becomes proposals, and `taste check` pairs
//! a changed file with the rules that landed. With no daemon, `taste check`
//! prints nothing and exits 0.
//!
//! Network safety matches `mcp_http.rs`: the seeded config sets
//! `semantic_embeddings = false`, and every ambient `HIPPIUS_MEM_*` is
//! stripped before spawn.

#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes"
)]

use std::io::BufRead as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use hippius_mem_core::{Identity, NetworkPrefix};
use zeroize::Zeroizing;

use crate::support;

const TEAM_KEY_HEX: &str = "24acd7ca317cb31b657364ac6aa260e1a3ed469a2c296973ad21d5b42e0b1835";
const AUTHOR_SEED_HEX: &str = "65e2d246684f2abdc3bf908cae0896b5900d1d873d6f8a39a29bbf14f425c2c5";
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
const LISTEN_DEADLINE: Duration = Duration::from_secs(20);

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The SS58 address of a 32-byte seed given in hex.
fn ss58_of(seed_hex: &str) -> TestResult<String> {
    let mut seed = Zeroizing::new([0_u8; 32]);
    for (idx, byte) in seed.iter_mut().enumerate() {
        *byte = u8::from_str_radix(seed_hex.get(idx * 2..idx * 2 + 2).ok_or("short seed")?, 16)?;
    }
    Ok(Identity::from_seed(seed, NetworkPrefix::HIPPIUS)?
        .ss58
        .as_str()
        .to_owned())
}

/// A `serve` daemon on a trial vault whose pinned team founder is `founder`
/// (the author's own address makes this machine the taste owner).
struct Daemon {
    dir: tempfile::TempDir,
    child: Child,
    port: String,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Daemon {
    fn spawn(founder: &str) -> TestResult<Self> {
        let dir = tempfile::tempdir()?;
        let vault = dir.path().join("vault");
        std::fs::create_dir_all(&vault)?;
        std::fs::write(
            dir.path().join("hippius-mem.toml"),
            format!(
                "team = \"trial\"\n\
                 team_key_hex = \"{TEAM_KEY_HEX}\"\n\
                 author_seed_hex = \"{AUTHOR_SEED_HEX}\"\n\
                 founder_ss58 = \"{founder}\"\n\
                 storage = \"local\"\n\
                 local_root = '{}'\n\
                 semantic_embeddings = false\n",
                vault.display()
            ),
        )?;
        write_token(dir.path().join("mcp-token"), TOKEN)?;
        let mut child = support::binary()
            .args(["serve", "--port", "0", "--token-file"])
            .arg(dir.path().join("mcp-token"))
            .current_dir(dir.path())
            .env("HOME", dir.path())
            .env("XDG_DATA_HOME", dir.path().join("data"))
            .env("HIPPIUS_MEM_STATE_DIR", dir.path().join("state"))
            .env("HIPPIUS_MEM_CONFIG", dir.path().join("hippius-mem.toml"))
            .env_remove("XDG_CACHE_HOME")
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;
        let stderr = child.stderr.take().ok_or("stderr not piped")?;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stderr).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut daemon = Self {
            dir,
            child,
            port: String::new(),
        };
        loop {
            let line = rx.recv_timeout(LISTEN_DEADLINE)?;
            if let Some(url) = line
                .split_whitespace()
                .find_map(|tok| tok.strip_prefix("url="))
            {
                url.trim_matches('"')
                    .strip_prefix("http://127.0.0.1:")
                    .and_then(|rest| rest.split('/').next())
                    .ok_or("listen url has no port")?
                    .clone_into(&mut daemon.port);
                // Keep draining so the daemon never blocks on a full pipe.
                std::thread::spawn(move || while rx.recv().is_ok() {});
                return Ok(daemon);
            }
        }
    }

    fn cli(&self, cwd: &Path, args: &[&str]) -> TestResult<Output> {
        Ok(support::binary()
            .args(args)
            .args(["--port", &self.port])
            .current_dir(cwd)
            .env(
                "HIPPIUS_MEM_CONFIG",
                self.dir.path().join("hippius-mem.toml"),
            )
            .env("HOME", self.dir.path())
            .stdin(Stdio::null())
            .output()?)
    }
}

fn git(dir: &Path, args: &[&str]) -> TestResult {
    let status = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
        .stdout(Stdio::null())
        .status()?;
    assert!(status.success(), "git {args:?} failed");
    Ok(())
}

/// A committed `widget` checkout under `parent` with a CLAUDE.md of style
/// rules and a Rust source file.
fn widget_with_rules(parent: &Path) -> TestResult<PathBuf> {
    let checkout = parent.join("widget");
    std::fs::create_dir_all(checkout.join("src"))?;
    git(&checkout, &["init", "-q"])?;
    git(
        &checkout,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/acme/widget.git",
        ],
    )?;
    std::fs::write(
        checkout.join("CLAUDE.md"),
        "# Widget\n\nBuild with `cargo build`.\n\n## Rust style\n\n\
         - Prefer enums over bool flags in public APIs\n\
         - Never call unwrap in library code\n\n\
         <TEAM_MEMORY_MANDATES>\n- Always pass repo to recall calls\n</TEAM_MEMORY_MANDATES>\n",
    )?;
    std::fs::write(checkout.join("src/lib.rs"), "pub fn a() {}\n")?;
    git(&checkout, &["add", "."])?;
    git(&checkout, &["commit", "-q", "-m", "init"])?;
    Ok(checkout)
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn ok(output: &Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout(output)
}

/// The owner's import lands, a second run changes nothing, the source file is
/// untouched, and `taste check` then pairs a changed `.rs` file with the rules.
#[test]
fn an_owner_import_lands_and_taste_check_reviews_changes_against_it() -> TestResult {
    let owner = ss58_of(AUTHOR_SEED_HEX)?;
    let daemon = Daemon::spawn(&owner)?;
    let checkout = widget_with_rules(daemon.dir.path())?;
    let claude_md = std::fs::read_to_string(checkout.join("CLAUDE.md"))?;

    // The dry run writes nothing and leaves the mandates block out.
    let plan = ok(&daemon.cli(&checkout, &["taste", "import", "--json"])?);
    let plan: serde_json::Value = serde_json::from_str(&plan)?;
    assert_eq!(plan["repo"], "widget");
    let rules: Vec<&str> = plan["rules"]
        .as_array()
        .ok_or("no rules")?
        .iter()
        .filter_map(|r| r["rule"].as_str())
        .collect();
    assert_eq!(
        rules,
        [
            "Prefer enums over bool flags in public APIs",
            "Never call unwrap in library code"
        ]
    );
    let listed = ok(&daemon.cli(&checkout, &["taste", "list"])?);
    assert!(!listed.contains("Prefer enums"), "{listed}");

    // Apply an edited plan: the second rule is switched off.
    let mut edited = plan.clone();
    edited["rules"][1]["include"] = serde_json::Value::Bool(false);
    let plan_file = daemon.dir.path().join("plan.json");
    std::fs::write(&plan_file, serde_json::to_string_pretty(&edited)?)?;
    let plan_arg = plan_file.to_string_lossy().into_owned();
    let applied = ok(&daemon.cli(
        &checkout,
        &["taste", "import", "--apply", "--plan-file", &plan_arg],
    )?);
    assert!(applied.contains("sent 1 rule(s), 1 saved"), "{applied}");

    let got = ok(&daemon.cli(&checkout, &["taste", "get", "rust", "--repo", "widget"])?);
    assert!(got.contains("Prefer enums over bool flags"), "{got}");
    assert!(!got.contains("Never call unwrap"), "{got}");

    // Re-applying the full plan: the first rule is deduplicated, the second lands.
    let again = ok(&daemon.cli(&checkout, &["taste", "import", "--apply"])?);
    assert!(
        again.contains("1 unchanged") && again.contains("1 saved"),
        "{again}"
    );
    assert_eq!(
        std::fs::read_to_string(checkout.join("CLAUDE.md"))?,
        claude_md
    );

    // Nothing changed yet: `taste check` is silent.
    let quiet = ok(&daemon.cli(&checkout, &["taste", "check"])?);
    assert!(quiet.is_empty(), "{quiet}");

    std::fs::write(checkout.join("src/lib.rs"), "pub fn a(flag: bool) {}\n")?;
    let packet = ok(&daemon.cli(&checkout, &["taste", "check"])?);
    assert!(packet.starts_with("[hippius-mem taste check]"), "{packet}");
    assert!(packet.contains("Prefer enums over bool flags"), "{packet}");
    assert!(packet.contains("+pub fn a(flag: bool) {}"), "{packet}");
    assert!(packet.contains("taste check: no violations"), "{packet}");

    // A change in a language with no taste (and no cross-cutting taste) is silent.
    git(&checkout, &["checkout", "--", "src/lib.rs"])?;
    std::fs::write(checkout.join("notes.txt"), "hello\n")?;
    let other = ok(&daemon.cli(&checkout, &["taste", "check"])?);
    assert!(other.is_empty(), "{other}");
    Ok(())
}

/// A member's import files proposals for the owner instead of changing taste.
#[test]
fn a_member_import_becomes_proposals() -> TestResult {
    let someone_else = ss58_of(&"09".repeat(32))?;
    let daemon = Daemon::spawn(&someone_else)?;
    let checkout = widget_with_rules(daemon.dir.path())?;
    let applied = ok(&daemon.cli(&checkout, &["taste", "import", "--apply", "--limit", "1"])?);
    assert!(applied.contains("1 proposed"), "{applied}");
    assert!(applied.contains("taste proposals"), "{applied}");
    // Where the rule came from is shown here, never stored as its reason.
    assert!(applied.contains("[CLAUDE.md:7]"), "{applied}");
    assert!(
        applied.contains("1 included rule(s) were NOT sent (limit 1)"),
        "{applied}"
    );
    let got = ok(&daemon.cli(&checkout, &["taste", "list"])?);
    assert!(!got.contains("Prefer enums"), "{got}");
    let proposals = ok(&daemon.cli(&checkout, &["taste", "proposals"])?);
    assert!(
        proposals.contains("Prefer enums over bool flags"),
        "{proposals}"
    );
    assert!(
        !proposals.contains("CLAUDE.md") && !proposals.contains("Imported by"),
        "{proposals}"
    );
    Ok(())
}

/// With no daemon on the port, `taste check` prints nothing and exits 0, so
/// the Stop hook never fails a session on it.
#[test]
fn taste_check_is_silent_and_succeeds_when_the_daemon_is_down() -> TestResult {
    let dir = tempfile::tempdir()?;
    write_token(dir.path().join("mcp-token"), TOKEN)?;
    let checkout = widget_with_rules(dir.path())?;
    std::fs::write(checkout.join("src/lib.rs"), "pub fn b() {}\n")?;
    let port = std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port()
        .to_string();
    let output = support::binary()
        .args(["taste", "check", "--port", &port])
        .current_dir(&checkout)
        .env("HIPPIUS_MEM_CONFIG", dir.path().join("hippius-mem.toml"))
        .env("HOME", dir.path())
        .stdin(Stdio::null())
        .output()?;
    assert!(output.status.success());
    assert!(output.stdout.is_empty(), "{}", stdout(&output));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("taste check skipped"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

/// `taste set --personal` creates a profile, but replaces one only for a caller
/// that names the version it read.
#[test]
fn a_personal_set_without_the_version_keeps_the_existing_rules() -> TestResult {
    let daemon = Daemon::spawn(&ss58_of(AUTHOR_SEED_HEX)?)?;
    let cwd = daemon.dir.path();
    let set = |body: &str, version: Option<&str>| {
        let mut args = vec!["taste", "set", "rust", "--personal", "--body", body];
        if let Some(version) = version {
            args.extend(["--expected-version", version]);
        }
        daemon.cli(cwd, &args)
    };
    ok(&set("- Prefer enums", None)?);

    let refused = set("- Something else", None)?;
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("already exists"), "{stderr}");

    let state = walk(cwd, "personal-taste.json").ok_or("no personal taste file")?;
    let stored: serde_json::Value = serde_json::from_slice(&std::fs::read(&state)?)?;
    assert_eq!(stored["profiles"][0]["body"], "- Prefer enums");
    let got = ok(&daemon.cli(cwd, &["taste", "get", "rust", "--personal"])?);
    let version = got
        .split(|c: char| !c.is_ascii_hexdigit())
        .find(|word| word.len() >= 16)
        .ok_or("get prints the version")?;
    ok(&set("- Something else", Some(version))?);
    let got = ok(&daemon.cli(cwd, &["taste", "get", "rust", "--personal"])?);
    assert!(
        got.contains("Something else") && !got.contains("Prefer enums"),
        "{got}"
    );
    Ok(())
}

/// The first file called `name` under `dir`.
fn walk(dir: &Path, name: &str) -> Option<PathBuf> {
    std::fs::read_dir(dir).ok()?.flatten().find_map(|entry| {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, name)
        } else {
            (entry.file_name() == name).then_some(path)
        }
    })
}
