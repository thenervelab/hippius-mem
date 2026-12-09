//! The hook shims `init` writes, run against the real binary: a shim hands
//! its hook to `hippius-mem hook run`, and a repository provisioned before
//! shims upgrades itself when one of its hooks reaches a newer binary.
//!
//! Isolated `HOME` / `HIPPIUS_MEM_CONFIG`, and a `PATH` whose `hippius-mem` is
//! the binary under test, so neither a developer profile nor an installed
//! release can answer.

#![cfg(unix)]
#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const PREFLIGHT: &str = ".claude/hooks/hippius-mem-recall-preflight.sh";
const TOKEN: &str = ".claude/hooks/hippius-mem-recall-token.sh";
const TASTE_CHECK: &str = ".claude/hooks/hippius-mem-taste-check.sh";
const REMEMBER_NUDGE: &str = ".claude/hooks/hippius-mem-remember-nudge.sh";
/// The remember-nudge hook as 0.11.0 installed it.
const V011_REMEMBER_NUDGE: &str =
    include_str!("../fixtures/legacy_hooks/v0.11.0-remember-nudge.sh");
/// The recall-token hook as 0.11.0 installed it.
const V011_RECALL_TOKEN: &str = include_str!("../fixtures/legacy_hooks/v0.11.0-recall-token.sh");

/// A scratch home holding a git repository and a `bin/` whose `hippius-mem`
/// is the binary under test.
struct Scratch {
    home: tempfile::TempDir,
    repo: PathBuf,
}

impl Scratch {
    fn new() -> anyhow::Result<Self> {
        let home = tempfile::tempdir()?;
        // `pwd -P` in the shim resolves symlinks (macOS: /var -> /private/var).
        let root = std::fs::canonicalize(home.path())?;
        let repo = root.join("repo");
        std::fs::create_dir(&repo)?;
        let git = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .output()?;
        assert!(git.status.success(), "git init failed: {git:?}");
        std::fs::create_dir(root.join("bin"))?;
        std::os::unix::fs::symlink(
            env!("CARGO_BIN_EXE_hippius-mem"),
            root.join("bin/hippius-mem"),
        )?;
        Ok(Self { home, repo })
    }

    fn path_env(&self) -> String {
        let bin = self.home.path().join("bin");
        format!(
            "{}:/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
            bin.display()
        )
    }

    /// `command` with this scratch home's environment.
    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(&self.repo)
            .env("HOME", self.home.path())
            .env("PATH", self.path_env())
            .env("HIPPIUS_MEM_CONFIG", self.home.path().join("absent.toml"))
            .env_remove("HIPPIUS_MEM_HOOKS_BYPASS")
            .env_remove("HIPPIUS_MEM_HOOK_REPO_ROOT")
            .env_remove("CLAUDECODE");
        command
    }

    fn hippius_mem(&self, args: &[&str]) -> anyhow::Result<Output> {
        Ok(self
            .command(env!("CARGO_BIN_EXE_hippius-mem"))
            .args(args)
            .stdin(Stdio::null())
            .output()?)
    }

    /// Run the hook file at `relative` the way an agent host does, with
    /// `payload` on stdin.
    fn run_hook(&self, relative: &str, payload: &str) -> anyhow::Result<Output> {
        let mut child = self
            .command("bash")
            .arg(self.repo.join(relative))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child
            .stdin
            .take()
            .ok_or_else(|| anyhow::anyhow!("no stdin"))?
            .write_all(payload.as_bytes())?;
        Ok(child.wait_with_output()?)
    }

    fn edit_payload(&self) -> String {
        serde_json::json!({
            "session_id": "shim-test",
            "hook_event_name": "PreToolUse",
            "tool_name": "Edit",
            "cwd": self.repo,
            "tool_input": { "file_path": self.repo.join("src/lib.rs") },
        })
        .to_string()
    }
}

fn is_shim(path: &Path) -> anyhow::Result<bool> {
    Ok(std::fs::read_to_string(path)?.contains("hippius-mem hook shim"))
}

fn have_jq() -> bool {
    Command::new("jq")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

#[test]
fn a_shim_runs_the_hook_inside_the_binary() -> anyhow::Result<()> {
    assert!(
        have_jq(),
        "jq is required: the edit gate parses its input with it"
    );
    let scratch = Scratch::new()?;
    let init = scratch.hippius_mem(&["init"])?;
    assert!(init.status.success(), "init failed: {init:?}");
    assert!(is_shim(&scratch.repo.join(PREFLIGHT))?);

    // No recall yet: the edit gate, run from inside the binary, refuses.
    for hook in [
        PREFLIGHT,
        ".claude/.claude/hooks/hippius-mem-recall-preflight.sh",
    ] {
        let out = scratch.run_hook(hook, &scratch.edit_payload())?;
        assert!(out.status.success(), "{hook}: {out:?}");
        let answer: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(answer["decision"], "block", "{hook}: {answer}");
        assert!(
            answer["reason"]
                .as_str()
                .is_some_and(|reason| reason.contains("RECALL-BEFORE-MUTATE")),
            "{hook}: {answer}"
        );
    }
    Ok(())
}

#[test]
fn hook_supports_answers_for_known_hooks_only() -> anyhow::Result<()> {
    let scratch = Scratch::new()?;
    assert!(
        scratch
            .hippius_mem(&["hook", "supports", "taste-check"])?
            .status
            .success()
    );
    assert!(
        !scratch
            .hippius_mem(&["hook", "supports", "no-such-hook"])?
            .status
            .success()
    );
    let list = scratch.hippius_mem(&["hook", "list"])?;
    let names = String::from_utf8_lossy(&list.stdout).into_owned();
    assert_eq!(names.lines().count(), 6, "{names}");
    // Nothing to run without a repository: the session goes on.
    let out = scratch.hippius_mem(&["hook", "run", "recall-preflight"])?;
    assert!(out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty());
    Ok(())
}

#[test]
fn a_shim_says_so_at_session_start_when_the_binary_predates_hooks() -> anyhow::Result<()> {
    let scratch = Scratch::new()?;
    assert!(scratch.hippius_mem(&["init"])?.status.success());
    // A `hippius-mem` that knows no `hook` command, as releases to 0.12.0.
    let bin = scratch.home.path().join("bin/hippius-mem");
    std::fs::remove_file(&bin)?;
    std::fs::write(&bin, "#!/bin/sh\necho 'unknown subcommand' >&2\nexit 2\n")?;
    std::fs::set_permissions(&bin, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;

    let brief = scratch.run_hook(".claude/hooks/hippius-mem-session-brief.sh", "{}")?;
    assert!(brief.status.success(), "{brief:?}");
    let answer: serde_json::Value = serde_json::from_slice(&brief.stdout)?;
    assert!(
        answer["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .is_some_and(|text| text.contains("upgrade hippius-mem")),
        "{answer}"
    );
    // Every other hook lets the session go on in silence.
    let gate = scratch.run_hook(PREFLIGHT, &scratch.edit_payload())?;
    assert!(gate.status.success() && gate.stdout.is_empty(), "{gate:?}");
    Ok(())
}

#[test]
fn a_repository_from_before_shims_upgrades_itself() -> anyhow::Result<()> {
    let scratch = Scratch::new()?;
    let token = scratch.repo.join(TOKEN);
    std::fs::create_dir_all(token.parent().ok_or_else(|| anyhow::anyhow!("no parent"))?)?;
    std::fs::write(&token, V011_RECALL_TOKEN)?;

    // What 0.11.0's session-brief hook runs at session start, from inside
    // the repository. There is no config here, so it prints nothing; the
    // upgrade does not depend on it.
    let brief = scratch.hippius_mem(&["brief"])?;
    assert!(
        brief.status.success() && brief.stdout.is_empty(),
        "{brief:?}"
    );

    assert!(
        is_shim(&token)?,
        "the unedited 0.11.0 script was not replaced"
    );
    // 0.11.0 never offered the taste check, so it is installed and registered.
    assert!(is_shim(&scratch.repo.join(TASTE_CHECK))?);
    let settings = std::fs::read_to_string(scratch.repo.join(".claude/settings.json"))?;
    assert!(settings.contains(TASTE_CHECK), "{settings}");
    // The edit gate was not there and nothing registered it: it stays out.
    assert!(!scratch.repo.join(PREFLIGHT).exists());
    Ok(())
}

#[test]
fn a_session_start_replaces_unedited_scripts_and_keeps_edited_ones() -> anyhow::Result<()> {
    let scratch = Scratch::new()?;
    assert!(scratch.hippius_mem(&["init"])?.status.success());
    let token = scratch.repo.join(TOKEN);
    let edited = format!("{V011_RECALL_TOKEN}\n# my own change\n");
    std::fs::write(&token, &edited)?;
    let nudge = scratch.repo.join(REMEMBER_NUDGE);
    std::fs::write(&nudge, V011_REMEMBER_NUDGE)?;

    let out = scratch.run_hook(".claude/hooks/hippius-mem-seed-nudge.sh", "{}")?;
    assert!(out.status.success(), "{out:?}");
    assert_eq!(std::fs::read_to_string(&token)?, edited);
    assert!(
        is_shim(&nudge)?,
        "the unedited 0.11.0 script was not replaced"
    );
    // Whatever the hook printed is the hook's own answer, never a log line.
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.trim().is_empty() || serde_json::from_str::<serde_json::Value>(&stdout).is_ok(),
        "{stdout}"
    );
    Ok(())
}
