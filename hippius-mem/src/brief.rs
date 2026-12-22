//! The `brief` subcommand: print the `SessionStart` brief — a deterministic,
//! tiered digest of the team's live memory — to stdout, for a `SessionStart` hook
//! to inject as `additionalContext`.
//!
//! Recall is pull-only, so an agent only finds a note it already suspects exists.
//! The brief hands it the durable rules and recent gotchas up front, closing the
//! unknown-unknowns gap. Store/config/network failures print nothing and exit 0
//! so a mis-provisioned or offline machine still starts its session cleanly;
//! malformed CLI flags fail loudly so operator invocation mistakes are caught.
//!
//! The hook gives this command 8 s. Opening the store here means a model load
//! and a sync of the whole op-log, which on a large team takes longer than
//! that, so the command first asks the loopback daemon (`hippius-mem serve`),
//! whose index is already synced. Only with no daemon to ask does it open the
//! store itself.

use std::time::Duration;

use anyhow::{Context, bail, ensure};
use hippius_mem_core::{DEFAULT_TOKEN_BUDGET, render_brief_with_taste};

use crate::cli::{is_help_flag, print_help, scrub_flag_value, split_flag_value};
use crate::config::Config;
use crate::resolve_and_build_store;

/// Help text printed by `hippius-mem brief --help`.
const USAGE: &str = "\
hippius-mem brief — print the SessionStart digest of live team memory

Usage:
  hippius-mem brief [--tokens <n>] [--repo <name>] [--port <n>] [--token-file <path>]

Options:
  --tokens <n>         Maximum token budget for the rendered brief (default: 1500)
  --repo <name>        Repository scope (or `global`); defaults to the cwd git remote
  --port <n>           Port of the daemon to ask first (default: 17432)
  --token-file <path>  The daemon's token file (default: beside the config)
  -h, --help           Print this help message
";

/// Parsed `brief` CLI arguments.
#[derive(Debug, PartialEq, Eq)]
struct Options {
    /// Maximum token budget for the rendered brief.
    token_budget: usize,
    /// Optional explicit repository scope override (`"global"` or a repo name).
    repo: Option<String>,
    /// Port of the daemon to ask first; `None` is the default port.
    port: Option<u16>,
    /// The daemon's token file; `None` is the one beside the config.
    token_file: Option<String>,
}

impl Options {
    /// Parse `[--tokens <n>] [--repo <name>] [--port <n>] [--token-file <path>]
    /// [-h|--help]`.
    ///
    /// Returns `Ok(None)` when `-h` / `--help` was requested.
    fn parse(args: &[String]) -> anyhow::Result<Option<Self>> {
        let mut token_budget = DEFAULT_TOKEN_BUDGET;
        let mut repo = None;
        let mut port = None;
        let mut token_file = None;
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if is_help_flag(arg) {
                return Ok(None);
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--tokens")? {
                token_budget = parse_token_value(val)?;
                continue;
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--repo")? {
                repo = Some(parse_repo_value(val)?);
                continue;
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--port")? {
                port = Some(
                    val.parse()
                        .with_context(|| format!("invalid --port value `{val}`"))?,
                );
                continue;
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--token-file")? {
                ensure!(
                    !val.trim().is_empty(),
                    "--token-file requires a non-empty value"
                );
                token_file = Some(val.to_owned());
                continue;
            }
            let flag = scrub_flag_value(arg);
            bail!(
                "unknown brief argument `{flag}`; usage: brief [--tokens <n>] [--repo <name>] \
                 [--port <n>] [--token-file <path>]"
            );
        }
        Ok(Some(Self {
            token_budget,
            repo,
            port,
            token_file,
        }))
    }
}

fn parse_token_value(raw: &str) -> anyhow::Result<usize> {
    let budget: usize = raw
        .parse()
        .with_context(|| format!("invalid --tokens value `{raw}`: expected a positive integer"))?;
    ensure!(budget > 0, "--tokens must be greater than 0");
    Ok(budget)
}

fn parse_repo_value(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "--repo requires a non-empty value");
    Ok(trimmed.to_owned())
}

/// Print the rendered brief: the daemon's when one is running, otherwise from
/// a store built and freshened here, best-effort.
///
/// `--tokens N` overrides the budget, and `--repo <name>` overrides the
/// repository scope. Every fallible store/network step degrades to empty output
/// (a `SessionStart` hook must not block or noisily fail): a missing config, a
/// repo with memory disabled, a failed store build, or a store with no live
/// notes all print nothing.
///
/// # Errors
///
/// Returns an error if CLI flags are unknown or malformed, or if writing `--help`
/// output fails.
pub(crate) async fn run(args: &[String]) -> anyhow::Result<()> {
    let Some(opts) = Options::parse(args)? else {
        return print_help(USAGE);
    };
    // A full session-brief script from before shims made this call, from the
    // repository it serves: upgrade that repository's hooks.
    crate::setup::upgrade_hooks_from_legacy_brief();

    #[cfg(feature = "http-mcp")]
    match daemon::ask(&opts) {
        daemon::Answer::Brief(brief) => {
            write_brief(&brief);
            return Ok(());
        }
        daemon::Answer::Nothing => return Ok(()),
        daemon::Answer::NoDaemon => {}
    }

    let Ok(cfg) = Config::from_env_and_file() else {
        return Ok(());
    };
    // `resolve_and_build_store` errors when this repo routes to no team profile
    // (memory is off here) — a clean "nothing to brief", not a failure.
    // `resolve_and_build_store` never touches the local trial vault's advisory
    // lock (see its doc): `brief` is a transient one-shot read against a
    // concurrent multi-writer op-log, so it must succeed even while a live
    // `serve` session holds that lock.
    // On a first start that build downloads the model, or waits for the agent that
    // is downloading it, which must not hold up a session where the hook has no
    // `timeout` to stop it.
    let opened = tokio::time::timeout(OPEN_LIMIT, resolve_and_build_store(&cfg)).await;
    let (store, launch_repo, profile) = match opened {
        Ok(Ok(opened)) => opened,
        Ok(Err(_)) => return Ok(()),
        Err(_) => {
            tracing::warn!("no brief: opening the store took too long");
            exit_now();
        }
    };
    // Load the epoch key-ring before reading (from `HIPPIUS_MEM_MNEMONIC` when
    // set, otherwise `author_seed_hex`), so a member provisioned after a
    // team-key rotation briefs on rotated-epoch notes automatically.
    crate::admin::bootstrap_epochs_for_profile(&store, &profile, cfg.max_epoch).await;
    // Best-effort: warn when the founder provisioned an epoch newer than the
    // one this process seals under. Never blocks or noisily fails the
    // `SessionStart` hook this brief serves.
    crate::admin::warn_if_epoch_superseded(&store).await;
    crate::admin::warn_if_member_keys_not_committed(&store, &profile).await;
    // Sync straight away rather than through `refresh_if_stale`: this is a fresh
    // process with an empty index and no refresh watermark, so the probe could
    // never skip the sync, and its op-key count would only repeat the LIST the
    // sync makes anyway (~2.5s on a 4.6k-note team, inside the SessionStart
    // hook's 8s budget). An offline/failed sync renders nothing rather than
    // blocking session start.
    let _ = store.sync().await;
    let Ok(records) = store.list_records() else {
        return Ok(());
    };

    // An explicit `--repo` wins; otherwise the launch repo from `origin` is
    // the scope, falling back to `git rev-parse --show-toplevel`'s directory
    // basename for local `git init` repositories without an `origin` remote
    // (outside any git repository means team-wide only).
    let fallback_repo = if opts.repo.is_none() && launch_repo.is_none() {
        std::env::current_dir()
            .ok()
            .and_then(|cwd| git_toplevel_basename(&cwd))
    } else {
        None
    };
    let effective_repo = opts
        .repo
        .as_deref()
        .or(launch_repo.as_deref())
        .or(fallback_repo.as_deref());
    let repo = hippius_mem::server::parse_repo(effective_repo);
    // Only owner-signed taste is briefed as taste (see `taste_governance`);
    // when the op-log cannot be read, fall back to profiles the owner wrote,
    // to every profile on a team last read as open, or to none while the
    // owner is not known.
    let view = match store.taste_authority().await {
        Ok(view) => view,
        Err(_) => std::sync::Arc::new(store.taste_fallback()),
    };
    let brief = render_brief_with_taste(
        &records,
        view.taste_records(&records),
        &repo,
        opts.token_budget,
    );
    // This user's personal taste, in whatever budget the team brief left.
    let personal = crate::config::personal_taste_for(&profile.name)
        .map(|p| p.load_or_empty())
        .unwrap_or_default();
    let brief = hippius_mem_core::taste_personal::append_personal_brief(
        brief,
        &personal,
        &repo,
        opts.token_budget,
    );
    let mut brief = brief;
    if cfg.update_check
        && let Some(latest) = hippius_mem::update_notice::available()
    {
        brief = hippius_mem::update_notice::with_notice(
            &hippius_mem::update_notice::agent_notice(&latest),
            &brief,
        );
    }
    write_brief(&brief);
    Ok(())
}

/// Longest wait for the store to open, the limit the hook puts on this command
/// where the machine has `timeout`.
const OPEN_LIMIT: Duration = Duration::from_secs(8);

/// Exit with success, without waiting for the model load.
#[expect(
    clippy::exit,
    reason = "returning from main waits for the blocking thread that loads the model"
)]
fn exit_now() -> ! {
    std::process::exit(0)
}

/// Write a non-empty `brief` to stdout, for the hook to capture.
fn write_brief(brief: &str) {
    if !brief.is_empty() {
        // Write to the stdout handle directly: this subcommand's whole purpose is
        // to emit the brief for the hook to capture, but the workspace denies the
        // `print!` family, and `write_all` is not one of them. Best-effort — a
        // broken pipe (the hook closed stdout early) must not fail the command.
        use std::io::Write;
        let _ = std::io::stdout().write_all(brief.as_bytes());
    }
}

/// Asking the loopback daemon for the brief.
#[cfg(feature = "http-mcp")]
mod daemon {
    use std::fmt::Write as _;
    use std::time::Duration;

    use super::Options;
    use crate::daemon_client::{self, Request, percent_encode};
    use crate::setup::mcp::DEFAULT_HTTP_PORT;

    /// Longest wait on one read of the daemon's answer. The daemon bounds its
    /// own work to about 3.5 s (see `MemoryServer::session_brief`), and the
    /// session-start hook gives this whole command 8 s.
    const READ_TIMEOUT: Duration = Duration::from_secs(6);

    /// What asking the daemon came to.
    pub(super) enum Answer {
        /// The daemon's brief, empty when it has nothing to inject.
        Brief(String),
        /// There is a daemon and it has no brief to give yet (still on its
        /// first sync, or slower than the hook waits), or memory is off for
        /// this repository. Opening a second store would repeat the daemon's
        /// work and finish no sooner.
        Nothing,
        /// No daemon could be asked: build the store here.
        NoDaemon,
    }

    /// The body of `GET /brief`.
    #[derive(serde::Deserialize)]
    struct Body {
        brief: String,
    }

    /// Ask the daemon for the brief of the repository in the current directory.
    pub(super) fn ask(opts: &Options) -> Answer {
        let Ok(cwd) = std::env::current_dir() else {
            return Answer::NoDaemon;
        };
        let (repo, team) = crate::taste_cmd::resolve_repo_and_team(&cwd, None);
        let Some(repo) = repo else {
            return Answer::Nothing;
        };
        let repo = opts.repo.as_deref().unwrap_or(&repo);
        let token_file = daemon_client::token_path(opts.token_file.as_deref());
        let Ok(token) = daemon_client::token(&token_file) else {
            return Answer::NoDaemon;
        };
        let mut target = format!(
            "/brief?repo={}&tokens={}",
            percent_encode(repo),
            opts.token_budget
        );
        if let Some(team) = team {
            // Writing to a `String` cannot fail.
            let _ = write!(target, "&team={}", percent_encode(&team));
        }
        let request = Request {
            port: opts.port.unwrap_or(DEFAULT_HTTP_PORT),
            target: &target,
            body: None,
            read_timeout: READ_TIMEOUT,
        };
        match daemon_client::send(&request, &token) {
            Ok((200, body)) => match serde_json::from_str::<Body>(&body) {
                Ok(body) => Answer::Brief(body.brief),
                Err(_) => Answer::NoDaemon,
            },
            Ok((503, _)) => Answer::Nothing,
            Err(err) if timed_out(&err) => Answer::Nothing,
            // A daemon from before `/brief` (404), one that failed, or none.
            Ok(_) | Err(_) => Answer::NoDaemon,
        }
    }

    /// Whether `err` is a read of the daemon's answer running out of time.
    fn timed_out(err: &anyhow::Error) -> bool {
        err.chain().any(|cause| {
            cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
                matches!(
                    io.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                )
            })
        })
    }
}

/// Resolve the repository root directory's basename via
/// `git -C <dir> rev-parse --show-toplevel` for local `git init` repositories
/// that have no `origin` remote configured. Returns `None` outside a git
/// working tree or when `git` is unavailable.
pub(crate) fn git_toplevel_basename(dir: &std::path::Path) -> Option<String> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let toplevel = String::from_utf8(output.stdout).ok()?;
    let trimmed = toplevel.trim().trim_end_matches(['/', '\\']);
    let name = std::path::Path::new(trimmed)
        .file_name()
        .and_then(std::ffi::OsStr::to_str)?
        .trim();
    (!name.is_empty()).then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup while asserting outcomes"
    )]
    #![expect(clippy::expect_used, reason = "unit tests assert parser error paths")]

    use hippius_mem_core::DEFAULT_TOKEN_BUDGET;

    use super::Options;

    #[test]
    fn parses_tokens_and_repo_in_both_forms() -> anyhow::Result<()> {
        assert_eq!(
            Options::parse(&[])?,
            Some(Options {
                token_budget: DEFAULT_TOKEN_BUDGET,
                repo: None,
                port: None,
                token_file: None,
            })
        );
        assert_eq!(
            Options::parse(&[
                "--tokens".to_owned(),
                "800".to_owned(),
                "--repo".to_owned(),
                "widget".to_owned(),
            ])?,
            Some(Options {
                token_budget: 800,
                repo: Some("widget".to_owned()),
                port: None,
                token_file: None,
            })
        );
        assert_eq!(
            Options::parse(&["--tokens=450".to_owned(), "--repo=global".to_owned()])?,
            Some(Options {
                token_budget: 450,
                repo: Some("global".to_owned()),
                port: None,
                token_file: None,
            })
        );
        assert_eq!(
            Options::parse(&["--port=4100".to_owned(), "--token-file=/t/token".to_owned()])?,
            Some(Options {
                token_budget: DEFAULT_TOKEN_BUDGET,
                repo: None,
                port: Some(4100),
                token_file: Some("/t/token".to_owned()),
            })
        );
        assert_eq!(Options::parse(&["--help".to_owned()])?, None);
        assert_eq!(Options::parse(&["-h".to_owned()])?, None);
        Ok(())
    }

    #[test]
    fn rejects_unknown_flags_and_malformed_values() {
        let unknown =
            Options::parse(&["--bogus=SECRET11".to_owned()]).expect_err("unknown flag rejected");
        assert!(unknown.to_string().contains("--bogus"), "{unknown}");
        assert!(!unknown.to_string().contains("SECRET11"), "{unknown}");
        assert!(Options::parse(&["--tokens".to_owned(), "notanumber".to_owned()]).is_err());
        assert!(Options::parse(&["--tokens".to_owned(), "0".to_owned()]).is_err());
        assert!(Options::parse(&["--tokens".to_owned()]).is_err());
        assert!(Options::parse(&["--repo".to_owned()]).is_err());
        assert!(Options::parse(&["--repo=".to_owned()]).is_err());
        assert!(Options::parse(&["--port".to_owned(), "seventeen".to_owned()]).is_err());
        assert!(Options::parse(&["--token-file=".to_owned()]).is_err());
    }

    #[test]
    fn git_toplevel_basename_resolves_local_git_init_without_origin() -> anyhow::Result<()> {
        let tmp = tempfile::tempdir()?;
        assert_eq!(super::git_toplevel_basename(tmp.path()), None);

        let repo = tmp.path().join("my-local-repo");
        std::fs::create_dir(&repo)?;
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["init", "-q"])
            .status()?;
        assert!(status.success());
        let nested = repo.join("nested");
        std::fs::create_dir(&nested)?;
        assert_eq!(
            super::git_toplevel_basename(&nested).as_deref(),
            Some("my-local-repo")
        );
        Ok(())
    }
}
