//! Unified `hippius-mem setup` onboarding subcommand.
//!
//! Gives both humans and coding agents ONE predictable entry point for first-time
//! setup and adding teams — including `--web`, the zero-leak loopback browser
//! handoff where a coding agent launches the local setup wizard, the human enters
//! secrets directly into `127.0.0.1` in their browser, and the CLI exits with
//! structured secret-free JSON for the agent to continue.

use std::io::{IsTerminal as _, Write as _};

use anyhow::{Context as _, bail};
use serde::Serialize;

use crate::cli::{is_help_flag, print_help, scrub_flag_value, split_flag_value};
use crate::join_bundle::parse_orgs_csv;

/// Help text for `hippius-mem setup --help`.
const USAGE: &str = "\
hippius-mem setup — guided onboarding for humans and coding agents

Usage:
  hippius-mem setup                               Interactive terminal wizard
  hippius-mem setup --web [--port <n>] [--no-open] [--agent <list> | --all-detected]
                          [--init] [--json]       Open local browser wizard for secret-safe setup
  hippius-mem setup --solo [--team <name>] [--agent <list> | --all-detected]
                           [--init] [--json]      Zero-decision local trial vault
  hippius-mem setup --invite <file|-> [--orgs <host/org,...>]
                             [--agent <list> | --all-detected]
                             [--init] [--json]    Join a team from a compact token or TOML bundle

Options:
  --web                   Launch loopback dashboard in setup-handoff mode and wait until done
                          (human enters secrets in the browser; agents never see secrets)
  --solo                  Create a local trial vault (no Hippius bucket required)
  --team <name>           Namespace for --solo (default: trial)
  --invite <file|->       Consume a compact `hmem1:...` invite token or TOML bundle
  --orgs <host/org,...>   Git remote org routing patterns (required when adding a 2nd team)
  --port <n>              Loopback port for --web (default: 0, OS-assigned)
  --no-open               With --web, print the one-shot URL instead of opening a browser
  --agent <list>          Wire specific coding agents after setup (comma-separated)
  --all-detected          Wire Claude plus all detected coding agents after setup
  --init                  Provision the current git repo (`hippius-mem init`) after setup
  --json                  Emit secret-free JSON summary on stdout
  -h, --help              Print this help message
";

/// Secret-free result returned by `setup --web` (from the dashboard) or other
/// setup modes.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct SetupOutcome {
    pub(crate) ok: bool,
    pub(crate) mode: String,
    pub(crate) team: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) bucket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) author_ss58: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) config_path: Option<String>,
    pub(crate) agents_wired: bool,
    pub(crate) repo_initialized: bool,
    /// For a join: the invite's safety code, trust values and warnings
    /// ([`crate::bundle::InviteBundle::trust_notice`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) trust_notice: Option<String>,
}

enum Mode {
    Interactive { port: u16, no_open: bool },
    Web { port: u16, no_open: bool },
    Solo { team: Option<String> },
    Invite { source: String, orgs: Vec<String> },
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "CLI flag carrier mirroring independent boolean flags (--help, --all-detected, --init, --json)"
)]
struct SetupArgs {
    help: bool,
    mode: Mode,
    agent_arg: Option<String>,
    all_detected: bool,
    do_init: bool,
    json_out: bool,
}

fn parse_setup_args(args: &[String]) -> anyhow::Result<SetupArgs> {
    let mut mode: Option<Mode> = None;
    let mut team: Option<String> = None;
    let mut orgs: Vec<String> = Vec::new();
    let mut port: Option<u16> = None;
    let mut no_open = false;
    let mut agent_arg: Option<String> = None;
    let mut all_detected = false;
    let mut do_init = false;
    let mut json_out = false;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if is_help_flag(arg) {
            return Ok(SetupArgs {
                help: true,
                mode: Mode::Interactive {
                    port: 0,
                    no_open: false,
                },
                agent_arg: None,
                all_detected: false,
                do_init: false,
                json_out: false,
            });
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--team")? {
            team = Some(v.to_owned());
            continue;
        }
        if let Some(source) = parse_invite_flag(arg, &mut iter)? {
            if mode.is_some() {
                bail!("choose only one of --web, --solo, or --invite");
            }
            mode = Some(Mode::Invite {
                source,
                orgs: Vec::new(),
            });
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--orgs")? {
            orgs = parse_orgs_csv(v)?;
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--port")? {
            port = Some(
                v.parse::<u16>()
                    .with_context(|| format!("invalid --port `{v}`"))?,
            );
            continue;
        }
        if let Some(v) = split_flag_value(arg, &mut iter, "--agent")? {
            agent_arg = Some(v.to_owned());
            continue;
        }
        match arg.as_str() {
            "--web" => {
                if mode.is_some() {
                    bail!("choose only one of --web, --solo, or --invite");
                }
                mode = Some(Mode::Web {
                    port: 0,
                    no_open: false,
                });
            }
            "--solo" => {
                if mode.is_some() {
                    bail!("choose only one of --web, --solo, or --invite");
                }
                mode = Some(Mode::Solo { team: None });
            }
            "--no-open" => no_open = true,
            "--all-detected" => all_detected = true,
            "--init" => do_init = true,
            "--json" => json_out = true,
            other => bail!("unknown `setup` argument `{}`", scrub_flag_value(other)),
        }
    }

    if agent_arg.is_some() && all_detected {
        bail!("cannot combine `--agent` and `--all-detected`");
    }

    let resolved_mode = resolve_setup_mode(mode, team, orgs, port, no_open)?;

    Ok(SetupArgs {
        help: false,
        mode: resolved_mode,
        agent_arg,
        all_detected,
        do_init,
        json_out,
    })
}

fn parse_invite_flag<'a, I>(arg: &str, iter: &mut I) -> anyhow::Result<Option<String>>
where
    I: Iterator<Item = &'a String>,
{
    if arg == "--invite" {
        let val = iter
            .next()
            .map(String::as_str)
            .context("--invite requires a file path or `-` for stdin")?;
        if val != "-" && val.starts_with('-') {
            bail!(
                "--invite requires a file path or `-` (got `{}`; pass `--invite=<path>` if the filename begins with `-`)",
                scrub_flag_value(val)
            );
        }
        return Ok(Some(val.to_owned()));
    }
    if let Some(v) = crate::cli::split_inline_flag(arg, "--invite") {
        if v.trim().is_empty() {
            bail!("--invite= requires a file path or `-`");
        }
        return Ok(Some(v.to_owned()));
    }
    Ok(None)
}

fn resolve_setup_mode(
    mode: Option<Mode>,
    team: Option<String>,
    orgs: Vec<String>,
    port: Option<u16>,
    no_open: bool,
) -> anyhow::Result<Mode> {
    match mode {
        Some(Mode::Web { .. }) => {
            if team.is_some() {
                bail!("`--team` applies only to `--solo`, not `--web`");
            }
            if !orgs.is_empty() {
                bail!("`--orgs` applies only to `--invite`, not `--web`");
            }
            Ok(Mode::Web {
                port: port.unwrap_or(0),
                no_open,
            })
        }
        Some(Mode::Solo { .. }) => {
            if port.is_some() || no_open {
                bail!("`--port` and `--no-open` apply only to `--web` (or interactive setup)");
            }
            if !orgs.is_empty() {
                bail!("`--orgs` applies only to `--invite`, not `--solo`");
            }
            Ok(Mode::Solo { team })
        }
        Some(Mode::Invite { source, .. }) => {
            if port.is_some() || no_open {
                bail!("`--port` and `--no-open` apply only to `--web` (or interactive setup)");
            }
            if team.is_some() {
                bail!("`--team` applies only to `--solo`, not `--invite`");
            }
            Ok(Mode::Invite { source, orgs })
        }
        None | Some(Mode::Interactive { .. }) => {
            if team.is_some() || !orgs.is_empty() {
                bail!("pass `--solo --team <name>` or `--invite <file> --orgs <...>` explicitly");
            }
            Ok(Mode::Interactive {
                port: port.unwrap_or(0),
                no_open,
            })
        }
    }
}

/// Run `hippius-mem setup [OPTIONS]`.
///
/// # Errors
///
/// Returns an error for conflicting/invalid flags or if the selected setup flow fails.
pub(crate) async fn run(args: &[String]) -> anyhow::Result<()> {
    let parsed = parse_setup_args(args)?;
    if parsed.help {
        return print_help(USAGE);
    }

    let mut outcome = match parsed.mode {
        Mode::Solo { team } => run_solo(team).await?,
        Mode::Invite { source, orgs } => run_invite(&source, &orgs).await?,
        Mode::Web { port, no_open } => run_web_handoff(port, no_open).await?,
        Mode::Interactive { port, no_open } => run_interactive(port, no_open).await?,
    };
    if !outcome.ok {
        bail!("setup exited before a valid configuration was created");
    }

    let wiring = (|| -> anyhow::Result<()> {
        if let Some(agents) = parsed.agent_arg {
            crate::setup::install(&["--agent".to_owned(), agents])?;
            outcome.agents_wired = true;
        } else if parsed.all_detected {
            crate::setup::install(&["--all-detected".to_owned()])?;
            outcome.agents_wired = true;
        }

        if parsed.do_init {
            crate::setup::init(&[])?;
            outcome.repo_initialized = true;
        }
        Ok(())
    })();

    if let Err(err) = wiring {
        if !parsed.json_out {
            let _ = write_setup_outcome(&outcome, false);
        }
        return Err(err.context(format!(
            "setup already wrote the configuration for team `{}` (see the output above), \
             but post-setup agent/repository wiring failed",
            outcome.team
        )));
    }

    write_setup_outcome(&outcome, parsed.json_out)
}

fn write_setup_outcome(outcome: &SetupOutcome, json_out: bool) -> anyhow::Result<()> {
    let mut out = std::io::stdout().lock();
    if json_out {
        serde_json::to_writer_pretty(&mut out, outcome)?;
        writeln!(out)?;
    } else {
        writeln!(
            out,
            "\nSetup complete (`{}` mode): team `{}` is ready.",
            outcome.mode, outcome.team
        )?;
        if let Some(path) = &outcome.config_path {
            writeln!(out, "  config:      {path}")?;
        }
        if let Some(ss58) = &outcome.author_ss58 {
            writeln!(out, "  author_ss58: {ss58}")?;
        }
        if let Some(notice) = &outcome.trust_notice {
            writeln!(
                out,
                "\nThis machine now trusts the values of the invite below.\n{notice}"
            )?;
        }
        if !outcome.agents_wired {
            writeln!(
                out,
                "  next: wire your coding agent with `hippius-mem install --agent <client>` (or `--all-detected`)"
            )?;
        }
        if !outcome.repo_initialized {
            writeln!(
                out,
                "  next: in your project repo, run `hippius-mem init` and `hippius-mem doctor`"
            )?;
        }
    }
    out.flush()?;
    Ok(())
}

async fn run_solo(team: Option<String>) -> anyhow::Result<SetupOutcome> {
    let team_name = team.unwrap_or_else(|| "trial".to_owned());
    let summary = crate::quickstart::create_trial_vault(&team_name).await?;
    Ok(SetupOutcome {
        ok: true,
        mode: "solo".to_owned(),
        team: summary.team,
        bucket: None,
        author_ss58: summary.author_ss58,
        config_path: Some(summary.config_path.display().to_string()),
        agents_wired: false,
        repo_initialized: false,
        trust_notice: None,
    })
}

/// The setup outcome of a join, carrying the joiner-side trust notice so
/// every setup join path shows the safety code and warnings.
fn joined_outcome(joined: crate::team_cmd::JoinTeamResult) -> SetupOutcome {
    SetupOutcome {
        ok: true,
        mode: "invite".to_owned(),
        team: joined.team,
        bucket: Some(joined.bucket),
        author_ss58: Some(joined.author_ss58),
        config_path: Some(joined.config_path),
        agents_wired: false,
        repo_initialized: false,
        trust_notice: Some(joined.trust_notice),
    }
}

async fn run_invite(source: &str, orgs: &[String]) -> anyhow::Result<SetupOutcome> {
    let raw = if source == "-" {
        zeroize::Zeroizing::new(
            std::io::read_to_string(std::io::stdin())
                .context("reading invite token/bundle from stdin failed")?,
        )
    } else {
        if crate::bundle::looks_like_raw_invite_secret(source) {
            bail!(
                "invite secrets must not be passed as a CLI argument (they would appear in \
                 argv/history); pass a file path, `-` for stdin, or run `hippius-mem setup --web`"
            );
        }
        zeroize::Zeroizing::new(
            std::fs::read_to_string(source)
                .with_context(|| format!("reading invite file `{source}` failed"))?,
        )
    };
    let joined = crate::team_cmd::join_from_bundle_text(&raw, orgs).await?;
    drop(raw);
    Ok(joined_outcome(joined))
}

#[cfg(feature = "dashboard")]
async fn run_web_handoff(port: u16, no_open: bool) -> anyhow::Result<SetupOutcome> {
    crate::dashboard::run_setup_handoff(port, no_open).await
}

#[cfg(not(feature = "dashboard"))]
#[expect(
    clippy::unused_async,
    reason = "matches the async signature of the `dashboard`-enabled handoff"
)]
async fn run_web_handoff(_port: u16, _no_open: bool) -> anyhow::Result<SetupOutcome> {
    bail!(
        "`hippius-mem setup --web` requires `--features dashboard` (included in all release builds); \
         use `--solo` or `--invite <file>` instead"
    )
}

async fn run_interactive(port: u16, no_open: bool) -> anyhow::Result<SetupOutcome> {
    if !std::io::stdin().is_terminal() {
        bail!(
            "`hippius-mem setup` needs a mode when run without a terminal (e.g. by a coding agent):\n\
             - `hippius-mem setup --web --json`          (recommended: opens local browser wizard so the human enters secrets safely)\n\
             - `hippius-mem setup --invite <file> --json` (join from a saved invite file)\n\
             - `hippius-mem setup --solo --json`          (start a local solo trial vault)"
        );
    }

    let mut err = std::io::stderr();
    writeln!(err, "Hippius Memory — Guided Setup")?;
    writeln!(
        err,
        "  1. Open local browser wizard (recommended — secret-safe UI)"
    )?;
    writeln!(
        err,
        "  2. Join a team with an invite token (`hmem1:...`) or TOML bundle"
    )?;
    writeln!(err, "  3. Create / found a new team on a Hippius S3 bucket")?;
    writeln!(err, "  4. Start a solo local trial (no bucket required)")?;
    write!(err, "Choose [1-4] (default 1): ")?;
    err.flush()?;

    let mut choice = String::new();
    std::io::stdin().read_line(&mut choice)?;
    match choice.trim() {
        "" | "1" => run_web_handoff(port, no_open).await,
        "2" => run_interactive_join().await,
        "3" => run_interactive_create().await,
        "4" => {
            write!(err, "Namespace (default: trial): ")?;
            err.flush()?;
            let mut ns = String::new();
            std::io::stdin().read_line(&mut ns)?;
            let chosen = ns.trim();
            run_solo((!chosen.is_empty()).then(|| chosen.to_owned())).await
        }
        other => bail!("invalid choice `{other}`; expected 1, 2, 3, or 4"),
    }
}

async fn run_interactive_join() -> anyhow::Result<SetupOutcome> {
    let mut err = std::io::stderr();
    // Prompt for org routing BEFORE reading the invite until EOF so stdin is
    // not already stuck at EOF on Windows consoles or piped streams.
    let existing = crate::join_bundle::resolve_target_path().is_ok_and(|p| p.exists());
    let orgs = if existing {
        let suggestion = crate::join_bundle::derived_org_suggestion()
            .map_or_else(String::new, |s| format!(" (e.g. {s})"));
        write!(err, "Git org routing for this team{suggestion}: ")?;
        err.flush()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        parse_orgs_csv(&line)?
    } else {
        Vec::new()
    };
    writeln!(
        err,
        "Paste the invite token (`hmem1:...`) or TOML bundle, then press Ctrl-D (Ctrl-Z + Enter on Windows) on an empty line:"
    )?;
    let mut raw = zeroize::Zeroizing::new(String::with_capacity(4096));
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut raw)?;
    let joined = crate::team_cmd::join_from_bundle_text(&raw, &orgs).await?;
    drop(raw);
    Ok(joined_outcome(joined))
}

async fn run_interactive_create() -> anyhow::Result<SetupOutcome> {
    let mut err = std::io::stderr();
    write!(err, "Team namespace (e.g. acme): ")?;
    err.flush()?;
    let mut team_name = String::new();
    std::io::stdin().read_line(&mut team_name)?;
    write!(err, "Hippius S3 bucket name: ")?;
    err.flush()?;
    let mut bucket = String::new();
    std::io::stdin().read_line(&mut bucket)?;

    let existing = crate::join_bundle::resolve_target_path().is_ok_and(|p| p.exists());
    let orgs = if existing {
        let suggestion = crate::join_bundle::derived_org_suggestion()
            .map_or_else(String::new, |s| format!(" (e.g. {s})"));
        write!(err, "Git org routing for this team{suggestion}: ")?;
        err.flush()?;
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        parse_orgs_csv(&line)?
    } else {
        Vec::new()
    };

    write!(
        err,
        "Access key ID (leave blank to mint automatically with your console API token): "
    )?;
    err.flush()?;
    let mut akid = String::new();
    std::io::stdin().read_line(&mut akid)?;

    let result = crate::team_cmd::create_team_interactive_creds(
        team_name.trim(),
        bucket.trim(),
        orgs,
        akid.trim(),
    )
    .await?;
    Ok(SetupOutcome {
        ok: true,
        mode: "create".to_owned(),
        team: result.team,
        bucket: Some(result.bucket),
        author_ss58: Some(result.author_ss58),
        config_path: Some(result.config_path),
        agents_wired: false,
        repo_initialized: false,
        trust_notice: None,
    })
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests assert on deterministic CLI argument parses"
    )]

    use super::{Mode, parse_setup_args};

    fn args(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parse_setup_args_accepts_invite_stdin_dash() {
        let parsed = parse_setup_args(&args(&["--invite", "-", "--json"])).expect("dash stdin");
        assert!(parsed.json_out);
        assert!(matches!(parsed.mode, Mode::Invite { ref source, .. } if source == "-"));

        let inline = parse_setup_args(&args(&["--invite=-"])).expect("inline dash");
        assert!(matches!(inline.mode, Mode::Invite { ref source, .. } if source == "-"));
    }

    #[test]
    fn parse_setup_args_threads_port_and_rejects_incompatible_flags() {
        let interactive =
            parse_setup_args(&args(&["--port", "4123", "--no-open"])).expect("interactive port");
        assert!(matches!(
            interactive.mode,
            Mode::Interactive {
                port: 4123,
                no_open: true
            }
        ));

        assert!(parse_setup_args(&args(&["--solo", "--port", "4123"])).is_err());
        assert!(parse_setup_args(&args(&["--web", "--team", "acme"])).is_err());
        assert!(parse_setup_args(&args(&["--solo", "--web"])).is_err());
        assert!(
            parse_setup_args(&args(&["--solo", "--agent", "claude", "--all-detected"])).is_err()
        );
    }

    /// Both `setup` join paths carry the joiner-side trust notice into the
    /// outcome, and it is printed with the result.
    #[test]
    fn a_setup_join_shows_the_trust_notice() {
        let joined = crate::team_cmd::JoinTeamResult {
            team: "acme".to_owned(),
            bucket: "team-bucket".to_owned(),
            config_path: "/cfg/config.toml".to_owned(),
            author_ss58: "5Joiner".to_owned(),
            appended: false,
            member_key_published: true,
            rotated_team: false,
            founder_ss58: None,
            founder_pq_fingerprint: None,
            s3_endpoint: None,
            trust_summary: String::new(),
            safety_code: "1111 2222 3333 4444 5555 6666".to_owned(),
            trust_notice: "Invite safety code: 1111 2222 3333 4444 5555 6666\nWARNING: this invite pins no founder.\n".to_owned(),
        };
        let outcome = super::joined_outcome(joined);
        let notice = outcome
            .trust_notice
            .as_deref()
            .expect("a join carries the notice");
        assert!(notice.contains("Invite safety code: 1111"));
        assert!(notice.contains("pins no founder"));
        let json = serde_json::to_string(&outcome).expect("serialize");
        assert!(json.contains("trust_notice"), "{json}");
    }
}
