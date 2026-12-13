//! The `hippius-mem status [--json]` subcommand: one-shot machine + repo
//! status snapshot for both humans and coding agents.
//!
//! Designed as the FIRST command an agent runs to inspect whether
//! `hippius-mem` is configured, which teams exist, whether this machine is the
//! founder, which coding agents are detected/wired, whether the current git
//! repository is provisioned with hooks/mandates, and what exact next steps
//! are needed. Strictly read-only and secret-free (never prints S3 secrets,
//! team keys, signing seeds, or mnemonics).

use std::io::Write as _;
use std::path::PathBuf;

use anyhow::bail;
use hippius_mem_core::Signer as _;
use serde::Serialize;

use crate::cli::{is_help_flag, print_help, scrub_flag_value};
use crate::config::{Config, StorageBackend, TeamProfile};
use crate::resolver::{self, GitRemoteReader, RemoteReader as _, Resolution};
use crate::setup::AgentStatus;

/// Help text for `hippius-mem status --help`.
const USAGE: &str = "\
hippius-mem status — inspect local installation, teams, agents, and repo readiness

Usage:
  hippius-mem status [--json]

Options:
  --json      Emit machine-readable JSON (secret-free) for coding agents and scripts
  -h, --help  Print this help message
";

/// Compiled feature flags exposed in status output.
#[derive(Debug, Clone, Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "JSON wire DTO mirroring independent Cargo feature flags"
)]
pub(crate) struct FeaturesSummary {
    pub(crate) embeddings: bool,
    pub(crate) dashboard: bool,
    pub(crate) http_mcp: bool,
    pub(crate) console: bool,
    pub(crate) chain: bool,
}

/// Non-secret summary of one configured team profile.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ProfileSummary {
    pub(crate) name: String,
    pub(crate) storage: &'static str,
    pub(crate) bucket: String,
    pub(crate) orgs: Vec<String>,
    pub(crate) is_primary: bool,
    pub(crate) is_current_repo: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) author_ss58: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) founder_ss58: Option<String>,
    pub(crate) is_founder: bool,
}

/// Current working directory repository provisioning status.
#[derive(Debug, Clone, Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "JSON wire DTO carrying independent boolean repo/hook readiness probes"
)]
pub(crate) struct RepoStatus {
    pub(crate) cwd: String,
    pub(crate) is_git_repo: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) repo_root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) origin_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) routed_team: Option<String>,
    pub(crate) mandates_installed: bool,
    pub(crate) hooks_installed: bool,
    pub(crate) jq_available: bool,
    pub(crate) is_vendor_checkout: bool,
}

/// Complete, secret-free machine + repository status snapshot.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct StatusReport {
    pub(crate) version: &'static str,
    pub(crate) features: FeaturesSummary,
    pub(crate) config_path: Option<String>,
    pub(crate) config_exists: bool,
    pub(crate) config_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) config_error: Option<String>,
    pub(crate) s3_endpoint: Option<String>,
    pub(crate) profiles: Vec<ProfileSummary>,
    pub(crate) repo: RepoStatus,
    pub(crate) agents: Vec<AgentStatus>,
    pub(crate) next_steps: Vec<String>,
    /// A newer release than this binary, from the last update lookup
    /// (`hippius_mem::update_notice`). Absent when there is none, or when the
    /// `update_check` config switch is off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) update_available: Option<String>,
}

/// Collect the current machine + cwd status snapshot using the CLI's default
/// config resolution (`crate::config::resolve_config_file`: `HIPPIUS_MEM_CONFIG`,
/// else the user-global config, else a working-directory file only when neither
/// exists).
#[must_use]
pub(crate) fn collect_status() -> StatusReport {
    collect_status_inner(None)
}

/// Collect the status snapshot using an explicit default config path (used by
/// the local dashboard so `/api/status` and `/api/vaults` always read the exact
/// same config file).
#[cfg(feature = "dashboard")]
#[must_use]
pub(crate) fn collect_status_with_default(default_path: &str) -> StatusReport {
    collect_status_inner(Some(default_path))
}

fn collect_status_inner(default_path_override: Option<&str>) -> StatusReport {
    let features = FeaturesSummary {
        embeddings: cfg!(feature = "embeddings"),
        dashboard: cfg!(feature = "dashboard"),
        http_mcp: cfg!(feature = "http-mcp"),
        console: cfg!(feature = "console"),
        chain: cfg!(feature = "chain"),
    };

    let candidate_path = Some(resolve_effective_read_path(default_path_override));
    // Use `symlink_metadata` (via `path_is_present`) so a dangling symlink or
    // unreadable config path still surfaces `config_error` instead of looking absent.
    let file_exists = candidate_path
        .as_ref()
        .is_some_and(|p| std::fs::symlink_metadata(p).is_ok());

    let loaded = match default_path_override {
        Some(default_path) => Config::from_env_and_file_with_default(default_path),
        None => Config::from_env_and_file(),
    };
    let (config_valid, config_error, cfg_opt) = match loaded {
        Ok(cfg) => (true, None, Some(cfg)),
        Err(err) => {
            let msg =
                if file_exists || !matches!(err, crate::config::ConfigError::MissingField { .. }) {
                    Some(err.to_string())
                } else {
                    None
                };
            (false, msg, None)
        }
    };

    let repo = collect_repo_status(cfg_opt.as_ref());
    let routed_team = repo.routed_team.as_deref();
    let profiles = cfg_opt
        .as_ref()
        .map(|cfg| {
            cfg.all_profiles()
                .iter()
                .enumerate()
                .map(|(idx, p)| summarize_profile(p, idx == 0, routed_team))
                .collect()
        })
        .unwrap_or_default();

    let agents = crate::setup::home_dir()
        .map(|home| {
            let hermes_env = std::env::var_os("HERMES_HOME");
            crate::setup::inspect_all_agents(&home, hermes_env.as_deref())
        })
        .unwrap_or_default();

    let next_steps = compute_next_steps(file_exists, config_valid, &repo, &agents);

    let (config_exists, config_path_display) = match &cfg_opt {
        Some(cfg) => match &cfg.source_path {
            Some(src) => (true, Some(src.display().to_string())),
            // Valid env-only configuration with no file on disk.
            None => (false, None),
        },
        None => (
            file_exists,
            candidate_path.as_ref().map(|p| p.display().to_string()),
        ),
    };

    StatusReport {
        version: env!("CARGO_PKG_VERSION"),
        features,
        config_path: config_path_display,
        config_exists,
        config_valid,
        config_error,
        s3_endpoint: cfg_opt.as_ref().map(|c| c.s3_endpoint.clone()),
        profiles,
        repo,
        agents,
        next_steps,
        update_available: cfg_opt
            .as_ref()
            .map_or_else(
                || hippius_mem::update_notice::enabled_by_env().unwrap_or(true),
                |c| c.update_check,
            )
            .then(hippius_mem::update_notice::available)
            .flatten()
            .map(|latest| latest.to_string()),
    }
}

/// Resolve the exact config file path `Config::from_env_and_file[_with_default]`
/// checks so an invalid config file is reported accurately. One resolver for
/// both (`crate::config::resolve_config_file`), so status never names a file
/// the load skipped.
fn resolve_effective_read_path(default_path_override: Option<&str>) -> PathBuf {
    let choice = crate::config::resolve_config_file();
    if choice.origin != crate::config::ConfigOrigin::Explicit
        && let Some(default_path) = default_path_override
        && default_path != crate::config::DEFAULT_CONFIG_PATH
    {
        return PathBuf::from(default_path);
    }
    choice.path
}

/// A git remote URL as it may be shown in JSON status or the dashboard API:
/// with any `userinfo@` (a user name, password or token) removed, and
/// without its query string or fragment (`?access_token=...`).
///
/// Git's own rule ends the authority at the first `/`, `?` or `#` and takes
/// everything up to its last `@` as the userinfo. A password typed with a
/// raw `/`, `?` or `#` (`https://u:pa/ss@host/org/repo`,
/// `https://u:pa?ss@host/org/repo`) breaks that rule's authority early and
/// would show part of the password, so an `@` later in the URL also ends the
/// userinfo when what follows it, up to the next `/`, `?` or `#`, is followed
/// by a `/` (a host and then a path) or reads as a host (a domain whose last
/// label starts with a letter, an IPv4 address, an IPv6 literal or
/// `localhost`, with an optional numeric port). The last such `@` wins. An
/// `@` in the last path segment followed by no host (`repo@v1.2`,
/// `repo@main`) is kept; any other `@` in a path is stripped with what
/// precedes it, which loses part of the URL but never shows a credential. A
/// URL without a scheme (`git@host:org/repo`, a local path) carries no
/// password and is returned unchanged.
fn sanitize_origin_url(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return raw.to_owned();
    };
    let delimiter = |text: &str| text.find(['/', '?', '#']).unwrap_or(text.len());
    let authority_end = delimiter(rest);
    let starts_a_host = |at: usize| {
        let after = &rest[at + 1..];
        let host = &after[..delimiter(after)];
        !host.is_empty() && (after[host.len()..].starts_with('/') || names_a_host(host))
    };
    let userinfo_end = rest
        .match_indices('@')
        .map(|(at, _)| at)
        .rev()
        .find(|&at| starts_a_host(at))
        .or_else(|| rest[..authority_end].rfind('@'));
    let after_userinfo = userinfo_end.map_or(rest, |at| &rest[at + 1..]);
    let shown = after_userinfo
        .find(['?', '#'])
        .map_or(after_userinfo, |end| &after_userinfo[..end]);
    format!("{scheme}://{shown}")
}

/// Whether `segment` (the text up to a `/`) reads as a host, with an
/// optional numeric port: a domain whose last label starts with a letter
/// (`github.com`, not `v1.2`), an IPv4 address, an IPv6 literal, or
/// `localhost`.
fn names_a_host(segment: &str) -> bool {
    let (host, port) = match segment.rsplit_once(':') {
        Some((host, port)) if !segment.starts_with('[') || host.ends_with(']') => {
            (host, Some(port))
        }
        _ => (segment, None),
    };
    let port_ok =
        port.is_none_or(|port| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()));
    if !port_ok || host.is_empty() {
        return false;
    }
    if host.starts_with('[') {
        return host.ends_with(']') && !host.contains('@');
    }
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let well_formed = labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    let ipv4 = labels.len() == 4
        && labels
            .iter()
            .all(|label| label.bytes().all(|b| b.is_ascii_digit()));
    let domain = labels
        .last()
        .is_some_and(|tld| tld.bytes().next().is_some_and(|b| b.is_ascii_alphabetic()));
    well_formed && (ipv4 || domain)
}

fn collect_repo_status(cfg_opt: Option<&Config>) -> RepoStatus {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let repo_root = find_git_root(&cwd);
    let is_git_repo = repo_root.is_some();
    let origin_url = GitRemoteReader.origin_url(&cwd);
    let is_vendor_checkout = repo_root
        .as_ref()
        .is_some_and(|root| root.join("hippius-mem/Cargo.toml").is_file());

    let routed_team = cfg_opt.and_then(|cfg| {
        let profiles = cfg.all_profiles();
        match resolver::resolve(&profiles, origin_url.as_deref()) {
            Resolution::Bound(p) => Some(p.name.clone()),
            Resolution::Disabled(_) => None,
        }
    });

    let (mandates_installed, hooks_installed) = match &repo_root {
        Some(root) => (has_mandates(root), has_hooks(root)),
        None => (false, false),
    };
    let jq_available = crate::doctor::jq_on_path(std::env::var_os("PATH").as_deref());

    RepoStatus {
        cwd: cwd.display().to_string(),
        is_git_repo,
        repo_root: repo_root.as_ref().map(|p| p.display().to_string()),
        origin_url: origin_url.as_deref().map(sanitize_origin_url),
        routed_team,
        mandates_installed,
        hooks_installed,
        jq_available,
        is_vendor_checkout,
    }
}

fn compute_next_steps(
    config_exists: bool,
    config_valid: bool,
    repo: &RepoStatus,
    agents: &[AgentStatus],
) -> Vec<String> {
    let mut next_steps = Vec::new();
    if config_valid {
        let any_wired = agents.iter().any(|a| a.wired);
        let detected_unwired: Vec<&str> = agents
            .iter()
            .filter(|a| a.detected && !a.wired)
            .map(|a| a.id)
            .collect();
        if !any_wired {
            next_steps.push(
                "No coding agents are wired yet. Run `hippius-mem install --all-detected` (or `--agent <name>`)."
                    .to_owned(),
            );
        } else if !detected_unwired.is_empty() {
            next_steps.push(format!(
                "Additional detected agents not yet wired ({}): run `hippius-mem install --agent {}` if you use them.",
                detected_unwired.join(", "),
                detected_unwired.join(",")
            ));
        }

        if repo.is_git_repo && !repo.is_vendor_checkout && !repo.mandates_installed {
            next_steps.push(
                "This git repo is not provisioned yet. Run `hippius-mem init` here to install rules and hooks."
                    .to_owned(),
            );
        }
        if repo.hooks_installed && !repo.jq_available {
            next_steps.push(
                "Hooks are installed but `jq` is missing from PATH — install `jq` (`brew install jq` / `apt-get install -y jq`)."
                    .to_owned(),
            );
        }
    } else if config_exists {
        next_steps.push(
            "Fix the configuration error shown above, or run `hippius-mem setup --web` to reconfigure."
                .to_owned(),
        );
    } else {
        next_steps.push(
            "No config found yet. Run `hippius-mem setup --web` (opens local browser wizard for secrets), `hippius-mem setup --solo` (local trial), or `hippius-mem setup --invite <file>` (join a team)."
                .to_owned(),
        );
    }
    next_steps
}

fn summarize_profile(
    profile: &TeamProfile,
    is_primary: bool,
    routed_team: Option<&str>,
) -> ProfileSummary {
    let author_ss58 = profile
        .signer()
        .ok()
        .map(|s| s.author_ss58().as_str().to_owned());
    let is_founder = match (author_ss58.as_deref(), profile.founder_ss58.as_deref()) {
        (Some(a), Some(f)) => a == f,
        _ => false,
    };
    ProfileSummary {
        name: profile.name.clone(),
        storage: match profile.storage {
            StorageBackend::Local => "local",
            StorageBackend::S3 => "s3",
        },
        bucket: profile.bucket.clone(),
        orgs: profile.orgs.clone(),
        is_primary,
        is_current_repo: routed_team == Some(profile.name.as_str()),
        author_ss58,
        founder_ss58: profile.founder_ss58.clone(),
        is_founder,
    }
}

fn find_git_root(cwd: &std::path::Path) -> Option<PathBuf> {
    let output = std::process::Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .current_dir(cwd)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let s = String::from_utf8(output.stdout).ok()?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

fn has_mandates(root: &std::path::Path) -> bool {
    for name in ["CLAUDE.md", "AGENTS.md"] {
        if let Ok(content) = std::fs::read_to_string(root.join(name))
            && content.contains("<!-- hippius-mem:start -->")
        {
            return true;
        }
    }
    false
}

fn has_hooks(root: &std::path::Path) -> bool {
    root.join(".claude/hooks/hippius-mem-recall-preflight.sh")
        .is_file()
        || root.join(".agents/hooks.json").is_file()
}

/// Run `hippius-mem status [--json]`.
///
/// # Errors
///
/// Returns an error on unknown arguments or stdout write failure.
pub(crate) fn run(args: &[String]) -> anyhow::Result<()> {
    let mut json_out = false;
    for arg in args {
        if is_help_flag(arg) {
            return print_help(USAGE);
        }
        if arg == "--json" {
            json_out = true;
            continue;
        }
        let flag = scrub_flag_value(arg);
        bail!("unknown status argument `{flag}`; usage: hippius-mem status [--json]");
    }

    let report = collect_status();
    let mut out = std::io::stdout().lock();
    if json_out {
        serde_json::to_writer_pretty(&mut out, &report)?;
        writeln!(out)?;
        out.flush()?;
        return Ok(());
    }
    write_status_text(&mut out, &report)?;
    out.flush()?;
    Ok(())
}

fn write_status_text(out: &mut impl std::io::Write, report: &StatusReport) -> anyhow::Result<()> {
    writeln!(out, "hippius-mem {}", report.version)?;
    if let Some(latest) = report
        .update_available
        .as_deref()
        .and_then(hippius_mem::update_notice::Version::parse)
    {
        writeln!(
            out,
            "  update:   {}",
            hippius_mem::update_notice::notice(&latest)
        )?;
    }
    let feats: Vec<&str> = [
        report.features.embeddings.then_some("embeddings"),
        report.features.dashboard.then_some("dashboard"),
        report.features.http_mcp.then_some("http-mcp"),
        report.features.console.then_some("console"),
        report.features.chain.then_some("chain"),
    ]
    .into_iter()
    .flatten()
    .collect();
    writeln!(
        out,
        "  features: {}",
        if feats.is_empty() {
            "lean".to_owned()
        } else {
            feats.join(", ")
        }
    )?;
    writeln!(
        out,
        "  config:   {} ({})",
        report.config_path.as_deref().unwrap_or("(unresolved)"),
        if report.config_valid {
            "valid"
        } else if report.config_exists {
            "invalid"
        } else {
            "not configured"
        }
    )?;
    if let Some(err) = &report.config_error {
        writeln!(out, "  error:    {err}")?;
    }

    if !report.profiles.is_empty() {
        writeln!(out, "\nTeams ({}):", report.profiles.len())?;
        for p in &report.profiles {
            let role = if p.is_founder {
                "founder"
            } else if p.storage == "local" {
                "solo trial"
            } else {
                "member"
            };
            let current = if p.is_current_repo {
                " [current repo]"
            } else {
                ""
            };
            let orgs = if p.orgs.is_empty() {
                "catch-all".to_owned()
            } else {
                p.orgs.join(", ")
            };
            writeln!(
                out,
                "  - {} ({}, {}, routing: {}){}",
                p.name, p.storage, role, orgs, current
            )?;
            if !p.bucket.is_empty() {
                writeln!(out, "      bucket:      {}", p.bucket)?;
            }
            if let Some(ss58) = &p.author_ss58 {
                writeln!(out, "      author_ss58: {ss58}")?;
            }
        }
    }

    write_agents_and_repo_text(out, report)
}

fn write_agents_and_repo_text(
    out: &mut impl std::io::Write,
    report: &StatusReport,
) -> anyhow::Result<()> {
    let wired: Vec<String> = report
        .agents
        .iter()
        .filter(|a| a.wired)
        .map(|a| match a.transport {
            Some(t) => format!("{} ({t})", a.id),
            None => a.id.to_owned(),
        })
        .collect();
    let detected_unwired: Vec<&str> = report
        .agents
        .iter()
        .filter(|a| a.detected && !a.wired)
        .map(|a| a.id)
        .collect();
    writeln!(out, "\nCoding agents:")?;
    writeln!(
        out,
        "  wired:            {}",
        if wired.is_empty() {
            "(none)".to_owned()
        } else {
            wired.join(", ")
        }
    )?;
    if !detected_unwired.is_empty() {
        writeln!(out, "  detected unwired: {}", detected_unwired.join(", "))?;
    }

    writeln!(out, "\nCurrent directory:")?;
    if report.repo.is_git_repo {
        writeln!(
            out,
            "  repo:     {} (routed team: {})",
            report.repo.repo_root.as_deref().unwrap_or(&report.repo.cwd),
            report.repo.routed_team.as_deref().unwrap_or("(none)")
        )?;
        writeln!(
            out,
            "  init:     mandates={}, hooks={}, jq={}",
            if report.repo.mandates_installed {
                "yes"
            } else {
                "no"
            },
            if report.repo.hooks_installed {
                "yes"
            } else {
                "no"
            },
            if report.repo.jq_available {
                "yes"
            } else {
                "missing"
            }
        )?;
    } else {
        writeln!(out, "  not a git repository ({})", report.repo.cwd)?;
    }

    if !report.next_steps.is_empty() {
        writeln!(out, "\nNext steps:")?;
        for step in &report.next_steps {
            writeln!(out, "  - {step}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{RepoStatus, compute_next_steps, sanitize_origin_url};

    #[test]
    fn sanitize_origin_url_strips_credentials_from_every_shape() {
        let cases = [
            (
                "https://user:ghp_secret123@github.com/org/repo.git",
                "https://github.com/org/repo.git",
            ),
            (
                "https://ghp_token@github.com/org/repo",
                "https://github.com/org/repo",
            ),
            ("git@github.com:org/repo.git", "git@github.com:org/repo.git"),
            (
                "https://github.com/org/repo.git",
                "https://github.com/org/repo.git",
            ),
            (
                "https://user:pa/ss@github.com/org/repo",
                "https://github.com/org/repo",
            ),
            (
                "https://u:pa/ss@gitserver/org/repo",
                "https://gitserver/org/repo",
            ),
            (
                "https://tok@gitserver/org/repo",
                "https://gitserver/org/repo",
            ),
            (
                "https://u:a/b@c@git.example:8443/org/repo.git",
                "https://git.example:8443/org/repo.git",
            ),
            (
                "https://github.com/org/repo@v1.2",
                "https://github.com/org/repo@v1.2",
            ),
            (
                "https://git.example:8443/org/repo@v1.2",
                "https://git.example:8443/org/repo@v1.2",
            ),
            (
                "https://[::1]:8080/org/repo@main",
                "https://[::1]:8080/org/repo@main",
            ),
            ("https://localhost/org/repo", "https://localhost/org/repo"),
            (
                "https://github.com/org/repo.git?access_token=abc#frag",
                "https://github.com/org/repo.git",
            ),
            (
                "https://u:p@github.com/org/repo?x=1",
                "https://github.com/org/repo",
            ),
            (
                "ssh://git@github.com/org/repo.git",
                "ssh://github.com/org/repo.git",
            ),
            ("/srv/git/repo.git", "/srv/git/repo.git"),
            // A dotted user name and a password of digits and `/`: the text
            // before the first `/` reads as `host:port`.
            (
                "https://john.doe:1234/abcd@github.com/org/repo",
                "https://github.com/org/repo",
            ),
            (
                "https://john.doe:1234/ab/cd@git.example:8443/org/repo.git",
                "https://git.example:8443/org/repo.git",
            ),
            (
                "https://john.doe:1234/abcd@10.0.0.7/org/repo",
                "https://10.0.0.7/org/repo",
            ),
            (
                "https://john.doe:1234/abcd@localhost/org/repo",
                "https://localhost/org/repo",
            ),
            (
                "https://john.doe:1234/abcd@[::1]:8080/org/repo",
                "https://[::1]:8080/org/repo",
            ),
            (
                "https://john.doe:1234/abcd@github.com/org/repo@v1.2",
                "https://github.com/org/repo@v1.2",
            ),
            (
                "https://john.doe:1234@github.com/org/repo",
                "https://github.com/org/repo",
            ),
            (
                "https://github.com/org/repo@v1.2?token=abc",
                "https://github.com/org/repo@v1.2",
            ),
        ];
        for (raw, shown) in cases {
            assert_eq!(sanitize_origin_url(raw), shown, "{raw}");
        }
    }

    /// The shapes git's own authority rule alone gets wrong: a password with
    /// `/` before a single-label host, or with `?` or `#`, which end git's
    /// authority early; and a tag on a single-label host's path.
    #[test]
    fn sanitize_origin_url_covers_passwords_that_end_gits_authority_early() {
        let cases = [
            (
                "https://john.doe:1234/abcd@gitserver/org/repo",
                "https://gitserver/org/repo",
            ),
            (
                "https://u:pa?ss@github.com/org/repo",
                "https://github.com/org/repo",
            ),
            (
                "https://u:pa#ss@github.com/org/repo",
                "https://github.com/org/repo",
            ),
            (
                "https://gitserver/org/repo@v1",
                "https://gitserver/org/repo@v1",
            ),
            ("https://tok@gitserver", "https://gitserver"),
        ];
        for (raw, shown) in cases {
            assert_eq!(sanitize_origin_url(raw), shown, "{raw}");
        }
    }

    #[test]
    fn compute_next_steps_guides_unconfigured_and_invalid_and_uninitialized_repos() {
        let repo = RepoStatus {
            cwd: "/tmp/proj".to_owned(),
            is_git_repo: true,
            repo_root: Some("/tmp/proj".to_owned()),
            origin_url: None,
            routed_team: Some("acme".to_owned()),
            mandates_installed: false,
            hooks_installed: false,
            jq_available: true,
            is_vendor_checkout: false,
        };
        let fresh = compute_next_steps(false, false, &repo, &[]);
        assert!(fresh.iter().any(|s| s.contains("setup --web")));

        let broken = compute_next_steps(true, false, &repo, &[]);
        assert!(broken.iter().any(|s| s.contains("Fix the configuration")));

        let ready = compute_next_steps(true, true, &repo, &[]);
        assert!(ready.iter().any(|s| s.contains("hippius-mem init")));
        assert!(ready.iter().any(|s| s.contains("install --all-detected")));
    }
}
