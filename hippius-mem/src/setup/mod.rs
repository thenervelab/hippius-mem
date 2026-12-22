//! Agent provisioning (Claude Code first; other local MCP clients via adapters).
//!
//! Three entry points:
//! - [`init`] — provision the current repo: inject the mandates block into
//!   `CLAUDE.md` and `AGENTS.md` (the convention file non-Claude agents read),
//!   install the recall/remember hooks, deregister any stale project-scope MCP
//!   entry, and ignore the per-machine hook cache.
//! - [`install`] — provision user-global MCP registration (and the Hermes
//!   memory-provider plugin). Bare `install` prompts on a TTY and refuses
//!   without `--agent` / `--all-detected` otherwise. `--all-detected` is
//!   Claude Code plus every adapter whose product directory already exists
//!   under `$HOME`. `--agent claude` is Claude-only.
//! - [`provision_on_serve`] — called on every server boot. In a provisioned
//!   repo it refreshes the existing instruction blocks (`CLAUDE.md` when
//!   Claude Code is the active agent, `AGENTS.md` for any client) and repairs
//!   BROKEN hook pairs additively (per-pair consent — see
//!   [`repair_drifted_hooks`]); in an un-provisioned repo it either nudges
//!   (the default — zero writes) or, under the `auto_init` standing opt-in,
//!   runs the same provisioning `init` does behind a conservative preflight.
//!   Never touches MCP registration or global config (explicit intent), and
//!   never treats `$HOME` as the launch repo (the dotfiles-repo bound in
//!   [`provision_repo_on_serve`]).
//!
//! All provisioning is idempotent and follows the binary's `anyhow`-with-context
//! error style (see `doctor.rs`/`admin.rs`); the filesystem/JSON primitives live
//! in the `instructions`, `hooks`, `mcp`, and `agents` submodules.

// Atomic, symlink-safe file replacement shared by the write sites below. Every
// config write in this module goes through it so a planted symlink cannot
// redirect an `init`/self-heal write (CWE-59/CWE-377). `pub(crate)`: `upgrade`
// reuses `atomic::atomic_write_private` to rewrite a trial config to
// `storage = "s3"` — the fsync-before-rename durability this module already
// provides matters there too, since `team_key_hex` in that file is the ONLY
// persisted copy of the team's encryption key.
mod agents;
pub(crate) use agents::{AgentStatus, adapter_wiring_warnings, inspect_all_agents};
pub(crate) mod atomic;
#[cfg(feature = "http-mcp")]
mod daemon;
#[cfg(all(test, feature = "http-mcp"))]
pub(crate) use daemon::write_unit_for_test as write_daemon_unit_for_test;
#[cfg(feature = "http-mcp")]
pub(crate) use daemon::{
    UnitConfig as DaemonUnitConfig, installed_and_running as daemon_running,
    installed_but_unproven as daemon_unproven, restart as restart_daemon,
    unit_config_path as daemon_unit_config_path,
};
pub(crate) mod hermes;
mod hooks;
mod instructions;
mod jsonc;
mod legacy_hooks;
// `pub(crate)`: `join --bundle` reuses `mcp::resolved_global_config_path` so
// the config it writes lands exactly where the installer and dashboard look.
pub(crate) mod mcp;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, bail};

/// Environment variable Claude Code sets in every agent process. Its presence is
/// how self-heal knows Claude Code — rather than another agent — is driving.
const CLAUDE_CODE_ENV: &str = "CLAUDECODE";

/// The per-machine hook-cache directory, ignored from version control by `init`.
const HOOK_CACHE_IGNORE: &str = ".hippius-mem/";

/// fastembed's model cache. The `embeddings` build now pins this to a
/// per-machine directory (see `hippius-mem-core`'s `default_cache_dir`), so it
/// should never land in a repo — this entry is a rollout safety net that also
/// hides any cache an older binary already wrote into the tree.
const FASTEMBED_CACHE_IGNORE: &str = ".fastembed_cache/";

/// The repo-default config file (`crate::config::DEFAULT_CONFIG_PATH`), which
/// `join --bundle` directs joiners to create at the repo root holding a live S3
/// secret and the team key — one `git add .` on an un-ignored copy publishes
/// both. Only the default name is covered: a custom `HIPPIUS_MEM_CONFIG` path
/// is the operator's choice and typically lives outside the repo, so it is
/// outside this repo-scoped gitignore's reach.
const CONFIG_FILE_IGNORE: &str = "hippius-mem.toml";

/// The file under `.hippius-mem/` that `init --uninstall` leaves, so `auto_init`
/// does not provision the repository again. `init` removes it. `.hippius-mem/`
/// is gitignored, so the choice is this checkout's.
const NO_AUTO_INIT_MARKER: &str = "no-auto-init";

/// The instruction files `init` writes, with the heading it gives a new one.
const INSTRUCTION_FILES: [(&str, &str); 2] =
    [("CLAUDE.md", "# CLAUDE.md"), ("AGENTS.md", "# AGENTS.md")];

/// Under `.hippius-mem`: the instruction files `init` created, one name per
/// line, so `init --uninstall` deletes only those (and only when nothing but
/// the heading `init` wrote is left).
const CREATED_BY_INIT: &str = "created-by-init";

/// The names [`CREATED_BY_INIT`] lists that are instruction files.
fn files_init_created(repo: &Path) -> Vec<&'static str> {
    let listed = atomic::read_within(repo, &format!(".hippius-mem/{CREATED_BY_INIT}"))
        .ok()
        .flatten()
        .unwrap_or_default();
    INSTRUCTION_FILES
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| listed.lines().any(|line| line.trim() == *name))
        .collect()
}

/// Add `names` to [`CREATED_BY_INIT`].
fn record_files_init_created(repo: &Path, names: &[&str]) -> anyhow::Result<()> {
    let mut all = files_init_created(repo);
    for name in names {
        if !all.contains(name) {
            all.extend(
                INSTRUCTION_FILES
                    .iter()
                    .map(|(n, _)| *n)
                    .filter(|n| n == name),
            );
        }
    }
    let dir = atomic::ensure_dir_within(repo, ".hippius-mem")?;
    let body: String = all.iter().flat_map(|name| [*name, "\n"]).collect();
    atomic::atomic_write(&dir.join(CREATED_BY_INIT), body.as_bytes())
}

/// Remove `.hippius-mem/<name>`; absent is fine.
fn remove_state_file(repo: &Path, name: &str) -> anyhow::Result<()> {
    atomic::check_dir_within(repo, ".hippius-mem")?;
    match std::fs::remove_file(repo.join(".hippius-mem").join(name)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing .hippius-mem/{name} failed")),
    }
}

/// What the marker says to a person who finds it.
const NO_AUTO_INIT_TEXT: &str = "`hippius-mem init --uninstall` was run here, so `auto_init` \
leaves this repository alone. Run `hippius-mem init` to provision it again.\n";

/// Flags shared by `init` and `install`.
///
/// `init` ignores [`Self::agents`] (repo provisioning is agent-agnostic via
/// `AGENTS.md`). `install` uses it to choose MCP adapters.
#[derive(Debug, Default, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "CLI switches (--help / --no-hooks / --allow-overwrite-tracked / --uninstall) are independent boolean flags"
)]
struct SetupFlags {
    /// Print subcommand usage and exit `0` without touching disk.
    help: bool,
    /// Skip installing hook scripts and their `settings.json` entries.
    no_hooks: bool,
    /// Force regeneration of a git-tracked, clean instruction block (see
    /// [`instructions::write_md_section`]).
    allow_overwrite_tracked: bool,
    /// Reverse provisioning instead of applying it.
    uninstall: bool,
    /// Which user-global MCP adapters `install` should touch.
    agents: agents::AgentSelect,
    /// Hermes-only install targets (`HERMES_HOME` / profiles).
    hermes: hermes::HermesOpts,
}

const INIT_HELP: &str = "\
Usage: hippius-mem init [OPTIONS]

Provision the current repository with CLAUDE.md + AGENTS.md mandates, Claude/Grok/Antigravity
recall/remember hooks, and .gitignore cache/config rules.

Options:
  --no-hooks                 Skip installing .claude/hooks scripts, settings.json, and .agents/hooks.json
  --allow-overwrite-tracked  Regenerate a git-tracked, clean instruction block
  --uninstall                Remove hippius-mem instruction blocks and hooks from this repo
  -h, --help                 Print this help message
";

const INSTALL_HELP: &str = "\
Usage: hippius-mem install [OPTIONS]

Register hippius-mem in user-global coding-agent configurations under $HOME.

Options:
  --agent <name[,name...]>   Target specific agent(s): claude, claude-desktop, grok, codex,
                             gemini, hermes, openclaw, cursor, windsurf, antigravity,
                             agy (alias: antigravity-cli), opencode, vscode (alias: copilot),
                             zed, cline, roo (alias: roo-code), amp, kiro
  --all-detected             Target Claude plus every agent whose config directory exists
  --uninstall                Remove hippius-mem registration from the selected agent(s)
  --allow-overwrite-tracked  Regenerate a git-tracked, clean ~/.claude/CLAUDE.md block
  --hermes-home <path>       Explicit Hermes home directory (requires --agent hermes)
  --hermes-profile <name>    Target one named Hermes profile
  --hermes-all-profiles      Target default Hermes home plus every profile under profiles/
  -h, --help                 Print this help message
";

impl SetupFlags {
    /// Parse the flags accepted by `init`/`install`.
    ///
    /// # Errors
    ///
    /// Returns an error on any unrecognized argument, an `--agent` with no
    /// value, an unknown agent name, or `--agent` combined with
    /// `--all-detected`.
    fn parse(args: &[String]) -> anyhow::Result<Self> {
        let mut flags = SetupFlags::default();
        let mut explicit = Vec::new();
        let mut all_detected = false;
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "-h" | "--help" => flags.help = true,
                "--no-hooks" => flags.no_hooks = true,
                "--allow-overwrite-tracked" => flags.allow_overwrite_tracked = true,
                "--uninstall" => flags.uninstall = true,
                "--all-detected" => all_detected = true,
                "--hermes-all-profiles" => flags.hermes.all_profiles = true,
                "--hermes-home" => {
                    let value = iter
                        .next()
                        .map(String::as_str)
                        .context("--hermes-home requires a path")?;
                    flags.hermes.home = Some(std::path::PathBuf::from(value));
                }
                other if let Some(value) = other.strip_prefix("--hermes-home=") => {
                    if value.is_empty() {
                        bail!("--hermes-home requires a path");
                    }
                    flags.hermes.home = Some(std::path::PathBuf::from(value));
                }
                "--hermes-profile" => {
                    let value = iter
                        .next()
                        .map(String::as_str)
                        .context("--hermes-profile requires a name")?;
                    flags.hermes.profile = Some(value.to_owned());
                }
                other if let Some(value) = other.strip_prefix("--hermes-profile=") => {
                    if value.is_empty() {
                        bail!("--hermes-profile requires a name");
                    }
                    flags.hermes.profile = Some(value.to_owned());
                }
                "--agent" => {
                    let value = iter.next().map(String::as_str).with_context(|| {
                        format!("--agent requires a value ({})", agents::ACCEPTED_AGENTS)
                    })?;
                    agents::parse_agent_list(value, &mut explicit)?;
                }
                other if let Some(list) = other.strip_prefix("--agent=") => {
                    agents::parse_agent_list(list, &mut explicit)?;
                }
                other => {
                    let flag = crate::cli::scrub_flag_value(other);
                    bail!(
                        "unknown argument `{flag}`; usage: init|install \
                         [--no-hooks] [--allow-overwrite-tracked] [--uninstall] \
                         [--agent <name[,name...]>] [--all-detected] \
                         [--hermes-home <path>] [--hermes-profile <name>] [--hermes-all-profiles] \
                         [-h|--help]"
                    );
                }
            }
        }
        if all_detected && !explicit.is_empty() {
            bail!("--agent and --all-detected cannot be combined");
        }
        flags.agents = if all_detected {
            agents::AgentSelect::AllDetected
        } else if explicit.is_empty() {
            agents::AgentSelect::Required
        } else {
            agents::AgentSelect::Explicit(explicit)
        };
        Ok(flags)
    }

    /// Reject user-global `install` flags passed to repo-scoped `init`.
    fn validate_for_init(&self) -> anyhow::Result<()> {
        match &self.agents {
            agents::AgentSelect::Explicit(_) => {
                bail!(
                    "`--agent` is a `hippius-mem install` flag; `init` provisions the current \
                     repository only (run `hippius-mem install --agent ...` for user-global wiring)"
                );
            }
            agents::AgentSelect::AllDetected => {
                bail!(
                    "`--all-detected` is a `hippius-mem install` flag; `init` provisions the \
                     current repository only"
                );
            }
            agents::AgentSelect::Required => {}
        }
        if self.hermes.requested() {
            bail!(
                "`--hermes-home` / `--hermes-profile` / `--hermes-all-profiles` are \
                 `hippius-mem install` flags (use `hippius-mem install --agent hermes ...`)"
            );
        }
        Ok(())
    }

    /// Reject repo-scoped `init` flags passed to user-global `install`.
    fn validate_for_install(&self) -> anyhow::Result<()> {
        if self.no_hooks {
            bail!(
                "`--no-hooks` is a `hippius-mem init` flag; hooks are installed per-repository, \
                 not by `hippius-mem install`"
            );
        }
        Ok(())
    }
}

fn write_stdout_help(help: &str) -> anyhow::Result<()> {
    use std::io::Write as _;

    let mut out = std::io::stdout().lock();
    out.write_all(help.as_bytes())
        .context("writing help output to stdout failed")?;
    out.flush().context("flushing stdout failed")
}

/// Whether Claude Code is the active agent, per the injected env `lookup`.
///
/// The `lookup` seam mirrors `Config::from_sources`: production passes a closure
/// over `std::env::var`, tests pass a fixture map, so detection is verified with
/// no process-global env mutation.
fn claude_code_active(lookup: impl Fn(&str) -> Option<String>) -> bool {
    matches!(lookup(CLAUDE_CODE_ENV), Some(value) if !value.is_empty())
}

/// Run the `init` subcommand: provision the current working directory.
///
/// # Errors
///
/// Returns an error if the cwd cannot be resolved, an argument is unknown, or any
/// provisioning step fails.
pub(crate) fn init(args: &[String]) -> anyhow::Result<()> {
    let flags = SetupFlags::parse(args)?;
    if flags.help {
        return write_stdout_help(INIT_HELP);
    }
    flags.validate_for_init()?;
    let repo = std::env::current_dir().context("resolving the current directory failed")?;
    let uninstall = flags.uninstall;
    configure_repo(&repo, &flags)?;
    // MCP registration is `install --agent claude` (and `--all-detected` when
    // Claude is selected). `init` only provisions the repo: instruction
    // blocks and hooks. A Hermes-only machine must not gain `~/.claude.json`.
    let verb = if uninstall { "uninstall" } else { "init" };
    tracing::info!(repo = %repo.display(), "hippius-mem {verb} complete");
    Ok(())
}

/// Run the `install` subcommand: provision user-global config under `$HOME`.
///
/// # Errors
///
/// Returns an error if `$HOME` is unset, an argument is unknown, or any
/// provisioning step fails.
pub(crate) fn install(args: &[String]) -> anyhow::Result<()> {
    let mut flags = SetupFlags::parse(args)?;
    if flags.help {
        return write_stdout_help(INSTALL_HELP);
    }
    flags.validate_for_install()?;
    let home = home_dir().context("$HOME is not set; cannot locate the user config directory")?;
    let hermes_env = std::env::var_os("HERMES_HOME");
    flags.agents = select_agents_for_install(
        &home,
        flags.agents,
        &flags.hermes,
        hermes_env.as_deref(),
        flags.uninstall,
    )?;
    #[cfg(feature = "http-mcp")]
    let (launch, daemon_failed) = {
        let mut launch = mcp::McpLaunch::resolve(&home);
        let selected = flags
            .agents
            .resolve(&home, &flags.hermes, hermes_env.as_deref());
        // Every MCP agent benefits from the shared daemon: HTTP-capable clients
        // connect directly on a sole catch-all S3 config, and stdio clients
        // (including multi-team / org-routed setups and stdio-only agents like
        // Antigravity/Gemini/Zed) auto-proxy through it so N sessions share one
        // ONNX embedder. Only a Hermes-only install has no MCP client.
        let wants_daemon = selected
            .iter()
            .any(|agent| *agent != agents::AgentId::Hermes);
        let mut daemon_failed = false;
        if !flags.uninstall
            && wants_daemon
            && let Err(error) = attach_shared_daemon(&home, &mut launch)
        {
            // Another home's service is no reason to remove this home's unit.
            daemon_failed = !error.is::<daemon::AnotherHomesService>();
            warn_stdio_mcp_fallback(&error);
        }
        (launch, daemon_failed)
    };
    #[cfg(not(feature = "http-mcp"))]
    let launch = mcp::McpLaunch::resolve(&home);
    // The daemon check runs even when an agent was skipped, so it matches the
    // entries the other agents' configs now hold. The skipped agents' error is
    // reported first: it lists what to fix.
    let configured = configure_global_with_launch(&home, &flags, hermes_env.as_deref(), &launch);
    // Keep any live daemon unless this install explicitly rejected/failed to
    // bring it up (e.g. local trial vault) OR no MCP agent remains wired.
    // A Hermes-only `install --agent hermes` (`wants_daemon == false`) must
    // leave an existing daemon running for already-wired MCP clients.
    #[cfg(feature = "http-mcp")]
    let retired = retire_unused_daemon(&home, !daemon_failed);
    configured?;
    #[cfg(feature = "http-mcp")]
    retired?;
    tracing::info!(home = %home.display(), "hippius-mem install complete");
    Ok(())
}

/// Start the shared daemon and, when a sole catch-all profile is configured,
/// attach its URL + token to `launch` for direct HTTP MCP clients.
///
/// For multi-team or org-routed S3 configs, the shared daemon is still
/// installed and started so every stdio session routes per repository and
/// auto-proxies through the single daemon (one ONNX load across all teams and
/// sessions), while client configs stay on bare `hippius-mem` so each session
/// passes its own launch cwd.
///
/// # Errors
///
/// Returns an error when the configuration cannot be served by a never-exiting
/// daemon (no profiles or a local trial vault), the service does not come up
/// healthy, or the token cannot be prepared. The caller falls back to
/// standalone per-session stdio entries.
#[cfg(feature = "http-mcp")]
fn attach_shared_daemon(home: &Path, launch: &mut mcp::McpLaunch) -> anyhow::Result<()> {
    let cfg = crate::config::Config::from_env_and_file_for_daemon()
        .context("the hippius-mem config could not be loaded")?;
    let profiles = cfg.all_profiles();
    shared_daemon_eligibility(&profiles)?;

    let token = launch.standing_token()?;
    daemon::install_and_start(home, launch, &token)?;
    if crate::resolver::shared_daemon_profile(&profiles).is_ok() {
        launch.attach_http(token);
    }
    Ok(())
}

/// Whether `install` may put this configuration behind the shared login-time
/// daemon.
///
/// Any S3 configuration (1 or more team profiles, catch-all or org-routed) is
/// eligible: the daemon loads one ONNX embedder shared across all profiles.
/// Two refusals remain:
///
/// - No team profile configured at all.
/// - Any `storage = "local"` trial vault: a never-exiting daemon would hold the
///   vault's exclusive write role for good, keeping standalone writers read-only
///   and blocking `hippius-mem upgrade` while launchd respawns a killed daemon
///   straight back into the lock.
///
/// # Errors
///
/// Returns an error naming the refusal.
#[cfg(feature = "http-mcp")]
fn shared_daemon_eligibility(profiles: &[crate::config::TeamProfile]) -> anyhow::Result<()> {
    if profiles.is_empty() {
        bail!("no team profile is configured");
    }
    if let Some(local) = profiles
        .iter()
        .find(|profile| profile.storage == crate::config::StorageBackend::Local)
    {
        bail!(
            "profile `{}` is a local trial vault, whose single write role a never-exiting \
             daemon would hold for good (blocking stdio clients' writes and `hippius-mem \
             upgrade`); the shared daemon becomes available after `hippius-mem upgrade`",
            local.name
        );
    }
    Ok(())
}

/// Whether `retire_unused_daemon` should keep the user service running.
#[cfg(feature = "http-mcp")]
fn should_keep_daemon(home: &Path, allow_keep: bool) -> bool {
    allow_keep && !agents::mcp_wired_agents(home).is_empty()
}

/// Stop and remove the user service once no MCP client remains wired, or when
/// an install fell back from an ineligible config (e.g. a local trial vault).
#[cfg(feature = "http-mcp")]
fn retire_unused_daemon(home: &Path, allow_keep: bool) -> anyhow::Result<()> {
    if !should_keep_daemon(home, allow_keep) {
        return daemon::uninstall(home);
    }

    tracing::debug!("keeping the hippius-mem MCP daemon");
    Ok(())
}

/// Wire per-session stdio MCP entries when the shared daemon is not usable
/// (ineligible configuration, or it did not come up healthy).
///
/// `tracing::warn` is easy to miss under a quiet `RUST_LOG`; the stderr line
/// is what `install.sh` and a TTY operator see.
#[cfg(feature = "http-mcp")]
fn warn_stdio_mcp_fallback(error: &anyhow::Error) {
    use std::io::Write as _;

    tracing::warn!(
        error = format!("{error:#}"),
        "not using the shared hippius-mem MCP daemon; wiring per-session stdio MCP entries"
    );
    let _ = writeln!(
        std::io::stderr(),
        "warning: not using the shared hippius-mem MCP daemon ({error:#}). \
         HTTP-capable clients are wired to the per-session stdio server instead; \
         re-run `hippius-mem install --agent <client>` to retry."
    );
}

fn install_prompt_line(names: &str, uninstall: bool) -> String {
    let question = if uninstall {
        "Uninstall which?"
    } else {
        "Wire which?"
    };
    format!("hippius-mem install: detected {names}. {question} [all / none / name,name,...]")
}

/// Resolve [`AgentSelect::Required`] against a TTY prompt, or refuse.
///
/// `--agent` and `--all-detected` pass through. A bare `install` with no TTY
/// must not silently rewrite every product config on a fleet host.
fn select_agents_for_install(
    home: &Path,
    select: agents::AgentSelect,
    hermes: &hermes::HermesOpts,
    hermes_home_env: Option<&std::ffi::OsStr>,
    uninstall: bool,
) -> anyhow::Result<agents::AgentSelect> {
    match select {
        agents::AgentSelect::Explicit(_) | agents::AgentSelect::AllDetected => Ok(select),
        agents::AgentSelect::Required => {
            use std::io::{IsTerminal as _, Write as _};

            let detected = agents::AgentSelect::AllDetected.resolve(home, hermes, hermes_home_env);
            let names = detected
                .iter()
                .copied()
                .map(agents::AgentId::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            if !std::io::stdin().is_terminal() {
                bail!(
                    "pass `--agent <name[,…]>` or `--all-detected` \
                     (detected: {names}). Bare `install` no longer silently \
                     rewrites every local agent's config"
                );
            }
            let mut err = std::io::stderr();
            writeln!(err, "{}", install_prompt_line(&names, uninstall))?;
            err.flush()?;
            let mut line = String::new();
            std::io::stdin()
                .read_line(&mut line)
                .context("reading the install agent prompt failed")?;
            let choice = line.trim();
            if choice.is_empty() || choice.eq_ignore_ascii_case("none") {
                let verb = if uninstall { "uninstall" } else { "install" };
                bail!("{verb} cancelled (no agents selected)");
            }
            if choice.eq_ignore_ascii_case("all") {
                return Ok(agents::AgentSelect::AllDetected);
            }
            let mut ids = Vec::new();
            agents::parse_agent_list(choice, &mut ids)?;
            Ok(agents::AgentSelect::Explicit(ids))
        }
    }
}

/// Boot-time provisioning policy, resolved from [`crate::config::Config`] by
/// `main.rs` and threaded into [`provision_on_serve`].
///
/// A struct (not a bare bool) so the call site names the decision it is
/// passing, and so a future boot-provisioning knob extends this rather than
/// growing a positional argument list.
#[derive(Debug, Clone)]
pub(crate) struct ServeProvisionPolicy {
    /// Provision an un-provisioned launch repo automatically (the standing
    /// consent from `auto_init` in the config — see that field's doc for the
    /// consent model).
    pub(crate) auto_init: bool,
    /// The config file the server actually LOADED (`Config::source_path`), if
    /// one was read. The nudge and boot warn name it as the place to set
    /// `auto_init = true` — see [`auto_init_remedy`] for why a generic
    /// "hippius-mem.toml" would send the user to a file the server never
    /// reads.
    pub(crate) config_source: Option<PathBuf>,
}

/// What [`provision_on_serve`] concluded about the launch repo, so `main.rs`
/// can put an HONEST provisioning note into the MCP handshake (see
/// [`provisioning_nudge_text`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ServeProvisionOutcome {
    /// Nothing to tell the agent: the cwd is not in a git repo (nothing to
    /// provision), the resolved repo root is `$HOME` (out of provisioning's
    /// bounds), the repo is already provisioned (possibly just refreshed or
    /// repaired), or auto-init provisioned it this boot.
    Quiet,
    /// The launch repo is a git repo with no hippius-mem mandates block and
    /// nothing was written this boot: the handshake instructions should nudge
    /// toward `hippius-mem init` / `auto_init`.
    Unprovisioned,
    /// `auto_init` consent was in force but the preflight refused BEFORE the
    /// first write (a malformed `settings.json`, a WIP instruction file —
    /// see [`auto_init_preflight`]); nothing on disk changed. The handshake
    /// must state this reason, not the generic "not provisioned" line: the
    /// user already opted in, and the remedy is fixing the named file.
    AutoInitRefused {
        /// Human-readable refusal, naming the offending file.
        reason: String,
    },
    /// `auto_init` provisioning started and FAILED partway; the repo may hold
    /// partial artifacts. The handshake must state this rather than claim "no
    /// mandates block" — after a failed attempt, blocks may well exist.
    AutoInitFailed {
        /// Human-readable failure from the provisioning step.
        reason: String,
    },
}

/// Heal or provision the launch repo on a server boot, best-effort.
///
/// The renamed and extended successor of the old instruction-only self-heal.
/// A no-op unless the cwd is inside a git repo whose root is NOT `$HOME` (see
/// the bound in [`provision_repo_on_serve`]). Three regimes, split by whether
/// a hippius-mem mandates block already exists:
///
/// - **Provisioned repo** — refresh the existing instruction blocks
///   (`CLAUDE.md` only when Claude Code is the active agent; `AGENTS.md` for
///   ANY client, because its readers set no identifying env var), and repair
///   BROKEN hook pairs additively (Claude Code sessions only) — see
///   [`repair_drifted_hooks`] for the per-pair consent rule.
/// - **Un-provisioned repo, `auto_init` on** — run the same provisioning
///   `init` performs, gated on Claude Code being the active agent and on the
///   conservative [`auto_init_preflight`]; a refusal or failure is reported
///   with its reason so the handshake tells the truth.
/// - **Un-provisioned repo otherwise** — write nothing; log a warning and
///   report [`ServeProvisionOutcome::Unprovisioned`] so the handshake carries
///   the nudge. This closes the "enforcement silently doesn't exist" gap: a
///   repo nobody ran `init` in previously gave no signal at all.
///
/// Every failure is logged, never propagated: keeping memory serving always
/// outranks provisioning.
pub(crate) fn provision_on_serve(policy: &ServeProvisionPolicy) -> ServeProvisionOutcome {
    let Some(repo) = current_repo_root() else {
        tracing::debug!("provision: cwd is not inside a git repo; skipping");
        return ServeProvisionOutcome::Quiet;
    };
    provision_repo_on_serve(
        &repo,
        policy,
        claude_code_active(|key| std::env::var(key).ok()),
        home_dir().as_deref(),
    )
}

/// [`provision_on_serve`]'s repo-level core, with the repo root, the Claude
/// Code detection, and `$HOME` injected so tests drive it against a temp dir
/// without touching the process env or cwd.
fn provision_repo_on_serve(
    repo: &Path,
    policy: &ServeProvisionPolicy,
    claude_active: bool,
    home: Option<&Path>,
) -> ServeProvisionOutcome {
    // The $HOME bound. `git rev-parse --show-toplevel` WALKS UP from the cwd,
    // so a dotfiles-style $HOME repo (a real `$HOME/.git`) makes any non-git
    // launch directory under it resolve to $HOME itself. Provisioning there
    // would write `~/.claude/settings.json` — Claude Code's USER scope — and
    // `~/.claude/hooks/`, so the per-repo `auto_init` consent would silently
    // escalate into machine-wide hook wiring that then dangles in every
    // project; even the nudge would misname $HOME as an un-provisioned
    // "repo". Boot therefore never treats $HOME as the launch repo: no nudge,
    // no writes, auto_init or not. An explicit `hippius-mem init` run in
    // $HOME (the user present and asking) is deliberately still allowed —
    // this bound covers only the unattended serve path.
    if let Some(home) = home
        && same_directory(repo, home)
    {
        tracing::debug!(
            repo = %repo.display(),
            "provision: launch repo resolves to $HOME (a dotfiles repo?); skipping entirely"
        );
        return ServeProvisionOutcome::Quiet;
    }
    if repo_has_mandates_block(repo) {
        refresh_provisioned_repo(repo, claude_active);
        if claude_active {
            upgrade_repo_hooks(repo);
        }
        return ServeProvisionOutcome::Quiet;
    }
    // Auto-init is gated on Claude Code because most of what it writes — the
    // hook scripts and `.claude/settings.json` — is Claude Code wiring another
    // agent's session cannot run; a Cursor/Codex boot must not dirty the repo
    // with it. The NUDGE below is deliberately not gated: any client can act on
    // it by running `init`, which writes AGENTS.md for non-Claude agents too.
    if policy.auto_init
        && claude_active
        && repo.join(".hippius-mem").join(NO_AUTO_INIT_MARKER).exists()
    {
        tracing::debug!(
            repo = %repo.display(),
            "auto_init: `init --uninstall` was run here; leaving the repository unprovisioned"
        );
        return ServeProvisionOutcome::Quiet;
    }
    if policy.auto_init && claude_active {
        match auto_init_repo(repo) {
            AutoInitAttempt::Provisioned => return ServeProvisionOutcome::Quiet,
            AutoInitAttempt::Refused(reason) => {
                tracing::warn!(
                    repo = %repo.display(),
                    %reason,
                    "auto_init: provisioning refused; fix the named file or run `hippius-mem init` explicitly"
                );
                return ServeProvisionOutcome::AutoInitRefused { reason };
            }
            AutoInitAttempt::Failed(reason) => {
                tracing::warn!(
                    repo = %repo.display(),
                    %reason,
                    "auto_init: provisioning failed; fix the cause or run `hippius-mem init` explicitly"
                );
                return ServeProvisionOutcome::AutoInitFailed { reason };
            }
        }
    }
    let remedy = auto_init_remedy(policy.config_source.as_deref());
    tracing::warn!(
        repo = %repo.display(),
        "this repo is not provisioned for team-memory enforcement — run `hippius-mem init` \
         here, or {remedy} to provision repos automatically at session start"
    );
    ServeProvisionOutcome::Unprovisioned
}

/// Whether `a` and `b` name the same directory, resolving symlinks when
/// possible (macOS reports `$HOME` under `/Users/...` while a repo root may
/// canonicalize through `/private/...`) and falling back to a raw comparison
/// when either side cannot be canonicalized. Used only for the `$HOME` bound
/// above, where a false negative (paths differ) errs toward the old behavior
/// and a false positive is impossible for distinct existing directories.
fn same_directory(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        (Ok(_) | Err(_), _) => a == b,
    }
}

/// The `auto_init` half of the un-provisioned remedy line, naming a location
/// that actually WORKS: the config file this server LOADED. The standard MCP
/// registration pins `HIPPIUS_MEM_CONFIG` to the user-global XDG config, so
/// the server never reads a repo-local `hippius-mem.toml` — a remedy naming
/// that file sent users to edit something the running server ignores (and a
/// partial cwd-local toml even shadows the global for bare-CLI runs). When no
/// config file was loaded at all (env-only boots), name the env var and its
/// standard location instead of guessing at a path.
pub(crate) fn auto_init_remedy(config_source: Option<&Path>) -> String {
    match config_source {
        Some(path) => format!("set `auto_init = true` in {}", path.display()),
        None => "set `auto_init = true` in the config file named by `HIPPIUS_MEM_CONFIG` \
                 (default: `~/.config/hippius-mem/hippius-mem.toml`), or export \
                 `HIPPIUS_MEM_AUTO_INIT=1`"
            .to_owned(),
    }
}

/// The handshake provisioning note for a boot outcome, or `None` when there
/// is nothing to say. Pre-rendered here — not in `server.rs`, which only
/// carries the finished string — so the text states the TRUTH of what boot
/// did: a refused or failed auto-init names its reason instead of the generic
/// "no mandates block" line, which after a failed (partial) attempt could be
/// outright false.
pub(crate) fn provisioning_nudge_text(
    outcome: &ServeProvisionOutcome,
    config_source: Option<&Path>,
) -> Option<String> {
    match outcome {
        ServeProvisionOutcome::Quiet => None,
        ServeProvisionOutcome::Unprovisioned => Some(format!(
            "NOTE: this repo is not provisioned for team-memory enforcement (no \
             hippius-mem mandates block in CLAUDE.md or AGENTS.md), so nothing holds \
             an agent to the recall/remember loop here. Run `hippius-mem init` in the \
             repo root, or {} to provision repos automatically at session start.",
            auto_init_remedy(config_source)
        )),
        ServeProvisionOutcome::AutoInitRefused { reason } => Some(format!(
            "NOTE: `auto_init` is enabled but boot provisioning was refused: {reason} — \
             fix that, or run `hippius-mem init` in the repo root."
        )),
        ServeProvisionOutcome::AutoInitFailed { reason } => Some(format!(
            "NOTE: `auto_init` is enabled but boot provisioning failed: {reason} — \
             fix that, or run `hippius-mem init` in the repo root."
        )),
    }
}

/// Whether `repo` carries a hippius-mem mandates block in either instruction
/// file — the provisioned/un-provisioned split [`provision_repo_on_serve`]
/// keys on.
///
/// Either file counts as provisioned: `init` writes both, but a user may have
/// legitimately deleted one, and "half-provisioned" must read as an existing
/// choice to refresh — not as an un-provisioned repo whose whole wiring
/// `auto_init` may recreate unasked.
fn repo_has_mandates_block(repo: &Path) -> bool {
    ["CLAUDE.md", "AGENTS.md"].into_iter().any(|name| {
        atomic::read_within(repo, name)
            .is_ok_and(|content| content.is_some_and(|c| instructions::has_block(&c)))
    })
}

/// The provisioned-repo half of boot self-heal: refresh the existing
/// instruction blocks and repair drifted hook wiring. Infallible — every
/// failure is logged where it occurs.
fn refresh_provisioned_repo(repo: &Path, claude_active: bool) {
    if claude_active {
        refresh_existing_block(
            repo,
            "CLAUDE.md",
            "# CLAUDE.md",
            instructions::team_memory_section(),
        );
    }
    // AGENTS.md is refreshed independently of CLAUDE.md. A previously symlinked
    // AGENTS.md <-> CLAUDE.md pair is de-linked into two regular files the first
    // time `write_md_section` (an atomic replace that never follows the link)
    // rewrites either name, so there is no shared inode to ping-pong between the
    // two block variants — each file just carries its own.
    refresh_existing_block(
        repo,
        "AGENTS.md",
        "# AGENTS.md",
        &instructions::team_memory_section_agents(),
    );
    repair_drifted_hooks(repo, claude_active);

    // NOTE: `.mcp.json` is deliberately NOT refreshed here. This runs inside the
    // server boot, so it cannot repair the case it would exist for — a stale
    // `.mcp.json` command means Claude Code never spawns the server, so this code
    // never runs; and when the server DOES boot, `current_exe()` equals the path
    // that spawned it, making any rewrite a no-op. The durable recovery is the
    // user-global `~/.claude.json` entry, refreshed by `install` (which the
    // installer's `--update` re-runs); `init` does not manage `.mcp.json` at all —
    // it deregisters any stale project entry so the global registration wins.
}

/// Repair BROKEN hook pairs — a registered hook whose script vanished, or an
/// installed script whose `settings.json` registration is gone — additively,
/// plus a drifted Grok path shim.
///
/// The PAIR is the consent line (see [`hooks::PairState`]): one present half
/// is the user's standing evidence they want THAT hook, so only its missing
/// half is restored; a pair with BOTH halves absent was removed deliberately
/// and stays removed even while a sibling pair is repaired; and an existing
/// script's CONTENT is never rewritten — a patched script with its
/// registration intact is a healthy pair, and a patched script whose
/// registration vanished gets only the registration back. (The old
/// all-or-nothing repair reran `init`'s full hook install on any drift,
/// clobbering patched scripts and resurrecting removed hooks.)
///
/// Gated on Claude Code exactly like auto-init: everything written here —
/// `.claude/hooks/` scripts and `.claude/settings.json` — is Claude Code
/// wiring another agent's session cannot run. The AGENTS.md block refresh in
/// [`refresh_provisioned_repo`] stays client-agnostic.
///
/// A `settings.json` that fails to parse skips ALL of it with one actionable
/// warn: registration state is unknowable, so any "repair" would be guesses
/// written over a file the user needs to fix first. The warn repeats each
/// boot on purpose (an honest signal) but has zero writes behind it.
///
/// Best-effort: each step is attempted independently and every failure is
/// logged, never propagated — serving memory outranks provisioning.
fn repair_drifted_hooks(repo: &Path, claude_active: bool) {
    if !claude_active {
        tracing::debug!(
            "self-heal: not a Claude Code session; leaving Claude-only hook wiring alone"
        );
        return;
    }
    let status = hooks::probe_hook_wiring(repo);
    if let Some(error) = status.settings_error() {
        tracing::warn!(
            error,
            "self-heal: cannot repair hook wiring while settings.json does not load; \
             fix (or remove) that file and the next boot will repair"
        );
        return;
    }
    if !status.needs_repair() {
        return;
    }
    tracing::info!(repo = %repo.display(), "self-heal: hook wiring drifted; repairing broken pairs");
    match hooks::repair_missing_scripts(repo, &status) {
        Ok(0) => {}
        Ok(count) => tracing::info!(count, "self-heal: reinstalled missing hook scripts"),
        Err(e) => tracing::warn!(error = %e, "self-heal: reinstalling missing hook scripts failed"),
    }
    match hooks::repair_missing_registrations(repo, &status) {
        Ok(0) => {}
        Ok(count) => tracing::info!(count, "self-heal: restored missing hook registrations"),
        Err(e) => tracing::warn!(error = %e, "self-heal: restoring hook registrations failed"),
    }
    if status.shim_drifted()
        && let Err(e) = hooks::install_grok_hook_path_shim(repo)
    {
        tracing::warn!(error = %e, "self-heal: repairing the Grok hook path shim failed");
    }
}

/// Replace unedited full hook scripts from an earlier release with shims and
/// install hooks this binary added since (see [`hooks::upgrade_hooks`]).
/// Best-effort: a failure is logged and the repository keeps what it has.
fn upgrade_repo_hooks(repo: &Path) {
    match hooks::upgrade_hooks(repo) {
        Ok(report) if report.changed() => tracing::info!(
            repo = %repo.display(),
            migrated = report.migrated,
            added = report.added,
            "hooks: brought this repository's hook shims up to this binary; commit the change"
        ),
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "hooks: upgrading this repository's hooks failed"),
    }
}

/// The names `hippius-mem hook run` takes.
pub(crate) fn hook_names() -> impl Iterator<Item = &'static str> {
    hooks::hook_names()
}

/// The embedded script of the hook called `name`, if this binary has it.
pub(crate) fn hook_script(name: &str) -> Option<std::borrow::Cow<'static, str>> {
    hooks::hook_script(name)
}

/// Whether the hook called `name`, run for `repo` in the session
/// `session_id` (the identity the hook scripts use; empty when the host sends
/// neither an id nor a transcript path), should first refresh the repository
/// (see [`refresh_repo_from_session_hook`]): exactly one of our session-start
/// hooks does per session start, whichever arrives first, whatever the hook
/// scripts on disk hold. With no identity there is nothing to tell sessions
/// apart by, so every session-start hook refreshes: twice is harmless, a
/// skipped refresh is not.
pub(crate) fn hook_refreshes_repo(name: &str, repo: &Path, session_id: &str) -> bool {
    hooks::runs_at_session_start(name)
        && (session_id.is_empty() || hooks::claim_session_refresh(repo, session_id))
}

/// Whether the hook called `name` runs at session start.
pub(crate) fn hook_runs_at_session_start(name: &str) -> bool {
    hooks::runs_at_session_start(name)
}

/// What a session-start hook does for its repository before it runs: the same
/// refresh a server boot gives its launch repository. The shared HTTP daemon
/// has no launch repository, so for its clients this is the only place a
/// repository's instruction blocks and hook shims follow the binary.
///
/// `$HOME` is never touched, as at boot (see [`provision_repo_on_serve`]).
/// Infallible: every failure is logged.
pub(crate) fn refresh_repo_from_session_hook(repo: &Path) {
    if home_dir().is_some_and(|home| same_directory(repo, &home)) {
        return;
    }
    hooks::prune_hook_state(repo, hooks::HOOK_STATE_MAX_AGE);
    if repo_has_mandates_block(repo) {
        refresh_provisioned_repo(repo, claude_code_active(|key| std::env::var(key).ok()));
    }
    // Not gated on Claude Code: a hook is running, so its host reads them.
    upgrade_repo_hooks(repo);
}

/// [`upgrade_hooks_from_legacy_call`] for `brief`, which the session-brief
/// script of an earlier release runs from inside the repository it serves.
pub(crate) fn upgrade_hooks_from_legacy_brief() {
    // Checked before `git` is asked, so a shim's `brief` costs nothing here.
    if std::env::var_os(crate::hook_cmd::REPO_ROOT_ENV).is_some_and(|v| !v.is_empty()) {
        return;
    }
    if let Some(repo) = current_repo_root() {
        upgrade_hooks_from_legacy_call(&repo);
    }
}

/// Called by the commands a full hook script from an earlier release runs
/// (`path-notes`, `taste for-file`, `brief`): replace that repository's unedited
/// scripts with shims, so a repository provisioned before shims upgrades
/// itself the first time one of its hooks reaches this binary. Does nothing
/// when a shim made the call ([`crate::hook_cmd::REPO_ROOT_ENV`] is set: the
/// session-start hook already did this).
pub(crate) fn upgrade_hooks_from_legacy_call(repo: &Path) {
    if std::env::var_os(crate::hook_cmd::REPO_ROOT_ENV).is_some_and(|v| !v.is_empty()) {
        return;
    }
    if home_dir().is_some_and(|home| same_directory(repo, &home)) {
        return;
    }
    upgrade_repo_hooks(repo);
}

/// What one boot `auto_init` attempt did, threaded into
/// [`ServeProvisionOutcome`] so the handshake states the post-attempt truth.
enum AutoInitAttempt {
    /// The repo is now provisioned.
    Provisioned,
    /// The preflight refused BEFORE the first write; nothing on disk changed.
    Refused(String),
    /// Provisioning started and failed; partial artifacts may exist.
    Failed(String),
}

/// Preflight every file the unattended auto-init would touch, BEFORE the
/// first write. `Err` carries the human-readable refusal reason (it ends up
/// in the boot warn and the handshake note, so it names the offending file).
///
/// Two rules:
///
/// - **`.claude/settings.json` must be absent or loadable.** The hook merge
///   parses it; without this check a malformed file failed provisioning
///   MIDWAY, after the instruction blocks were already written — a
///   half-provisioned repo behind a warning nobody asked for.
/// - **Every text file the provisioning splices into (`CLAUDE.md`,
///   `AGENTS.md`, `.gitignore`) must be ABSENT or TRACKED-AND-CLEAN.** An
///   existing untracked file is someone's WIP draft; a dirty tracked file is
///   someone's open diff; writing into either at boot entangles work the user
///   never offered. Deliberately MORE conservative than explicit `init`
///   (which writes through both, the user present and asking): nobody is
///   watching an unattended boot, so only provably safe states proceed —
///   and the git probes fail-safe toward refusing, not acting.
fn auto_init_preflight(repo: &Path) -> Result<(), String> {
    // Unattended: any link among the files it would read or write is refused,
    // even one that stays inside the repository.
    for name in [
        "CLAUDE.md",
        "AGENTS.md",
        ".gitignore",
        ".claude",
        ".claude/.claude",
        ".claude/settings.json",
        ".claude/hooks",
        ".agents",
        ".agents/hooks.json",
        ".mcp.json",
        ".hippius-mem",
        ".hippius-mem/cache",
    ] {
        if atomic::is_link(repo, name) {
            return Err(format!("{name} is a symbolic link"));
        }
    }
    if let Some(error) = hooks::settings_json_error(repo) {
        return Err(error);
    }
    for name in ["CLAUDE.md", "AGENTS.md", ".gitignore"] {
        let exists = repo.join(name).exists();
        if exists && !instructions::is_git_tracked_and_clean(repo, name) {
            return Err(format!(
                "{name} exists but is not git-tracked-and-clean (an untracked draft \
                 or uncommitted edits)"
            ));
        }
    }
    Ok(())
}

/// Attempt the `auto_init` boot provisioning of `repo`. Infallible — refusals
/// and failures are reported in the returned [`AutoInitAttempt`] (and logged
/// by the caller), never propagated.
///
/// Reuses [`configure_repo`]'s non-uninstall path verbatim (blocks, hooks,
/// gitignore — one provisioning implementation), with two boot-specific
/// differences from the `init` subcommand:
///
/// - **Conservative preflight.** See [`auto_init_preflight`]: nothing is
///   written unless every file it would touch is absent or tracked-and-clean
///   and `settings.json` is loadable. An explicit `init` — the user present
///   and asking — remains the way to provision through a WIP tree.
/// - **No global MCP registration.** `init` also ensures `~/.claude.json`
///   because a standalone `init` would otherwise register the server nowhere;
///   here the server is ALREADY running under whatever registration launched
///   it, so touching `$HOME` state would be a write with nothing to fix.
fn auto_init_repo(repo: &Path) -> AutoInitAttempt {
    if let Err(reason) = auto_init_preflight(repo) {
        return AutoInitAttempt::Refused(reason);
    }
    // `SetupFlags::default()`: hooks on, `allow_overwrite_tracked` OFF — the
    // tracked-clean guard inside `write_md_section` stays armed exactly as it
    // is for a plain `init`.
    match configure_repo(repo, &SetupFlags::default()) {
        Ok(()) => {
            tracing::info!(
                repo = %repo.display(),
                "auto_init: provisioned this repo (mandates blocks, hooks, gitignore)"
            );
            AutoInitAttempt::Provisioned
        }
        // `{e:#}` keeps anyhow's context chain so the handshake reason names
        // the failing file/step, not just the leaf io error.
        Err(e) => AutoInitAttempt::Failed(format!("{e:#}")),
    }
}

/// Refresh `<repo>/<file_name>`'s hippius-mem block if — and only if — one exists.
///
/// Self-heal REFRESHES an existing block only; it never CREATES one on boot.
/// Installing the block is `init`'s explicit job, so a file with no hippius-mem
/// block — or no file at all — is left untouched here. Without this gate a
/// server start would append a block to (and so dirty) a committed, clean file
/// that never had one, unrequested. Infallible by design: a refresh failure is
/// logged and swallowed because serving memory outranks provisioning.
fn refresh_existing_block(repo: &Path, file_name: &str, heading: &str, section: &str) {
    let has_block = atomic::read_within(repo, file_name)
        .is_ok_and(|content| content.is_some_and(|c| instructions::has_block(&c)));
    if !has_block {
        tracing::debug!(
            file = file_name,
            "self-heal: no hippius-mem block; leaving creation to `init`"
        );
        return;
    }
    match instructions::write_md_section(repo, file_name, heading, section, false) {
        Ok(outcome) => {
            if let Some(notice) = outcome.notice(file_name) {
                tracing::warn!(file = file_name, "self-heal: {notice}");
            }
        }
        Err(e) => tracing::warn!(error = %e, file = file_name, "self-heal: block refresh failed"),
    }
}

/// Apply (or reverse) per-repo provisioning under `repo`.
fn configure_repo(repo: &Path, flags: &SetupFlags) -> anyhow::Result<()> {
    if flags.uninstall {
        // Pre-check every file/directory uninstall will touch before deleting
        // anything so a repository symlink cannot leave a half-uninstalled repo.
        for (name, _) in INSTRUCTION_FILES {
            atomic::check_file_within(repo, name)?;
        }
        atomic::check_file_within(repo, ".mcp.json")?;
        atomic::check_dir_within(repo, ".hippius-mem")?;
        // Hooks first: `unregister_hooks` loads every settings file before it
        // deletes anything, so a file that does not parse stops the uninstall
        // with the repository as it was.
        hooks::unregister_hooks(repo)?;
        let created = files_init_created(repo);
        for (name, heading) in INSTRUCTION_FILES {
            instructions::remove_md_section(repo, name, heading, created.contains(&name))?;
        }
        remove_state_file(repo, CREATED_BY_INIT)?;
        mcp::deregister_mcp_repo(repo)?;
        // Without this, `auto_init` would provision the repository again at
        // the next session start.
        let dir = atomic::ensure_dir_within(repo, ".hippius-mem")?;
        atomic::atomic_write(&dir.join(NO_AUTO_INIT_MARKER), NO_AUTO_INIT_TEXT.as_bytes())?;
        return Ok(());
    }
    // An explicit `init` is the user asking again: lift a recorded opt-out.
    remove_state_file(repo, NO_AUTO_INIT_MARKER)?;
    // Detect pre-existing knowledge BEFORE our blocks are spliced in, so a
    // freshly-written hippius-mem block is never mistaken for user content.
    let seed_sources = detect_seed_sources(repo);
    for (name, _) in INSTRUCTION_FILES {
        atomic::check_file_within(repo, name)?;
    }
    let absent: Vec<&str> = INSTRUCTION_FILES
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| {
            std::fs::symlink_metadata(repo.join(name))
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        })
        .collect();

    let mut outcomes = vec![(
        "CLAUDE.md",
        instructions::write_md_section(
            repo,
            "CLAUDE.md",
            "# CLAUDE.md",
            instructions::team_memory_section(),
            flags.allow_overwrite_tracked,
        )?,
    )];
    // AGENTS.md is the file non-Claude agents (Cursor, Codex CLI, generic MCP
    // clients) read by convention. None of them run our hooks, so this block —
    // led by its hook-scope preamble — is their entire enforcement floor, so it
    // is always written. A repo that symlinked AGENTS.md and CLAUDE.md together is
    // de-linked into two regular files by these atomic writes (which replace rather
    // than follow a symlink — the CWE-59 hardening in `super::atomic`); each then
    // carries its own variant, the correct end state: a non-Claude agent reading
    // AGENTS.md gets the hook-scope preamble it needs, not the CLAUDE variant.
    outcomes.push((
        "AGENTS.md",
        instructions::write_md_section(
            repo,
            "AGENTS.md",
            "# AGENTS.md",
            &instructions::team_memory_section_agents(),
            flags.allow_overwrite_tracked,
        )?,
    ));
    let created: Vec<&str> = absent
        .into_iter()
        .filter(|name| repo.join(name).is_file())
        .collect();
    if !created.is_empty() {
        record_files_init_created(repo, &created)?;
    }
    for (name, outcome) in &outcomes {
        if let Some(notice) = outcome.notice(name) {
            let _ = writeln!(std::io::stderr(), "hippius-mem init: {notice}");
        }
    }
    if !flags.no_hooks {
        hooks::install_hook_scripts(repo)?;
        hooks::register_hooks_in_settings(repo)?;
    }
    // hippius-mem registers ONLY in user-scope ~/.claude.json (via `install`); a
    // project-scope entry would merely shadow it and a stale one is the -32000/ENOENT
    // failure. Remove any entry a prior version wrote so the good global entry wins;
    // `.mcp.json` is otherwise none of our business (we neither create nor gitignore
    // it — a repo may legitimately commit it for other servers).
    mcp::deregister_mcp_repo(repo)?;
    mcp::ensure_gitignore_entry(repo, HOOK_CACHE_IGNORE)?;
    mcp::ensure_gitignore_entry(repo, FASTEMBED_CACHE_IGNORE)?;
    // Like the two cache lines above, this line survives uninstall (the
    // uninstall branch never edits .gitignore): the secret-bearing config may
    // still exist after uninstall, and dropping its ignore line would re-expose
    // it to the next `git add .`.
    mcp::ensure_gitignore_entry(repo, CONFIG_FILE_IGNORE)?;
    // Undo the `.mcp.json` gitignore line the immediately-prior version wrote:
    // hippius-mem no longer manages `.mcp.json`, so a repo must stay free to commit
    // it for other servers. No-op on a repo that never had the line.
    mcp::remove_gitignore_entry(repo, ".mcp.json")?;
    write_seed_pending(repo, &seed_sources);
    Ok(())
}

/// Apply user-global provisioning under `home` (instruction block + MCP entry).
///
/// No hooks (they are per-repo) and no `.gitignore` (there is no repo). The
/// `.claude` directory is created if absent so the instruction write cannot fail
/// on a fresh machine — but only when the Claude adapter is selected, so
/// `--agent grok` does not invent `~/.claude`. Production `install` calls
/// [`configure_global_with_launch`] after optionally attaching HTTP coordinates;
/// this wrapper is the stdio-only helper the unit tests drive.
#[cfg(test)]
fn configure_global(
    home: &Path,
    flags: &SetupFlags,
    hermes_home_env: Option<&std::ffi::OsStr>,
) -> anyhow::Result<()> {
    let launch = mcp::McpLaunch::resolve(home);
    configure_global_with_launch(home, flags, hermes_home_env, &launch)
}

/// [`configure_global`] with a caller-prepared [`mcp::McpLaunch`] so `install`
/// can attach loopback HTTP coordinates before adapters write client files.
fn configure_global_with_launch(
    home: &Path,
    flags: &SetupFlags,
    hermes_home_env: Option<&std::ffi::OsStr>,
    launch: &mcp::McpLaunch,
) -> anyhow::Result<()> {
    if matches!(flags.agents, agents::AgentSelect::Required) {
        bail!(
            "pass `--agent <name[,…]>` or `--all-detected`; bare install no longer \
             silently rewrites every local agent's config"
        );
    }
    let selected = flags.agents.resolve(home, &flags.hermes, hermes_home_env);
    if flags.hermes.requested() && !selected.contains(&agents::AgentId::Hermes) {
        bail!(
            "--hermes-home / --hermes-profile / --hermes-all-profiles require \
             `--agent hermes` (or `--all-detected` with Hermes present)"
        );
    }
    if flags.uninstall {
        let skipped = skip_failed_agents(&selected, |id| match id {
            agents::AgentId::Hermes => hermes::uninstall_with(
                home,
                &flags.hermes,
                hermes_home_env.map(std::ffi::OsStr::to_os_string),
            ),
            other => other.unregister(home),
        });
        let removed = if selected.contains(&agents::AgentId::Claude) {
            instructions::remove_home_md_section(&home.join(".claude"), "CLAUDE.md")
        } else {
            Ok(())
        };
        fail_on_skipped(&skipped, "uninstall")?;
        return removed;
    }
    if selected.contains(&agents::AgentId::Claude) {
        let claude_dir = home.join(".claude");
        std::fs::create_dir_all(&claude_dir)
            .with_context(|| format!("creating {} failed", claude_dir.display()))?;
        let outcome = instructions::write_home_md_section(
            &claude_dir,
            "CLAUDE.md",
            "# CLAUDE.md",
            instructions::team_memory_section(),
            flags.allow_overwrite_tracked,
        )?;
        if let Some(notice) = outcome.notice("~/.claude/CLAUDE.md") {
            let _ = writeln!(std::io::stderr(), "hippius-mem install: {notice}");
        }
    }
    // No user-global AGENTS.md: there is no cross-agent convention for one. Each
    // tool that supports a global file uses its own private directory (Codex:
    // `~/.codex/AGENTS.md`, droid: `~/.factory/AGENTS.md`), and the agents.md
    // spec has only an open proposal (agentsmd/agents.md#91) for
    // `~/.config/agents/AGENTS.md`. Writing into another tool's config dir is
    // not ours to do, so AGENTS.md support stays repo-level (`init`) only.
    // MCP registration for non-Claude clients is the adapter's job (`--agent`
    // / `--all-detected`); those adapters write only the documented MCP key.
    let skipped = skip_failed_agents(&selected, |id| {
        match id {
            agents::AgentId::Hermes => {
                hermes::install_with(
                    home,
                    launch,
                    &flags.hermes,
                    hermes_home_env.map(std::ffi::OsStr::to_os_string),
                )?;
                tracing::info!(
                    agent = id.as_str(),
                    "installed hippius-mem Hermes memory provider"
                );
            }
            other => {
                other.register(home, launch)?;
                tracing::info!(agent = id.as_str(), "registered hippius-mem MCP server");
            }
        }
        Ok(())
    });
    fail_on_skipped(&skipped, "install")
}

/// Run `apply` for each of `selected`, and return the agents it failed for
/// with their errors.
///
/// One agent's failure (a config refused because it is a symlink, a file that
/// does not parse) does not stop the rest: stopping at it left the agents
/// after it unregistered on install, and still registered on uninstall.
fn skip_failed_agents(
    selected: &[agents::AgentId],
    mut apply: impl FnMut(agents::AgentId) -> anyhow::Result<()>,
) -> Vec<(agents::AgentId, anyhow::Error)> {
    selected
        .iter()
        .filter_map(|&id| apply(id).err().map(|err| (id, err)))
        .collect()
}

/// An error naming every agent in `skipped` and why, so the command still
/// ends non-zero when an agent was not handled; `Ok` when none was.
fn fail_on_skipped(
    skipped: &[(agents::AgentId, anyhow::Error)],
    action: &str,
) -> anyhow::Result<()> {
    if skipped.is_empty() {
        return Ok(());
    }
    let reasons: Vec<String> = skipped
        .iter()
        .map(|(id, err)| format!("{}: {err:#}", id.as_str()))
        .collect();
    bail!(
        "{action} skipped {} agent(s); the others were handled. Fix each and run {action} \
         again:\n{}",
        skipped.len(),
        reasons.join("\n")
    )
}

/// The hook scripts installed in the cwd's git repo whose bytes differ from the
/// ones this binary carries, as repo-relative paths. Empty outside a git repo.
///
/// For `doctor`: after a binary upgrade a provisioned repo keeps the hook
/// scripts of the release that last ran `init` there, because boot repair
/// restores a missing script but never rewrites an existing one.
///
/// # Errors
///
/// Returns an error if an existing hook script cannot be read.
pub(crate) fn hook_scripts_differing_from_binary() -> anyhow::Result<Vec<&'static str>> {
    match current_repo_root() {
        Some(repo) => hooks::scripts_differing_from_binary(&repo),
        None => Ok(Vec::new()),
    }
}

/// The git repo root containing the cwd, or `None` if the cwd is not in a repo.
///
/// Fail-safe: any git error (git absent, not a repo, non-UTF-8 path) yields
/// `None`, so self-heal simply skips rather than erroring.
fn current_repo_root() -> Option<PathBuf> {
    let out = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let path = String::from_utf8(out.stdout).ok()?;
    let trimmed = path.trim();
    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
}

/// The user's home directory from `$HOME` (falling back to `%USERPROFILE%` on
/// Windows when `$HOME` is unset or empty), or `None` if unset/empty.
pub(crate) fn home_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty());
    #[cfg(windows)]
    let home = home.or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()));
    home.map(PathBuf::from)
}

/// The pre-existing knowledge sources for `repo` that the seed nudge should point
/// the agent at: a personal Claude Code memory index and/or a hand-written
/// `CLAUDE.md` / `AGENTS.md`.
///
/// Best-effort and infallible — an unreadable or absent source is simply omitted.
/// Callers run this BEFORE `write_md_section` so a freshly-written hippius-mem
/// block does not itself register as user content.
fn detect_seed_sources(repo: &Path) -> Vec<PathBuf> {
    let mut sources = Vec::new();
    if let Some(home) = home_dir()
        && let Some(memory) = personal_memory_index(&home, repo)
    {
        sources.push(memory);
    }
    // AGENTS.md prose is exactly as seedable as CLAUDE.md prose: both are
    // hand-written repo knowledge another agent already relies on.
    for name in ["CLAUDE.md", "AGENTS.md"] {
        let md = repo.join(name);
        // A link out of the repository is not this repository's knowledge.
        if atomic::check_file_within(repo, name).is_ok() && instruction_md_has_user_content(&md) {
            sources.push(md);
        }
    }
    sources
}

/// The personal Claude Code memory index for `repo` under `home`
/// (`~/.claude/projects/<slug>/memory/MEMORY.md`), if it exists.
fn personal_memory_index(home: &Path, repo: &Path) -> Option<PathBuf> {
    let memory = home
        .join(".claude/projects")
        .join(claude_project_slug(repo))
        .join("memory/MEMORY.md");
    memory.is_file().then_some(memory)
}

/// Claude Code's per-project directory name for `repo`: the path string with every
/// non-`[A-Za-z0-9]` character replaced by `-`.
///
/// Mirrors Claude Code's own transform (docs: the working-directory path "with
/// non-alphanumeric characters replaced by `-`"), so we resolve the same
/// `~/.claude/projects/<slug>/` directory it writes — e.g.
/// `/Volumes/Source/hippius-mem` -> `-Volumes-Source-hippius-mem`. Non-ASCII and
/// punctuation alike collapse to `-`; only ASCII alphanumerics pass through.
fn claude_project_slug(repo: &Path) -> String {
    repo.to_string_lossy()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

/// Whether the instruction file at `md` (`CLAUDE.md` or `AGENTS.md`) holds
/// hand-written content beyond the generated blocks.
///
/// Strips the hippius-mem marker block (machine-generated, not seedable
/// knowledge) and reports whether any non-whitespace remains. A missing or
/// unreadable file reads as "no content".
fn instruction_md_has_user_content(md: &Path) -> bool {
    let Ok(content) = std::fs::read_to_string(md) else {
        return false;
    };
    let stripped = strip_marked_block(
        &content,
        instructions::SECTION_START,
        instructions::SECTION_END,
    );
    // Content = any non-blank line that is not a bare Markdown heading. Skipping
    // heading lines is what stops the `# CLAUDE.md` title `write_md_section` emits
    // on a fresh file — which survives block-stripping — from reading as a
    // false-positive seed source on a later re-init.
    stripped
        .lines()
        .map(str::trim)
        .any(|line| !line.is_empty() && !line.starts_with('#'))
}

/// Remove the first well-ordered `start..end` marked block (markers included) from
/// `text`; return `text` unchanged when no such ordered pair exists.
///
/// Only a `start` followed by an `end` is removed, mirroring `splice_section`'s
/// well-ordered-pair discipline: a lone or reversed marker leaves the text intact
/// rather than slicing across an unintended span.
fn strip_marked_block(text: &str, start: &str, end: &str) -> String {
    if start == instructions::SECTION_START
        && end == instructions::SECTION_END
        && let Some((s, e)) = instructions::find_block(text)
    {
        return format!("{}{}", &text[..s], &text[e..]);
    }
    if let Some(s) = text.find(start)
        && let Some(rel_e) = text[s..].find(end)
    {
        let e = s + rel_e + end.len();
        return format!("{}{}", &text[..s], &text[e..]);
    }
    text.to_owned()
}

/// Record (or clear) the seed-nudge pending marker for `repo`.
///
/// Writes `.hippius-mem/cache/seed-pending.json` listing `sources` so the
/// `SessionStart` seed-nudge hook can name them; removes any stale marker when
/// `sources` is empty. Best-effort and infallible: this is a cache write, and a
/// failure here must not fail `init`, so every error is logged, not propagated.
fn write_seed_pending(repo: &Path, sources: &[PathBuf]) {
    if sources.is_empty() {
        let marker = repo.join(".hippius-mem/cache/seed-pending.json");
        if atomic::check_dir_within(repo, ".hippius-mem/cache").is_err() {
            return;
        }
        // Nothing to seed: drop any stale marker so the nudge does not linger.
        match std::fs::remove_file(&marker) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(error = %e, "seed: clearing stale seed-pending marker failed"),
        }
        return;
    }
    let marker = match atomic::ensure_dir_within(repo, ".hippius-mem/cache") {
        Ok(dir) => dir.join("seed-pending.json"),
        Err(e) => {
            tracing::warn!(error = %e, "seed: creating cache dir failed; skipping seed nudge");
            return;
        }
    };
    let list: Vec<String> = sources
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let serialized = match serde_json::to_string_pretty(&serde_json::json!({ "sources": list })) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "seed: serializing seed-pending failed");
            return;
        }
    };
    if let Err(e) = atomic::atomic_write(&marker, format!("{serialized}\n").as_bytes()) {
        tracing::warn!(error = %e, "seed: writing seed-pending marker failed");
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests assert success of Result-returning provisioning steps"
    )]

    use std::path::{Path, PathBuf};

    use proptest::prelude::*;
    use tempfile::TempDir;

    use super::instructions::{SECTION_END, SECTION_START};
    use super::{
        ServeProvisionOutcome, ServeProvisionPolicy, SetupFlags, agents, claude_code_active,
        claude_project_slug, configure_global, configure_repo, detect_seed_sources,
        instruction_md_has_user_content, personal_memory_index, provision_repo_on_serve,
        provisioning_nudge_text, strip_marked_block, write_seed_pending,
    };

    #[cfg(feature = "http-mcp")]
    #[test]
    fn shared_daemon_is_refused_for_a_local_trial_vault() {
        use crate::config::{StorageBackend, TeamProfile};

        let profile = |name: &str, storage, catch_all| {
            let mut p = TeamProfile::default();
            p.name = name.to_owned();
            p.catch_all = catch_all;
            p.storage = storage;
            p
        };

        super::shared_daemon_eligibility(&[profile("solo", StorageBackend::S3, true)])
            .expect("a sole catch-all S3 profile may share one daemon");

        super::shared_daemon_eligibility(&[])
            .expect_err("zero profiles cannot run the shared daemon");

        let refusal =
            super::shared_daemon_eligibility(&[profile("solo", StorageBackend::Local, true)])
                .expect_err("a never-exiting daemon would own the trial vault's write role");
        assert!(
            format!("{refusal:#}").contains("local trial vault"),
            "{refusal:#}"
        );

        let two = [
            profile("personal", StorageBackend::S3, true),
            profile("hippius", StorageBackend::S3, false),
        ];
        super::shared_daemon_eligibility(&two)
            .expect("multiple S3 profiles may share one daemon via per-team routing");

        let mixed = [
            profile("personal", StorageBackend::S3, true),
            profile("trial", StorageBackend::Local, false),
        ];
        super::shared_daemon_eligibility(&mixed)
            .expect_err("any local trial vault must keep the login-time daemon off");
    }

    #[cfg(feature = "http-mcp")]
    #[test]
    fn should_keep_daemon_preserves_daemon_for_wired_stdio_and_hermes_only_installs() {
        let home = TempDir::new().expect("tempdir");
        assert!(
            !super::should_keep_daemon(home.path(), true),
            "no wired MCP agents means daemon should be retired"
        );

        let launch = super::mcp::McpLaunch {
            command: "/usr/local/bin/hippius-mem".to_owned(),
            config_path: home.path().join(".config/hippius-mem/hippius-mem.toml"),
            http: None,
        };
        super::mcp::register_mcp_global(home.path(), &launch).expect("register claude stdio");

        assert!(
            super::should_keep_daemon(home.path(), true),
            "wired stdio Claude must keep the daemon alive (including during Hermes-only install)"
        );
        assert!(
            !super::should_keep_daemon(home.path(), false),
            "explicit daemon eligibility failure (e.g. local trial vault) must retire the daemon"
        );
    }

    #[test]
    fn detects_claude_code_only_when_env_is_non_empty() {
        assert!(claude_code_active(
            |k| (k == "CLAUDECODE").then(|| "1".to_string())
        ));
        assert!(
            !claude_code_active(|_| None),
            "absent env must read as inactive"
        );
        assert!(
            !claude_code_active(|_| Some(String::new())),
            "empty env must read as inactive"
        );
    }

    #[test]
    fn configure_repo_writes_every_artifact() {
        let tmp = TempDir::new().expect("tempdir");
        configure_repo(tmp.path(), &SetupFlags::default()).expect("configure");

        assert!(
            claude_md(tmp.path()).contains("<!-- hippius-mem:start -->"),
            "no mandates block"
        );
        let agents = agents_md(tmp.path());
        assert!(
            agents.contains("<!-- hippius-mem:start -->"),
            "no AGENTS.md mandates block"
        );
        assert!(
            agents.contains("Hook enforcement varies by client"),
            "AGENTS.md block must lead with the hook-scope preamble: {agents}"
        );
        assert!(
            agents.starts_with("# AGENTS.md"),
            "fresh AGENTS.md must lead with its own heading: {agents}"
        );
        assert!(
            tmp.path().join(".claude/settings.json").exists(),
            "no settings.json"
        );
        assert!(
            tmp.path()
                .join(".claude/hooks/hippius-mem-recall-preflight.sh")
                .exists(),
            "no hook script"
        );
        // Global-only registration: init must NOT create a project .mcp.json (the
        // server is registered solely in ~/.claude.json), nor gitignore it.
        assert!(
            !tmp.path().join(".mcp.json").exists(),
            "init must not create a project .mcp.json"
        );
        let gitignore = std::fs::read_to_string(tmp.path().join(".gitignore")).expect("gitignore");
        assert!(
            gitignore.contains(".hippius-mem/"),
            "cache dir not ignored: {gitignore}"
        );
        assert!(
            gitignore.contains(".fastembed_cache/"),
            "fastembed model cache not ignored: {gitignore}"
        );
        assert!(
            gitignore.lines().any(|l| l.trim() == "hippius-mem.toml"),
            "secret-bearing config file not ignored: {gitignore}"
        );
        assert!(
            !gitignore.lines().any(|l| l.trim() == ".mcp.json"),
            "init must not gitignore .mcp.json (not ours to manage): {gitignore}"
        );
    }

    #[test]
    fn config_gitignore_line_is_idempotent_preserves_content_and_survives_uninstall() {
        let tmp = TempDir::new().expect("tempdir");
        // Pre-existing user rules must survive the append untouched.
        std::fs::write(tmp.path().join(".gitignore"), "target/\n*.log\n").expect("seed");
        configure_repo(tmp.path(), &SetupFlags::default()).expect("first init");
        let first = std::fs::read_to_string(tmp.path().join(".gitignore")).expect("gitignore");
        assert!(
            first.starts_with("target/\n*.log\n"),
            "user content must be preserved: {first}"
        );
        assert_eq!(
            first
                .lines()
                .filter(|l| l.trim() == "hippius-mem.toml")
                .count(),
            1,
            "exactly one config ignore line: {first}"
        );

        configure_repo(tmp.path(), &SetupFlags::default()).expect("re-run");
        let second = std::fs::read_to_string(tmp.path().join(".gitignore")).expect("gitignore");
        assert_eq!(first, second, "re-run must be byte-identical");

        // Uninstall leaves .gitignore alone for every line hippius-mem wrote —
        // for this one that is also a safety property: the secret-bearing
        // config file may still exist, so its ignore line must outlive us.
        let undo = SetupFlags {
            uninstall: true,
            ..SetupFlags::default()
        };
        configure_repo(tmp.path(), &undo).expect("uninstall");
        let after = std::fs::read_to_string(tmp.path().join(".gitignore")).expect("gitignore");
        assert_eq!(second, after, "uninstall must not edit .gitignore");
    }

    #[test]
    fn no_hooks_flag_skips_hook_artifacts() {
        let tmp = TempDir::new().expect("tempdir");
        let flags = SetupFlags {
            no_hooks: true,
            ..SetupFlags::default()
        };
        configure_repo(tmp.path(), &flags).expect("configure");
        assert!(
            claude_md(tmp.path()).contains("<!-- hippius-mem:start -->"),
            "block still expected"
        );
        assert!(
            !tmp.path()
                .join(".claude/hooks/hippius-mem-recall-preflight.sh")
                .exists(),
            "--no-hooks must not write hook scripts"
        );
    }

    #[test]
    fn uninstall_reverses_block_and_hooks() {
        let tmp = TempDir::new().expect("tempdir");
        configure_repo(tmp.path(), &SetupFlags::default()).expect("install");
        let undo = SetupFlags {
            uninstall: true,
            ..SetupFlags::default()
        };
        configure_repo(tmp.path(), &undo).expect("uninstall");
        // `init` created both files, so uninstall removes them (SET-10); a
        // file with the user's own text keeps it (see instructions.rs tests).
        let read_or_empty =
            |name: &str| std::fs::read_to_string(tmp.path().join(name)).unwrap_or_default();
        assert!(
            !read_or_empty("CLAUDE.md").contains("<!-- hippius-mem:start -->"),
            "block not removed"
        );
        assert!(
            !read_or_empty("AGENTS.md").contains("<!-- hippius-mem:start -->"),
            "AGENTS.md block not removed"
        );
        assert!(!tmp.path().join("CLAUDE.md").exists() && !tmp.path().join("AGENTS.md").exists());
        assert!(
            !tmp.path()
                .join(".claude/hooks/hippius-mem-recall-preflight.sh")
                .exists(),
            "hook script not removed"
        );
        #[cfg(unix)]
        assert!(
            !tmp.path().join(".claude/.claude/hooks").exists(),
            "Grok path shim not removed"
        );
    }

    /// A repo that symlinked AGENTS.md and CLAUDE.md together is DE-LINKED by the
    /// atomic instruction writes (which replace, never follow, a symlink — the
    /// CWE-59 hardening), so after init each is an independent regular file
    /// carrying its OWN variant: CLAUDE.md the plain block, AGENTS.md the
    /// hook-scope-preamble variant a non-Claude agent needs. Re-run is idempotent.
    #[cfg(unix)]
    #[test]
    fn symlinked_instruction_files_are_de_linked_into_independent_blocks() {
        let tmp = TempDir::new().expect("tempdir");
        std::fs::write(tmp.path().join("AGENTS.md"), "# shared rules\n").expect("seed");
        std::os::unix::fs::symlink("AGENTS.md", tmp.path().join("CLAUDE.md")).expect("symlink");
        configure_repo(tmp.path(), &SetupFlags::default()).expect("configure");

        // The atomic write REPLACED the CLAUDE.md symlink rather than following it:
        // CLAUDE.md is now its own regular file, not a link to AGENTS.md.
        assert!(
            !std::fs::symlink_metadata(tmp.path().join("CLAUDE.md"))
                .expect("stat CLAUDE.md")
                .file_type()
                .is_symlink(),
            "the atomic write must replace the CLAUDE.md symlink, not follow it"
        );
        let claude = claude_md(tmp.path());
        let agents = agents_md(tmp.path());
        // Each file has exactly one block, of its own variant.
        assert_eq!(
            claude.matches(SECTION_START).count(),
            1,
            "one CLAUDE block: {claude}"
        );
        assert_eq!(
            agents.matches(SECTION_START).count(),
            1,
            "one AGENTS block: {agents}"
        );
        assert!(
            !claude.contains("Hook enforcement varies by client"),
            "CLAUDE.md carries the plain variant: {claude}"
        );
        assert!(
            agents.contains("Hook enforcement varies by client"),
            "AGENTS.md carries the hook-scope-preamble variant: {agents}"
        );
        // User prose outside the markers survives in both files.
        assert!(
            claude.contains("# shared rules") && agents.contains("# shared rules"),
            "user prose must survive in both files"
        );
        // Re-run is idempotent (byte-identical) for both files.
        configure_repo(tmp.path(), &SetupFlags::default()).expect("re-run");
        assert_eq!(
            claude,
            claude_md(tmp.path()),
            "CLAUDE.md re-run must be byte-identical"
        );
        assert_eq!(
            agents,
            agents_md(tmp.path()),
            "AGENTS.md re-run must be byte-identical"
        );
    }

    #[test]
    fn agents_md_rerun_is_idempotent_and_preserves_user_prose() {
        let tmp = TempDir::new().expect("tempdir");
        // A hand-written AGENTS.md (another agent's rules) must survive init
        // byte-for-byte outside the markers, and a re-run must change nothing.
        std::fs::write(
            tmp.path().join("AGENTS.md"),
            "# AGENTS.md\n\ncursor-specific rules that must survive\n",
        )
        .expect("seed");
        configure_repo(tmp.path(), &SetupFlags::default()).expect("first init");
        let after_first = agents_md(tmp.path());
        assert!(
            after_first.contains("cursor-specific rules that must survive"),
            "user prose dropped: {after_first}"
        );
        assert!(
            after_first.contains("Hook enforcement varies by client"),
            "preamble missing: {after_first}"
        );
        configure_repo(tmp.path(), &SetupFlags::default()).expect("second init");
        assert_eq!(
            after_first,
            agents_md(tmp.path()),
            "re-run must be byte-identical"
        );
    }

    #[test]
    fn agents_md_stale_block_is_refreshed() {
        let tmp = TempDir::new().expect("tempdir");
        // Not a git repo -> the tracked-clean guard falls open and the stale
        // block from an older binary is replaced in place.
        std::fs::write(
            tmp.path().join("AGENTS.md"),
            format!("# AGENTS.md\n\n{SECTION_START}\nSTALE\n{SECTION_END}\n"),
        )
        .expect("seed stale");
        configure_repo(tmp.path(), &SetupFlags::default()).expect("init");
        let body = agents_md(tmp.path());
        assert!(!body.contains("STALE"), "stale block must be gone: {body}");
        assert_eq!(
            body.matches(SECTION_START).count(),
            1,
            "exactly one block: {body}"
        );
    }

    #[test]
    fn agents_md_tracked_clean_semantics_match_claude_md() {
        // Through the public path: a committed, clean AGENTS.md with a stale
        // block is protected exactly like CLAUDE.md — left intact by default,
        // regenerated only under --allow-overwrite-tracked.
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path();
        let git = |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .args(args)
                .current_dir(dir)
                .output()
                .expect("git runs")
                .status
                .success();
            assert!(ok, "git {args:?} failed");
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "t@t.t"]);
        git(&["config", "user.name", "t"]);
        let stale = format!("# AGENTS.md\n\n{SECTION_START}\nSTALE\n{SECTION_END}\n");
        std::fs::write(dir.join("AGENTS.md"), &stale).expect("seed");
        git(&["add", "AGENTS.md"]);
        git(&["commit", "-q", "-m", "seed"]);

        configure_repo(dir, &SetupFlags::default()).expect("guarded init");
        assert_eq!(
            agents_md(dir),
            stale,
            "a tracked-clean AGENTS.md must be left intact without opt-in"
        );

        let force = SetupFlags {
            allow_overwrite_tracked: true,
            ..SetupFlags::default()
        };
        configure_repo(dir, &force).expect("forced init");
        assert!(
            !agents_md(dir).contains("STALE"),
            "--allow-overwrite-tracked must regenerate the AGENTS.md block"
        );
    }

    #[test]
    fn parse_defaults_to_required() {
        let flags = SetupFlags::parse(&[]).expect("parse");
        assert_eq!(flags.agents, agents::AgentSelect::Required);
        let flags = SetupFlags::parse(&["--agent".into(), "claude".into()]).expect("parse");
        assert_eq!(
            flags.agents,
            agents::AgentSelect::Explicit(vec![agents::AgentId::Claude])
        );
    }

    #[test]
    fn parse_agent_and_all_detected() {
        let flags = SetupFlags::parse(&[
            "--agent".into(),
            "grok,codex,cursor,windsurf,antigravity,copilot,zed".into(),
        ])
        .expect("parse");
        assert_eq!(
            flags.agents,
            agents::AgentSelect::Explicit(vec![
                agents::AgentId::Grok,
                agents::AgentId::Codex,
                agents::AgentId::Cursor,
                agents::AgentId::Windsurf,
                agents::AgentId::Antigravity,
                agents::AgentId::VsCode,
                agents::AgentId::Zed,
            ])
        );
        let flags = SetupFlags::parse(&["--all-detected".into()]).expect("parse");
        assert_eq!(flags.agents, agents::AgentSelect::AllDetected);
        assert!(SetupFlags::parse(&["-h".into()]).expect("short help").help);
        assert!(
            SetupFlags::parse(&["--help".into()])
                .expect("long help")
                .help
        );
        super::init(&["--help".into()]).expect("init --help succeeds");
        super::install(&["-h".into()]).expect("install -h succeeds");
        assert!(
            SetupFlags::parse(&["--agent".into(), "grok".into(), "--all-detected".into()]).is_err()
        );
        assert!(SetupFlags::parse(&["--agent".into(), "grok-bot".into()]).is_err());

        // Unknown flags scrub `=value` so accidentally attached secrets never echo.
        let unknown = SetupFlags::parse(&["--bogus=SUPERSECRET".into()]).expect_err("unknown");
        let msg = format!("{unknown:#}");
        assert!(
            msg.contains("--bogus") && !msg.contains("SUPERSECRET"),
            "{msg}"
        );

        // Subcommand-specific flag validation:
        assert!(super::init(&["--agent".into(), "claude".into()]).is_err());
        assert!(super::init(&["--all-detected".into()]).is_err());
        assert!(super::init(&["--hermes-all-profiles".into()]).is_err());
        assert!(super::init(&["--hermes-home=/tmp/h".into()]).is_err());
        assert!(super::init(&["--hermes-profile=ops".into()]).is_err());
        assert!(super::install(&["--no-hooks".into()]).is_err());

        // TTY prompt distinguishes install vs uninstall.
        assert!(super::install_prompt_line("claude, cursor", false).contains("Wire which?"));
        assert!(super::install_prompt_line("claude, cursor", true).contains("Uninstall which?"));
    }

    #[test]
    fn configure_global_hermes_flags_require_hermes_agent() {
        let home = TempDir::new().expect("tempdir");
        let flags = SetupFlags {
            agents: agents::AgentSelect::Explicit(vec![agents::AgentId::Claude]),
            hermes: super::hermes::HermesOpts {
                home: Some(home.path().join("fleet/ops")),
                ..super::hermes::HermesOpts::default()
            },
            ..SetupFlags::default()
        };
        let err = configure_global(home.path(), &flags, None).expect_err("flags");
        assert!(
            format!("{err:#}").contains("--agent hermes"),
            "unexpected: {err:#}"
        );
        assert!(
            !home.path().join("fleet/ops").exists(),
            "must not write the Hermes home when the agent was not selected"
        );
    }

    #[test]
    fn configure_global_required_refuses_silent_writes() {
        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir(home.path().join(".hermes")).expect("hermes");
        let err =
            configure_global(home.path(), &SetupFlags::default(), None).expect_err("required");
        assert!(
            format!("{err:#}").contains("--agent"),
            "unexpected: {err:#}"
        );
        assert!(
            !home.path().join(".claude.json").exists(),
            "bare install must not create ~/.claude.json"
        );
        assert!(
            !home.path().join(".hermes/config.yaml").exists(),
            "bare install must not write Hermes config"
        );
    }

    #[test]
    fn configure_global_agent_claude_does_not_touch_other_products() {
        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir(home.path().join(".grok")).expect("grok");
        let flags = SetupFlags {
            agents: agents::AgentSelect::Explicit(vec![agents::AgentId::Claude]),
            ..SetupFlags::default()
        };
        configure_global(home.path(), &flags, None).expect("global");
        assert!(
            home.path().join(".claude.json").exists(),
            "--agent claude still wires Claude"
        );
        assert!(
            !home.path().join(".grok/config.toml").exists(),
            "--agent claude must not write into ~/.grok"
        );
    }

    #[test]
    fn configure_global_agent_grok_does_not_create_claude_dir() {
        let home = TempDir::new().expect("tempdir");
        let flags = SetupFlags {
            agents: agents::AgentSelect::Explicit(vec![agents::AgentId::Grok]),
            ..SetupFlags::default()
        };
        configure_global(home.path(), &flags, None).expect("global");
        assert!(
            !home.path().join(".claude").exists(),
            "--agent grok must not invent ~/.claude"
        );
        assert!(
            home.path().join(".grok/config.toml").exists(),
            "grok MCP config must be written"
        );
    }

    #[test]
    fn configure_global_all_detected_wires_existing_products() {
        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir(home.path().join(".codex")).expect("codex");
        let flags = SetupFlags {
            agents: agents::AgentSelect::AllDetected,
            ..SetupFlags::default()
        };
        configure_global(home.path(), &flags, None).expect("global");
        assert!(
            home.path().join(".claude/CLAUDE.md").exists(),
            "Claude stays in the default autodetect set"
        );
        assert!(home.path().join(".claude.json").exists());
        assert!(home.path().join(".codex/config.toml").exists());
        assert!(
            !home.path().join(".grok").exists(),
            "absent products must not be created"
        );
    }

    #[test]
    fn configure_global_writes_home_instruction_and_mcp() {
        let home = TempDir::new().expect("tempdir");
        let flags = SetupFlags {
            agents: agents::AgentSelect::AllDetected,
            ..SetupFlags::default()
        };
        configure_global(home.path(), &flags, None).expect("global");
        let global_md = std::fs::read_to_string(home.path().join(".claude/CLAUDE.md"))
            .expect("~/.claude/CLAUDE.md must exist");
        assert!(
            global_md.contains("<!-- hippius-mem:start -->"),
            "global block missing"
        );
        assert!(
            home.path().join(".claude.json").exists(),
            "~/.claude.json must exist"
        );
    }

    /// An agent whose config is refused (here `~/.codex` linked into a
    /// dotfiles checkout) is skipped, and install and uninstall still handle
    /// the agents after it and the CLAUDE.md block, then fail naming it. Both
    /// used to stop at the refused agent: install left Gemini unregistered,
    /// and uninstall left Gemini's entry and the CLAUDE.md block behind.
    #[cfg(unix)]
    #[test]
    fn a_refused_agent_does_not_stop_install_or_uninstall_of_the_others() {
        let home = TempDir::new().expect("tempdir");
        let dotfiles = home.path().join("dotfiles/codex");
        std::fs::create_dir_all(&dotfiles).expect("dir");
        std::os::unix::fs::symlink(&dotfiles, home.path().join(".codex")).expect("symlink");
        std::fs::create_dir_all(home.path().join(".gemini")).expect("gemini dir");
        let gemini = home.path().join(".gemini/settings.json");
        let all_detected = |uninstall| SetupFlags {
            uninstall,
            agents: agents::AgentSelect::AllDetected,
            ..SetupFlags::default()
        };

        let refused = configure_global(home.path(), &all_detected(false), None)
            .expect_err("install fails while codex is skipped");

        let message = format!("{refused:#}");
        assert!(message.contains("skipped 1 agent(s)"), "{message}");
        assert!(
            message.contains("codex: ") && message.contains(".codex"),
            "{message}"
        );
        assert!(
            std::fs::read_to_string(&gemini)
                .expect("gemini registered")
                .contains("hippius-mem"),
            "gemini, after codex, is registered"
        );

        let codex_entry = "[mcp_servers.hippius-mem]\ncommand = \"x\"\n";
        std::fs::write(dotfiles.join("config.toml"), codex_entry).expect("seed");
        let refused = configure_global(home.path(), &all_detected(true), None)
            .expect_err("uninstall fails while codex is skipped");

        assert!(format!("{refused:#}").contains("codex: "), "{refused:#}");
        assert!(
            !std::fs::read_to_string(&gemini)
                .expect("read")
                .contains("hippius-mem"),
            "gemini's entry is removed"
        );
        let global_md =
            std::fs::read_to_string(home.path().join(".claude/CLAUDE.md")).unwrap_or_default();
        assert!(!global_md.contains(SECTION_START), "{global_md:?}");
        assert_eq!(
            std::fs::read_to_string(dotfiles.join("config.toml")).expect("read"),
            codex_entry,
            "the link's target is untouched"
        );
    }

    #[test]
    fn configure_global_uninstall_removes_block_and_mcp_but_keeps_claude_json() {
        let home = TempDir::new().expect("tempdir");
        // Seed ~/.claude.json with an unrelated key so we can prove uninstall never
        // clobbers Claude Code's own state — only our one mcpServers entry.
        std::fs::write(
            home.path().join(".claude.json"),
            r#"{"projects":{"keep":1},"mcpServers":{"other":{"command":"x"}}}"#,
        )
        .expect("seed ~/.claude.json");

        let flags = SetupFlags {
            agents: agents::AgentSelect::AllDetected,
            ..SetupFlags::default()
        };
        configure_global(home.path(), &flags, None).expect("install");
        let claude_json = home.path().join(".claude.json");
        let after_install: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&claude_json).expect("read"))
                .expect("json");
        assert!(
            after_install["mcpServers"]["hippius-mem"].is_object(),
            "install registers our MCP entry"
        );

        // Uninstall must REVERSE it, not re-install (the documented no-op bug).
        configure_global(
            home.path(),
            &SetupFlags {
                uninstall: true,
                agents: agents::AgentSelect::AllDetected,
                ..SetupFlags::default()
            },
            None,
        )
        .expect("uninstall");

        let global_md =
            std::fs::read_to_string(home.path().join(".claude/CLAUDE.md")).unwrap_or_default();
        assert!(
            !global_md.contains("<!-- hippius-mem:start -->"),
            "uninstall must remove the CLAUDE.md block, got: {global_md:?}"
        );
        let after_uninstall: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&claude_json).expect("read"))
                .expect("json");
        assert!(
            after_uninstall["mcpServers"]["hippius-mem"].is_null(),
            "uninstall must remove our MCP entry"
        );
        // ~/.claude.json is Claude Code's own state — never deleted, other keys kept.
        assert_eq!(
            after_uninstall["projects"]["keep"], 1,
            "uninstall must preserve unrelated ~/.claude.json content"
        );
        assert!(
            after_uninstall["mcpServers"]["other"].is_object(),
            "uninstall must leave other MCP servers registered"
        );
    }

    #[test]
    fn slug_replaces_every_non_alphanumeric() {
        // Matches Claude Code's ~/.claude/projects/<slug>/ transform, incl. the
        // leading `-` from the leading `/` and dots/underscores/spaces -> `-`.
        assert_eq!(
            claude_project_slug(Path::new("/Volumes/Source/hippius-mem")),
            "-Volumes-Source-hippius-mem"
        );
        assert_eq!(
            claude_project_slug(Path::new("/Users/foo.bar/my_proj x")),
            "-Users-foo-bar-my-proj-x"
        );
    }

    proptest! {
        // The slug is a 1:1 character normalizer: it preserves length and emits
        // only ASCII alphanumerics and `-`. (For a valid-UTF-8 String, the Path's
        // `to_string_lossy` round-trips, so the per-char map sees exactly `s`.)
        #[test]
        fn slug_preserves_length_and_charset(s in ".*") {
            let slug = claude_project_slug(Path::new(&s));
            prop_assert_eq!(slug.chars().count(), s.chars().count());
            prop_assert!(
                slug.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'),
                "slug had a stray char: {slug}"
            );
        }
    }

    #[test]
    fn strip_marked_block_removes_one_well_ordered_block() {
        let text = format!("before\n{SECTION_START}\ninner\n{SECTION_END}\nafter");
        let out = strip_marked_block(&text, SECTION_START, SECTION_END);
        assert_eq!(out, "before\n\nafter");
    }

    #[test]
    fn strip_marked_block_leaves_lone_or_reversed_markers() {
        // A lone start (no end after it) and an end-before-start are both "no
        // well-ordered pair" -> text returned verbatim, never sliced.
        let lone = format!("x {SECTION_START} y");
        assert_eq!(strip_marked_block(&lone, SECTION_START, SECTION_END), lone);
        let reversed = format!("{SECTION_END} mid {SECTION_START}");
        assert_eq!(
            strip_marked_block(&reversed, SECTION_START, SECTION_END),
            reversed
        );
    }

    proptest! {
        // Progress: stripping removes a block exactly when a well-ordered pair is
        // present (output strictly shorter), and is a no-op otherwise.
        #[test]
        fn strip_marked_block_makes_progress(
            segments in proptest::collection::vec(
                prop_oneof![
                    "[a-z ]{0,8}",
                    Just(SECTION_START.to_owned()),
                    Just(SECTION_END.to_owned()),
                ],
                0..10,
            ),
        ) {
            let text: String = segments.concat();
            let out = strip_marked_block(&text, SECTION_START, SECTION_END);
            let has_pair = text
                .find(SECTION_START)
                .and_then(|s| text[s..].find(SECTION_END))
                .is_some();
            if has_pair {
                prop_assert!(out.len() < text.len(), "no progress on {text:?}");
            } else {
                prop_assert_eq!(out, text);
            }
        }
    }

    #[test]
    fn instruction_md_content_detection() {
        let tmp = TempDir::new().expect("tempdir");
        let md = tmp.path().join("CLAUDE.md");

        // Absent file -> no content.
        assert!(!instruction_md_has_user_content(&md));

        // The production shape: the `# CLAUDE.md` heading write_md_section emits on
        // a fresh file, plus only the generated block -> no seedable content. The
        // heading must NOT be mistaken for user content (the false-positive bug).
        let generated = format!("# CLAUDE.md\n\n{SECTION_START}\nmandates\n{SECTION_END}\n");
        std::fs::write(&md, &generated).expect("write");
        assert!(
            !instruction_md_has_user_content(&md),
            "generated-only CLAUDE.md (with heading) must not count as content"
        );

        // Hand-written prose outside the blocks -> content.
        let with_prose =
            format!("# CLAUDE.md\n\nour team convention\n\n{SECTION_START}\nx\n{SECTION_END}\n");
        std::fs::write(&md, &with_prose).expect("write");
        assert!(
            instruction_md_has_user_content(&md),
            "hand-written prose must count as content"
        );
    }

    #[test]
    fn personal_memory_index_found_only_when_file_exists() {
        let home = TempDir::new().expect("home");
        let repo = Path::new("/some/repo/path");
        // Absent -> None.
        assert!(personal_memory_index(home.path(), repo).is_none());
        // Create the index at the exact slug path Claude Code would use.
        let dir = home
            .path()
            .join(".claude/projects")
            .join(claude_project_slug(repo))
            .join("memory");
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("MEMORY.md"), "- [x](x.md) — note\n").expect("write");
        assert_eq!(
            personal_memory_index(home.path(), repo),
            Some(dir.join("MEMORY.md"))
        );
    }

    #[test]
    fn detect_seed_sources_includes_hand_written_instruction_files() {
        let tmp = TempDir::new().expect("tempdir");
        std::fs::write(tmp.path().join("CLAUDE.md"), "# CLAUDE.md\n\nreal notes\n").expect("write");
        std::fs::write(tmp.path().join("AGENTS.md"), "# AGENTS.md\n\nagent notes\n")
            .expect("write");
        let sources = detect_seed_sources(tmp.path());
        assert!(
            sources.contains(&tmp.path().join("CLAUDE.md")),
            "CLAUDE.md prose should be a seed source: {sources:?}"
        );
        assert!(
            sources.contains(&tmp.path().join("AGENTS.md")),
            "AGENTS.md prose should be a seed source: {sources:?}"
        );
    }

    #[test]
    fn write_seed_pending_writes_then_clears() {
        let tmp = TempDir::new().expect("tempdir");
        let marker = tmp.path().join(".hippius-mem/cache/seed-pending.json");
        let src = PathBuf::from("/a/CLAUDE.md");
        write_seed_pending(tmp.path(), std::slice::from_ref(&src));
        let raw = std::fs::read_to_string(&marker).expect("marker written");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
        assert_eq!(parsed["sources"][0], "/a/CLAUDE.md");
        // Empty source list clears the stale marker.
        write_seed_pending(tmp.path(), &[]);
        assert!(!marker.exists(), "empty sources must remove the marker");
    }

    // ---- boot-time provisioning (`provision_on_serve`'s repo-level core) ----

    /// Convenience: the policy shapes the boot-provisioning tests exercise.
    fn auto_init_policy(auto_init: bool) -> ServeProvisionPolicy {
        ServeProvisionPolicy {
            auto_init,
            config_source: None,
        }
    }

    /// Convenience: drive the serve core with no `$HOME` bound in play.
    fn serve_on(repo: &Path, auto_init: bool, claude_active: bool) -> ServeProvisionOutcome {
        provision_repo_on_serve(repo, &auto_init_policy(auto_init), claude_active, None)
    }

    /// The refusal reason, or `None` for any other outcome — variant
    /// assertions go through this so tests need no `panic!` under the
    /// deny-wall.
    fn refused_reason(outcome: &ServeProvisionOutcome) -> Option<&str> {
        match outcome {
            ServeProvisionOutcome::AutoInitRefused { reason } => Some(reason),
            ServeProvisionOutcome::Quiet
            | ServeProvisionOutcome::Unprovisioned
            | ServeProvisionOutcome::AutoInitFailed { .. } => None,
        }
    }

    #[test]
    fn unprovisioned_repo_nudges_and_writes_nothing_by_default() {
        let tmp = TempDir::new().expect("tempdir");
        let outcome = serve_on(tmp.path(), false, true);
        assert_eq!(
            outcome,
            ServeProvisionOutcome::Unprovisioned,
            "an un-provisioned repo must surface the nudge"
        );
        // Zero writes without the standing opt-in: no instruction files, no hook
        // wiring, no gitignore — the default is a visible nudge, nothing more.
        for artifact in ["CLAUDE.md", "AGENTS.md", ".claude", ".gitignore"] {
            assert!(
                !tmp.path().join(artifact).exists(),
                "default policy must not create {artifact}"
            );
        }
    }

    #[test]
    fn auto_init_provisions_an_unprovisioned_repo_like_init() {
        let tmp = TempDir::new().expect("tempdir");
        let outcome = serve_on(tmp.path(), true, true);
        assert_eq!(
            outcome,
            ServeProvisionOutcome::Quiet,
            "a just-provisioned repo needs no nudge"
        );
        // Full `init` parity: blocks, hooks, gitignore.
        assert!(
            claude_md(tmp.path()).contains(SECTION_START),
            "auto-init must write the CLAUDE.md block"
        );
        assert!(
            agents_md(tmp.path()).contains("Hook enforcement varies by client"),
            "auto-init must write the AGENTS.md hook-scope variant"
        );
        assert!(
            tmp.path()
                .join(".claude/hooks/hippius-mem-recall-preflight.sh")
                .exists(),
            "auto-init must install the hook scripts"
        );
        assert!(
            tmp.path().join(".claude/settings.json").exists(),
            "auto-init must register the hooks"
        );
        let gitignore = std::fs::read_to_string(tmp.path().join(".gitignore")).expect("gitignore");
        assert!(
            gitignore.contains(".hippius-mem/"),
            "auto-init must write the gitignore entries: {gitignore}"
        );
    }

    #[test]
    fn auto_init_is_gated_on_claude_code() {
        // The hooks and `.claude/settings.json` are Claude Code artifacts: a
        // Cursor/Codex session must not dirty a repo with wiring it cannot run.
        // The nudge still fires — any client can act on it by running `init`.
        let tmp = TempDir::new().expect("tempdir");
        let outcome = serve_on(tmp.path(), true, false);
        assert_eq!(outcome, ServeProvisionOutcome::Unprovisioned);
        for artifact in ["CLAUDE.md", "AGENTS.md", ".claude", ".gitignore"] {
            assert!(
                !tmp.path().join(artifact).exists(),
                "a non-Claude client must not trigger auto-init writes ({artifact})"
            );
        }
    }

    #[test]
    fn auto_init_refuses_a_dirty_tracked_instruction_file() {
        // A tracked file with UNCOMMITTED edits is someone's work in progress;
        // splicing generated content into it at boot would entangle their diff.
        // Auto-init refuses the whole provisioning, reporting the reason so the
        // handshake can state it — an explicit `hippius-mem init` (the user
        // present and asking) remains the way to provision through the dirt.
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path();
        let git = |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .args(args)
                .current_dir(dir)
                .output()
                .expect("git runs")
                .status
                .success();
            assert!(ok, "git {args:?} failed");
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "t@t.t"]);
        git(&["config", "user.name", "t"]);
        std::fs::write(dir.join("CLAUDE.md"), "# CLAUDE.md\n\nteam prose\n").expect("seed");
        git(&["add", "CLAUDE.md"]);
        git(&["commit", "-q", "-m", "seed"]);
        let dirty = "# CLAUDE.md\n\nteam prose\n\nwork in progress\n";
        std::fs::write(dir.join("CLAUDE.md"), dirty).expect("dirty it");

        let outcome = serve_on(dir, true, true);
        let reason = refused_reason(&outcome).expect("a refused auto-init must carry its reason");
        assert!(
            reason.contains("CLAUDE.md"),
            "the refusal must name the offending file: {reason}"
        );
        assert_eq!(
            claude_md(dir),
            dirty,
            "the dirty tracked CLAUDE.md must be left byte-identical"
        );
        for artifact in ["AGENTS.md", ".claude"] {
            assert!(
                !dir.join(artifact).exists(),
                "a refused auto-init must write nothing at all ({artifact})"
            );
        }
    }

    #[test]
    fn provisioned_repo_without_hook_traces_stays_untouched() {
        // `init --no-hooks` is a legitimate standing choice: blocks, no hooks.
        // Boot self-heal must never force hooks onto that repo — only repair
        // wiring for which install evidence exists.
        let tmp = TempDir::new().expect("tempdir");
        let flags = SetupFlags {
            no_hooks: true,
            ..SetupFlags::default()
        };
        configure_repo(tmp.path(), &flags).expect("provision without hooks");

        let outcome = serve_on(tmp.path(), false, true);
        assert_eq!(outcome, ServeProvisionOutcome::Quiet);
        assert!(
            !tmp.path().join(".claude").exists(),
            "self-heal must respect a --no-hooks provisioning (no hook writes)"
        );
    }

    #[test]
    fn drifted_missing_script_is_repaired_when_registration_remains() {
        let tmp = TempDir::new().expect("tempdir");
        configure_repo(tmp.path(), &SetupFlags::default()).expect("full provision");
        let script = tmp
            .path()
            .join(".claude/hooks/hippius-mem-recall-preflight.sh");
        std::fs::remove_file(&script).expect("drop one script");

        let outcome = serve_on(tmp.path(), false, true);
        assert_eq!(outcome, ServeProvisionOutcome::Quiet);
        assert!(
            script.exists(),
            "a registered hook whose script vanished must be reinstalled"
        );
    }

    #[test]
    fn drifted_missing_registration_is_repaired_when_scripts_remain() {
        let tmp = TempDir::new().expect("tempdir");
        configure_repo(tmp.path(), &SetupFlags::default()).expect("full provision");
        std::fs::remove_file(tmp.path().join(".claude/settings.json")).expect("drop settings");

        let outcome = serve_on(tmp.path(), false, true);
        assert_eq!(outcome, ServeProvisionOutcome::Quiet);
        let settings = std::fs::read_to_string(tmp.path().join(".claude/settings.json"))
            .expect("settings.json must be restored");
        assert!(
            settings.contains("hippius-mem-recall-preflight.sh"),
            "the hook registration must be re-merged: {settings}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn drifted_missing_grok_shim_is_repaired() {
        let tmp = TempDir::new().expect("tempdir");
        configure_repo(tmp.path(), &SetupFlags::default()).expect("full provision");
        let shim = tmp.path().join(".claude/.claude/hooks");
        std::fs::remove_file(&shim).expect("drop shim");

        let outcome = serve_on(tmp.path(), false, true);
        assert_eq!(outcome, ServeProvisionOutcome::Quiet);
        assert_eq!(
            std::fs::read_link(&shim).expect("shim symlink must be restored"),
            Path::new("../hooks"),
            "the Grok path shim must be re-planted"
        );
    }

    // ---- per-pair repair: repair fixes broken pairs additively ----

    /// Test helper: parse `.claude/settings.json`.
    fn settings_json(dir: &Path) -> serde_json::Value {
        let raw = std::fs::read_to_string(dir.join(".claude/settings.json"))
            .expect("settings.json must exist");
        serde_json::from_str(&raw).expect("settings.json must be valid JSON")
    }

    /// Test helper: count registrations across every event whose command string
    /// CONTAINS `needle` (matching the pair-presence rule under test).
    fn registrations_containing(settings: &serde_json::Value, needle: &str) -> usize {
        settings["hooks"]
            .as_object()
            .into_iter()
            .flat_map(serde_json::Map::values)
            .filter_map(serde_json::Value::as_array)
            .flatten()
            .filter_map(|g| g.get("hooks").and_then(serde_json::Value::as_array))
            .flatten()
            .filter(|e| {
                e.get("command")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|c| c.contains(needle))
            })
            .count()
    }

    /// Test helper: rewrite `.claude/settings.json` through `edit`.
    fn edit_settings(dir: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
        let mut settings = settings_json(dir);
        edit(&mut settings);
        std::fs::write(
            dir.join(".claude/settings.json"),
            serde_json::to_string_pretty(&settings).expect("serialize"),
        )
        .expect("write settings");
    }

    /// Test helper: drop every registration whose command equals `command_path`
    /// (the shape a user editing their settings.json by hand leaves behind).
    fn remove_registration(dir: &Path, command_path: &str) {
        edit_settings(dir, |settings| {
            let Some(events) = settings["hooks"].as_object_mut() else {
                return;
            };
            for event in events.values_mut() {
                let Some(groups) = event.as_array_mut() else {
                    continue;
                };
                for group in groups.iter_mut() {
                    if let Some(inner) = group.get_mut("hooks").and_then(|h| h.as_array_mut()) {
                        // Any registration of the hook: the bare path an
                        // earlier release wrote or today's anchored command.
                        inner.retain(|e| {
                            !e.get("command")
                                .and_then(serde_json::Value::as_str)
                                .is_some_and(|c| c.contains(command_path))
                        });
                    }
                }
            }
        });
    }

    const PREFLIGHT: &str = ".claude/hooks/hippius-mem-recall-preflight.sh";
    const TOKEN: &str = ".claude/hooks/hippius-mem-recall-token.sh";

    /// Repair is per-pair and additive-only. A user's PATCHED script
    /// whose registration is intact is a HEALTHY pair — repair must never
    /// rewrite its content, even while repairing a genuinely broken sibling
    /// pair (registration present, script file gone) by installing ONLY that
    /// missing script.
    #[test]
    fn repair_reinstalls_missing_script_without_rewriting_a_patched_sibling() {
        let tmp = TempDir::new().expect("tempdir");
        configure_repo(tmp.path(), &SetupFlags::default()).expect("full provision");
        // The user patched the token hook (registration intact) — a healthy pair.
        let patched = "#!/bin/sh\n# user patch that must survive boot repair\nexit 0\n";
        std::fs::write(tmp.path().join(TOKEN), patched).expect("patch script");
        // The preflight pair broke: its script vanished, registration remains.
        std::fs::remove_file(tmp.path().join(PREFLIGHT)).expect("drop script");

        let outcome = serve_on(tmp.path(), false, true);
        assert_eq!(outcome, ServeProvisionOutcome::Quiet);
        assert!(
            tmp.path().join(PREFLIGHT).exists(),
            "the broken pair's missing script must be reinstalled"
        );
        assert_eq!(
            std::fs::read_to_string(tmp.path().join(TOKEN)).expect("read token"),
            patched,
            "a patched script with an intact registration is a healthy pair; \
             repair must never overwrite its content"
        );
    }

    /// A pair whose BOTH halves are absent is a respected user choice
    /// (they deliberately removed that hook) — repair must leave it removed
    /// even while it repairs a different, genuinely broken pair.
    #[test]
    fn deliberately_removed_pair_stays_removed_while_a_broken_pair_is_repaired() {
        let tmp = TempDir::new().expect("tempdir");
        configure_repo(tmp.path(), &SetupFlags::default()).expect("full provision");
        // Pair fully removed by the user: script AND registration gone.
        std::fs::remove_file(tmp.path().join(TOKEN)).expect("drop script");
        remove_registration(tmp.path(), TOKEN);
        // A different pair broken: script gone, registration remains.
        std::fs::remove_file(tmp.path().join(PREFLIGHT)).expect("drop script");

        let outcome = serve_on(tmp.path(), false, true);
        assert_eq!(outcome, ServeProvisionOutcome::Quiet);
        assert!(
            tmp.path().join(PREFLIGHT).exists(),
            "the broken pair must be repaired"
        );
        assert!(
            !tmp.path().join(TOKEN).exists(),
            "a fully-removed pair's script must stay removed"
        );
        assert_eq!(
            registrations_containing(&settings_json(tmp.path()), TOKEN),
            0,
            "a fully-removed pair's registration must not be re-added"
        );
    }

    /// A registration the user CUSTOMIZED — wrapped in an env prefix,
    /// or an absolute path — still references our script, so the pair counts
    /// as registered and repair must not append the canonical entry alongside
    /// (which would run the hook twice).
    #[test]
    fn wrapped_registration_counts_as_present_and_gets_no_duplicate() {
        let tmp = TempDir::new().expect("tempdir");
        configure_repo(tmp.path(), &SetupFlags::default()).expect("full provision");
        let wrapped = format!("HIPPIUS_MEM_RECALL_WINDOW_SECS=600 {PREFLIGHT}");
        edit_settings(tmp.path(), |settings| {
            let groups = settings["hooks"]["PreToolUse"]
                .as_array_mut()
                .expect("PreToolUse groups");
            for group in groups.iter_mut() {
                if let Some(inner) = group.get_mut("hooks").and_then(|h| h.as_array_mut()) {
                    for entry in inner.iter_mut() {
                        if entry.get("command").and_then(serde_json::Value::as_str)
                            == Some(PREFLIGHT)
                        {
                            entry["command"] = serde_json::json!(wrapped.clone());
                        }
                    }
                }
            }
        });

        let outcome = serve_on(tmp.path(), false, true);
        assert_eq!(outcome, ServeProvisionOutcome::Quiet);
        let settings = settings_json(tmp.path());
        assert_eq!(
            registrations_containing(&settings, PREFLIGHT),
            1,
            "a wrapped registration counts as present; the canonical entry must \
             not be appended alongside it (the hook would run twice): {settings}"
        );
    }

    /// A `settings.json` that does not PARSE makes repair skip
    /// entirely — one warn, zero writes. In particular the healthy pairs'
    /// scripts must not be rewritten (no churn behind a warn).
    #[test]
    fn malformed_settings_json_skips_repair_with_zero_writes() {
        let tmp = TempDir::new().expect("tempdir");
        configure_repo(tmp.path(), &SetupFlags::default()).expect("full provision");
        let patched = "#!/bin/sh\n# user patch\nexit 0\n";
        std::fs::write(tmp.path().join(TOKEN), patched).expect("patch script");
        std::fs::write(tmp.path().join(".claude/settings.json"), "{ not json").expect("break");

        let outcome = serve_on(tmp.path(), false, true);
        assert_eq!(outcome, ServeProvisionOutcome::Quiet);
        assert_eq!(
            std::fs::read_to_string(tmp.path().join(TOKEN)).expect("read token"),
            patched,
            "repair must write nothing while settings.json is unparseable"
        );
        assert_eq!(
            std::fs::read_to_string(tmp.path().join(".claude/settings.json")).expect("read"),
            "{ not json",
            "the malformed settings.json itself must be left untouched"
        );
    }

    /// Hook repair writes Claude Code artifacts, so — exactly like
    /// auto-init — it must not run for a non-Claude client. (The AGENTS.md
    /// block refresh stays client-agnostic; only the hook half is gated.)
    #[test]
    fn non_claude_client_gets_no_hook_repair_writes() {
        let tmp = TempDir::new().expect("tempdir");
        configure_repo(tmp.path(), &SetupFlags::default()).expect("full provision");
        std::fs::remove_file(tmp.path().join(PREFLIGHT)).expect("drop script");

        let outcome = serve_on(tmp.path(), false, false);
        assert_eq!(outcome, ServeProvisionOutcome::Quiet);
        assert!(
            !tmp.path().join(PREFLIGHT).exists(),
            "a non-Claude client must not trigger hook repair writes"
        );
    }

    // ---- auto-init preflight: refuse before the first write ----

    /// A malformed `.claude/settings.json` refuses auto-init BEFORE
    /// anything is written — no instruction blocks, no hooks, no gitignore,
    /// and the broken file itself untouched.
    #[test]
    fn auto_init_refuses_on_malformed_settings_json_with_zero_writes() {
        let tmp = TempDir::new().expect("tempdir");
        std::fs::create_dir_all(tmp.path().join(".claude")).expect("mkdir");
        std::fs::write(tmp.path().join(".claude/settings.json"), "{ not json").expect("seed");

        let outcome = serve_on(tmp.path(), true, true);
        let reason = refused_reason(&outcome).expect("a refused auto-init must carry its reason");
        assert!(
            reason.contains("settings.json"),
            "the refusal must name the unloadable file: {reason}"
        );
        for artifact in ["CLAUDE.md", "AGENTS.md", ".gitignore", ".claude/hooks"] {
            assert!(
                !tmp.path().join(artifact).exists(),
                "a refused auto-init must write nothing at all ({artifact})"
            );
        }
        assert_eq!(
            std::fs::read_to_string(tmp.path().join(".claude/settings.json")).expect("read"),
            "{ not json",
            "the malformed settings.json must be left untouched"
        );
    }

    /// Test helper: a git repo in `dir` with a closure to run git commands.
    fn git_in(dir: &Path) -> impl Fn(&[&str]) + '_ {
        let git = move |args: &[&str]| {
            let ok = std::process::Command::new("git")
                .args(args)
                .current_dir(dir)
                .output()
                .expect("git runs")
                .status
                .success();
            assert!(ok, "git {args:?} failed");
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "t@t.t"]);
        git(&["config", "user.name", "t"]);
        git
    }

    /// An EXISTING UNTRACKED instruction file (a WIP draft the user
    /// has not committed) refuses auto-init — only absent or tracked-and-clean
    /// files may be touched by the unattended path.
    #[test]
    fn auto_init_refuses_an_untracked_claude_md_with_content() {
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path();
        let _git = git_in(dir);
        let draft = "# CLAUDE.md\n\nwip draft nobody committed yet\n";
        std::fs::write(dir.join("CLAUDE.md"), draft).expect("seed draft");

        let outcome = serve_on(dir, true, true);
        let reason = refused_reason(&outcome).expect("an untracked draft must refuse auto-init");
        assert!(
            reason.contains("CLAUDE.md"),
            "the refusal must name the draft file: {reason}"
        );
        assert_eq!(
            claude_md(dir),
            draft,
            "an untracked WIP draft must be left byte-identical"
        );
        for artifact in ["AGENTS.md", ".claude", ".gitignore"] {
            assert!(
                !dir.join(artifact).exists(),
                "a refused auto-init must write nothing at all ({artifact})"
            );
        }
    }

    /// A dirty tracked AGENTS.md refuses the WHOLE provisioning even when
    /// CLAUDE.md is tracked and clean — the preflight is all-or-nothing.
    #[test]
    fn auto_init_refuses_dirty_tracked_agents_md_even_when_claude_md_is_clean() {
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path();
        let git = git_in(dir);
        std::fs::write(dir.join("CLAUDE.md"), "# CLAUDE.md\n\nclean prose\n").expect("seed");
        std::fs::write(dir.join("AGENTS.md"), "# AGENTS.md\n\nagent prose\n").expect("seed");
        git(&["add", "CLAUDE.md", "AGENTS.md"]);
        git(&["commit", "-q", "-m", "seed"]);
        let dirty = "# AGENTS.md\n\nagent prose\n\nwork in progress\n";
        std::fs::write(dir.join("AGENTS.md"), dirty).expect("dirty it");

        let outcome = serve_on(dir, true, true);
        let reason = refused_reason(&outcome).expect("a dirty AGENTS.md must refuse auto-init");
        assert!(
            reason.contains("AGENTS.md"),
            "the refusal must name the dirty file: {reason}"
        );
        assert_eq!(
            agents_md(dir),
            dirty,
            "the dirty tracked AGENTS.md must be left byte-identical"
        );
        assert!(
            !claude_md(dir).contains(SECTION_START),
            "the clean CLAUDE.md must not be provisioned either (all-or-nothing)"
        );
    }

    /// A dirty tracked `.gitignore` refuses auto-init — the
    /// unattended path appends ignore lines to it, and splicing into a file
    /// with uncommitted edits entangles the user's diff.
    #[test]
    fn auto_init_refuses_a_dirty_tracked_gitignore() {
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path();
        let git = git_in(dir);
        std::fs::write(dir.join(".gitignore"), "target/\n").expect("seed");
        git(&["add", ".gitignore"]);
        git(&["commit", "-q", "-m", "seed"]);
        let dirty = "target/\n*.log\n";
        std::fs::write(dir.join(".gitignore"), dirty).expect("dirty it");

        let outcome = serve_on(dir, true, true);
        let reason = refused_reason(&outcome).expect("a dirty .gitignore must refuse auto-init");
        assert!(
            reason.contains(".gitignore"),
            "the refusal must name the dirty file: {reason}"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join(".gitignore")).expect("read"),
            dirty,
            "the dirty tracked .gitignore must be left byte-identical"
        );
        assert!(
            !dir.join("CLAUDE.md").exists(),
            "a refused auto-init must write nothing at all"
        );
    }

    // ---- the $HOME bound and the honest nudge/remedy texts ----

    /// When the resolved repo root IS the user's home directory (a
    /// dotfiles `$HOME` repo picked up by `git rev-parse --show-toplevel`
    /// walking up from a non-git cwd), boot must skip entirely — no nudge, no
    /// writes — even with `auto_init` on. Provisioning $HOME would write
    /// Claude Code USER-scope config from per-repo consent.
    #[test]
    fn home_toplevel_is_never_provisioned_or_nudged_even_with_auto_init() {
        let tmp = TempDir::new().expect("tempdir");
        let outcome =
            provision_repo_on_serve(tmp.path(), &auto_init_policy(true), true, Some(tmp.path()));
        assert_eq!(
            outcome,
            ServeProvisionOutcome::Quiet,
            "$HOME as the launch repo must be skipped silently, not nudged"
        );
        for artifact in ["CLAUDE.md", "AGENTS.md", ".claude", ".gitignore"] {
            assert!(
                !tmp.path().join(artifact).exists(),
                "boot must never write into $HOME ({artifact})"
            );
        }
    }

    /// The $HOME comparison resolves symlinks, so a repo root reported through
    /// a symlinked prefix (macOS `/var` vs `/private/var`) still matches.
    #[cfg(unix)]
    #[test]
    fn home_bound_matches_through_a_symlinked_path() {
        let tmp = TempDir::new().expect("tempdir");
        let real = tmp.path().join("home");
        std::fs::create_dir(&real).expect("mkdir");
        let link = tmp.path().join("home-link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let outcome = provision_repo_on_serve(&link, &auto_init_policy(true), true, Some(&real));
        assert_eq!(
            outcome,
            ServeProvisionOutcome::Quiet,
            "a symlinked spelling of $HOME must still be recognized as $HOME"
        );
        assert!(
            !real.join("CLAUDE.md").exists(),
            "no writes through the link"
        );
    }

    /// The un-provisioned nudge names the config file the server
    /// actually LOADED — never a repo-local `hippius-mem.toml` the MCP server
    /// (whose registration pins `HIPPIUS_MEM_CONFIG`) would never read — and
    /// falls back to naming the env var when no file was loaded.
    #[test]
    fn unprovisioned_nudge_names_the_loaded_config_or_the_env_var() {
        let outcome = ServeProvisionOutcome::Unprovisioned;
        let with_path = provisioning_nudge_text(
            &outcome,
            Some(Path::new("/home/u/.config/hippius-mem/hippius-mem.toml")),
        )
        .expect("un-provisioned must nudge");
        assert!(
            with_path.contains("/home/u/.config/hippius-mem/hippius-mem.toml"),
            "the nudge must name the loaded config file: {with_path}"
        );
        assert!(
            with_path.contains("hippius-mem init") && with_path.contains("auto_init"),
            "the nudge must keep both remedies: {with_path}"
        );

        let without_path =
            provisioning_nudge_text(&outcome, None).expect("un-provisioned must nudge");
        assert!(
            without_path.contains("HIPPIUS_MEM_CONFIG"),
            "with no loaded file the nudge must name the env var: {without_path}"
        );
    }

    /// A refused (or failed) auto-init handshake note states the
    /// reason and never falsely claims "no mandates block" — after a failed
    /// partial attempt, blocks may exist.
    #[test]
    fn refused_and_failed_auto_init_nudges_state_the_reason() {
        let refused = ServeProvisionOutcome::AutoInitRefused {
            reason: ".claude/settings.json is not valid JSON".to_owned(),
        };
        let text = provisioning_nudge_text(&refused, None).expect("a refusal must nudge");
        assert!(
            text.contains("refused") && text.contains(".claude/settings.json is not valid JSON"),
            "the refusal note must state the reason: {text}"
        );
        assert!(
            text.contains("hippius-mem init"),
            "the refusal note must keep the explicit remedy: {text}"
        );
        assert!(
            !text.contains("no hippius-mem mandates block"),
            "a refusal must not claim the generic un-provisioned state: {text}"
        );

        let failed = ServeProvisionOutcome::AutoInitFailed {
            reason: "creating .claude failed".to_owned(),
        };
        let text = provisioning_nudge_text(&failed, None).expect("a failure must nudge");
        assert!(
            text.contains("failed") && text.contains("creating .claude failed"),
            "the failure note must state the reason: {text}"
        );
        assert!(
            !text.contains("no hippius-mem mandates block"),
            "a failure must not claim blocks are absent — a partial attempt may \
             have written them: {text}"
        );

        assert_eq!(
            provisioning_nudge_text(&ServeProvisionOutcome::Quiet, None),
            None,
            "quiet boots carry no note"
        );
    }

    #[test]
    fn provisioned_repo_refreshes_stale_blocks_on_boot() {
        // The pre-existing self-heal behavior, preserved through the renamed
        // entry point: stale blocks are refreshed (non-git, so the tracked-clean
        // guard falls open), CLAUDE.md only under Claude Code.
        let tmp = TempDir::new().expect("tempdir");
        let stale = |heading: &str| format!("{heading}\n\n{SECTION_START}\nSTALE\n{SECTION_END}\n");
        std::fs::write(tmp.path().join("CLAUDE.md"), stale("# CLAUDE.md")).expect("seed");
        std::fs::write(tmp.path().join("AGENTS.md"), stale("# AGENTS.md")).expect("seed");

        let outcome = serve_on(tmp.path(), false, false);
        assert_eq!(outcome, ServeProvisionOutcome::Quiet);
        assert!(
            claude_md(tmp.path()).contains("STALE"),
            "CLAUDE.md refresh stays gated on Claude Code being the active agent"
        );
        assert!(
            !agents_md(tmp.path()).contains("STALE"),
            "AGENTS.md refreshes for ANY client"
        );

        let outcome = serve_on(tmp.path(), false, true);
        assert_eq!(outcome, ServeProvisionOutcome::Quiet);
        assert!(
            !claude_md(tmp.path()).contains("STALE"),
            "CLAUDE.md refreshes under Claude Code"
        );
    }

    /// SET-10. `init --uninstall` is not undone by `auto_init` at the next
    /// session start; an explicit `init` lifts the opt-out.
    #[test]
    fn auto_init_honours_an_uninstall() {
        let tmp = TempDir::new().expect("tempdir");
        configure_repo(tmp.path(), &SetupFlags::default()).expect("init");
        let undo = SetupFlags {
            uninstall: true,
            ..SetupFlags::default()
        };
        configure_repo(tmp.path(), &undo).expect("uninstall");
        assert_eq!(
            serve_on(tmp.path(), true, true),
            ServeProvisionOutcome::Quiet
        );
        assert!(
            !tmp.path()
                .join(".claude/hooks")
                .join("hippius-mem-recall-preflight.sh")
                .exists()
        );
        assert!(
            !tmp.path().join("CLAUDE.md").exists(),
            "auto_init provisioned it again"
        );

        configure_repo(tmp.path(), &SetupFlags::default()).expect("init again");
        assert!(
            !tmp.path()
                .join(".hippius-mem")
                .join(super::NO_AUTO_INIT_MARKER)
                .exists()
        );
    }

    /// SET-10. An uninstall that cannot read `.claude/settings.json` changes
    /// nothing, the instruction blocks included.
    #[test]
    fn uninstall_with_a_broken_settings_file_changes_nothing() {
        let tmp = TempDir::new().expect("tempdir");
        configure_repo(tmp.path(), &SetupFlags::default()).expect("init");
        std::fs::write(tmp.path().join(".claude/settings.json"), "{ broken").expect("break");
        let before = claude_md(tmp.path());
        let undo = SetupFlags {
            uninstall: true,
            ..SetupFlags::default()
        };
        assert!(configure_repo(tmp.path(), &undo).is_err());
        assert_eq!(claude_md(tmp.path()), before);
        assert!(tmp.path().join(PREFLIGHT).exists());
    }

    /// Review issue 3. Unattended provisioning refuses any linked file it
    /// would read or write, and `init` refuses one that leaves the repository
    /// without copying its content in.
    #[cfg(unix)]
    #[test]
    fn provisioning_refuses_linked_files() {
        let tmp = TempDir::new().expect("tempdir");
        let outside = TempDir::new().expect("tempdir");
        let private = outside.path().join("private.txt");
        std::fs::write(&private, "PRIVATE TEXT\n").expect("seed");
        std::os::unix::fs::symlink(&private, tmp.path().join("AGENTS.md")).expect("link");
        let reason = super::auto_init_preflight(tmp.path()).expect_err("linked AGENTS.md");
        assert!(reason.contains("AGENTS.md"), "{reason}");
        let err = configure_repo(tmp.path(), &SetupFlags::default()).expect_err("init refuses");
        assert!(format!("{err:#}").contains("symbolic link"), "{err:#}");
        assert!(
            !tmp.path().join("CLAUDE.md").exists(),
            "nothing is written first"
        );
        assert_eq!(
            std::fs::read_to_string(&private).expect("read"),
            "PRIVATE TEXT\n"
        );
    }

    /// Review round 2, issue 4. A session with an identity refreshes once per
    /// session start; with no identity there is no key to share, so every
    /// session-start hook refreshes (a repeat is harmless) rather than one
    /// session's claim silencing the next session's.
    #[test]
    fn no_session_identity_never_skips_the_refresh() {
        let tmp = TempDir::new().expect("tempdir");
        let repo = tmp.path();
        assert!(super::hook_refreshes_repo(
            "session-brief",
            repo,
            "transcript:/t/1"
        ));
        assert!(!super::hook_refreshes_repo(
            "seed-nudge",
            repo,
            "transcript:/t/1"
        ));
        assert!(super::hook_refreshes_repo(
            "session-brief",
            repo,
            "transcript:/t/2"
        ));
        for _ in 0..3 {
            assert!(super::hook_refreshes_repo("session-brief", repo, ""));
            assert!(super::hook_refreshes_repo("seed-nudge", repo, ""));
        }
        assert!(!super::hook_refreshes_repo("recall-preflight", repo, ""));
    }

    /// Review issue 2. The refresh does not depend on which hook scripts are
    /// on disk or what they hold: with the seed nudge silenced (its script
    /// replaced by `exit 0`, so it never reaches `hook run`), the session
    /// brief still refreshes, and with both running it happens once.
    #[test]
    fn a_silenced_seed_nudge_does_not_stop_the_session_refresh() {
        let tmp = TempDir::new().expect("tempdir");
        let repo = tmp.path();
        configure_repo(repo, &SetupFlags::default()).expect("init");
        std::fs::write(
            repo.join(".claude/hooks/hippius-mem-seed-nudge.sh"),
            "exit 0\n",
        )
        .expect("silence");
        let old = format!(
            "# AGENTS.md\n\n{}\nOLD TEXT\n{}\n",
            super::instructions::SECTION_START,
            super::instructions::SECTION_END
        );
        let stale_token = repo.join(".hippius-mem/cache/recall-tokens/stale.json");
        let seed = |repo: &Path| {
            std::fs::write(repo.join("AGENTS.md"), &old).expect("old block");
            std::fs::create_dir_all(repo.join(".hippius-mem/cache/recall-tokens")).expect("dir");
            std::fs::write(&stale_token, "{}").expect("token");
            std::fs::File::options()
                .write(true)
                .open(&stale_token)
                .expect("open")
                .set_modified(
                    std::time::SystemTime::now() - std::time::Duration::from_hours(9 * 24),
                )
                .expect("age");
        };
        let start = |hooks: &[&str], session: &str| {
            hooks
                .iter()
                .filter(|name| {
                    let claimed = super::hook_refreshes_repo(name, repo, session);
                    if claimed {
                        super::refresh_repo_from_session_hook(repo);
                    }
                    claimed
                })
                .count()
        };

        seed(repo);
        assert_eq!(start(&["session-brief"], "one"), 1);
        assert!(
            !std::fs::read_to_string(repo.join("AGENTS.md"))
                .expect("read")
                .contains("OLD TEXT")
        );
        assert!(!stale_token.exists(), "state was not pruned");

        seed(repo);
        assert_eq!(start(&["seed-nudge", "session-brief"], "two"), 1);
        assert!(
            !std::fs::read_to_string(repo.join("AGENTS.md"))
                .expect("read")
                .contains("OLD TEXT")
        );
        assert_eq!(
            std::fs::read_to_string(repo.join(".claude/hooks/hippius-mem-seed-nudge.sh"))
                .expect("read"),
            "exit 0\n",
            "an edited hook script is never rewritten"
        );
        assert_eq!(start(&["recall-preflight", "remember-nudge"], "three"), 0);
    }

    /// SET-11. Session start prunes the hooks' stale per-session files and
    /// nothing else.
    #[test]
    fn session_start_prunes_stale_hook_state() {
        let tmp = TempDir::new().expect("tempdir");
        let dir = tmp.path().join(".hippius-mem/cache/recall-tokens");
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("old.json"), "{}").expect("old");
        std::fs::write(dir.join("new.json"), "{}").expect("new");
        let old = std::fs::File::options()
            .write(true)
            .open(dir.join("old.json"))
            .expect("open");
        old.set_modified(std::time::SystemTime::now() - std::time::Duration::from_hours(9 * 24))
            .expect("age it");
        std::fs::write(tmp.path().join(".hippius-mem/cache/seeded"), "").expect("seeded");
        super::refresh_repo_from_session_hook(tmp.path());
        assert!(!dir.join("old.json").exists());
        assert!(dir.join("new.json").exists());
        assert!(tmp.path().join(".hippius-mem/cache/seeded").exists());
    }

    fn claude_md(dir: &Path) -> String {
        std::fs::read_to_string(dir.join("CLAUDE.md")).expect("CLAUDE.md must exist")
    }

    fn agents_md(dir: &Path) -> String {
        std::fs::read_to_string(dir.join("AGENTS.md")).expect("AGENTS.md must exist")
    }
}
