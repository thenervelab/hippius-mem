//! Per-agent MCP registration adapters.
//!
//! `install` requires `--agent` or `--all-detected` (a TTY prompt is offered
//! for a bare `install`). `--all-detected` is Claude plus every adapter whose
//! product directory already exists under `$HOME`. Detection is directory
//! presence, never PATH — a missing `~/.codex` is not created. Hermes honours
//! `HERMES_HOME` and is a memory-provider plugin, not an MCP registration.
//! Unrelated keys in those files are preserved, and in the TOML configs
//! (Grok, Codex) every byte outside our table is too; a malformed file is
//! refused (or, on uninstall, left untouched) rather than rewritten.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde_json::{Value, json};

use super::mcp::{
    McpLaunch, SERVER_NAME, TomlHttpAuth, register_json_mcp_servers, register_mcp_global,
    unregister_json_mcp_servers,
};

/// Accepted `--agent` names shown in CLI diagnostics and `--help`.
pub(super) const ACCEPTED_AGENTS: &str = "claude, claude-desktop, grok, codex, gemini, hermes, openclaw, cursor, windsurf, antigravity, agy, opencode, vscode, zed, cline, roo, amp, kiro";

/// Clients `install` can register the MCP server (or Hermes plugin) with.
///
/// Grok Bot is deliberately absent: it runs on a cloud VM and cannot spawn a
/// local stdio binary or reach loopback. `OpenClaw` is the personal-assistant
/// gateway, not a coding TUI; it still gets an MCP entry because it is a local
/// stdio client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AgentId {
    /// Claude Code (`~/.claude.json` + `~/.claude/CLAUDE.md`).
    Claude,
    /// Claude Desktop (`claude_desktop_config.json`).
    ClaudeDesktop,
    /// Grok CLI (`~/.grok/config.toml`).
    Grok,
    /// `OpenAI` Codex CLI (`~/.codex/config.toml`).
    Codex,
    /// Gemini CLI (`~/.gemini/settings.json`).
    Gemini,
    /// Hermes Agent memory-provider plugin (`~/.hermes/`).
    Hermes,
    /// `OpenClaw` gateway (`~/.openclaw/openclaw.json`).
    OpenClaw,
    /// Cursor IDE (`~/.cursor/mcp.json`).
    Cursor,
    /// Windsurf IDE (`~/.codeium/windsurf/mcp_config.json`).
    Windsurf,
    /// Google Antigravity IDE (`~/.gemini/antigravity/mcp_config.json`).
    Antigravity,
    /// Google Antigravity CLI (`~/.gemini/config/mcp_config.json`).
    Agy,
    /// `OpenCode` CLI (`~/.config/opencode/opencode.json[c]`).
    OpenCode,
    /// Visual Studio Code / GitHub Copilot (user-profile `Code/User/mcp.json`).
    VsCode,
    /// Zed editor (`~/.config/zed/settings.json` or `%APPDATA%\Zed\settings.json`).
    Zed,
    /// Cline VS Code extension / CLI (`cline_mcp_settings.json`).
    Cline,
    /// Roo Code VS Code extension (`mcp_settings.json`).
    Roo,
    /// Sourcegraph Amp (`~/.config/amp/settings.json`).
    Amp,
    /// AWS Kiro (`~/.kiro/settings/mcp.json`).
    Kiro,
}

impl AgentId {
    /// Every adapter `install --agent` / `--all-detected` can name.
    pub(crate) const ALL: [Self; 18] = [
        Self::Claude,
        Self::ClaudeDesktop,
        Self::Grok,
        Self::Codex,
        Self::Gemini,
        Self::Hermes,
        Self::OpenClaw,
        Self::Cursor,
        Self::Windsurf,
        Self::Antigravity,
        Self::Agy,
        Self::OpenCode,
        Self::VsCode,
        Self::Zed,
        Self::Cline,
        Self::Roo,
        Self::Amp,
        Self::Kiro,
    ];

    /// Parse a CLI token (`grok`, `codex`, `agy`, `opencode`, `vscode`, `copilot`, …).
    /// Unknown names are `None`.
    pub(crate) fn parse(name: &str) -> Option<Self> {
        match name {
            "claude" => Some(Self::Claude),
            "claude-desktop" => Some(Self::ClaudeDesktop),
            "grok" => Some(Self::Grok),
            "codex" => Some(Self::Codex),
            "gemini" => Some(Self::Gemini),
            "hermes" => Some(Self::Hermes),
            "openclaw" => Some(Self::OpenClaw),
            "cursor" => Some(Self::Cursor),
            "windsurf" => Some(Self::Windsurf),
            "antigravity" => Some(Self::Antigravity),
            "agy" | "antigravity-cli" => Some(Self::Agy),
            "opencode" => Some(Self::OpenCode),
            "vscode" | "copilot" => Some(Self::VsCode),
            "zed" => Some(Self::Zed),
            "cline" => Some(Self::Cline),
            "roo" | "roo-code" => Some(Self::Roo),
            "amp" => Some(Self::Amp),
            "kiro" => Some(Self::Kiro),
            _ => None,
        }
    }

    /// The canonical CLI token for this adapter.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::ClaudeDesktop => "claude-desktop",
            Self::Grok => "grok",
            Self::Codex => "codex",
            Self::Gemini => "gemini",
            Self::Hermes => "hermes",
            Self::OpenClaw => "openclaw",
            Self::Cursor => "cursor",
            Self::Windsurf => "windsurf",
            Self::Antigravity => "antigravity",
            Self::Agy => "agy",
            Self::OpenCode => "opencode",
            Self::VsCode => "vscode",
            Self::Zed => "zed",
            Self::Cline => "cline",
            Self::Roo => "roo",
            Self::Amp => "amp",
            Self::Kiro => "kiro",
        }
    }

    /// Human-readable display name shown in `hippius-mem status` and the dashboard.
    pub(crate) fn display_name(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code",
            Self::ClaudeDesktop => "Claude Desktop",
            Self::Grok => "Grok Build",
            Self::Codex => "OpenAI Codex CLI",
            Self::Gemini => "Gemini CLI",
            Self::Hermes => "Hermes Agent",
            Self::OpenClaw => "OpenClaw",
            Self::Cursor => "Cursor",
            Self::Windsurf => "Windsurf",
            Self::Antigravity => "Antigravity IDE",
            Self::Agy => "Antigravity CLI (agy)",
            Self::OpenCode => "OpenCode",
            Self::VsCode => "VS Code / Copilot",
            Self::Zed => "Zed",
            Self::Cline => "Cline",
            Self::Roo => "Roo Code",
            Self::Amp => "Sourcegraph Amp",
            Self::Kiro => "AWS Kiro",
        }
    }

    /// Whether this product's config directory already exists under `home`.
    ///
    /// Detection is directory-presence, never PATH: creating `~/.codex` on a
    /// machine that has never run Codex is not ours to do. Claude is always
    /// treated as present — `install` has always created `~/.claude`.
    pub(crate) fn is_present(self, home: &Path) -> bool {
        match self {
            Self::Claude => true,
            Self::ClaudeDesktop => claude_desktop_dir(home).is_dir(),
            Self::Grok => home.join(".grok").is_dir(),
            Self::Codex => home.join(".codex").is_dir(),
            Self::Gemini => gemini_cli_present(home),
            Self::Hermes => home.join(".hermes").is_dir(),
            Self::OpenClaw => home.join(".openclaw").is_dir(),
            Self::Cursor => home.join(".cursor").is_dir(),
            Self::Windsurf => home.join(".codeium/windsurf").is_dir(),
            Self::Antigravity => home.join(".gemini/antigravity").is_dir(),
            Self::Agy => agy_cli_present(home),
            Self::OpenCode => opencode_config_dir(home).is_dir(),
            Self::VsCode => vscode_dir_present(home),
            Self::Zed => zed_dir_present(home),
            Self::Cline => cline_dir_present(home),
            Self::Roo => roo_config_dir(home).is_dir(),
            Self::Amp => amp_config_dir(home).is_dir(),
            Self::Kiro => home.join(".kiro").is_dir(),
        }
    }

    /// Whether this client speaks streamable HTTP MCP and should share the
    /// loopback daemon when `install` prepared one. Clients without verified
    /// bearer-header HTTP support stay on stdio; Hermes is a memory-provider
    /// plugin, not MCP.
    pub(crate) fn prefers_http(self) -> bool {
        matches!(
            self,
            Self::Claude
                | Self::Grok
                | Self::Codex
                | Self::Cursor
                | Self::OpenCode
                | Self::VsCode
                | Self::Kiro
        )
    }

    /// Whether this client's config currently points hippius-mem at a URL
    /// (the shared daemon) rather than a stdio `command`.
    ///
    /// Read-only and forgiving: a missing or malformed file is simply "not
    /// wired", because the caller only asks so it can decide whether the
    /// daemon still has a client.
    pub(crate) fn is_http_wired(self, home: &Path) -> bool {
        match self {
            Self::Claude => json_entry_has_url(&home.join(".claude.json")),
            Self::Grok => toml_entry_has_url(&home.join(".grok/config.toml")),
            Self::Codex => toml_entry_has_url(&home.join(".codex/config.toml")),
            Self::Cursor => json_entry_has_url(&home.join(".cursor/mcp.json")),
            Self::OpenCode => {
                let dir = opencode_config_dir(home);
                jsonc_entry_has_url(&dir.join("opencode.jsonc"), "mcp")
                    || jsonc_entry_has_url(&dir.join("opencode.json"), "mcp")
            }
            Self::VsCode => jsonc_entry_has_url(&vscode_mcp_path(home), "servers"),
            Self::Kiro => json_entry_has_url(&home.join(".kiro/settings/mcp.json")),
            Self::ClaudeDesktop
            | Self::Gemini
            | Self::Hermes
            | Self::OpenClaw
            | Self::Windsurf
            | Self::Antigravity
            | Self::Agy
            | Self::Zed
            | Self::Cline
            | Self::Roo
            | Self::Amp => false,
        }
    }

    /// Upsert this client's MCP entry. Idempotent.
    ///
    /// # Errors
    ///
    /// Returns an error if the client's config file is malformed or cannot
    /// be written.
    pub(crate) fn register(self, home: &Path, launch: &McpLaunch) -> anyhow::Result<()> {
        match self {
            Self::Claude => register_mcp_global(home, launch),
            Self::ClaudeDesktop => {
                register_json_mcp_servers(&claude_desktop_config_path(home), launch, false)
            }
            Self::Grok => upsert_toml_mcp(
                home.join(".grok/config.toml").as_path(),
                launch,
                self.prefers_http(),
                TomlHttpAuth::Headers,
            ),
            Self::Codex => upsert_toml_mcp(
                home.join(".codex/config.toml").as_path(),
                launch,
                self.prefers_http(),
                TomlHttpAuth::HttpHeaders,
            ),
            Self::Gemini => register_json_mcp_servers(
                home.join(".gemini/settings.json").as_path(),
                launch,
                false,
            ),
            Self::Hermes => {
                super::hermes::install(home, launch, &super::hermes::HermesOpts::default())
            }
            Self::OpenClaw => {
                upsert_openclaw_json(home.join(".openclaw/openclaw.json").as_path(), launch)
            }
            Self::Cursor => {
                register_json_mcp_servers(home.join(".cursor/mcp.json").as_path(), launch, true)
            }
            Self::Windsurf => register_json_mcp_servers(
                home.join(".codeium/windsurf/mcp_config.json").as_path(),
                launch,
                false,
            ),
            Self::Antigravity => register_json_mcp_servers(
                home.join(".gemini/antigravity/mcp_config.json").as_path(),
                launch,
                false,
            ),
            Self::Agy => register_json_mcp_servers(
                home.join(".gemini/config/mcp_config.json").as_path(),
                launch,
                false,
            ),
            Self::OpenCode => upsert_opencode_json(&opencode_config_path(home), launch),
            Self::VsCode => upsert_vscode_json(&vscode_mcp_path(home), launch),
            Self::Zed => upsert_zed_json(&zed_settings_path(home), launch),
            Self::Cline => register_json_mcp_servers(&cline_mcp_path(home), launch, false),
            Self::Roo => register_json_mcp_servers(&roo_mcp_path(home), launch, false),
            Self::Amp => upsert_amp_json(&amp_settings_path(home), launch),
            Self::Kiro => register_json_mcp_servers(
                home.join(".kiro/settings/mcp.json").as_path(),
                launch,
                true,
            ),
        }
    }

    /// Remove this client's hippius-mem MCP entry if the file exists.
    ///
    /// A missing or malformed file is a no-op so uninstall cannot fail on a
    /// file we do not own.
    ///
    /// # Errors
    ///
    /// Returns an error only on a genuine I/O fault writing a well-formed file.
    pub(crate) fn unregister(self, home: &Path) -> anyhow::Result<()> {
        match self {
            Self::Claude => super::mcp::deregister_mcp_global(home),
            Self::ClaudeDesktop => unregister_json_mcp_servers(&claude_desktop_config_path(home)),
            Self::Grok => remove_toml_mcp(home.join(".grok/config.toml").as_path()),
            Self::Codex => remove_toml_mcp(home.join(".codex/config.toml").as_path()),
            Self::Gemini => unregister_json_mcp_servers(&home.join(".gemini/settings.json")),
            Self::Hermes => super::hermes::uninstall(home, &super::hermes::HermesOpts::default()),
            Self::OpenClaw => remove_openclaw_json(home.join(".openclaw/openclaw.json").as_path()),
            Self::Cursor => unregister_json_mcp_servers(&home.join(".cursor/mcp.json")),
            Self::Windsurf => {
                unregister_json_mcp_servers(&home.join(".codeium/windsurf/mcp_config.json"))
            }
            Self::Antigravity => {
                unregister_json_mcp_servers(&home.join(".gemini/antigravity/mcp_config.json"))
            }
            Self::Agy => unregister_json_mcp_servers(&home.join(".gemini/config/mcp_config.json")),
            Self::OpenCode => {
                let dir = opencode_config_dir(home);
                remove_opencode_json(&dir.join("opencode.jsonc"))?;
                remove_opencode_json(&dir.join("opencode.json"))
            }
            Self::VsCode => {
                remove_vscode_json(&vscode_mcp_path(home))?;
                // Clean up any legacy ~/.vscode/mcp.json entry written by an earlier build.
                remove_vscode_json(&home.join(".vscode/mcp.json"))
            }
            Self::Zed => remove_zed_json(&zed_settings_path(home)),
            Self::Cline => {
                unregister_json_mcp_servers(&vscode_code_dir(home).join(
                    "User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
                ))?;
                unregister_json_mcp_servers(
                    &home.join(".cline/data/settings/cline_mcp_settings.json"),
                )
            }
            Self::Roo => unregister_json_mcp_servers(&roo_mcp_path(home)),
            Self::Amp => remove_amp_json(&amp_settings_path(home)),
            Self::Kiro => unregister_json_mcp_servers(&home.join(".kiro/settings/mcp.json")),
        }
    }
}

/// How `install` chooses which adapters to run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum AgentSelect {
    /// Explicit `--agent` list, in the order the user named them.
    Explicit(Vec<AgentId>),
    /// Claude plus every adapter whose product directory already exists.
    /// Opt-in via `--all-detected` (no longer the silent default).
    AllDetected,
    /// Bare `install`: prompt on a TTY, otherwise refuse until `--agent` or
    /// `--all-detected` is passed. The default.
    #[default]
    Required,
}

impl AgentSelect {
    /// Resolve the adapter list against `home`.
    ///
    /// `hermes_home_env` is injected so tests do not read process `HERMES_HOME`.
    pub(crate) fn resolve(
        &self,
        home: &Path,
        hermes: &super::hermes::HermesOpts,
        hermes_home_env: Option<&std::ffi::OsStr>,
    ) -> Vec<AgentId> {
        match self {
            Self::Explicit(ids) => ids.clone(),
            Self::AllDetected | Self::Required => {
                let mut ids = Vec::with_capacity(AgentId::ALL.len());
                for id in AgentId::ALL {
                    let present = match id {
                        AgentId::Hermes => {
                            super::hermes::is_detected(home, hermes, hermes_home_env)
                        }
                        other => other.is_present(home),
                    };
                    if present {
                        ids.push(id);
                    }
                }
                ids
            }
        }
    }
}

/// Parse a comma-separated `--agent` value, appending onto `into`.
///
/// # Errors
///
/// Returns an error naming the unknown token and the accepted set.
pub(crate) fn parse_agent_list(raw: &str, into: &mut Vec<AgentId>) -> anyhow::Result<()> {
    for token in raw.split(',') {
        let name = token.trim();
        if name.is_empty() {
            continue;
        }
        let Some(id) = AgentId::parse(name) else {
            bail!(
                "unknown agent `{name}`; expected one of: {ACCEPTED_AGENTS} (or aliases `antigravity-cli`, `copilot`, `roo-code`)"
            );
        };
        if !into.contains(&id) {
            into.push(id);
        }
    }
    if into.is_empty() {
        bail!("--agent requires at least one name ({ACCEPTED_AGENTS})");
    }
    Ok(())
}

/// Read-only wiring status for one supported coding agent.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct AgentStatus {
    /// Canonical CLI identifier (`--agent <id>`).
    pub(crate) id: &'static str,
    /// Human-readable product name.
    pub(crate) display_name: &'static str,
    /// Whether this client's config directory exists on this machine.
    pub(crate) detected: bool,
    /// Whether `hippius-mem` is currently registered in this client's config.
    pub(crate) wired: bool,
    /// Transport mode when wired (`"http"`, `"stdio"`, or `"plugin"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) transport: Option<&'static str>,
}

/// Inspect detection and wiring status for all supported coding agents under `home`.
///
/// Read-only and forgiving: missing or unreadable config files report `wired = false`.
pub(crate) fn inspect_all_agents(
    home: &Path,
    hermes_home_env: Option<&std::ffi::OsStr>,
) -> Vec<AgentStatus> {
    let hermes_opts = super::hermes::HermesOpts::default();
    let mut out = Vec::with_capacity(AgentId::ALL.len());
    for agent in AgentId::ALL {
        let detected = match agent {
            AgentId::Hermes => super::hermes::is_detected(home, &hermes_opts, hermes_home_env),
            other => other.is_present(home),
        };
        let (wired, transport) = match agent {
            AgentId::Hermes => {
                let is_wired = matches!(
                    super::hermes::wiring_status(home, hermes_home_env),
                    super::hermes::HermesWiring::Wired | super::hermes::HermesWiring::Outdated
                );
                (is_wired, is_wired.then_some("plugin"))
            }
            other => {
                let is_wired = inspect_wired_entry(other, home).is_some();
                let transport = if !is_wired {
                    None
                } else if other.is_http_wired(home) {
                    Some("http")
                } else {
                    Some("stdio")
                };
                (is_wired, transport)
            }
        };
        out.push(AgentStatus {
            id: agent.as_str(),
            display_name: agent.display_name(),
            detected,
            wired,
            transport,
        });
    }
    out
}

/// Advisory diagnostics for wired MCP client configs under `home`.
///
/// Inspects every MCP adapter (`Claude` through `Kiro`, skipping `Hermes` which
/// [`super::hermes::wiring_status`] checks separately) and warns when a wired
/// `hippius-mem` entry points to a missing absolute `command` binary on disk or
/// carries an HTTP `Bearer` token that disagrees with `expected_token`. Token
/// values are compared in constant time and never included in the warning text.
pub(crate) fn adapter_wiring_warnings(home: &Path, expected_token: Option<&str>) -> Vec<String> {
    let mut warnings = Vec::new();
    for agent in AgentId::ALL {
        let Some((command, bearer)) = inspect_wired_entry(agent, home) else {
            continue;
        };
        if let Some(cmd) = command
            && (cmd.contains('/') || cmd.contains('\\'))
            && !Path::new(&cmd).exists()
        {
            warnings.push(format!(
                "{}: wired `command` `{cmd}` does not exist on disk; re-run `hippius-mem install --agent {}`",
                agent.as_str(),
                agent.as_str()
            ));
        }
        if let (Some(tok), Some(expected)) = (bearer, expected_token)
            && !crate::secret_token::constant_time_eq(&tok, expected)
        {
            warnings.push(format!(
                "{}: HTTP bearer token in config disagrees with the active daemon `mcp-token`; re-run `hippius-mem install --agent {}`",
                agent.as_str(),
                agent.as_str()
            ));
        }
    }
    warnings
}

fn inspect_wired_entry(agent: AgentId, home: &Path) -> Option<(Option<String>, Option<String>)> {
    match agent {
        AgentId::Hermes => None,
        AgentId::Grok => inspect_toml_entry(&home.join(".grok/config.toml")),
        AgentId::Codex => inspect_toml_entry(&home.join(".codex/config.toml")),
        AgentId::Claude => inspect_json_entry(&home.join(".claude.json"), &["mcpServers"], false),
        AgentId::ClaudeDesktop => {
            inspect_json_entry(&claude_desktop_config_path(home), &["mcpServers"], false)
        }
        AgentId::Gemini => {
            inspect_json_entry(&home.join(".gemini/settings.json"), &["mcpServers"], false)
        }
        AgentId::OpenClaw => inspect_json_entry(
            &home.join(".openclaw/openclaw.json"),
            &["mcp", "servers"],
            false,
        ),
        AgentId::Cursor => {
            inspect_json_entry(&home.join(".cursor/mcp.json"), &["mcpServers"], false)
        }
        AgentId::Windsurf => inspect_json_entry(
            &home.join(".codeium/windsurf/mcp_config.json"),
            &["mcpServers"],
            false,
        ),
        AgentId::Antigravity => inspect_json_entry(
            &home.join(".gemini/antigravity/mcp_config.json"),
            &["mcpServers"],
            false,
        ),
        AgentId::Agy => inspect_json_entry(
            &home.join(".gemini/config/mcp_config.json"),
            &["mcpServers"],
            false,
        ),
        AgentId::OpenCode => inspect_json_entry(&opencode_config_path(home), &["mcp"], true),
        AgentId::VsCode => inspect_json_entry(&vscode_mcp_path(home), &["servers"], true),
        AgentId::Zed => inspect_json_entry(&zed_settings_path(home), &["context_servers"], true),
        AgentId::Cline => inspect_json_entry(&cline_mcp_path(home), &["mcpServers"], false),
        AgentId::Roo => inspect_json_entry(&roo_mcp_path(home), &["mcpServers"], false),
        AgentId::Amp => inspect_json_entry(&amp_settings_path(home), &["amp.mcpServers"], true),
        AgentId::Kiro => inspect_json_entry(
            &home.join(".kiro/settings/mcp.json"),
            &["mcpServers"],
            false,
        ),
    }
}

fn inspect_json_entry(
    path: &Path,
    table_path: &[&str],
    jsonc: bool,
) -> Option<(Option<String>, Option<String>)> {
    if !path.exists() {
        return None;
    }
    let root = if jsonc {
        super::jsonc::load_jsonc(path).ok()?
    } else {
        super::mcp::load_json(path).ok()?
    };
    let mut cur = &root;
    for &seg in table_path {
        cur = cur.get(seg)?;
    }
    let entry = cur.get(SERVER_NAME)?;
    let command = entry
        .get("command")
        .and_then(|v| {
            v.as_str().or_else(|| {
                v.as_array()
                    .and_then(|arr| arr.first())
                    .and_then(Value::as_str)
            })
        })
        .map(str::to_owned);
    let bearer = entry
        .get("headers")
        .and_then(|h| h.get("Authorization"))
        .and_then(Value::as_str)
        .and_then(|auth| auth.strip_prefix("Bearer "))
        .map(str::trim)
        .map(str::to_owned);
    Some((command, bearer))
}

fn inspect_toml_entry(path: &Path) -> Option<(Option<String>, Option<String>)> {
    if !path.exists() {
        return None;
    }
    let root = load_toml_document(path).ok()?;
    let entry = root.get("mcp_servers")?.get(SERVER_NAME)?;
    let command = entry
        .get("command")
        .and_then(toml_edit::Item::as_str)
        .map(str::to_owned);
    let auth_header = entry
        .get("headers")
        .or_else(|| entry.get("http_headers"))
        .and_then(|h| h.get("Authorization"))
        .and_then(toml_edit::Item::as_str);
    let bearer = auth_header
        .and_then(|auth| auth.strip_prefix("Bearer "))
        .map(str::trim)
        .map(str::to_owned);
    Some((command, bearer))
}

/// Every adapter whose config still points at the shared daemon's URL.
#[cfg(test)]
pub(crate) fn http_wired_agents(home: &Path) -> Vec<AgentId> {
    AgentId::ALL
        .into_iter()
        .filter(|agent| agent.is_http_wired(home))
        .collect()
}

/// Every MCP adapter (HTTP or stdio-proxied) currently wired under `home`.
///
/// Hermes is excluded because it uses a memory-provider plugin rather than MCP.
#[cfg(feature = "http-mcp")]
pub(crate) fn mcp_wired_agents(home: &Path) -> Vec<AgentId> {
    AgentId::ALL
        .into_iter()
        .filter(|agent| inspect_wired_entry(*agent, home).is_some())
        .collect()
}

fn json_entry_has_url(path: &Path) -> bool {
    let Ok(config) = super::mcp::load_json(path) else {
        return false;
    };
    config
        .get("mcpServers")
        .and_then(|servers| servers.get(SERVER_NAME))
        .and_then(|entry| entry.get("url"))
        .is_some()
}

fn jsonc_entry_has_url(path: &Path, table_key: &str) -> bool {
    let Ok(config) = super::jsonc::load_jsonc(path) else {
        return false;
    };
    config
        .get(table_key)
        .and_then(|servers| servers.get(SERVER_NAME))
        .and_then(|entry| entry.get("url"))
        .is_some()
}

/// Whether `~/.gemini` indicates Gemini CLI rather than solely Google Antigravity
/// (`~/.gemini/antigravity`, `~/.gemini/antigravity-cli`, `~/.gemini/config`).
/// Bare `mkdir ~/.gemini` (empty directory) still counts as Gemini CLI present;
/// a directory holding ONLY Antigravity subdirectories does not.
fn gemini_cli_present(home: &Path) -> bool {
    let gemini = home.join(".gemini");
    if !gemini.is_dir() {
        return false;
    }
    if gemini.join("settings.json").exists() {
        return true;
    }
    let has_antigravity_only_marker = gemini.join("antigravity").is_dir()
        || gemini.join("antigravity-cli").is_dir()
        || gemini.join("config").is_dir();
    if !has_antigravity_only_marker {
        return true;
    }
    std::fs::read_dir(&gemini).is_ok_and(|entries| {
        entries.filter_map(Result::ok).any(|entry| {
            let name = entry.file_name();
            name != "antigravity"
                && name != "antigravity-cli"
                && name != "config"
                && name != ".DS_Store"
        })
    })
}

/// Whether Google Antigravity CLI (`agy`) is present under `home`.
fn agy_cli_present(home: &Path) -> bool {
    home.join(".gemini/antigravity-cli").is_dir()
        || home.join(".gemini/config/config.json").is_file()
}

/// Whether `home` matches the live process home directory (`$HOME`, or
/// `%USERPROFILE%` on Windows), allowing `XDG_CONFIG_HOME` / `%APPDATA%`
/// overrides while keeping synthetic unit-test `tempdir` homes hermetic.
fn matches_real_env_home(home: &Path) -> bool {
    super::home_dir().as_deref() == Some(home)
}

fn zed_config_dir_with(
    home: &Path,
    is_real_home: bool,
    override_dir: Option<&std::ffi::OsStr>,
    windows_layout: bool,
) -> PathBuf {
    let ov = override_dir.filter(|v| !v.is_empty()).map(PathBuf::from);
    if windows_layout {
        if is_real_home && let Some(appdata) = ov {
            return appdata.join("Zed");
        }
        return home.join("AppData/Roaming/Zed");
    }
    if is_real_home && let Some(xdg) = ov {
        return xdg.join("zed");
    }
    home.join(".config/zed")
}

/// Platform directory holding Zed's user configuration.
fn zed_config_dir(home: &Path) -> PathBuf {
    let is_real = matches_real_env_home(home);
    #[cfg(windows)]
    {
        zed_config_dir_with(home, is_real, std::env::var_os("APPDATA").as_deref(), true)
    }
    #[cfg(not(windows))]
    {
        zed_config_dir_with(
            home,
            is_real,
            std::env::var_os("XDG_CONFIG_HOME").as_deref(),
            false,
        )
    }
}

/// Resolved path to Zed's `settings.json` for `home`.
pub(super) fn zed_settings_path(home: &Path) -> PathBuf {
    zed_config_dir(home).join("settings.json")
}

/// Whether Zed's user configuration directory already exists for `home`.
pub(super) fn zed_dir_present(home: &Path) -> bool {
    zed_config_dir(home).is_dir()
}

fn vscode_code_dir_with(
    home: &Path,
    is_real_home: bool,
    override_dir: Option<&std::ffi::OsStr>,
    os: &'static str,
) -> PathBuf {
    let ov = override_dir.filter(|v| !v.is_empty()).map(PathBuf::from);
    match os {
        "macos" => home.join("Library/Application Support/Code"),
        "windows" => {
            if is_real_home && let Some(appdata) = ov {
                return appdata.join("Code");
            }
            home.join("AppData/Roaming/Code")
        }
        _ => {
            if is_real_home && let Some(xdg) = ov {
                return xdg.join("Code");
            }
            home.join(".config/Code")
        }
    }
}

/// Platform `Code` application-support directory for VS Code.
fn vscode_code_dir(home: &Path) -> PathBuf {
    let is_real = matches_real_env_home(home);
    #[cfg(target_os = "macos")]
    {
        vscode_code_dir_with(home, is_real, None, "macos")
    }
    #[cfg(windows)]
    {
        vscode_code_dir_with(
            home,
            is_real,
            std::env::var_os("APPDATA").as_deref(),
            "windows",
        )
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        vscode_code_dir_with(
            home,
            is_real,
            std::env::var_os("XDG_CONFIG_HOME").as_deref(),
            "linux",
        )
    }
}

/// Resolved path to VS Code's user-profile `User/mcp.json` for `home`.
pub(super) fn vscode_mcp_path(home: &Path) -> PathBuf {
    vscode_code_dir(home).join("User/mcp.json")
}

/// Whether VS Code's `Code` user-data directory already exists for `home`.
pub(super) fn vscode_dir_present(home: &Path) -> bool {
    vscode_code_dir(home).is_dir()
}

/// Platform directory holding Claude Desktop's user configuration.
fn claude_desktop_dir(home: &Path) -> PathBuf {
    let is_real = matches_real_env_home(home);
    #[cfg(target_os = "macos")]
    {
        let _ = is_real;
        home.join("Library/Application Support/Claude")
    }
    #[cfg(windows)]
    {
        if is_real && let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(appdata).join("Claude");
        }
        home.join("AppData/Roaming/Claude")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if is_real && let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty())
        {
            return PathBuf::from(xdg).join("Claude");
        }
        home.join(".config/Claude")
    }
}

/// Resolved path to Claude Desktop's `claude_desktop_config.json` for `home`.
pub(super) fn claude_desktop_config_path(home: &Path) -> PathBuf {
    claude_desktop_dir(home).join("claude_desktop_config.json")
}

/// Platform directory holding `OpenCode`'s user configuration (`~/.config/opencode`).
fn opencode_config_dir(home: &Path) -> PathBuf {
    let is_real = matches_real_env_home(home);
    #[cfg(not(windows))]
    {
        if is_real && let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty())
        {
            return PathBuf::from(xdg).join("opencode");
        }
    }
    #[cfg(windows)]
    {
        let _ = is_real;
    }
    home.join(".config/opencode")
}

/// Resolved path to `OpenCode`'s config file (`opencode.jsonc` when present or
/// symlinked, otherwise `opencode.json`).
pub(super) fn opencode_config_path(home: &Path) -> PathBuf {
    let dir = opencode_config_dir(home);
    let jsonc = dir.join("opencode.jsonc");
    if std::fs::symlink_metadata(&jsonc).is_ok() {
        return jsonc;
    }
    dir.join("opencode.json")
}

/// Platform directory holding Cline's global storage (VS Code extension first,
/// falling back to `~/.cline/data` for Cline CLI/SDK installs).
fn cline_storage_dir(home: &Path) -> PathBuf {
    let vscode_ext = vscode_code_dir(home).join("User/globalStorage/saoudrizwan.claude-dev");
    if vscode_ext.is_dir() {
        return vscode_ext;
    }
    let cli_dir = home.join(".cline/data");
    if cli_dir.is_dir() {
        return cli_dir;
    }
    vscode_ext
}

/// Whether Cline is present under `home`.
pub(super) fn cline_dir_present(home: &Path) -> bool {
    vscode_code_dir(home)
        .join("User/globalStorage/saoudrizwan.claude-dev")
        .is_dir()
        || home.join(".cline/data").is_dir()
}

/// Resolved path to Cline's `settings/cline_mcp_settings.json`.
pub(super) fn cline_mcp_path(home: &Path) -> PathBuf {
    cline_storage_dir(home).join("settings/cline_mcp_settings.json")
}

/// Platform directory holding Roo Code's VS Code extension global storage.
fn roo_config_dir(home: &Path) -> PathBuf {
    vscode_code_dir(home).join("User/globalStorage/rooveterinaryinc.roo-cline")
}

/// Resolved path to Roo Code's `settings/mcp_settings.json`.
pub(super) fn roo_mcp_path(home: &Path) -> PathBuf {
    roo_config_dir(home).join("settings/mcp_settings.json")
}

/// Platform directory holding Sourcegraph Amp's user configuration (`~/.config/amp`).
fn amp_config_dir(home: &Path) -> PathBuf {
    let is_real = matches_real_env_home(home);
    #[cfg(not(windows))]
    {
        if is_real && let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty())
        {
            return PathBuf::from(xdg).join("amp");
        }
    }
    #[cfg(windows)]
    {
        let _ = is_real;
    }
    home.join(".config/amp")
}

/// Resolved path to Sourcegraph Amp's `settings.json`.
pub(super) fn amp_settings_path(home: &Path) -> PathBuf {
    amp_config_dir(home).join("settings.json")
}

fn toml_entry_has_url(path: &Path) -> bool {
    let Ok(root) = load_toml_document(path) else {
        return false;
    };
    root.get("mcp_servers")
        .and_then(|servers| servers.get(SERVER_NAME))
        .and_then(|entry| entry.get("url"))
        .is_some()
}

/// Upsert `[mcp_servers.hippius-mem]` in a Grok/Codex `config.toml`.
///
/// Edits the document in place, so everything outside our table keeps its
/// bytes: comments, key order, inline tables. A symlinked config is refused
/// ([`refuse_symlink`]).
fn upsert_toml_mcp(
    path: &Path,
    launch: &McpLaunch,
    prefer_http: bool,
    auth: TomlHttpAuth,
) -> anyhow::Result<()> {
    refuse_symlink(path)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {} failed", parent.display()))?;
    }
    let mut doc = load_toml_document(path)?;
    let servers = doc
        .entry("mcp_servers")
        .or_insert_with(|| {
            let mut table = toml_edit::Table::new();
            // A new `[mcp_servers]` header with nothing directly under it adds
            // a line of noise; only `[mcp_servers.hippius-mem]` is written.
            table.set_implicit(true);
            toml_edit::Item::Table(table)
        })
        .as_table_like_mut()
        .context("`mcp_servers` is not a TOML table")?;
    servers.insert(
        SERVER_NAME,
        toml_value_to_item(launch.toml_entry(prefer_http, auth))?,
    );
    if launch.writes_token(prefer_http) {
        return super::atomic::atomic_write_private(path, doc.to_string().as_bytes());
    }
    super::atomic::atomic_write(path, doc.to_string().as_bytes())
}

fn remove_toml_mcp(path: &Path) -> anyhow::Result<()> {
    let mut doc = match load_toml_document(path) {
        Ok(doc) => doc,
        Err(e) if path_missing_or_malformed(path, &e) => return Ok(()),
        Err(e) => return Err(e),
    };
    let Some(servers) = doc
        .get_mut("mcp_servers")
        .and_then(toml_edit::Item::as_table_like_mut)
    else {
        return Ok(());
    };
    if servers.remove(SERVER_NAME).is_none() {
        return Ok(());
    }
    if servers.is_empty() {
        doc.remove("mcp_servers");
    }
    // Checked only now: a linked config without the entry needs no write, so
    // an uninstall over every detected agent passes it by.
    refuse_symlink_uninstall(path)?;
    super::atomic::atomic_write(path, doc.to_string().as_bytes())
}

/// The config at `path` as an editable document; empty when the file is
/// missing.
fn load_toml_document(path: &Path) -> anyhow::Result<toml_edit::DocumentMut> {
    match std::fs::read_to_string(path) {
        Ok(s) => s
            .parse()
            .with_context(|| format!("{} is not valid TOML", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(toml_edit::DocumentMut::new()),
        Err(e) => Err(e).with_context(|| format!("reading {} failed", path.display())),
    }
}

/// `value` (a table) as an item for a [`toml_edit::DocumentMut`], with its
/// nested tables written as dotted headers the way `toml` wrote them.
fn toml_value_to_item(value: toml::Value) -> anyhow::Result<toml_edit::Item> {
    let mut wrapper = toml::Table::new();
    wrapper.insert("entry".to_owned(), value);
    let text = toml::to_string(&wrapper).context("serializing the MCP entry failed")?;
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .context("re-reading the serialized MCP entry failed")?;
    doc.remove("entry")
        .context("the serialized MCP entry holds its own key")
}

/// Refuse to edit a config that is a symlink.
///
/// Writing through the link would put the entry, which can carry this user's
/// bearer token, into the link's target, typically a dotfiles checkout that is
/// committed and pushed. Replacing the link with a file would break the
/// user's setup instead. Neither is this command's call to make.
///
/// The config's own directory (`~/.codex`, `~/.grok`, `~/.cursor`, …) is
/// checked too: dotfiles managers such as GNU stow link the whole directory.
/// Directories above it (the home directory itself) are not, since a home under
/// a linked path is a normal system layout, not a checkout.
pub(super) fn refuse_symlink(path: &Path) -> anyhow::Result<()> {
    if let Some(link) = symlink_on_path(path) {
        bail!(
            "{} is a symlink; hippius-mem does not edit {} through a link, because the \
             entry can carry a bearer token and would land in the link's target. Replace \
             the link with a regular file or directory, or add the `{SERVER_NAME}` \
             MCP entry to the target by hand (for the HTTP daemon, keep the token out of \
             a tracked file)",
            link.display(),
            path.display()
        );
    }
    Ok(())
}

/// Refuse to rewrite a symlinked config during uninstall once our entry has
/// been found inside it.
pub(super) fn refuse_symlink_uninstall(path: &Path) -> anyhow::Result<()> {
    if let Some(link) = symlink_on_path(path) {
        bail!(
            "{} is a symlink; hippius-mem does not rewrite {} through a link, because the \
             write would replace the link with a regular file or edit the file the link \
             points into. Remove the `{SERVER_NAME}` entry from the link's target by hand",
            link.display(),
            path.display()
        );
    }
    Ok(())
}

/// `path` itself or its product config directory, whichever is a symlink, as
/// [`refuse_symlink`] checks them. Never checks `$HOME` itself (e.g. when `path`
/// is `~/.claude.json`).
pub(super) fn symlink_on_path(path: &Path) -> Option<&Path> {
    let is_root_dotfile = path.file_name() == Some(std::ffi::OsStr::new(".claude.json"));
    let parent = (!is_root_dotfile).then(|| path.parent()).flatten();
    let grandparent = parent
        .filter(|p| {
            p.file_name() == Some(std::ffi::OsStr::new("User"))
                || p.file_name() == Some(std::ffi::OsStr::new("settings"))
        })
        .and_then(Path::parent);
    [Some(path), parent, grandparent]
        .into_iter()
        .flatten()
        .find(|link| {
            std::fs::symlink_metadata(link).is_ok_and(|meta| meta.file_type().is_symlink())
        })
}

fn path_missing_or_malformed(path: &Path, err: &anyhow::Error) -> bool {
    if !path.exists() {
        return true;
    }
    let msg = format!("{err:#}");
    msg.contains("is not valid TOML") || msg.contains("is not valid JSON")
}

/// Upsert `OpenClaw`'s nested `mcp.servers.hippius-mem` object.
fn upsert_openclaw_json(path: &Path, launch: &McpLaunch) -> anyhow::Result<()> {
    refuse_symlink(path)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {} failed", parent.display()))?;
    }
    let mut config = super::mcp::load_json(path)?;
    let root = config
        .as_object_mut()
        .context("OpenClaw config root is not a JSON object")?;
    let mcp = root.entry("mcp").or_insert_with(|| json!({}));
    let mcp = mcp.as_object_mut().context("`mcp` is not a JSON object")?;
    let servers = mcp.entry("servers").or_insert_with(|| json!({}));
    let servers = servers
        .as_object_mut()
        .context("`mcp.servers` is not a JSON object")?;
    servers.insert(SERVER_NAME.to_owned(), launch.json_entry(false));
    super::mcp::write_json(path, &config)
}

fn remove_openclaw_json(path: &Path) -> anyhow::Result<()> {
    let content = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("reading {} failed", path.display())),
    };
    let Ok(mut config) = serde_json::from_str::<Value>(&content) else {
        tracing::debug!(
            path = %path.display(),
            "unregister: OpenClaw JSON is not valid JSON; leaving it untouched"
        );
        return Ok(());
    };
    let removed = config
        .get_mut("mcp")
        .and_then(Value::as_object_mut)
        .and_then(|mcp| mcp.get_mut("servers"))
        .and_then(Value::as_object_mut)
        .is_some_and(|servers| servers.remove(SERVER_NAME).is_some());
    if !removed {
        return Ok(());
    }
    refuse_symlink_uninstall(path)?;
    super::mcp::write_json(path, &config)
}

/// Upsert VS Code's top-level `servers.hippius-mem` object in its user-profile
/// `User/mcp.json` (JSONC-aware, preserving comments).
///
/// Uses `"type": "http"` with `url` and `headers` (and tightens permissions to
/// `0600`) when [`McpLaunch::http`] is present, or `"type": "stdio"` with
/// `command`, `args`, and `env` otherwise. Preserves sibling servers, comments,
/// and unrelated top-level keys (e.g. `inputs`).
fn upsert_vscode_json(path: &Path, launch: &McpLaunch) -> anyhow::Result<()> {
    refuse_symlink(path)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {} failed", parent.display()))?;
    }
    let existing = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {} failed", path.display())),
    };
    let entry = if let Some(http) = &launch.http {
        json!({
            "type": "http",
            "url": http.url,
            "headers": { "Authorization": format!("Bearer {}", http.token) },
        })
    } else {
        json!({
            "type": "stdio",
            "command": launch.command,
            "args": [],
            "env": { "HIPPIUS_MEM_CONFIG": launch.config_path.to_string_lossy() },
        })
    };
    let updated = super::jsonc::upsert_nested_server(
        &existing,
        path,
        "VS Code MCP config",
        "servers",
        SERVER_NAME,
        &entry,
    )?;
    if launch.writes_token(true) {
        return super::atomic::atomic_write_private(path, updated.as_bytes());
    }
    super::atomic::atomic_write(path, updated.as_bytes())
}

/// Remove `servers.hippius-mem` from VS Code's `mcp.json`, preserving comments,
/// sibling servers, and unrelated top-level keys.
fn remove_vscode_json(path: &Path) -> anyhow::Result<()> {
    let content = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("reading {} failed", path.display())),
    };
    let Some(updated) = super::jsonc::remove_nested_server(&content, "servers", SERVER_NAME) else {
        tracing::debug!(
            path = %path.display(),
            "unregister: VS Code MCP JSON absent or malformed; leaving it untouched"
        );
        return Ok(());
    };
    refuse_symlink_uninstall(path)?;
    super::atomic::atomic_write(path, updated.as_bytes())
}

/// Upsert Zed's top-level `context_servers.hippius-mem` object in `settings.json`
/// using Zed's flat stdio schema (`command`, `args`, `env`), preserving all
/// user comments, trailing commas, and unrelated editor settings.
fn upsert_zed_json(path: &Path, launch: &McpLaunch) -> anyhow::Result<()> {
    refuse_symlink(path)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {} failed", parent.display()))?;
    }
    let existing = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {} failed", path.display())),
    };
    let entry = launch.json_entry(false);
    let updated = super::jsonc::upsert_nested_server(
        &existing,
        path,
        "Zed settings",
        "context_servers",
        SERVER_NAME,
        &entry,
    )?;
    super::atomic::atomic_write(path, updated.as_bytes())
}

/// Remove `context_servers.hippius-mem` from Zed's `settings.json`, preserving
/// comments, trailing commas, editor settings, and sibling context servers.
fn remove_zed_json(path: &Path) -> anyhow::Result<()> {
    let content = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("reading {} failed", path.display())),
    };
    let Some(updated) =
        super::jsonc::remove_nested_server(&content, "context_servers", SERVER_NAME)
    else {
        tracing::debug!(
            path = %path.display(),
            "unregister: Zed settings JSONC absent or malformed; leaving it untouched"
        );
        return Ok(());
    };
    refuse_symlink_uninstall(path)?;
    super::atomic::atomic_write(path, updated.as_bytes())
}

/// Upsert `OpenCode`'s top-level `mcp.hippius-mem` object in `opencode.json` or
/// `opencode.jsonc` (JSONC-aware, preserving comments).
///
/// Uses `"type": "remote"` with `url` and `headers` (and tightens permissions
/// to `0600`) when [`McpLaunch::http`] is present, or `"type": "local"` with
/// `command: [bin]` and `environment` otherwise.
fn upsert_opencode_json(path: &Path, launch: &McpLaunch) -> anyhow::Result<()> {
    refuse_symlink(path)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {} failed", parent.display()))?;
    }
    let existing = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {} failed", path.display())),
    };
    let entry = if let Some(http) = &launch.http {
        json!({
            "type": "remote",
            "url": http.url,
            "headers": { "Authorization": format!("Bearer {}", http.token) },
            "enabled": true,
        })
    } else {
        json!({
            "type": "local",
            "command": [launch.command],
            "environment": { "HIPPIUS_MEM_CONFIG": launch.config_path.to_string_lossy() },
            "enabled": true,
        })
    };
    let updated = super::jsonc::upsert_nested_server(
        &existing,
        path,
        "OpenCode config",
        "mcp",
        SERVER_NAME,
        &entry,
    )?;
    if launch.writes_token(true) {
        return super::atomic::atomic_write_private(path, updated.as_bytes());
    }
    super::atomic::atomic_write(path, updated.as_bytes())
}

/// Remove `mcp.hippius-mem` from `OpenCode`'s config file, preserving comments,
/// trailing commas, and sibling servers.
fn remove_opencode_json(path: &Path) -> anyhow::Result<()> {
    let content = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("reading {} failed", path.display())),
    };
    let Some(updated) = super::jsonc::remove_nested_server(&content, "mcp", SERVER_NAME) else {
        tracing::debug!(
            path = %path.display(),
            "unregister: OpenCode config JSONC absent or malformed; leaving it untouched"
        );
        return Ok(());
    };
    refuse_symlink_uninstall(path)?;
    super::atomic::atomic_write(path, updated.as_bytes())
}

/// Upsert Sourcegraph Amp's top-level `"amp.mcpServers".hippius-mem` object in
/// `~/.config/amp/settings.json` (JSONC-aware, preserving comments).
fn upsert_amp_json(path: &Path, launch: &McpLaunch) -> anyhow::Result<()> {
    refuse_symlink(path)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {} failed", parent.display()))?;
    }
    let existing = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {} failed", path.display())),
    };
    let entry = launch.json_entry(false);
    let updated = super::jsonc::upsert_nested_server(
        &existing,
        path,
        "Amp settings",
        "amp.mcpServers",
        SERVER_NAME,
        &entry,
    )?;
    super::atomic::atomic_write(path, updated.as_bytes())
}

/// Remove `"amp.mcpServers".hippius-mem` from Sourcegraph Amp's `settings.json`,
/// preserving comments and unrelated settings.
fn remove_amp_json(path: &Path) -> anyhow::Result<()> {
    let content = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("reading {} failed", path.display())),
    };
    let Some(updated) = super::jsonc::remove_nested_server(&content, "amp.mcpServers", SERVER_NAME)
    else {
        tracing::debug!(
            path = %path.display(),
            "unregister: Amp settings JSONC absent or malformed; leaving it untouched"
        );
        return Ok(());
    };
    refuse_symlink_uninstall(path)?;
    super::atomic::atomic_write(path, updated.as_bytes())
}

#[cfg(test)]
fn hermes_server_block(launch: &McpLaunch) -> String {
    format!(
        "  hippius-mem:\n    command: {}\n    args: []\n    env:\n      HIPPIUS_MEM_CONFIG: {}\n",
        yaml_quote(&launch.command),
        yaml_quote(&launch.config_path.to_string_lossy()),
    )
}

#[cfg(test)]
fn yaml_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Insert or replace the `hippius-mem` entry under a block-style `mcp_servers:`.
#[cfg(test)]
fn upsert_yaml_server(text: &str, server_block: &str) -> anyhow::Result<String> {
    if yaml_has_flow_mcp_servers(text) {
        bail!(
            "Hermes config uses a flow-style `mcp_servers:` mapping; add hippius-mem by hand \
             (or rewrite that key as a block mapping) rather than letting install clobber it"
        );
    }
    if text.trim().is_empty() {
        return Ok(format!("mcp_servers:\n{server_block}"));
    }
    let Some(servers_line) = find_top_level_key(text, "mcp_servers") else {
        let mut out = text.to_owned();
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("mcp_servers:\n");
        out.push_str(server_block);
        return Ok(out);
    };
    let section_end = next_top_level_after(text, servers_line);
    if let Some(entry_line) = find_indented_key(text, servers_line, section_end, "hippius-mem") {
        let entry_end = next_indent_leq(text, entry_line, section_end, 2);
        return Ok(replace_span(text, entry_line, entry_end, server_block));
    }
    let insert_at = after_line(text, servers_line);
    let mut out = String::new();
    out.push_str(&text[..insert_at]);
    out.push_str(server_block);
    out.push_str(&text[insert_at..section_end]);
    out.push_str(&text[section_end..]);
    Ok(out)
}

/// Remove the `hippius-mem` block entry under a top-level `mcp_servers:` YAML
/// mapping, leaving every other server and top-level key intact.
///
/// # Errors
///
/// Returns an error if `mcp_servers:` is written in YAML flow style (`{ ... }`),
/// which cannot be edited safely with line-oriented span surgery.
pub(super) fn remove_yaml_server(text: &str) -> anyhow::Result<String> {
    if yaml_has_flow_mcp_servers(text) {
        bail!("flow-style mcp_servers");
    }
    let Some(servers_line) = find_top_level_key(text, "mcp_servers") else {
        return Ok(text.to_owned());
    };
    let section_end = next_top_level_after(text, servers_line);
    let Some(entry_line) = find_indented_key(text, servers_line, section_end, "hippius-mem") else {
        return Ok(text.to_owned());
    };
    let entry_end = next_indent_leq(text, entry_line, section_end, 2);
    Ok(replace_span(text, entry_line, entry_end, ""))
}

fn yaml_has_flow_mcp_servers(text: &str) -> bool {
    yaml_has_flow_key(text, "mcp_servers")
}

/// True when `key:` is a flow mapping (`key: { ... }`) at any indent.
pub(super) fn yaml_has_flow_key(text: &str, key: &str) -> bool {
    let prefix = format!("{key}:");
    text.lines().any(|line| {
        let trimmed = line.trim_start();
        trimmed.starts_with(&prefix) && trimmed[prefix.len()..].trim_start().starts_with('{')
    })
}

/// Byte offset of the first unindented `key:` line in `text`, or `None`.
pub(super) fn find_top_level_key(text: &str, key: &str) -> Option<usize> {
    let prefix = format!("{key}:");
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        if line.trim_end_matches(['\n', '\r']).starts_with(&prefix)
            && !line.starts_with(' ')
            && !line.starts_with('\t')
        {
            return Some(offset);
        }
        offset += line.len();
    }
    None
}

/// Byte offset of a two-space-indented `  key:` child line within `text[from..to]`.
pub(super) fn find_indented_key(text: &str, from: usize, to: usize, key: &str) -> Option<usize> {
    let needle = format!("  {key}:");
    let mut offset = from;
    for line in text[from..to].split_inclusive('\n') {
        if offset != from && line.starts_with(&needle) {
            return Some(offset);
        }
        offset += line.len();
    }
    None
}

/// Byte offset of the next unindented YAML key line after `from`, or `text.len()`.
pub(super) fn next_top_level_after(text: &str, from: usize) -> usize {
    let mut offset = from;
    let mut first = true;
    for line in text[from..].split_inclusive('\n') {
        if !first {
            let body = line.trim_end_matches(['\n', '\r']);
            if !body.is_empty()
                && !body.starts_with(' ')
                && !body.starts_with('\t')
                && !body.starts_with('#')
                && body.contains(':')
            {
                return offset;
            }
        }
        first = false;
        offset += line.len();
    }
    text.len()
}

/// Byte offset of the next non-comment YAML key line in `text[from..to]` whose
/// leading space count is at most `indent`, or `to` if none exists.
pub(super) fn next_indent_leq(text: &str, from: usize, to: usize, indent: usize) -> usize {
    let mut offset = from;
    let mut first = true;
    for line in text[from..to].split_inclusive('\n') {
        if !first {
            let body = line.trim_end_matches(['\n', '\r']);
            if !body.is_empty() && !body.starts_with('#') {
                let leading = body.chars().take_while(|c| *c == ' ').count();
                if leading <= indent && body.contains(':') {
                    return offset;
                }
            }
        }
        first = false;
        offset += line.len();
    }
    to
}

/// Byte offset immediately following the newline ending the line at `line_start`
/// (or `text.len()` when that line has no trailing newline).
pub(super) fn after_line(text: &str, line_start: usize) -> usize {
    text[line_start..]
        .find('\n')
        .map_or(text.len(), |i| line_start + i + 1)
}

/// Return a copy of `text` with `text[start..end]` replaced by `replacement`.
pub(super) fn replace_span(text: &str, start: usize, end: usize, replacement: &str) -> String {
    let mut out = String::with_capacity(text.len() - (end - start) + replacement.len());
    out.push_str(&text[..start]);
    out.push_str(replacement);
    out.push_str(&text[end..]);
    out
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests assert success of Result-returning adapter steps"
    )]

    use std::path::PathBuf;

    use tempfile::TempDir;

    use super::{
        AgentId, AgentSelect, hermes_server_block, parse_agent_list, remove_yaml_server,
        upsert_yaml_server,
    };
    use crate::setup::hermes::{HermesOpts, install_with, uninstall_with};
    use crate::setup::mcp::McpLaunch;

    /// The places that list the clients for people and agents name every one.
    #[test]
    fn the_docs_and_diagnostics_list_every_client() {
        let line = |text: &'static str, start: &str| {
            text.lines()
                .find(|line| line.starts_with(start))
                .expect("the client list")
        };
        let (_, table) = include_str!("../../../README.md")
            .split_once("| Client | Wired when |")
            .expect("the client table");
        let (table, _) = table.split_once("\n\n").expect("the end of the table");
        let llms = line(
            include_str!("../../../llms.txt"),
            "The installer runs `hippius-mem install --all-detected`",
        );
        let reference = line(
            include_str!("../../../docs/REFERENCE.md"),
            "| `hippius-mem install` |",
        );
        // The list in the prose, not the names used elsewhere in the file.
        let between = |text: &'static str, start: &str, end: &str| {
            text.split_once(start)
                .and_then(|(_, rest)| rest.split_once(end))
                .expect("the client list")
                .0
        };
        let support = between(
            include_str!("../../../docs/AGENTS-SUPPORT.md"),
            "whose product directory already exists (",
            "```",
        );
        let for_agents = between(
            include_str!("../../../FOR-AGENTS.md"),
            "the right shape for each supported client (",
            "Hermes is different",
        );
        for id in AgentId::ALL {
            let name = id.as_str();
            assert!(
                table.contains(&format!("--agent {name}`")),
                "README: {name}"
            );
            for (file, text) in [
                ("llms.txt", llms),
                ("REFERENCE.md", reference),
                ("AGENTS-SUPPORT.md", support),
                ("FOR-AGENTS.md", for_agents),
            ] {
                assert!(text.contains(&format!("`{name}`")), "{file}: {name}");
            }
            assert!(
                super::ACCEPTED_AGENTS
                    .split(", ")
                    .any(|known| known == name),
                "--help: {name}"
            );
        }
    }

    /// The install docs download the installer into the home directory: no pipe
    /// into `sh`, no shared `/tmp`. They name `self-update` for updates.
    #[test]
    fn the_install_docs_agree() {
        const INSTALLER: &str = "main/scripts/install.sh";
        for (file, text) in [
            ("README.md", include_str!("../../../README.md")),
            ("llms.txt", include_str!("../../../llms.txt")),
            ("FOR-AGENTS.md", include_str!("../../../FOR-AGENTS.md")),
        ] {
            let downloads: Vec<_> = text
                .lines()
                .filter(|line| line.contains("curl ") && line.contains(INSTALLER))
                .collect();
            assert!(!downloads.is_empty(), "{file}");
            for line in downloads {
                assert!(
                    line.ends_with("-o ~/.cache/hippius-mem/install.sh"),
                    "{file}: {line}"
                );
            }
            assert!(!text.contains("/tmp/hippius"), "{file}");
            assert!(text.contains("hippius-mem self-update"), "{file}");
        }
    }

    fn launch() -> McpLaunch {
        McpLaunch {
            command: "/opt/hippius-mem".to_owned(),
            config_path: PathBuf::from("/cfg/hippius-mem.toml"),
            http: None,
        }
    }

    fn http_launch() -> McpLaunch {
        use crate::setup::mcp::{DEFAULT_HTTP_PORT, McpHttp, http_listen_url};

        McpLaunch {
            command: "/opt/hippius-mem".to_owned(),
            config_path: PathBuf::from("/cfg/hippius-mem.toml"),
            http: Some(McpHttp {
                url: http_listen_url(DEFAULT_HTTP_PORT),
                token: "tok".to_owned(),
            }),
        }
    }

    #[test]
    fn parses_known_agent_names_and_rejects_unknown() {
        assert_eq!(AgentId::ALL.len(), 18);
        assert_eq!(AgentId::parse("claude"), Some(AgentId::Claude));
        assert_eq!(AgentId::parse("grok"), Some(AgentId::Grok));
        assert_eq!(AgentId::parse("codex"), Some(AgentId::Codex));
        assert_eq!(AgentId::parse("gemini"), Some(AgentId::Gemini));
        assert_eq!(AgentId::parse("hermes"), Some(AgentId::Hermes));
        assert_eq!(AgentId::parse("openclaw"), Some(AgentId::OpenClaw));
        assert_eq!(AgentId::parse("cursor"), Some(AgentId::Cursor));
        assert_eq!(AgentId::parse("windsurf"), Some(AgentId::Windsurf));
        assert_eq!(AgentId::parse("antigravity"), Some(AgentId::Antigravity));
        assert_eq!(AgentId::parse("vscode"), Some(AgentId::VsCode));
        assert_eq!(AgentId::parse("copilot"), Some(AgentId::VsCode));
        assert_eq!(AgentId::parse("zed"), Some(AgentId::Zed));
        assert_eq!(AgentId::parse("grok-bot"), None);
    }

    #[test]
    fn parse_agent_list_dedups_and_accepts_commas() {
        let mut ids = Vec::new();
        parse_agent_list("grok,codex,vscode,copilot", &mut ids).expect("parse");
        parse_agent_list("grok", &mut ids).expect("dedup");
        assert_eq!(ids, vec![AgentId::Grok, AgentId::Codex, AgentId::VsCode]);
    }

    #[test]
    fn parse_agent_list_rejects_empty_and_unknown() {
        let mut ids = Vec::new();
        assert!(parse_agent_list("", &mut ids).is_err());
        assert!(parse_agent_list("grok-bot", &mut ids).is_err());
    }

    #[test]
    fn default_select_is_required_not_silent_all_detected() {
        assert_eq!(AgentSelect::default(), AgentSelect::Required);
        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir(home.path().join(".grok")).expect("grok dir");
        assert_eq!(
            AgentSelect::AllDetected.resolve(home.path(), &HermesOpts::default(), None),
            vec![AgentId::Claude, AgentId::Grok]
        );
    }

    #[test]
    fn all_detected_includes_claude_and_existing_dirs() {
        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir(home.path().join(".grok")).expect("grok dir");
        std::fs::create_dir(home.path().join(".hermes")).expect("hermes dir");
        assert_eq!(
            AgentSelect::AllDetected.resolve(home.path(), &HermesOpts::default(), None),
            vec![AgentId::Claude, AgentId::Grok, AgentId::Hermes]
        );
    }

    #[test]
    fn all_detected_includes_hermes_when_hermes_home_flag_is_set() {
        let home = TempDir::new().expect("tempdir");
        let opts = HermesOpts {
            home: Some(home.path().join("fleet/ops")),
            ..HermesOpts::default()
        };
        assert_eq!(
            AgentSelect::AllDetected.resolve(home.path(), &opts, None),
            vec![AgentId::Claude, AgentId::Hermes]
        );
    }

    /// A user's commented, hand-ordered Codex config keeps every byte outside
    /// our table through install, and uninstall gives the file back unchanged.
    /// Install used to re-serialize the whole file: comments dropped, keys
    /// re-sorted, the inline table expanded.
    #[test]
    fn codex_toml_install_and_uninstall_leave_the_rest_of_the_file_alone() {
        const USER_CONFIG: &str = "# my codex settings\n\
            model = \"o4\" # the fast one\n\
            approval_policy = \"never\"\n\
            tools = { web = true, shell = false }\n\
            \n\
            [mcp_servers.other]\n\
            # keep this one\n\
            command = \"x\"\n";
        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir(home.path().join(".codex")).expect("dir");
        let path = home.path().join(".codex/config.toml");
        std::fs::write(&path, USER_CONFIG).expect("seed");

        AgentId::Codex
            .register(home.path(), &launch())
            .expect("register");
        let installed = std::fs::read_to_string(&path).expect("read");
        assert!(
            installed.starts_with(USER_CONFIG),
            "the user's lines are unchanged and first: {installed}"
        );
        let table: toml::Table = installed.parse().expect("toml");
        assert_eq!(
            table["mcp_servers"]["hippius-mem"]["command"].as_str(),
            Some("/opt/hippius-mem")
        );

        AgentId::Codex.unregister(home.path()).expect("unregister");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), USER_CONFIG);
    }

    /// A config that exists but cannot be read as text fails the install and
    /// keeps its bytes. Only a missing file starts from an empty document:
    /// taking every read error for "missing" replaced the user's whole file
    /// with the one table hippius-mem writes.
    #[test]
    fn an_unreadable_codex_config_fails_the_install_and_is_left_alone() {
        // TOML text encoded as Latin-1, so not UTF-8: `read_to_string` fails
        // with `InvalidData`, not `NotFound`.
        const USER_CONFIG: &[u8] = b"# caf\xe9 settings\nmodel = \"o4\"\n";
        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir(home.path().join(".codex")).expect("dir");
        let path = home.path().join(".codex/config.toml");
        std::fs::write(&path, USER_CONFIG).expect("seed");

        let refused = AgentId::Codex
            .register(home.path(), &launch())
            .expect_err("an unreadable config must fail the install");
        assert!(format!("{refused:#}").contains("reading"), "{refused:#}");
        assert_eq!(std::fs::read(&path).expect("read"), USER_CONFIG);
    }

    /// A config symlinked into a dotfiles checkout is refused, so the entry
    /// (which can carry the bearer token) never lands in the tracked target,
    /// and the link is not replaced by a file either.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_codex_config_is_refused_and_left_alone() {
        let home = TempDir::new().expect("tempdir");
        let dotfiles = home.path().join("dotfiles");
        std::fs::create_dir_all(&dotfiles).expect("dir");
        std::fs::create_dir(home.path().join(".codex")).expect("dir");
        let real = dotfiles.join("codex.toml");
        std::fs::write(&real, "model = \"o4\"\n").expect("seed");
        let link = home.path().join(".codex/config.toml");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        let refused = AgentId::Codex
            .register(home.path(), &launch())
            .expect_err("a symlinked config is refused");

        assert!(
            format!("{refused:#}").contains(&link.display().to_string()),
            "the error names the path: {refused:#}"
        );
        assert!(
            std::fs::symlink_metadata(&link)
                .expect("stat")
                .file_type()
                .is_symlink(),
            "the config is still a symlink"
        );
        assert_eq!(
            std::fs::read_to_string(&real).expect("read"),
            "model = \"o4\"\n",
            "the link's target is untouched"
        );
    }

    /// The same for a config whose directory is the link (`~/.codex` linked
    /// into a dotfiles checkout, as GNU stow does). Uninstall passes such a
    /// config by when it holds no entry, so an uninstall over every detected
    /// agent goes on to the rest, and refuses it when the entry is there.
    #[cfg(unix)]
    #[test]
    fn a_config_in_a_symlinked_directory_is_refused_and_left_alone() {
        let home = TempDir::new().expect("tempdir");
        let dotfiles = home.path().join("dotfiles/codex");
        std::fs::create_dir_all(&dotfiles).expect("dir");
        let real = dotfiles.join("config.toml");
        std::fs::write(&real, "model = \"o4\"\n").expect("seed");
        std::os::unix::fs::symlink(&dotfiles, home.path().join(".codex")).expect("symlink");

        let refused = AgentId::Codex
            .register(home.path(), &launch())
            .expect_err("a config in a symlinked directory is refused");
        assert!(
            format!("{refused:#}").contains(".codex"),
            "the error names the link: {refused:#}"
        );
        AgentId::Codex
            .unregister(home.path())
            .expect("a linked config without the entry is left alone");
        assert_eq!(
            std::fs::read_to_string(&real).expect("read"),
            "model = \"o4\"\n",
            "the link's target is untouched"
        );

        let with_entry = "model = \"o4\"\n\n[mcp_servers.hippius-mem]\ncommand = \"x\"\n";
        std::fs::write(&real, with_entry).expect("seed");
        let refused = AgentId::Codex
            .unregister(home.path())
            .expect_err("uninstall refuses to rewrite through the link");
        assert!(
            format!("{refused:#}").contains("by hand"),
            "the error says what to do: {refused:#}"
        );
        assert_eq!(
            std::fs::read_to_string(&real).expect("read"),
            with_entry,
            "the link's target is untouched"
        );
        assert!(
            std::fs::symlink_metadata(home.path().join(".codex"))
                .expect("stat")
                .file_type()
                .is_symlink(),
            "the directory is still a link"
        );
    }

    #[test]
    fn grok_toml_upsert_is_idempotent_and_preserves_siblings() {
        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir(home.path().join(".grok")).expect("dir");
        std::fs::write(
            home.path().join(".grok/config.toml"),
            "[cli]\nauto_update = false\n\n[mcp_servers.other]\ncommand = \"x\"\n",
        )
        .expect("seed");
        AgentId::Grok
            .register(home.path(), &launch())
            .expect("register");
        AgentId::Grok
            .register(home.path(), &launch())
            .expect("re-register");
        let body = std::fs::read_to_string(home.path().join(".grok/config.toml")).expect("read");
        let table: toml::Table = body.parse().expect("toml");
        assert_eq!(
            table["cli"]["auto_update"].as_bool(),
            Some(false),
            "unrelated keys must survive: {body}"
        );
        assert_eq!(table["mcp_servers"]["other"]["command"].as_str(), Some("x"));
        assert_eq!(
            table["mcp_servers"]["hippius-mem"]["command"].as_str(),
            Some("/opt/hippius-mem")
        );
        assert_eq!(
            table["mcp_servers"]["hippius-mem"]["env"]["HIPPIUS_MEM_CONFIG"].as_str(),
            Some("/cfg/hippius-mem.toml")
        );
    }

    #[test]
    fn grok_http_launch_writes_url_and_gemini_stays_stdio() {
        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir(home.path().join(".grok")).expect("grok");
        AgentId::Grok
            .register(home.path(), &http_launch())
            .expect("grok");
        AgentId::Gemini
            .register(home.path(), &http_launch())
            .expect("gemini");
        let grok: toml::Table = std::fs::read_to_string(home.path().join(".grok/config.toml"))
            .expect("read")
            .parse()
            .expect("toml");
        assert!(
            grok["mcp_servers"]["hippius-mem"]
                .get("url")
                .and_then(toml::Value::as_str)
                .is_some_and(|url| url.ends_with("/mcp")),
            "Grok must point at the loopback daemon: {grok:?}"
        );
        assert!(
            grok["mcp_servers"]["hippius-mem"].get("command").is_none(),
            "an HTTP Grok entry must not spawn a child: {grok:?}"
        );
        assert_eq!(
            grok["mcp_servers"]["hippius-mem"]["headers"]["Authorization"].as_str(),
            Some("Bearer tok"),
            "Grok reads `headers`, not Codex's `http_headers`: {grok:?}"
        );
        assert!(
            grok["mcp_servers"]["hippius-mem"]
                .get("http_headers")
                .is_none(),
            "Grok must not emit Codex's key: {grok:?}"
        );
        let gemini: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(home.path().join(".gemini/settings.json")).expect("read"),
        )
        .expect("json");
        assert_eq!(
            gemini["mcpServers"]["hippius-mem"]["command"], "/opt/hippius-mem",
            "Gemini stays on stdio: {gemini}"
        );
    }

    #[test]
    fn http_wired_agents_names_only_clients_pointed_at_the_url() {
        use super::http_wired_agents;

        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir(home.path().join(".grok")).expect("grok");
        std::fs::create_dir(home.path().join(".codex")).expect("codex");
        assert!(
            http_wired_agents(home.path()).is_empty(),
            "missing configs are not wired"
        );

        AgentId::Claude
            .register(home.path(), &http_launch())
            .expect("claude");
        AgentId::Grok
            .register(home.path(), &http_launch())
            .expect("grok");
        AgentId::Codex
            .register(home.path(), &launch())
            .expect("codex stdio");
        assert_eq!(
            http_wired_agents(home.path()),
            [AgentId::Claude, AgentId::Grok],
            "a stdio `command` entry does not need the daemon"
        );

        // Uninstalling one HTTP client must leave the other counted, so
        // `install --uninstall --agent grok` keeps the daemon up for Claude.
        AgentId::Grok.unregister(home.path()).expect("unregister");
        assert_eq!(http_wired_agents(home.path()), [AgentId::Claude]);
    }

    #[cfg(unix)]
    #[test]
    fn a_token_bearing_client_config_is_tightened_to_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;

        let home = TempDir::new().expect("tempdir");
        let dir = home.path().join(".codex");
        std::fs::create_dir(&dir).expect("codex");
        let path = dir.join("config.toml");
        std::fs::write(&path, "model = \"gpt\"\n").expect("seed");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");

        // A stdio entry holds no secret: the operator's mode is preserved.
        AgentId::Codex
            .register(home.path(), &launch())
            .expect("stdio");
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);

        // The HTTP entry embeds the bearer token the 0600 `mcp-token` guards.
        AgentId::Codex
            .register(home.path(), &http_launch())
            .expect("http");
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "a world-readable config would leak the token");
    }

    #[test]
    fn codex_http_launch_writes_http_headers_not_headers() {
        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir(home.path().join(".codex")).expect("codex");
        AgentId::Codex
            .register(home.path(), &http_launch())
            .expect("codex");
        let codex: toml::Table = std::fs::read_to_string(home.path().join(".codex/config.toml"))
            .expect("read")
            .parse()
            .expect("toml");
        let server = &codex["mcp_servers"]["hippius-mem"];
        assert!(
            server
                .get("url")
                .and_then(toml::Value::as_str)
                .is_some_and(|url| url.ends_with("/mcp")),
            "Codex must point at the loopback daemon: {codex:?}"
        );
        assert_eq!(
            server["http_headers"]["Authorization"].as_str(),
            Some("Bearer tok"),
            "Codex streamable HTTP reads `http_headers`, not `headers`: {codex:?}"
        );
        assert!(
            server.get("headers").is_none(),
            "a `headers` table is ignored by Codex and 401s the daemon: {codex:?}"
        );
        assert!(server.get("command").is_none());
    }

    #[test]
    fn grok_toml_unregister_removes_only_our_server() {
        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir(home.path().join(".grok")).expect("dir");
        AgentId::Grok
            .register(home.path(), &launch())
            .expect("register");
        AgentId::Grok.unregister(home.path()).expect("unregister");
        let body = std::fs::read_to_string(home.path().join(".grok/config.toml")).expect("read");
        let table: toml::Table = body.parse().expect("toml");
        assert!(
            table.get("mcp_servers").is_none(),
            "empty mcp_servers table should be dropped: {body}"
        );
    }

    #[test]
    fn malformed_toml_is_refused_on_register() {
        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir(home.path().join(".codex")).expect("dir");
        std::fs::write(home.path().join(".codex/config.toml"), "[[[not toml").expect("seed");
        let err = AgentId::Codex
            .register(home.path(), &launch())
            .expect_err("must refuse");
        assert!(
            format!("{err:#}").contains("not valid TOML"),
            "unexpected error: {err:#}"
        );
        assert_eq!(
            std::fs::read_to_string(home.path().join(".codex/config.toml")).expect("read"),
            "[[[not toml"
        );
    }

    #[test]
    fn gemini_json_upsert_uses_mcp_servers() {
        let home = TempDir::new().expect("tempdir");
        AgentId::Gemini
            .register(home.path(), &launch())
            .expect("register");
        let raw = std::fs::read_to_string(home.path().join(".gemini/settings.json")).expect("read");
        let value: serde_json::Value = serde_json::from_str(&raw).expect("json");
        assert_eq!(
            value["mcpServers"]["hippius-mem"]["command"],
            "/opt/hippius-mem"
        );
    }

    #[test]
    fn openclaw_json_nests_under_mcp_servers() {
        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir(home.path().join(".openclaw")).expect("dir");
        std::fs::write(
            home.path().join(".openclaw/openclaw.json"),
            "{\n  \"gateway\": { \"port\": 18789 }\n}\n",
        )
        .expect("seed");
        AgentId::OpenClaw
            .register(home.path(), &launch())
            .expect("register");
        let raw =
            std::fs::read_to_string(home.path().join(".openclaw/openclaw.json")).expect("read");
        let value: serde_json::Value = serde_json::from_str(&raw).expect("json");
        assert_eq!(value["gateway"]["port"], 18789, "sibling keys survive");
        assert_eq!(
            value["mcp"]["servers"]["hippius-mem"]["env"]["HIPPIUS_MEM_CONFIG"],
            "/cfg/hippius-mem.toml"
        );
        AgentId::OpenClaw
            .unregister(home.path())
            .expect("unregister");
        let after =
            std::fs::read_to_string(home.path().join(".openclaw/openclaw.json")).expect("read");
        let value: serde_json::Value = serde_json::from_str(&after).expect("json");
        assert!(
            value["mcp"]["servers"]
                .as_object()
                .is_some_and(serde_json::Map::is_empty)
                || value["mcp"]["servers"].get("hippius-mem").is_none()
        );
        assert_eq!(value["gateway"]["port"], 18789);
    }

    #[test]
    fn yaml_upsert_creates_and_replaces_and_preserves_siblings() {
        let block = hermes_server_block(&launch());
        let created = upsert_yaml_server("", &block).expect("create");
        assert!(created.starts_with("mcp_servers:\n  hippius-mem:"));
        assert!(created.contains("/opt/hippius-mem"));

        let seeded = "personality: terse\nmcp_servers:\n  github:\n    command: \"npx\"\n";
        let updated = upsert_yaml_server(seeded, &block).expect("insert");
        assert!(updated.contains("personality: terse"));
        assert!(updated.contains("  github:\n    command: \"npx\""));
        assert!(updated.contains("  hippius-mem:"));

        let replaced = upsert_yaml_server(&updated, &block).expect("replace");
        assert_eq!(
            replaced.matches("  hippius-mem:").count(),
            1,
            "exactly one hippius-mem entry: {replaced}"
        );

        let removed = remove_yaml_server(&replaced).expect("remove");
        assert!(
            !removed.contains("hippius-mem:"),
            "entry must be gone: {removed}"
        );
        assert!(removed.contains("  github:"));
    }

    #[test]
    fn yaml_refuses_flow_style_mcp_servers() {
        let err = upsert_yaml_server(
            "mcp_servers: { github: { command: x } }\n",
            "  hippius-mem:\n",
        )
        .expect_err("flow");
        assert!(
            format!("{err:#}").contains("flow-style"),
            "unexpected: {err:#}"
        );
    }

    #[test]
    fn hermes_adapter_round_trips_on_disk() {
        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir(home.path().join(".hermes")).expect("dir");
        std::fs::write(
            home.path().join(".hermes/config.yaml"),
            "model: gpt\nmcp_servers:\n  docs:\n    url: \"https://example\"\n",
        )
        .expect("seed");
        install_with(home.path(), &launch(), &HermesOpts::default(), None).expect("register");
        install_with(home.path(), &launch(), &HermesOpts::default(), None).expect("re-register");
        let body = std::fs::read_to_string(home.path().join(".hermes/config.yaml")).expect("read");
        assert!(body.contains("model: gpt"));
        assert!(body.contains("  docs:"));
        assert!(body.contains("  provider: hippius-mem"));
        assert!(
            !body.contains("  hippius-mem:"),
            "must not register an MCP server: {body}"
        );
        assert!(
            home.path()
                .join(".hermes/plugins/hippius-mem/plugin.yaml")
                .is_file()
        );
        uninstall_with(home.path(), &HermesOpts::default(), None).expect("unregister");
        let after = std::fs::read_to_string(home.path().join(".hermes/config.yaml")).expect("read");
        assert!(!after.contains("provider: hippius-mem"));
        assert!(after.contains("model: gpt"));
        assert!(
            !home.path().join(".hermes/plugins/hippius-mem").exists(),
            "plugin dir must be removed"
        );
    }

    #[test]
    fn all_detected_discovers_cursor_windsurf_antigravity_vscode_and_zed() {
        use super::{vscode_mcp_path, zed_settings_path};

        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir_all(home.path().join(".cursor")).expect("cursor");
        std::fs::create_dir_all(home.path().join(".codeium/windsurf")).expect("windsurf");
        std::fs::create_dir_all(home.path().join(".gemini/antigravity")).expect("antigravity");
        let vscode_code_dir = vscode_mcp_path(home.path())
            .parent()
            .and_then(std::path::Path::parent)
            .expect("Code dir")
            .to_path_buf();
        std::fs::create_dir_all(&vscode_code_dir).expect("vscode");
        std::fs::create_dir_all(zed_settings_path(home.path()).parent().expect("zed dir"))
            .expect("zed");

        // `.gemini/antigravity` alone must NOT false-trigger Gemini CLI.
        assert_eq!(
            AgentSelect::AllDetected.resolve(home.path(), &HermesOpts::default(), None),
            vec![
                AgentId::Claude,
                AgentId::Cursor,
                AgentId::Windsurf,
                AgentId::Antigravity,
                AgentId::VsCode,
                AgentId::Zed,
            ]
        );

        // Once `.gemini/settings.json` (or bare `.gemini`) exists, Gemini CLI IS detected.
        std::fs::write(home.path().join(".gemini/settings.json"), "{}\n").expect("gemini");
        assert!(
            AgentSelect::AllDetected
                .resolve(home.path(), &HermesOpts::default(), None)
                .contains(&AgentId::Gemini)
        );
    }

    #[test]
    fn bare_empty_dot_gemini_still_counts_as_gemini_present() {
        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir(home.path().join(".gemini")).expect("bare gemini dir");
        assert!(AgentId::Gemini.is_present(home.path()));
        assert!(!AgentId::Antigravity.is_present(home.path()));
    }

    #[test]
    fn cursor_adapter_prefers_http_tightens_mode_and_round_trips_uninstall() {
        use super::http_wired_agents;

        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir_all(home.path().join(".cursor")).expect("cursor dir");
        let path = home.path().join(".cursor/mcp.json");
        std::fs::write(&path, r#"{"mcpServers":{"other":{"command":"npx"}}}"#).expect("seed");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        }

        assert!(AgentId::Cursor.prefers_http());

        // Stdio fallback when no HTTP daemon is attached.
        AgentId::Cursor
            .register(home.path(), &launch())
            .expect("register stdio");
        let stdio_val: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        assert_eq!(
            stdio_val["mcpServers"]["hippius-mem"]["command"],
            "/opt/hippius-mem"
        );
        assert!(stdio_val["mcpServers"]["hippius-mem"].get("url").is_none());
        assert_eq!(stdio_val["mcpServers"]["other"]["command"], "npx");
        assert!(http_wired_agents(home.path()).is_empty());

        // HTTP daemon attached -> writes url + Authorization header and tightens mode to 0600.
        AgentId::Cursor
            .register(home.path(), &http_launch())
            .expect("register http");
        AgentId::Cursor
            .register(home.path(), &http_launch())
            .expect("idempotent re-register");
        let http_val: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        assert_eq!(http_val["mcpServers"]["hippius-mem"]["type"], "http");
        assert!(
            http_val["mcpServers"]["hippius-mem"]["url"]
                .as_str()
                .is_some_and(|u| u.ends_with("/mcp"))
        );
        assert_eq!(
            http_val["mcpServers"]["hippius-mem"]["headers"]["Authorization"],
            "Bearer tok"
        );
        assert_eq!(http_val["mcpServers"]["other"]["command"], "npx");
        assert_eq!(http_wired_agents(home.path()), vec![AgentId::Cursor]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "HTTP token config must be tightened to 0600");
        }

        // Uninstall removes only hippius-mem and clears http_wired_agents.
        AgentId::Cursor.unregister(home.path()).expect("unregister");
        let after: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        assert!(after["mcpServers"].get("hippius-mem").is_none());
        assert_eq!(after["mcpServers"]["other"]["command"], "npx");
        assert!(http_wired_agents(home.path()).is_empty());
    }

    #[test]
    fn windsurf_and_antigravity_stay_stdio_and_round_trip_uninstall() {
        let home = TempDir::new().expect("tempdir");
        for (agent, rel_path) in [
            (AgentId::Windsurf, ".codeium/windsurf/mcp_config.json"),
            (AgentId::Antigravity, ".gemini/antigravity/mcp_config.json"),
        ] {
            assert!(!agent.prefers_http(), "{agent:?} must stay on stdio");
            let path = home.path().join(rel_path);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            std::fs::write(&path, r#"{"mcpServers":{"sibling":{"command":"uvx"}}}"#).expect("seed");

            // Even when http_launch() is passed, stdio-only adapters write command + env.
            agent
                .register(home.path(), &http_launch())
                .expect("register");
            agent
                .register(home.path(), &http_launch())
                .expect("idempotent re-register");
            let val: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
            assert_eq!(
                val["mcpServers"]["hippius-mem"]["command"],
                "/opt/hippius-mem"
            );
            assert_eq!(
                val["mcpServers"]["hippius-mem"]["env"]["HIPPIUS_MEM_CONFIG"],
                "/cfg/hippius-mem.toml"
            );
            assert!(val["mcpServers"]["hippius-mem"].get("url").is_none());
            assert_eq!(val["mcpServers"]["sibling"]["command"], "uvx");

            agent.unregister(home.path()).expect("unregister");
            let after: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
            assert!(after["mcpServers"].get("hippius-mem").is_none());
            assert_eq!(after["mcpServers"]["sibling"]["command"], "uvx");
        }
    }

    #[test]
    fn vscode_and_copilot_alias_upsert_servers_stdio_and_http_and_uninstall() {
        use super::{http_wired_agents, vscode_mcp_path};

        let home = TempDir::new().expect("tempdir");
        let path = vscode_mcp_path(home.path());
        std::fs::create_dir_all(path.parent().expect("User dir")).expect("vscode dir");
        std::fs::write(
            &path,
            "// VS Code user MCP\n{\n  \"inputs\": [{\"id\": \"k\"}],\n  \"servers\": {\n    \"github\": {\"type\": \"stdio\", \"command\": \"gh\"},\n  }\n}\n",
        )
        .expect("seed");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        }

        // Also seed a legacy ~/.vscode/mcp.json to verify unregister cleans it up too.
        let legacy = home.path().join(".vscode/mcp.json");
        std::fs::create_dir_all(legacy.parent().expect("legacy dir")).expect("mkdir legacy");
        std::fs::write(
            &legacy,
            r#"{"servers":{"hippius-mem":{"type":"stdio","command":"old"},"keep":{"command":"k"}}}"#,
        )
        .expect("seed legacy");

        let copilot = AgentId::parse("copilot").expect("copilot alias");
        assert_eq!(copilot, AgentId::VsCode);
        assert!(copilot.prefers_http());

        // Stdio registration writes top-level `servers.hippius-mem` and preserves comments.
        copilot.register(home.path(), &launch()).expect("stdio");
        let stdio_raw = std::fs::read_to_string(&path).expect("read");
        assert!(stdio_raw.contains("// VS Code user MCP"));
        let stdio_val = super::super::jsonc::parse_jsonc(&stdio_raw).expect("jsonc");
        assert_eq!(stdio_val["inputs"][0]["id"], "k", "unrelated keys survive");
        assert_eq!(stdio_val["servers"]["github"]["command"], "gh");
        assert_eq!(stdio_val["servers"]["hippius-mem"]["type"], "stdio");
        assert_eq!(
            stdio_val["servers"]["hippius-mem"]["command"],
            "/opt/hippius-mem"
        );
        assert_eq!(
            stdio_val["servers"]["hippius-mem"]["env"]["HIPPIUS_MEM_CONFIG"],
            "/cfg/hippius-mem.toml"
        );
        assert!(http_wired_agents(home.path()).is_empty());

        // HTTP registration writes `"type": "http"` + url + headers and tightens to 0600.
        copilot.register(home.path(), &http_launch()).expect("http");
        copilot
            .register(home.path(), &http_launch())
            .expect("idempotent re-register");
        let http_val =
            super::super::jsonc::parse_jsonc(&std::fs::read_to_string(&path).expect("read"))
                .expect("jsonc");
        assert_eq!(http_val["servers"]["hippius-mem"]["type"], "http");
        assert!(
            http_val["servers"]["hippius-mem"]["url"]
                .as_str()
                .is_some_and(|u| u.ends_with("/mcp"))
        );
        assert_eq!(
            http_val["servers"]["hippius-mem"]["headers"]["Authorization"],
            "Bearer tok"
        );
        assert!(http_val["servers"]["hippius-mem"].get("command").is_none());
        assert_eq!(http_wired_agents(home.path()), vec![AgentId::VsCode]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "VS Code HTTP token config must be 0600");
        }

        // Uninstall preserves comments/`inputs`/`github` AND cleans up legacy ~/.vscode/mcp.json.
        copilot.unregister(home.path()).expect("unregister");
        copilot
            .unregister(home.path())
            .expect("idempotent unregister");
        let after_raw = std::fs::read_to_string(&path).expect("read");
        assert!(after_raw.contains("// VS Code user MCP"));
        let after = super::super::jsonc::parse_jsonc(&after_raw).expect("jsonc");
        assert!(after["servers"].get("hippius-mem").is_none());
        assert_eq!(after["servers"]["github"]["command"], "gh");
        assert_eq!(after["inputs"][0]["id"], "k");
        let legacy_after: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&legacy).expect("legacy")).expect("json");
        assert!(legacy_after["servers"].get("hippius-mem").is_none());
        assert_eq!(legacy_after["servers"]["keep"]["command"], "k");
        assert!(http_wired_agents(home.path()).is_empty());
    }

    #[test]
    fn zed_adapter_upserts_flat_context_servers_preserves_jsonc_and_uninstalls() {
        use super::zed_settings_path;

        let home = TempDir::new().expect("tempdir");
        let path = zed_settings_path(home.path());
        std::fs::create_dir_all(path.parent().expect("zed dir")).expect("zed dir");
        let zed_default = "// Zed settings\n{\n  // Theme\n  \"theme\": \"One Dark\",\n}\n";
        std::fs::write(&path, zed_default).expect("seed");

        assert!(!AgentId::Zed.prefers_http());
        AgentId::Zed
            .register(home.path(), &http_launch())
            .expect("register");
        AgentId::Zed
            .register(home.path(), &http_launch())
            .expect("idempotent re-register");

        let raw = std::fs::read_to_string(&path).expect("read");
        assert!(
            raw.contains("// Zed settings") && raw.contains("// Theme"),
            "Zed comments must survive: {raw}"
        );
        let val = super::super::jsonc::parse_jsonc(&raw).expect("jsonc");
        assert_eq!(val["theme"], "One Dark", "editor settings must survive");
        assert_eq!(
            val["context_servers"]["hippius-mem"]["command"],
            "/opt/hippius-mem"
        );
        assert_eq!(
            val["context_servers"]["hippius-mem"]["args"],
            serde_json::json!([])
        );
        assert_eq!(
            val["context_servers"]["hippius-mem"]["env"]["HIPPIUS_MEM_CONFIG"],
            "/cfg/hippius-mem.toml"
        );
        assert!(
            val["context_servers"]["hippius-mem"]["command"]
                .get("path")
                .is_none(),
            "must write flat Zed schema, not deprecated command.path"
        );

        AgentId::Zed.unregister(home.path()).expect("unregister");
        AgentId::Zed
            .unregister(home.path())
            .expect("idempotent unregister");
        let after_raw = std::fs::read_to_string(&path).expect("read");
        assert!(after_raw.contains("// Zed settings") && after_raw.contains("// Theme"));
        let after = super::super::jsonc::parse_jsonc(&after_raw).expect("jsonc");
        assert!(after["context_servers"].get("hippius-mem").is_none());
        assert_eq!(after["theme"], "One Dark");
    }

    #[test]
    fn vscode_and_zed_platform_paths_honor_real_home_overrides_and_stay_hermetic() {
        use std::ffi::OsStr;
        use std::path::Path;

        let home = Path::new("/tmp/fake-home");
        // Synthetic home (is_real_home == false) ignores APPDATA / XDG_CONFIG_HOME.
        assert_eq!(
            super::zed_config_dir_with(home, false, Some(OsStr::new("/xdg")), false),
            home.join(".config/zed")
        );
        assert_eq!(
            super::zed_config_dir_with(home, false, Some(OsStr::new("C:\\Roaming")), true),
            home.join("AppData/Roaming/Zed")
        );
        assert_eq!(
            super::vscode_code_dir_with(home, false, Some(OsStr::new("/xdg")), "linux"),
            home.join(".config/Code")
        );
        assert_eq!(
            super::vscode_code_dir_with(home, false, Some(OsStr::new("C:\\Roaming")), "windows"),
            home.join("AppData/Roaming/Code")
        );
        assert_eq!(
            super::vscode_code_dir_with(home, true, Some(OsStr::new("/xdg")), "macos"),
            home.join("Library/Application Support/Code")
        );

        // Real home honors XDG_CONFIG_HOME / APPDATA when non-empty.
        assert_eq!(
            super::zed_config_dir_with(home, true, Some(OsStr::new("/xdg")), false),
            PathBuf::from("/xdg/zed")
        );
        assert_eq!(
            super::zed_config_dir_with(home, true, Some(OsStr::new("/roaming")), true),
            PathBuf::from("/roaming/Zed")
        );
        assert_eq!(
            super::vscode_code_dir_with(home, true, Some(OsStr::new("/xdg")), "linux"),
            PathBuf::from("/xdg/Code")
        );
        assert_eq!(
            super::vscode_code_dir_with(home, true, Some(OsStr::new("/roaming")), "windows"),
            PathBuf::from("/roaming/Code")
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_json_configs_and_stow_parent_dirs_are_refused() {
        let home = TempDir::new().expect("tempdir");
        let dotfiles = home.path().join("dotfiles");
        std::fs::create_dir_all(dotfiles.join("cursor")).expect("dotfiles");

        // 1. Direct symlinked ~/.claude.json is refused on install and uninstall-with-entry.
        let real_claude = dotfiles.join("claude.json");
        std::fs::write(&real_claude, "{}\n").expect("seed claude");
        std::os::unix::fs::symlink(&real_claude, home.path().join(".claude.json"))
            .expect("link claude");
        assert!(
            AgentId::Claude
                .register(home.path(), &http_launch())
                .is_err()
        );
        assert_eq!(std::fs::read_to_string(&real_claude).expect("read"), "{}\n");

        // 2. Stow-linked parent directory (~/.cursor -> dotfiles/cursor) is refused.
        let real_cursor_mcp = dotfiles.join("cursor/mcp.json");
        std::fs::write(&real_cursor_mcp, "{}\n").expect("seed cursor");
        std::os::unix::fs::symlink(dotfiles.join("cursor"), home.path().join(".cursor"))
            .expect("link cursor dir");
        assert!(
            AgentId::Cursor
                .register(home.path(), &http_launch())
                .is_err()
        );
        AgentId::Cursor
            .unregister(home.path())
            .expect("absent entry in linked dir is a no-op");
        std::fs::write(
            &real_cursor_mcp,
            r#"{"mcpServers":{"hippius-mem":{"command":"x"}}}"#,
        )
        .expect("seed entry");
        assert!(
            AgentId::Cursor.unregister(home.path()).is_err(),
            "uninstall refuses rewriting through stow-linked ~/.cursor"
        );

        // 3. Symlinked OpenClaw, VS Code, and Zed files are also refused.
        for (agent, target) in [
            (
                AgentId::OpenClaw,
                home.path().join(".openclaw/openclaw.json"),
            ),
            (AgentId::VsCode, super::vscode_mcp_path(home.path())),
            (AgentId::Zed, super::zed_settings_path(home.path())),
        ] {
            std::fs::create_dir_all(target.parent().expect("parent")).expect("mkdir");
            let real = dotfiles.join(format!("{}.json", agent.as_str()));
            std::fs::write(&real, "{}\n").expect("seed");
            std::os::unix::fs::symlink(&real, &target).expect("symlink");
            assert!(
                agent.register(home.path(), &http_launch()).is_err(),
                "{agent:?} must refuse symlinked config"
            );
            assert_eq!(std::fs::read_to_string(&real).expect("read"), "{}\n");
        }
    }

    #[test]
    fn parse_and_detect_new_agents_and_agy_does_not_false_trigger_gemini() {
        assert_eq!(AgentId::parse("agy"), Some(AgentId::Agy));
        assert_eq!(AgentId::parse("antigravity-cli"), Some(AgentId::Agy));
        assert_eq!(AgentId::parse("opencode"), Some(AgentId::OpenCode));
        assert_eq!(
            AgentId::parse("claude-desktop"),
            Some(AgentId::ClaudeDesktop)
        );
        assert_eq!(AgentId::parse("cline"), Some(AgentId::Cline));
        assert_eq!(AgentId::parse("roo"), Some(AgentId::Roo));
        assert_eq!(AgentId::parse("roo-code"), Some(AgentId::Roo));
        assert_eq!(AgentId::parse("amp"), Some(AgentId::Amp));
        assert_eq!(AgentId::parse("kiro"), Some(AgentId::Kiro));

        let home = TempDir::new().expect("tempdir");
        std::fs::create_dir_all(home.path().join(".gemini/antigravity-cli")).expect("agy");
        std::fs::create_dir_all(home.path().join(".gemini/config")).expect("agy cfg");
        std::fs::write(home.path().join(".gemini/config/config.json"), "{}\n").expect("agy cfg");
        std::fs::create_dir_all(home.path().join(".config/opencode")).expect("opencode");
        std::fs::create_dir_all(super::claude_desktop_dir(home.path())).expect("claude desktop");
        std::fs::create_dir_all(home.path().join(".cline/data")).expect("cline cli");
        std::fs::create_dir_all(super::roo_config_dir(home.path())).expect("roo");
        std::fs::create_dir_all(home.path().join(".config/amp")).expect("amp");
        std::fs::create_dir_all(home.path().join(".kiro")).expect("kiro");

        let detected = AgentSelect::AllDetected.resolve(
            home.path(),
            &super::super::hermes::HermesOpts::default(),
            None,
        );
        for expected in [
            AgentId::Agy,
            AgentId::OpenCode,
            AgentId::ClaudeDesktop,
            AgentId::Cline,
            AgentId::Roo,
            AgentId::Amp,
            AgentId::Kiro,
        ] {
            assert!(
                detected.contains(&expected),
                "expected {expected:?} to be detected: {detected:?}"
            );
        }
        assert!(
            !detected.contains(&AgentId::Gemini),
            "agy-only ~/.gemini must not false-trigger Gemini CLI: {detected:?}"
        );
        assert!(
            !detected.contains(&AgentId::Antigravity),
            "agy-only ~/.gemini must not false-trigger Antigravity IDE: {detected:?}"
        );
    }

    #[test]
    fn opencode_jsonc_supports_http_and_stdio_and_round_trips() {
        let home = TempDir::new().expect("tempdir");
        let dir = home.path().join(".config/opencode");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let jsonc_path = dir.join("opencode.jsonc");
        std::fs::write(
            &jsonc_path,
            "// OpenCode config\n{\n  \"theme\": \"dark\",\n  // Existing MCP\n  \"mcp\": {\n    \"other\": { \"type\": \"local\", \"command\": [\"echo\"] }\n  }\n}\n",
        )
        .expect("seed");

        assert_eq!(super::opencode_config_path(home.path()), jsonc_path);

        // HTTP launch writes type: "remote" with url + headers and tightens permissions to 0600.
        AgentId::OpenCode
            .register(home.path(), &http_launch())
            .expect("register http");
        assert!(AgentId::OpenCode.is_http_wired(home.path()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&jsonc_path)
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "token-bearing opencode config must be 0600");
        }
        let raw = std::fs::read_to_string(&jsonc_path).expect("read");
        assert!(raw.contains("// OpenCode config"), "comments preserved");
        let val = super::super::jsonc::parse_jsonc(&raw).expect("parse");
        assert_eq!(val["mcp"]["hippius-mem"]["type"], "remote");
        assert_eq!(
            val["mcp"]["hippius-mem"]["url"],
            "http://127.0.0.1:17432/mcp"
        );
        assert_eq!(
            val["mcp"]["hippius-mem"]["headers"]["Authorization"],
            "Bearer tok"
        );
        assert_eq!(val["mcp"]["hippius-mem"]["enabled"], true);
        assert_eq!(val["mcp"]["other"]["type"], "local");

        // Doctor warns on mismatched bearer token.
        let warns = super::adapter_wiring_warnings(home.path(), Some("different-tok"));
        assert!(
            warns.iter().any(|w| w.starts_with("opencode:")),
            "expected opencode bearer warning: {warns:?}"
        );

        // Stdio launch writes type: "local" with command array + environment.
        let stdio = McpLaunch {
            command: "/nonexistent/hippius-mem".to_owned(),
            config_path: PathBuf::from("/cfg/hippius-mem.toml"),
            http: None,
        };
        AgentId::OpenCode
            .register(home.path(), &stdio)
            .expect("register stdio");
        assert!(!AgentId::OpenCode.is_http_wired(home.path()));
        let raw_stdio = std::fs::read_to_string(&jsonc_path).expect("read");
        let val_stdio = super::super::jsonc::parse_jsonc(&raw_stdio).expect("parse");
        assert_eq!(val_stdio["mcp"]["hippius-mem"]["type"], "local");
        assert_eq!(
            val_stdio["mcp"]["hippius-mem"]["command"],
            serde_json::json!(["/nonexistent/hippius-mem"])
        );
        assert_eq!(
            val_stdio["mcp"]["hippius-mem"]["environment"]["HIPPIUS_MEM_CONFIG"],
            "/cfg/hippius-mem.toml"
        );
        let cmd_warns = super::adapter_wiring_warnings(home.path(), None);
        assert!(
            cmd_warns.iter().any(|w| w.starts_with("opencode:")),
            "expected opencode missing binary warning: {cmd_warns:?}"
        );

        // Round-trip unregister preserves comments and sibling servers.
        AgentId::OpenCode
            .unregister(home.path())
            .expect("unregister");
        let after_raw = std::fs::read_to_string(&jsonc_path).expect("read");
        assert!(after_raw.contains("// OpenCode config"));
        let after = super::super::jsonc::parse_jsonc(&after_raw).expect("parse");
        assert!(after["mcp"].get("hippius-mem").is_none());
        assert_eq!(after["mcp"]["other"]["type"], "local");
    }

    #[test]
    fn agy_claude_desktop_cline_roo_amp_and_kiro_round_trip() {
        let home = TempDir::new().expect("tempdir");

        // Kiro uses HTTP when available and tightens permissions to 0600.
        AgentId::Kiro
            .register(home.path(), &http_launch())
            .expect("kiro http");
        assert!(AgentId::Kiro.is_http_wired(home.path()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(home.path().join(".kiro/settings/mcp.json"))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "token-bearing kiro config must be 0600");
        }
        let kiro_val: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(home.path().join(".kiro/settings/mcp.json")).expect("read"),
        )
        .expect("json");
        assert_eq!(
            kiro_val["mcpServers"]["hippius-mem"]["url"],
            "http://127.0.0.1:17432/mcp"
        );
        AgentId::Kiro
            .unregister(home.path())
            .expect("kiro unregister");
        assert!(!AgentId::Kiro.is_http_wired(home.path()));

        // Agy, ClaudeDesktop, Cline, Roo stay on stdio even when http_launch is passed.
        for (agent, path) in [
            (
                AgentId::Agy,
                home.path().join(".gemini/config/mcp_config.json"),
            ),
            (
                AgentId::ClaudeDesktop,
                super::claude_desktop_config_path(home.path()),
            ),
            (AgentId::Cline, super::cline_mcp_path(home.path())),
            (AgentId::Roo, super::roo_mcp_path(home.path())),
        ] {
            agent
                .register(home.path(), &http_launch())
                .expect("register stdio");
            assert!(!agent.is_http_wired(home.path()));
            let val: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
            assert_eq!(
                val["mcpServers"]["hippius-mem"]["command"], "/opt/hippius-mem",
                "{agent:?} stays on stdio"
            );
            agent.unregister(home.path()).expect("unregister");
            let after: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
            assert!(after["mcpServers"].get("hippius-mem").is_none());
        }

        // Amp preserves JSONC comments and uses `amp.mcpServers`.
        let amp_path = super::amp_settings_path(home.path());
        std::fs::create_dir_all(amp_path.parent().expect("parent")).expect("mkdir");
        std::fs::write(
            &amp_path,
            "// Amp settings\n{\n  \"amp.notifications.enabled\": true\n}\n",
        )
        .expect("seed amp");
        AgentId::Amp
            .register(home.path(), &http_launch())
            .expect("amp register");
        let amp_raw = std::fs::read_to_string(&amp_path).expect("read");
        assert!(amp_raw.contains("// Amp settings"));
        let amp_val = super::super::jsonc::parse_jsonc(&amp_raw).expect("parse");
        assert_eq!(
            amp_val["amp.mcpServers"]["hippius-mem"]["command"],
            "/opt/hippius-mem"
        );
        assert_eq!(amp_val["amp.notifications.enabled"], true);
        AgentId::Amp
            .unregister(home.path())
            .expect("amp unregister");
        let amp_after =
            super::super::jsonc::parse_jsonc(&std::fs::read_to_string(&amp_path).expect("read"))
                .expect("parse");
        assert!(amp_after["amp.mcpServers"].get("hippius-mem").is_none());
        assert_eq!(amp_after["amp.notifications.enabled"], true);
    }

    #[test]
    fn inspect_all_agents_reports_detected_and_wired_state_accurately() {
        let home = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(home.path().join(".cursor")).expect("mkdir .cursor");

        let before = super::inspect_all_agents(home.path(), None);
        assert_eq!(before.len(), AgentId::ALL.len());
        let cursor_before = before
            .iter()
            .find(|a| a.id == "cursor")
            .expect("cursor entry");
        assert!(cursor_before.detected);
        assert!(!cursor_before.wired);
        assert_eq!(cursor_before.transport, None);

        AgentId::Cursor
            .register(home.path(), &http_launch())
            .expect("wire cursor http");

        let after = super::inspect_all_agents(home.path(), None);
        let cursor_after = after
            .iter()
            .find(|a| a.id == "cursor")
            .expect("cursor entry");
        assert!(cursor_after.detected);
        assert!(cursor_after.wired);
        assert_eq!(cursor_after.transport, Some("http"));
        assert!(!cursor_after.display_name.is_empty());
    }
}
