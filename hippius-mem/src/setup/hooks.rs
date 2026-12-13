//! The hook half of provisioning: write the six `hippius-mem-*.sh` hook shims
//! into `.claude/hooks/` and merge their entries into `.claude/settings.json`.
//!
//! Generalized over hook EVENT: hippius-mem spans `PreToolUse`, `PostToolUse`,
//! `Stop`, and `SessionStart`. The hook LOGIC is the scripts in
//! `hippius-mem/assets/hooks/`, embedded in the binary and run by
//! `hippius-mem hook run <name>` (see `crate::hook_cmd`). What a repository
//! holds is a shim per hook that calls it, so installing a newer binary
//! upgrades every repository's hooks at once and `init` runs once per
//! repository. Releases up to 0.12.0 wrote the full scripts instead;
//! [`upgrade_hooks`] replaces the ones nobody edited.
//!
//! A registration's `command` is `"${CLAUDE_PROJECT_DIR:-.}"/.claude/hooks/foo.sh`
//! (see [`registered_command`]). Claude Code runs a hook command in the
//! session's current directory, which moves with the agent's `cd`, so a bare
//! `.claude/hooks/foo.sh` ran nothing from a subdirectory and, from inside
//! another checkout, ran that checkout's file of the same name.
//! `CLAUDE_PROJECT_DIR` names the project wherever the session is; Grok sets it
//! too. A host that does not set it falls back to the relative path, as before.
//! Registrations written by earlier releases are rewritten at the next session
//! start ([`upgrade_hooks`]).
//!
//! Grok releases before it ran Claude settings hooks from the workspace root
//! resolved a relative `command` against the settings JSON file
//! (`.claude/settings.json`), so `.claude/hooks/foo.sh` became
//! `<repo>/.claude/.claude/hooks/foo.sh`. Install therefore also plants a Unix
//! symlink `.claude/.claude/hooks` → `../hooks` so that doubled path lands on
//! the real scripts.

use std::path::Path;

use anyhow::Context;
use serde_json::{Value, json};
use sha2::Digest as _;

/// Which Claude Code hook event a [`HookSpec`] registers under. The `&str` is the
/// exact object key Claude Code reads from `settings.json.hooks`.
#[derive(Debug, Clone, Copy)]
enum HookEvent {
    PreToolUse,
    PostToolUse,
    Stop,
    SessionStart,
}

impl HookEvent {
    /// The `settings.json` key for this event.
    fn key(self) -> &'static str {
        match self {
            HookEvent::PreToolUse => "PreToolUse",
            HookEvent::PostToolUse => "PostToolUse",
            HookEvent::Stop => "Stop",
            HookEvent::SessionStart => "SessionStart",
        }
    }
}

/// The number of the current hook set. A set is the list of hooks a release
/// offers; add one here whenever a hook is added to [`HOOKS`] and give the new
/// hook this number as its `since_set`. Every shim records the set that wrote
/// it, which is how [`upgrade_hooks`] tells a hook the repository was never
/// offered (install it) from one the user removed (leave it removed).
pub(crate) const HOOK_SET: u32 = 2;

/// One hippius-mem hook: where its shim lives, which event/matcher registers it,
/// and the script bytes embedded at build time.
///
/// `matcher` is `None` for `Stop` (which has no tool matcher); `Some(pattern)` for
/// the tool-scoped `PreToolUse`/`PostToolUse` hooks. `command_path` is the
/// shim's repo-relative path; the registered command anchors it to the project
/// ([`registered_command`]) without naming this machine's path, so the
/// committed `settings.json` stays portable.
struct HookSpec {
    /// The name `hippius-mem hook run` takes: the shim's file name without
    /// `hippius-mem-` and `.sh`.
    name: &'static str,
    /// The first hook set that offered this hook.
    since_set: u32,
    event: HookEvent,
    matcher: Option<&'static str>,
    command_path: &'static str,
    script_body: &'static str,
}

/// The six hooks that enforce recall-before-mutate and remember-after-learn,
/// nudge a one-time seeding of a repo's pre-existing memory, and ask for a
/// coding-taste review of the session's changes.
///
/// Bodies are `include_str!`'d from `hippius-mem/assets/hooks/`, the one copy of
/// each script.
const HOOKS: &[HookSpec] = &[
    HookSpec {
        name: "recall-preflight",
        since_set: 1,
        event: HookEvent::PreToolUse,
        matcher: Some(PREFLIGHT_MATCHER),
        command_path: ".claude/hooks/hippius-mem-recall-preflight.sh",
        script_body: include_str!("../../assets/hooks/hippius-mem-recall-preflight.sh"),
    },
    HookSpec {
        name: "recall-token",
        since_set: 1,
        event: HookEvent::PostToolUse,
        // Claude names MCP tools `mcp__server__tool`; Grok names them
        // `server__tool`. Both must write the recall token or the edit-gate
        // can block Grok forever.
        matcher: Some("mcp__hippius-mem__recall|hippius-mem__recall"),
        command_path: ".claude/hooks/hippius-mem-recall-token.sh",
        script_body: include_str!("../../assets/hooks/hippius-mem-recall-token.sh"),
    },
    HookSpec {
        name: "remember-nudge",
        since_set: 1,
        event: HookEvent::Stop,
        matcher: None,
        command_path: ".claude/hooks/hippius-mem-remember-nudge.sh",
        script_body: include_str!("../../assets/hooks/hippius-mem-remember-nudge.sh"),
    },
    // SessionStart, matcher-less: fires on every session source (startup/resume/
    // clear/compact) and self-suppresses once the repo's `seeded` marker exists.
    // SessionStart hooks cannot block, which is fine — this one only injects the
    // seed-checkpoint directive as context.
    HookSpec {
        name: "seed-nudge",
        since_set: 1,
        event: HookEvent::SessionStart,
        matcher: None,
        command_path: ".claude/hooks/hippius-mem-seed-nudge.sh",
        script_body: include_str!("../../assets/hooks/hippius-mem-seed-nudge.sh"),
    },
    // SessionStart, matcher-less: injects a tiered digest of the team's live
    // memory (`hippius-mem brief`) so a session starts with ambient knowledge
    // instead of only pull-recall. Best-effort — it injects nothing on any
    // failure and never blocks (SessionStart hooks cannot).
    HookSpec {
        name: "session-brief",
        since_set: 1,
        event: HookEvent::SessionStart,
        matcher: None,
        command_path: ".claude/hooks/hippius-mem-session-brief.sh",
        script_body: include_str!("../../assets/hooks/hippius-mem-session-brief.sh"),
    },
    // Stop, matcher-less: once per session, when the session edited files and
    // coding taste applies to the changes, hands the agent the review packet
    // of `hippius-mem taste check`. Fails open on any error, including a
    // binary that predates `taste check`.
    HookSpec {
        name: "taste-check",
        since_set: 2,
        event: HookEvent::Stop,
        matcher: None,
        command_path: ".claude/hooks/hippius-mem-taste-check.sh",
        script_body: include_str!("../../assets/hooks/hippius-mem-taste-check.sh"),
    },
];

/// The edit gate's tool matcher. Grok aliases Edit|Write|MultiEdit →
/// `search_replace`; the native name is listed so a matcher that does not apply
/// aliases still fires. `NotebookEdit` writes a file like the others.
const PREFLIGHT_MATCHER: &str = "Edit|Write|MultiEdit|NotebookEdit|search_replace";

/// The edit gate's matcher before `NotebookEdit` was added. A group with
/// exactly this matcher holding only our entry is moved to
/// [`PREFLIGHT_MATCHER`] by [`upgrade_hooks`].
const OLD_PREFLIGHT_MATCHER: &str = "Edit|Write|MultiEdit|search_replace";

/// The `command` a registration of `spec` carries:
/// `"${CLAUDE_PROJECT_DIR:-.}"/<command_path>`.
///
/// The host expands the variable inside double quotes, so a project path with
/// spaces, quotes, `$`, backticks or newlines is one word and is never parsed
/// again. Unset (a host that does not provide it), the command is the relative
/// path, resolved in the host's working directory as before.
fn registered_command(spec: &HookSpec) -> String {
    anchored_command(spec.command_path)
}

/// [`registered_command`] for a bare shim path.
fn anchored_command(command_path: &str) -> String {
    format!("\"${{CLAUDE_PROJECT_DIR:-.}}\"/{command_path}")
}

/// Return `spec.script_body` with any `\r\n` normalized to `\n` so a Windows
/// `core.autocrlf=true` build can never write CRLF bash hooks (`#!/usr/bin/env bash\r`
/// fails to exec under WSL / Git Bash / macOS / Linux).
fn normalized_script_body(spec: &HookSpec) -> std::borrow::Cow<'static, str> {
    if spec.script_body.contains('\r') {
        std::borrow::Cow::Owned(spec.script_body.replace("\r\n", "\n").replace('\r', ""))
    } else {
        std::borrow::Cow::Borrowed(spec.script_body)
    }
}

/// Write `spec`'s shim of the current hook set, creating `.claude/hooks/`
/// only through directories inside `repo` (see
/// [`super::atomic::ensure_dir_within`]).
fn write_shim(repo: &Path, spec: &HookSpec) -> anyhow::Result<()> {
    let path = Path::new(spec.command_path);
    let (Some(parent), Some(file)) = (path.parent().and_then(Path::to_str), path.file_name())
    else {
        anyhow::bail!("{} has no directory", spec.command_path);
    };
    let dir = super::atomic::ensure_dir_within(repo, parent)?;
    // Atomic + symlink-safe (CWE-59/377), like the sibling config writes. The
    // executable bit is set on the temp BEFORE the rename, so the hook is
    // atomically the right file at the right mode with no post-rename chmod a
    // swapped symlink could redirect.
    super::atomic::atomic_write_executable(&dir.join(file), shim_body(spec, HOOK_SET).as_bytes())
}

/// `<repo>/.claude/settings.json`, after checking that `.claude` is not a link
/// out of the repository; `create` also creates `.claude`.
fn settings_path(repo: &Path, create: bool) -> anyhow::Result<std::path::PathBuf> {
    if create {
        Ok(super::atomic::ensure_dir_within(repo, ".claude")?.join("settings.json"))
    } else {
        super::atomic::check_dir_within(repo, ".claude")?;
        Ok(repo.join(".claude/settings.json"))
    }
}

/// The embedded script of the hook called `name`, with LF line endings, or
/// `None` when this binary has no such hook.
pub(crate) fn hook_script(name: &str) -> Option<std::borrow::Cow<'static, str>> {
    HOOKS
        .iter()
        .find(|spec| spec.name == name)
        .map(normalized_script_body)
}

/// The names of this binary's hooks, in [`HOOKS`] order.
pub(crate) fn hook_names() -> impl Iterator<Item = &'static str> {
    HOOKS.iter().map(|spec| spec.name)
}

/// Whether the hook called `name` runs at session start.
pub(crate) fn runs_at_session_start(name: &str) -> bool {
    HOOKS
        .iter()
        .any(|spec| spec.name == name && matches!(spec.event, HookEvent::SessionStart))
}

/// Where [`claim_session_refresh`] keeps its per-session markers.
const SESSION_REFRESH_DIR: &str = ".hippius-mem/cache/session-refresh";

/// The hooks of one session start arrive within seconds of each other; a
/// claim made within this long after another one for the same session is
/// the same session start.
const SESSION_REFRESH_WINDOW_SECS: u64 = 120;

/// Claim the repository refresh for this session start: `true` for the first
/// of our session-start hooks to ask, `false` for the others. Keyed on the
/// session id (empty when the host sends none) under [`SESSION_REFRESH_DIR`],
/// so it does not depend on which hook scripts exist or what they hold.
///
/// Time is cut into [`SESSION_REFRESH_WINDOW_SECS`] buckets; a claim is the
/// `O_EXCL` creation of the bucket's marker, so in one bucket exactly one
/// hook wins, and a winner whose previous bucket already holds a marker
/// stands down (and removes its own), so a session start that straddles a
/// bucket boundary refreshes once. A later start of the same session
/// (resume, compaction) refreshes again. When the state directory cannot be
/// used the hook refreshes anyway: twice is harmless, never is not.
pub(crate) fn claim_session_refresh(repo: &Path, session_id: &str) -> bool {
    claim_session_refresh_at(repo, session_id, std::time::SystemTime::now())
}

fn claim_session_refresh_at(repo: &Path, session_id: &str, now: std::time::SystemTime) -> bool {
    let Ok(dir) = super::atomic::ensure_dir_within(repo, SESSION_REFRESH_DIR) else {
        return true;
    };
    let digest = hippius_mem_core::hex::encode(sha2::Sha256::digest(session_id.as_bytes()));
    let key = digest.get(..32).unwrap_or(&digest);
    let bucket = now
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() / SESSION_REFRESH_WINDOW_SECS);
    let marker = dir.join(format!("{key}-{bucket}"));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&marker)
    {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => return false,
        Err(_) => return true,
    }
    let previous = dir.join(format!("{key}-{}", bucket.saturating_sub(1)));
    if bucket > 0 && std::fs::symlink_metadata(previous).is_ok() {
        let _ = std::fs::remove_file(&marker);
        return false;
    }
    true
}

/// How long [`prune_hook_state`] keeps a hook's per-session file.
pub(crate) const HOOK_STATE_MAX_AGE: std::time::Duration = std::time::Duration::from_hours(7 * 24);

/// The `.hippius-mem/cache` directories the hooks keep per-session files in.
const HOOK_STATE_DIRS: &[&str] = &[
    SESSION_REFRESH_DIR,
    ".hippius-mem/cache/recall-tokens",
    ".hippius-mem/cache/remember-nudge",
    ".hippius-mem/cache/taste-check",
];

/// Delete the hooks' per-session files in `repo` that were last written more
/// than `max_age` ago, so the cache does not grow with every session. Only
/// regular files directly in [`HOOK_STATE_DIRS`] are touched, never through a
/// link. A session older than `max_age` that is still running at worst asks
/// for a recall or shows its nudge again. Best-effort.
pub(crate) fn prune_hook_state(repo: &Path, max_age: std::time::Duration) {
    let now = std::time::SystemTime::now();
    for dir in HOOK_STATE_DIRS {
        if super::atomic::check_dir_within(repo, dir).is_err() {
            continue;
        }
        let path = repo.join(dir);
        if std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink()) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&path) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let stale = meta
                .modified()
                .ok()
                .and_then(|modified| now.duration_since(modified).ok())
                .is_some_and(|age| age > max_age);
            if meta.file_type().is_file() && stale {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

/// The shim `init` writes at `spec.command_path`: it finds the installed
/// binary and hands the hook's stdin to `hippius-mem hook run <name>`.
///
/// It does nothing (exit 0, the edit or stop goes ahead) when no binary is
/// found, or when the binary predates `hook run`: without the binary there is
/// no memory server to recall from, so a gate could never be opened. The
/// session-brief shim says so at session start in the second case, because a
/// teammate who pulled shims onto an old binary would otherwise lose the
/// hooks with no sign.
///
/// `set` is recorded in the header. Changing anything else in this text makes
/// every installed shim read as edited: add the old text's hashes to
/// `legacy_hooks.rs` when you do.
fn shim_body(spec: &HookSpec, set: u32) -> String {
    let name = spec.name;
    let unsupported = if name == "session-brief" {
        "if ! \"$bin\" hook supports session-brief >/dev/null 2>&1; then\n  \
         printf '%s\\n' '{\"hookSpecificOutput\":{\"hookEventName\":\"SessionStart\",\
         \"additionalContext\":\"[hippius-mem] The installed hippius-mem is older than the hooks \
         in this repository, so they are not running. Tell the user to upgrade hippius-mem \
         (re-run its installer).\"}}'\n  exit 0\nfi\n"
            .to_owned()
    } else {
        format!("\"$bin\" hook supports {name} >/dev/null 2>&1 || exit 0\n")
    };
    format!(
        "#!/usr/bin/env bash\n\
         # hippius-mem hook shim (set {set}): runs the `{name}` hook that ships inside\n\
         # the installed hippius-mem binary, so upgrading hippius-mem upgrades this\n\
         # hook. Written by `hippius-mem init`. Does nothing when hippius-mem is not\n\
         # installed. An edited copy is left alone and no longer upgraded.\n\
         hook_dir=\"$(cd \"$(dirname \"${{BASH_SOURCE[0]:-}}\")\" && pwd -P 2>/dev/null || echo \"\")\"\n\
         [[ -n \"$hook_dir\" ]] || exit 0\n\
         repo_root=\"$(cd \"$hook_dir/../..\" && pwd -P 2>/dev/null || echo \"\")\"\n\
         [[ -n \"$repo_root\" ]] || exit 0\n\
         bin=\"$(command -v hippius-mem 2>/dev/null || true)\"\n\
         if [[ -z \"$bin\" ]]; then\n  \
         for candidate in \"${{HOME:-}}/.local/bin/hippius-mem\" \\\n    \
         \"${{CARGO_HOME:-${{HOME:-}}/.cargo}}/bin/hippius-mem\" \\\n    \
         /opt/homebrew/bin/hippius-mem /usr/local/bin/hippius-mem; do\n    \
         if [[ -x \"$candidate\" ]]; then\n      bin=\"$candidate\"\n      break\n    fi\n  \
         done\nfi\n\
         [[ -n \"$bin\" ]] || exit 0\n\
         {unsupported}\
         HIPPIUS_MEM_HOOK_REPO_ROOT=\"$repo_root\" exec \"$bin\" hook run {name}\n"
    )
}

/// What the file at a hook's `command_path` is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScriptKind {
    /// No file.
    Absent,
    /// A shim this binary writes, of hook set `set`.
    Shim { set: u32 },
    /// A full script a release before shims wrote, byte for byte (see
    /// `legacy_hooks.rs`). `set` is the lowest hook set that shipped it.
    Legacy { set: u32 },
    /// Anything else: a script or shim the user edited, or one from a
    /// release this binary does not know. Never rewritten outside `init`.
    Foreign,
}

/// Classify the file at `spec.command_path` in `repo`. CRLF line endings (a
/// `core.autocrlf` checkout) are read as LF.
fn classify_script(repo: &Path, spec: &HookSpec) -> anyhow::Result<ScriptKind> {
    let Some(bytes) = super::atomic::read_bytes_within(repo, spec.command_path)? else {
        return Ok(ScriptKind::Absent);
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return Ok(ScriptKind::Foreign);
    };
    let text = text.replace("\r\n", "\n");
    if let Some(set) = (spec.since_set.max(2)..=HOOK_SET).find(|&set| text == shim_body(spec, set))
    {
        return Ok(ScriptKind::Shim { set });
    }
    let digest = hippius_mem_core::hex::encode(sha2::Sha256::digest(text.as_bytes()));
    Ok(super::legacy_hooks::LEGACY_SCRIPTS
        .iter()
        .find(|legacy| legacy.name == spec.name && legacy.sha256 == digest)
        .map_or(ScriptKind::Foreign, |legacy| ScriptKind::Legacy {
            set: legacy.set,
        }))
}

/// What [`upgrade_hooks`] changed.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct HookUpgrade {
    /// Full scripts from an earlier release replaced by shims.
    pub(crate) migrated: usize,
    /// Hooks installed because this binary's hook set is newer than the one
    /// the repository was offered.
    pub(crate) added: usize,
    /// Shims of an older hook set rewritten to record the current one.
    pub(crate) restamped: usize,
    /// Registrations written by an earlier release (a bare relative command,
    /// or the edit gate under its old matcher) rewritten to the current form.
    pub(crate) reregistered: usize,
}

impl HookUpgrade {
    /// Whether anything was written.
    pub(crate) fn changed(&self) -> bool {
        self.migrated + self.added + self.restamped + self.reregistered > 0
    }
}

/// Bring a provisioned repository's hooks up to this binary, without `init`
/// and without overturning a choice the user made:
///
/// - a full script a release before shims wrote, unedited, becomes a shim;
/// - a hook newer than the hook set the repository was offered is installed
///   (shim and registration);
/// - a registration exactly as an earlier release wrote it is rewritten to
///   the current command and matcher (see [`reregister_old_entries`]);
/// - a script, shim or registration the user edited is left as it is, and a
///   hook the user removed stays removed.
///
/// The set a repository was offered is the highest its files prove: a shim's
/// recorded set, the lowest set that shipped a legacy script, and the
/// `since_set` of any other hook that is installed or registered. A repository
/// with no hippius-mem hook at all (`init --no-hooks`, or never provisioned)
/// is left alone.
///
/// # Errors
///
/// Returns an error if `settings.json` does not load, `.claude` is a link out
/// of the repository, or a file cannot be read or written. Nothing is written
/// when `settings.json` does not load.
pub(crate) fn upgrade_hooks(repo: &Path) -> anyhow::Result<HookUpgrade> {
    let path = settings_path(repo, false)?;
    let original = load_settings_text(repo, &path)?;
    let mut settings = parse_settings(&path, original.as_deref())?;
    let mut kinds = Vec::with_capacity(HOOKS.len());
    let mut offered: Option<u32> = None;
    for spec in HOOKS {
        let kind = classify_script(repo, spec)?;
        let registered = command_references(&settings, spec.command_path);
        let proves = match kind {
            ScriptKind::Shim { set } | ScriptKind::Legacy { set } => Some(set.max(spec.since_set)),
            ScriptKind::Foreign => Some(spec.since_set),
            ScriptKind::Absent => registered.then_some(spec.since_set),
        };
        offered = offered.max(proves);
        kinds.push((kind, registered));
    }
    let mut report = HookUpgrade::default();
    let Some(offered) = offered else {
        return Ok(report);
    };
    let mut register = Vec::new();
    for (spec, (kind, registered)) in HOOKS.iter().zip(kinds) {
        match kind {
            ScriptKind::Legacy { .. } => report.migrated += 1,
            ScriptKind::Shim { set } if set < HOOK_SET && offered < HOOK_SET => {
                report.restamped += 1;
            }
            ScriptKind::Absent if !registered && spec.since_set > offered => {
                report.added += 1;
                register.push(spec);
            }
            ScriptKind::Shim { .. } | ScriptKind::Foreign | ScriptKind::Absent => continue,
        }
        write_shim(repo, spec)?;
    }
    report.reregistered = reregister_old_entries(&mut settings);
    let folded = fold_duplicate_entries(&mut settings);
    report.reregistered += folded;
    for spec in &register {
        register_one(&mut settings, spec)?;
    }
    if !register.is_empty() || folded > 0 {
        // A structural change: the file is re-serialized (key order follows
        // serde_json's map). Duplicates only exist after an earlier release's
        // `init` already rewrote the file the same way.
        write_settings(&settings_path(repo, true)?, &settings)?;
    } else if report.reregistered > 0 {
        // Only command and matcher strings changed: edit those literals in
        // the file's bytes, so key order, formatting and everything else stay.
        let migration = original
            .as_deref()
            .map(|text| migrate_literals(&path, text, &settings));
        match migration {
            Some(Migration {
                text,
                applied,
                complete,
            }) => {
                if applied > 0 {
                    super::atomic::atomic_write(&settings_path(repo, true)?, text.as_bytes())?;
                }
                report.reregistered = applied;
                if !complete {
                    warn_unmigrated_once(repo, &path, &text);
                }
            }
            None => report.reregistered = 0,
        }
    }
    Ok(report)
}

/// The outcome of [`migrate_literals`].
struct Migration {
    /// The settings text with every safe replacement made.
    text: String,
    /// How many literals were replaced.
    applied: usize,
    /// Whether `text` parses to exactly the settings meant.
    complete: bool,
}

/// Edit, in `text`, each JSON string literal an earlier release wrote for one
/// of our registrations (a bare command path, or the old edit-gate matcher,
/// in any escaping, such as `\/`) into the current one, one occurrence at a
/// time. An occurrence is replaced only when the file then parses closer to
/// `target` (the settings [`reregister_old_entries`] produced), so the same
/// string anywhere else (another key, a note, a user's group) is left as it
/// is. Every other byte is kept.
fn migrate_literals(path: &Path, text: &str, target: &Value) -> Migration {
    let parse = |candidate: &str| parse_settings(path, Some(candidate)).ok();
    let mut current = text.to_owned();
    let mut distance = parse(text).map_or(usize::MAX, |value| value_distance(&value, target));
    let mut applied = 0;
    // From the end, so the ranges still to try keep their offsets.
    for (range, value) in json_string_literals(text).into_iter().rev() {
        let replacement = if value == OLD_PREFLIGHT_MATCHER {
            json!(PREFLIGHT_MATCHER).to_string()
        } else if let Some(spec) = HOOKS.iter().find(|spec| spec.command_path == value) {
            json!(registered_command(spec)).to_string()
        } else {
            continue;
        };
        let (Some(head), Some(tail)) = (current.get(..range.start), current.get(range.end..))
        else {
            continue;
        };
        let candidate = format!("{head}{replacement}{tail}");
        let Some(closer) = parse(&candidate)
            .map(|value| value_distance(&value, target))
            .filter(|d| *d < distance)
        else {
            continue;
        };
        current = candidate;
        distance = closer;
        applied += 1;
    }
    Migration {
        text: current,
        applied,
        complete: distance == 0,
    }
}

/// Every JSON string literal in `text` (keys included): its byte range,
/// quotes included, and its decoded value. `text` is JSON without comments
/// (it parsed), so every quote outside a string opens one.
fn json_string_literals(text: &str) -> Vec<(std::ops::Range<usize>, String)> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(offset) = bytes
        .get(at..)
        .and_then(|rest| rest.iter().position(|b| *b == b'"'))
    {
        let start = at + offset;
        let mut end = start + 1;
        while let Some(byte) = bytes.get(end) {
            match byte {
                b'\\' => end += 2,
                b'"' => break,
                _ => end += 1,
            }
        }
        let end = (end + 1).min(bytes.len());
        if let Some(value) = text
            .get(start..end)
            .and_then(|literal| serde_json::from_str::<String>(literal).ok())
        {
            found.push((start..end, value));
        }
        at = end;
    }
    found
}

/// How many leaves of `value` differ from `target` (a missing or extra
/// object member counts as one).
fn value_distance(value: &Value, target: &Value) -> usize {
    match (value, target) {
        (Value::Object(a), Value::Object(b)) => {
            let shared: usize = a
                .iter()
                .map(|(key, v)| b.get(key).map_or(1, |t| value_distance(v, t)))
                .sum();
            shared + b.keys().filter(|key| !a.contains_key(*key)).count()
        }
        (Value::Array(a), Value::Array(b)) if a.len() == b.len() => {
            a.iter().zip(b).map(|(v, t)| value_distance(v, t)).sum()
        }
        _ => usize::from(value != target),
    }
}

/// Where [`warn_unmigrated_once`] remembers the settings it warned about.
const UNMIGRATED_WARNING: &str = ".hippius-mem/cache/settings-unmigrated";

/// Warn that some of the hook registrations in `text` could not be rewritten
/// in place, once for each content of the file rather than at every session
/// start: the digest of the text last warned about is kept in
/// [`UNMIGRATED_WARNING`].
fn warn_unmigrated_once(repo: &Path, path: &Path, text: &str) {
    let digest = hippius_mem_core::hex::encode(sha2::Sha256::digest(text.as_bytes()));
    if super::atomic::read_within(repo, UNMIGRATED_WARNING)
        .ok()
        .flatten()
        .is_some_and(|seen| seen.trim() == digest)
    {
        return;
    }
    tracing::warn!(
        "{}: some hook registrations could not be rewritten in place and were left as they \
         are (they still run from the repository root); `hippius-mem init` rewrites them",
        path.display()
    );
    if let Ok(dir) = super::atomic::ensure_dir_within(repo, ".hippius-mem/cache") {
        let _ = super::atomic::atomic_write(&dir.join("settings-unmigrated"), digest.as_bytes());
    }
}

/// Drop a registration of one of our current commands that repeats, field
/// for field, one already kept in the same event under the same matcher (and
/// a group left empty by that), so the file an earlier release's `init`
/// doubled settles at one of each. A copy under another matcher, or with any
/// other field changed, is the user's and stays. Returns how many entries
/// were dropped. Idempotent.
fn fold_duplicate_entries(settings: &mut Value) -> usize {
    let ours: Vec<String> = HOOKS.iter().map(registered_command).collect();
    let mut dropped = 0;
    let Some(events) = settings.get_mut("hooks").and_then(Value::as_object_mut) else {
        return 0;
    };
    for groups in events.values_mut().filter_map(Value::as_array_mut) {
        let mut seen: Vec<(Option<Value>, Value)> = Vec::new();
        groups.retain_mut(|group| {
            let matcher = group.get("matcher").cloned();
            let Some(entries) = group.get_mut("hooks").and_then(Value::as_array_mut) else {
                return true;
            };
            let before = entries.len();
            entries.retain(|entry| {
                let Some(command) = entry.get("command").and_then(Value::as_str) else {
                    return true;
                };
                if !ours.iter().any(|c| c == command) {
                    return true;
                }
                if seen.iter().any(|(m, e)| *m == matcher && e == entry) {
                    return false;
                }
                seen.push((matcher.clone(), entry.clone()));
                true
            });
            dropped += before - entries.len();
            !(entries.is_empty() && before > 0)
        });
    }
    dropped
}

/// Rewrite the registrations an earlier release wrote, in place, and return
/// how many changed:
///
/// - a `command` exactly equal to a hook's bare `.claude/hooks/<name>.sh`
///   becomes [`registered_command`], keeping the entry's position and every
///   other field;
/// - the edit gate's entry, when it is alone in a group whose matcher is
///   exactly [`OLD_PREFLIGHT_MATCHER`], gets [`PREFLIGHT_MATCHER`].
///
/// Anything else is the user's (a wrapped or absolute command, a group shared
/// with another tool's hooks) and is left alone. Idempotent.
fn reregister_old_entries(settings: &mut Value) -> usize {
    let mut changed = 0;
    let Some(events) = settings.get_mut("hooks").and_then(Value::as_object_mut) else {
        return 0;
    };
    for groups in events.values_mut().filter_map(Value::as_array_mut) {
        for group in groups.iter_mut() {
            let Some(entries) = group.get_mut("hooks").and_then(Value::as_array_mut) else {
                continue;
            };
            for entry in entries.iter_mut() {
                let Some(spec) = entry
                    .get("command")
                    .and_then(Value::as_str)
                    .and_then(|command| HOOKS.iter().find(|spec| spec.command_path == command))
                else {
                    continue;
                };
                if let Some(object) = entry.as_object_mut() {
                    object.insert("command".to_owned(), json!(registered_command(spec)));
                    changed += 1;
                }
            }
            let preflight = registered_command(&HOOKS[0]);
            let ours_alone = entries.len() == 1
                && entries[0].get("command").and_then(Value::as_str) == Some(preflight.as_str());
            if ours_alone
                && group_matches(group, Some(OLD_PREFLIGHT_MATCHER))
                && let Some(object) = group.as_object_mut()
            {
                object.insert("matcher".to_owned(), json!(PREFLIGHT_MATCHER));
                changed += 1;
            }
        }
    }
    changed
}

/// Write the six hook shims into `<repo>/.claude/hooks/`, each owner-executable,
/// replacing whatever is there, and plant the Grok doubled-path shim (see
/// module docs). `init` only: it is the user asking for hippius-mem's hooks.
///
/// # Errors
///
/// Returns an error if a hook directory cannot be created (or is a link out of
/// the repository) or a script cannot be written.
pub(crate) fn install_hook_scripts(repo: &Path) -> anyhow::Result<()> {
    for spec in HOOKS {
        write_shim(repo, spec)?;
    }
    install_grok_hook_path_shim(repo)
}

/// Merge all six hook entries into `<repo>/.claude/settings.json`, creating the
/// file when absent and preserving every unrelated entry (e.g. another tool's
/// own hooks).
///
/// Concurrency: this is a read-merge-rename with NO lock. Two concurrent
/// hippius-mem boots are benign — both merge to byte-identical content and the
/// atomic rename just replays the same bytes — but a concurrent THIRD-PARTY
/// `settings.json` write that lands inside the read-to-rename window is
/// discarded by whichever rename finishes last. Accepted residual: the window
/// is milliseconds wide, our writes happen only at boot/init, and third-party
/// settings edits are rare interactive events.
///
/// # Errors
///
/// Returns an error if the settings directory cannot be created (or is a link
/// out of the repository), the existing file is not valid JSON, or the merged
/// file cannot be written.
pub(crate) fn register_hooks_in_settings(repo: &Path) -> anyhow::Result<()> {
    let path = settings_path(repo, true)?;
    let mut settings = load_settings(repo, &path)?;
    for spec in HOOKS {
        register_one(&mut settings, spec)?;
    }
    write_settings(&path, &settings)?;
    register_antigravity_hooks(repo)
}

/// Remove the six hook scripts and their `settings.json` / `.agents/hooks.json`
/// entries. Used by `init --uninstall`; a missing script or settings file is a
/// no-op.
///
/// Every file is loaded before anything is deleted, so a settings file that
/// does not parse stops the uninstall with nothing removed.
///
/// # Errors
///
/// Returns an error if `.claude` or `.claude/hooks` is a link out of the
/// repository, a present script cannot be removed, or the settings file cannot
/// be parsed or rewritten.
pub(crate) fn unregister_hooks(repo: &Path) -> anyhow::Result<()> {
    super::atomic::check_dir_within(repo, ".claude/hooks")?;
    super::atomic::check_dir_within(repo, ".claude/.claude")?;
    super::atomic::check_file_within(repo, ".claude/settings.json")?;
    super::atomic::check_dir_within(repo, ".agents")?;
    super::atomic::check_file_within(repo, ANTIGRAVITY_HOOKS_PATH)?;
    let path = settings_path(repo, false)?;
    let settings = if std::fs::symlink_metadata(&path).is_ok() {
        Some(load_settings(repo, &path)?)
    } else {
        None
    };
    for spec in HOOKS {
        let path = repo.join(spec.command_path);
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("removing {} failed", path.display())),
        }
    }
    remove_grok_hook_path_shim(repo)?;
    unregister_antigravity_hooks(repo)?;
    let Some(mut settings) = settings else {
        return Ok(());
    };
    for spec in HOOKS {
        if let Some(events) = settings
            .get_mut("hooks")
            .and_then(|h| h.get_mut(spec.event.key()))
            .and_then(Value::as_array_mut)
        {
            sweep_command(events, spec.command_path);
        }
    }
    write_settings(&path, &settings)
}

/// Relative path to the Antigravity workspace hooks file.
const ANTIGRAVITY_HOOKS_PATH: &str = ".agents/hooks.json";
/// Top-level hook name owned by hippius-mem inside `.agents/hooks.json`.
const ANTIGRAVITY_HOOK_KEY: &str = "hippius-mem";

/// Merge the `hippius-mem` recall-gate and token-writer hooks into
/// `<repo>/.agents/hooks.json` for Antigravity (`agy` / Antigravity IDE),
/// preserving any unrelated top-level hook entries.
///
/// Antigravity runs hook commands with cwd set to the directory containing
/// `hooks.json` (`.agents/`), so the commands point to
/// `../.claude/hooks/hippius-mem-*.sh`.
fn register_antigravity_hooks(repo: &Path) -> anyhow::Result<()> {
    let path = super::atomic::ensure_dir_within(repo, ".agents")?.join("hooks.json");
    let mut root = load_settings(repo, &path)?;
    let obj = root
        .as_object_mut()
        .context(".agents/hooks.json root is not a JSON object")?;
    obj.insert(
        ANTIGRAVITY_HOOK_KEY.to_owned(),
        json!({
            "PreToolUse": [
                {
                    "matcher": "edit_file|write_file|replace_file_content|multi_replace_file_content|write_to_file",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "../.claude/hooks/hippius-mem-recall-preflight.sh"
                        }
                    ]
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "call_mcp_tool|mcp__hippius-mem__recall|hippius-mem__recall",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "../.claude/hooks/hippius-mem-recall-token.sh"
                        }
                    ]
                }
            ]
        }),
    );
    write_settings(&path, &root)
}

/// Remove the `hippius-mem` entry from `<repo>/.agents/hooks.json`. Leaves
/// unrelated hooks intact; leaves a malformed file untouched so uninstall never
/// aborts teardown; removes the file (and empty `.agents/`) when no other hooks
/// remain.
fn unregister_antigravity_hooks(repo: &Path) -> anyhow::Result<()> {
    super::atomic::check_dir_within(repo, ".agents")?;
    let path = repo.join(ANTIGRAVITY_HOOKS_PATH);
    if !path.exists() {
        return Ok(());
    }
    let Ok(mut root) = load_settings(repo, &path) else {
        tracing::debug!(
            path = %path.display(),
            "unregister_hooks: .agents/hooks.json is not valid JSON; leaving it untouched"
        );
        return Ok(());
    };
    let Some(obj) = root.as_object_mut() else {
        return Ok(());
    };
    if obj.remove(ANTIGRAVITY_HOOK_KEY).is_none() {
        return Ok(());
    }
    if obj.is_empty() {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("removing {} failed", path.display())),
        }
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir(parent);
        }
        return Ok(());
    }
    write_settings(&path, &root)
}

/// Grok-compat path: `.claude/settings.json` + command `.claude/hooks/foo.sh`
/// resolves to `<repo>/.claude/.claude/hooks/foo.sh`. See module docs.
#[cfg(unix)]
const GROK_HOOK_SHIM_DIR: &str = ".claude/.claude";
#[cfg(unix)]
const GROK_HOOK_SHIM: &str = ".claude/.claude/hooks";
#[cfg(unix)]
const GROK_HOOK_SHIM_TARGET: &str = "../hooks";

/// Plant `.claude/.claude/hooks` → `../hooks`. Idempotent; leaves a real
/// file or directory at that path alone so init never clobbers unexpected
/// content. `pub(crate)`: also the boot-repair path for a drifted shim
/// (gated by [`HookWiringStatus::shim_drifted`] — never on a stray shim with
/// no installed pairs).
///
/// # Errors
///
/// Returns an error if `.claude/.claude` cannot be created or the symlink at
/// `.claude/.claude/hooks` cannot be inspected, replaced, or created.
#[cfg(unix)]
pub(crate) fn install_grok_hook_path_shim(repo: &Path) -> anyhow::Result<()> {
    let shim = super::atomic::ensure_dir_within(repo, GROK_HOOK_SHIM_DIR)?.join("hooks");
    match std::fs::symlink_metadata(&shim) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let target = std::fs::read_link(&shim)
                .with_context(|| format!("reading {} failed", shim.display()))?;
            if target == Path::new(GROK_HOOK_SHIM_TARGET) {
                return Ok(());
            }
            std::fs::remove_file(&shim)
                .with_context(|| format!("replacing {} failed", shim.display()))?;
        }
        // A real directory may hold user content; leave it. A regular file is
        // the git `core.symlinks=false` / ZIP placeholder (`../hooks` bytes)
        // and can never be a valid hooks dir — replace it.
        Ok(meta) if meta.file_type().is_dir() => return Ok(()),
        Ok(_) => {
            std::fs::remove_file(&shim)
                .with_context(|| format!("replacing {} failed", shim.display()))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| format!("stat {} failed", shim.display()));
        }
    }
    std::os::unix::fs::symlink(GROK_HOOK_SHIM_TARGET, &shim).with_context(|| {
        format!(
            "creating {} -> {GROK_HOOK_SHIM_TARGET} failed",
            shim.display()
        )
    })
}

/// No-op off Unix, where the Grok doubled-path symlink shim does not exist.
///
/// # Errors
///
/// Infallible off Unix; returns `Result` to match the Unix signature.
#[cfg(not(unix))]
pub(crate) fn install_grok_hook_path_shim(_repo: &Path) -> anyhow::Result<()> {
    Ok(())
}

/// Remove the Grok doubled-path shim when it is our `../hooks` symlink.
/// A foreign symlink or a real directory is left alone.
#[cfg(unix)]
fn remove_grok_hook_path_shim(repo: &Path) -> anyhow::Result<()> {
    super::atomic::check_dir_within(repo, GROK_HOOK_SHIM_DIR)?;
    let shim = repo.join(GROK_HOOK_SHIM);
    match std::fs::symlink_metadata(&shim) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let target = std::fs::read_link(&shim)
                .with_context(|| format!("reading {} failed", shim.display()))?;
            if target == Path::new(GROK_HOOK_SHIM_TARGET) {
                std::fs::remove_file(&shim)
                    .with_context(|| format!("removing {} failed", shim.display()))?;
            }
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| format!("stat {} failed", shim.display()));
        }
    }
    // Best-effort: drop the wrapper dir if we emptied it.
    let _ = std::fs::remove_dir(repo.join(GROK_HOOK_SHIM_DIR));
    Ok(())
}

#[cfg(not(unix))]
fn remove_grok_hook_path_shim(_repo: &Path) -> anyhow::Result<()> {
    Ok(())
}

/// One hook PAIR's on-disk state. A pair is a script file under
/// `.claude/hooks/` plus the `settings.json` registration referencing it.
///
/// The pair is the unit of user consent for boot-time repair (see
/// `super::provision_on_serve`): one present half is evidence the user has —
/// and wants — this hook, so the missing half is drift worth repairing; a pair
/// whose halves are BOTH absent was removed (or never installed) deliberately,
/// and boot must not overturn that standing choice, even while it repairs a
/// sibling pair. This per-pair rule replaced an all-five completeness check
/// that rewrote every script and registration whenever any single piece was
/// missing — clobbering user-patched scripts and forcing all-or-nothing
/// adoption of the hook set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PairState {
    /// Script file present AND a registration references it. Healthy even when
    /// the script's CONTENT differs from the canonical body: a patched script
    /// is the user's own, and repair never rewrites an existing file.
    Healthy,
    /// Script file present, no registration references it. Broken: repair adds
    /// ONLY this pair's registration.
    ScriptOnly,
    /// A registration references the script but its file is absent. Broken:
    /// repair installs ONLY this pair's script.
    RegistrationOnly,
    /// Neither half present: a respected user choice, never repaired.
    Absent,
}

/// Snapshot of a repo's on-disk hook wiring, taken by boot-time self-heal
/// (`super::provision_on_serve`) to decide which pairs — if any — to repair.
pub(crate) struct HookWiringStatus {
    /// One [`PairState`] per [`HOOKS`] entry, in the same order.
    pairs: Vec<PairState>,
    /// Whether the Grok doubled-path shim is in a state `install_hook_scripts`
    /// would leave untouched (our symlink, or a real directory it refuses to
    /// clobber). Always `true` off Unix, where the shim does not exist.
    shim_healthy: bool,
    /// The read/parse error for an EXISTING `.claude/settings.json` that could
    /// not be loaded, or `None` when the file is absent, empty, or valid JSON.
    /// While this is `Some`, registration presence is unknowable, so every
    /// [`pairs`](Self::pairs) entry reads as if unregistered — callers MUST
    /// check this first and skip repair entirely (one warn, zero writes)
    /// rather than "repairing" against a state the probe could not see.
    settings_error: Option<String>,
}

impl HookWiringStatus {
    /// The error that prevented `.claude/settings.json` from being loaded, if
    /// any. `Some` means repair must be skipped — see the field doc.
    pub(crate) fn settings_error(&self) -> Option<&str> {
        self.settings_error.as_deref()
    }

    /// Whether any pair has at least one half installed.
    ///
    /// This is the consent line for shim repair: the shim is deliberately NOT
    /// evidence on its own — it never exists without the scripts `init` plants
    /// alongside it, and a stray symlink or placeholder is not consent.
    fn has_installed_pairs(&self) -> bool {
        self.pairs.iter().any(|state| match state {
            PairState::Healthy | PairState::ScriptOnly | PairState::RegistrationOnly => true,
            PairState::Absent => false,
        })
    }

    /// Whether the Grok shim needs a repair: it is in a state install would
    /// change AND at least one pair exists to justify touching it (see
    /// [`has_installed_pairs`](Self::has_installed_pairs)). A real directory
    /// at the shim path counts healthy — install leaves it alone, so a repair
    /// could never converge and would warn forever.
    pub(crate) fn shim_drifted(&self) -> bool {
        !self.shim_healthy && self.has_installed_pairs()
    }

    /// Whether anything is worth repairing: a broken pair, or a drifted shim.
    /// All-absent (a `--no-hooks` or fully-removed wiring) and all-healthy
    /// repos both read `false` — boot writes nothing in either.
    pub(crate) fn needs_repair(&self) -> bool {
        self.pairs.iter().any(|state| match state {
            PairState::ScriptOnly | PairState::RegistrationOnly => true,
            PairState::Healthy | PairState::Absent => false,
        }) || self.shim_drifted()
    }
}

/// Probe `repo`'s hook wiring without writing anything. Best-effort and
/// infallible: an absent script or settings file reads as that half missing,
/// and an EXISTING-but-unloadable settings file is reported via
/// [`HookWiringStatus::settings_error`] so the caller skips repair instead of
/// acting on registrations the probe could not see.
pub(crate) fn probe_hook_wiring(repo: &Path) -> HookWiringStatus {
    let (settings, settings_error) = match load_settings(repo, &repo.join(".claude/settings.json"))
    {
        Ok(settings) => (Some(settings), None),
        // `{err:#}` (anyhow alternate) keeps the context chain, which names
        // the file — the caller's warn must be actionable.
        Err(err) => (None, Some(format!("{err:#}"))),
    };
    let pairs = HOOKS
        .iter()
        .map(|spec| {
            let script = repo.join(spec.command_path).is_file();
            let registered = settings
                .as_ref()
                .is_some_and(|settings| command_references(settings, spec.command_path));
            match (script, registered) {
                (true, true) => PairState::Healthy,
                (true, false) => PairState::ScriptOnly,
                (false, true) => PairState::RegistrationOnly,
                (false, false) => PairState::Absent,
            }
        })
        .collect();
    HookWiringStatus {
        pairs,
        shim_healthy: grok_hook_shim_healthy(repo),
        settings_error,
    }
}

/// The repo-relative paths of the hook files installed in `repo` that are not
/// a shim this binary writes, in [`HOOKS`] order.
///
/// A file that is absent is not listed: an absent hook was never installed or
/// was removed on purpose (see [`PairState::Absent`]). A listed file is a full
/// script from a release before shims, or one the user edited; [`upgrade_hooks`]
/// replaces the first kind by itself, so what stays listed after a session has
/// started in the repository is the user's own. Writes nothing.
///
/// # Errors
///
/// Returns an error if an existing script cannot be read.
pub(crate) fn scripts_differing_from_binary(repo: &Path) -> anyhow::Result<Vec<&'static str>> {
    let mut differing = Vec::new();
    for spec in HOOKS {
        match classify_script(repo, spec)? {
            ScriptKind::Legacy { .. } | ScriptKind::Foreign => differing.push(spec.command_path),
            ScriptKind::Absent | ScriptKind::Shim { .. } => {}
        }
    }
    Ok(differing)
}

/// The load error for an EXISTING `<repo>/.claude/settings.json`, or `None`
/// when the file is absent, empty, or valid JSON — auto-init's preflight
/// refuses on `Some` (it would otherwise fail mid-provisioning, after the
/// instruction blocks were already written).
pub(crate) fn settings_json_error(repo: &Path) -> Option<String> {
    if let Err(err) = load_settings(repo, &repo.join(".claude/settings.json")) {
        return Some(format!("{err:#}"));
    }
    let agy_path = repo.join(ANTIGRAVITY_HOOKS_PATH);
    if agy_path.exists() {
        match load_settings(repo, &agy_path) {
            Err(err) => return Some(format!("{err:#}")),
            Ok(val) if !val.is_object() => {
                return Some(format!("{} root is not a JSON object", agy_path.display()));
            }
            Ok(_) => {}
        }
    }
    None
}

/// Whether ANY registration in `settings` — any event, any matcher group —
/// has a command string CONTAINING `command_path`.
///
/// Substring, not equality, on purpose: users legitimately customize a
/// registration — wrap it in env assignments (`FOO=1 .claude/hooks/x.sh`),
/// absolutize the path (which still ends in `.claude/hooks/<name>.sh`), or
/// move it under another matcher or event — and every one of those still RUNS
/// the pair's script. Reading such an entry as "unregistered" would append the
/// canonical entry alongside it and run the hook twice per event. The
/// uninstall sweep ([`sweep_command`]) deliberately stays exact-match: it
/// removes only entries we wrote, never a user's customized variant.
fn command_references(settings: &Value, command_path: &str) -> bool {
    settings
        .get("hooks")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(serde_json::Map::values)
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(|group| group.get("hooks").and_then(Value::as_array))
        .flatten()
        .any(|entry| {
            entry
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(|command| command.contains(command_path))
        })
}

/// Install the script files of `RegistrationOnly` pairs — a registration
/// references the script but its file is absent — and NOTHING else. Returns
/// how many scripts were installed.
///
/// Additive-only by contract (see [`PairState`]): an existing script file,
/// patched or pristine, belongs to the user and is never rewritten, so the
/// absence re-check below is a hard gate, not an optimization.
///
/// # Errors
///
/// Returns an error if a hook directory cannot be created or a script cannot
/// be written; scripts already installed stay installed.
pub(crate) fn repair_missing_scripts(
    repo: &Path,
    status: &HookWiringStatus,
) -> anyhow::Result<usize> {
    let mut installed = 0;
    for (spec, state) in HOOKS.iter().zip(status.pairs.iter()) {
        let PairState::RegistrationOnly = state else {
            continue;
        };
        let path = repo.join(spec.command_path);
        // Re-checked here (not only in the probe) so a script that appeared
        // since — a concurrent boot's repair, a user's paste — is never
        // replaced: additive-only means the write happens only into absence.
        if path.exists() {
            continue;
        }
        write_shim(repo, spec)?;
        installed += 1;
    }
    Ok(installed)
}

/// Merge the registrations of `ScriptOnly` pairs — script present, nothing in
/// `settings.json` referencing it — and NOTHING else. Returns how many
/// registrations were added.
///
/// Skips the settings write entirely when no pair needs one, so a boot with
/// only script-side repairs never rewrites (or creates) `settings.json`.
///
/// # Errors
///
/// Returns an error if the settings file cannot be loaded or the merged file
/// cannot be written. Callers should have checked
/// [`HookWiringStatus::settings_error`] first, so a load failure here is a
/// race, not the expected path.
pub(crate) fn repair_missing_registrations(
    repo: &Path,
    status: &HookWiringStatus,
) -> anyhow::Result<usize> {
    let broken: Vec<&HookSpec> = HOOKS
        .iter()
        .zip(status.pairs.iter())
        .filter_map(|(spec, state)| match state {
            PairState::ScriptOnly => Some(spec),
            PairState::Healthy | PairState::RegistrationOnly | PairState::Absent => None,
        })
        .collect();
    if broken.is_empty() {
        return Ok(0);
    }
    let path = settings_path(repo, true)?;
    let mut settings = load_settings(repo, &path)?;
    for spec in &broken {
        register_one(&mut settings, spec)?;
    }
    write_settings(&path, &settings)?;
    Ok(broken.len())
}

/// Whether the Grok doubled-path shim is in a state
/// [`install_grok_hook_path_shim`] would leave untouched. The dispositions
/// MUST mirror that function's exactly: anything install would change (a
/// missing shim, a wrong-target symlink, the `core.symlinks=false`
/// regular-file placeholder) reads as drift so a repair converges in one
/// pass, and anything install leaves alone (our symlink, a user's real
/// directory) reads as healthy so boot never attempts a repair that cannot
/// converge.
#[cfg(unix)]
fn grok_hook_shim_healthy(repo: &Path) -> bool {
    let shim = repo.join(GROK_HOOK_SHIM);
    match std::fs::symlink_metadata(&shim) {
        Ok(meta) if meta.file_type().is_symlink() => {
            std::fs::read_link(&shim).is_ok_and(|target| target == Path::new(GROK_HOOK_SHIM_TARGET))
        }
        Ok(meta) if meta.file_type().is_dir() => true,
        // Everything else is a state install would act on: a regular-file
        // placeholder, a missing shim (the common drift), or an unreadable
        // path — the probe reports drift for all of them.
        Ok(_) | Err(_) => false,
    }
}

#[cfg(not(unix))]
fn grok_hook_shim_healthy(_repo: &Path) -> bool {
    true
}

/// Read and parse `settings.json`, treating absent-or-empty as `{}`.
fn load_settings(repo: &Path, path: &Path) -> anyhow::Result<Value> {
    parse_settings(path, load_settings_text(repo, path)?.as_deref())
}

/// The text of the settings file at `path` (inside `repo`), read without
/// following a link out of the repository (see
/// [`super::atomic::read_within`]); `None` when it does not exist.
fn load_settings_text(repo: &Path, path: &Path) -> anyhow::Result<Option<String>> {
    let rel = path
        .strip_prefix(repo)
        .ok()
        .and_then(Path::to_str)
        .ok_or_else(|| anyhow::anyhow!("{} is not inside {}", path.display(), repo.display()))?;
    super::atomic::read_within(repo, rel)
}

/// Parse settings text; absent or blank reads as `{}`.
fn parse_settings(path: &Path, text: Option<&str>) -> anyhow::Result<Value> {
    match text {
        Some(s) if !s.trim().is_empty() => {
            serde_json::from_str(s).with_context(|| format!("{} is not valid JSON", path.display()))
        }
        _ => Ok(json!({})),
    }
}

/// Pretty-print `settings` back to `path` with a trailing newline, atomically.
///
/// Routed through [`super::atomic::atomic_write`] so a symlink planted at
/// `.claude/settings.json` cannot redirect the merged-hooks write (CWE-59/377).
fn write_settings(path: &Path, settings: &Value) -> anyhow::Result<()> {
    let body =
        serde_json::to_string_pretty(settings).context("serializing settings.json failed")?;
    super::atomic::atomic_write(path, format!("{body}\n").as_bytes())
}

/// Merge one hook spec into `settings`, replacing any prior entry for the same
/// command so a re-run is idempotent and a moved path leaves no stale reference.
fn register_one(settings: &mut Value, spec: &HookSpec) -> anyhow::Result<()> {
    let events = ensure_events(settings, spec.event)?;
    sweep_command(events, spec.command_path);

    let entry = json!({ "type": "command", "command": registered_command(spec) });
    if let Some(group) = events.iter_mut().find(|g| group_matches(g, spec.matcher)) {
        if let Some(inner) = group.get_mut("hooks").and_then(Value::as_array_mut) {
            inner.push(entry);
        }
        return Ok(());
    }
    events.push(new_group(spec.matcher, entry));
    Ok(())
}

/// Ensure `settings.hooks.<event>` is an array and return a mutable handle to it.
fn ensure_events(settings: &mut Value, event: HookEvent) -> anyhow::Result<&mut Vec<Value>> {
    let root = settings
        .as_object_mut()
        .context("settings.json root is not a JSON object")?;
    let hooks = root.entry("hooks").or_insert_with(|| json!({}));
    let hooks = hooks
        .as_object_mut()
        .context("settings.json `hooks` is not a JSON object")?;
    let events = hooks.entry(event.key()).or_insert_with(|| json!([]));
    events
        .as_array_mut()
        .context("settings.json hook-event value is not a JSON array")
}

/// Drop every entry we wrote for `command_path` (the current anchored command
/// or an earlier release's bare relative one) from all groups, then discard any
/// group left with an empty `hooks` array (avoids `{matcher, hooks: []}`
/// litter). A command the user changed is not ours and stays.
fn sweep_command(events: &mut Vec<Value>, command_path: &str) {
    let anchored = anchored_command(command_path);
    for group in events.iter_mut() {
        if let Some(inner) = group.get_mut("hooks").and_then(Value::as_array_mut) {
            inner.retain(|e| {
                e.get("command")
                    .and_then(Value::as_str)
                    .is_none_or(|command| command != command_path && command != anchored)
            });
        }
    }
    events.retain(|g| {
        g.get("hooks")
            .and_then(Value::as_array)
            .is_none_or(|a| !a.is_empty())
    });
}

/// Whether `group`'s `matcher` field equals `matcher` (both absent counts as a
/// match — that is how the `Stop` groups, which carry no matcher, are found).
fn group_matches(group: &Value, matcher: Option<&str>) -> bool {
    group.get("matcher").and_then(Value::as_str) == matcher
}

/// Build a fresh matcher-group holding `entry`, omitting `matcher` when `None`.
fn new_group(matcher: Option<&str>, entry: Value) -> Value {
    let mut group = serde_json::Map::new();
    if let Some(pattern) = matcher {
        group.insert("matcher".to_string(), json!(pattern));
    }
    // `Value::Array(vec![entry])` moves `entry`; `json!([entry])` would only
    // borrow it, leaving the by-value parameter needlessly un-consumed.
    group.insert("hooks".to_string(), Value::Array(vec![entry]));
    Value::Object(group)
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests assert success of Result-returning filesystem/JSON steps"
    )]

    use std::path::Path;

    use serde_json::{Value, json};
    use tempfile::TempDir;

    use super::{
        HOOK_SET, HOOKS, HookEvent, HookSpec, HookUpgrade, OLD_PREFLIGHT_MATCHER,
        PREFLIGHT_MATCHER, PairState, SESSION_REFRESH_WINDOW_SECS, ScriptKind, UNMIGRATED_WARNING,
        claim_session_refresh, claim_session_refresh_at, classify_script, ensure_events,
        hook_names, hook_script, install_hook_scripts, normalized_script_body, probe_hook_wiring,
        register_hooks_in_settings, registered_command, repair_missing_registrations,
        repair_missing_scripts, runs_at_session_start, scripts_differing_from_binary,
        settings_json_error, sweep_command, unregister_hooks, upgrade_hooks, warn_unmigrated_once,
        write_settings,
    };

    /// Put the hooks' full scripts where the shims are. The tests that run a
    /// hook as an agent host would (through Grok's doubled path, from
    /// Antigravity's `.agents/`) put a stub `hippius-mem` on `PATH`, which a
    /// shim would hand the hook to; the script's own behaviour is their
    /// subject. The shim-to-binary path is tested in `tests/integration`.
    fn install_full_scripts(repo: &Path) {
        for spec in HOOKS {
            std::fs::write(
                repo.join(spec.command_path),
                normalized_script_body(spec).as_bytes(),
            )
            .expect("write full script");
        }
    }

    fn legacy(repo: &Path, spec_name: &str, body: &str) {
        let spec = HOOKS.iter().find(|s| s.name == spec_name).expect("hook");
        let path = repo.join(spec.command_path);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(path, body).expect("write legacy script");
    }

    fn kind(repo: &Path, spec_name: &str) -> ScriptKind {
        let spec = HOOKS.iter().find(|s| s.name == spec_name).expect("hook");
        classify_script(repo, spec).expect("classify")
    }

    const V011_RECALL_TOKEN: &str =
        include_str!("../../tests/fixtures/legacy_hooks/v0.11.0-recall-token.sh");
    const V011_REMEMBER_NUDGE: &str =
        include_str!("../../tests/fixtures/legacy_hooks/v0.11.0-remember-nudge.sh");
    const V012_TASTE_CHECK: &str =
        include_str!("../../tests/fixtures/legacy_hooks/v0.12.0-taste-check.sh");

    #[test]
    fn init_writes_shims_that_name_their_hook_and_the_current_set() {
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install");
        for spec in HOOKS {
            assert_eq!(
                classify_script(tmp.path(), spec).expect("classify"),
                ScriptKind::Shim { set: HOOK_SET },
                "{}",
                spec.name
            );
            let body = std::fs::read_to_string(tmp.path().join(spec.command_path)).expect("read");
            assert!(
                body.ends_with(&format!("hook run {}\n", spec.name)),
                "{body}"
            );
            assert!(body.len() < 2048, "a shim holds no hook logic");
        }
        assert!(
            scripts_differing_from_binary(tmp.path())
                .expect("compare")
                .is_empty()
        );
    }

    #[test]
    fn every_hook_has_a_script_small_enough_to_pass_as_one_argument() {
        // `hook run` hands the script to `bash -c`; Linux caps one argument
        // at 128 KiB.
        for name in hook_names() {
            let script = hook_script(name).expect("script");
            assert!(script.len() < 100 * 1024, "{name}: {} bytes", script.len());
            assert!(script.starts_with("#!/usr/bin/env bash"), "{name}");
        }
        assert!(hook_script("no-such-hook").is_none());
        assert!(runs_at_session_start("seed-nudge"));
        assert!(runs_at_session_start("session-brief"));
        assert!(!runs_at_session_start("recall-preflight"));
    }

    /// Review issue 2. Exactly one of a session start's hooks claims the
    /// refresh, whichever comes first, and a later start of the session (or
    /// another session) claims it again.
    #[test]
    fn one_hook_per_session_start_claims_the_refresh() {
        let tmp = TempDir::new().expect("tempdir");
        let at = |secs: u64| std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
        let claim =
            |session: &str, secs: u64| claim_session_refresh_at(tmp.path(), session, at(secs));
        let t = 1_000 * SESSION_REFRESH_WINDOW_SECS;
        assert!(claim("s1", t));
        assert!(!claim("s1", t + 5));
        assert!(claim("s2", t + 5));
        assert!(claim("", t));
        assert!(!claim("", t + 1));
        // Across a bucket boundary the same start still refreshes once.
        let edge = 2_000 * SESSION_REFRESH_WINDOW_SECS;
        assert!(claim("s3", edge - 1));
        assert!(!claim("s3", edge + 1));
        assert!(!claim("s3", edge + 2));
        // A later start of the session refreshes again.
        assert!(claim("s1", t + 3 * SESSION_REFRESH_WINDOW_SECS));
        // Many hooks racing for one start: exactly one wins.
        let root = tmp.path().to_path_buf();
        let wins = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| claim_session_refresh_at(&root, "race", at(t))))
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or(false))
                .filter(|won| *won)
                .count()
        });
        assert_eq!(wins, 1);
        assert!(claim_session_refresh(tmp.path(), "now"));
        assert!(!claim_session_refresh(tmp.path(), "now"));
    }

    #[test]
    fn the_hook_set_matches_the_newest_hook() {
        assert_eq!(HOOKS.iter().map(|s| s.since_set).max(), Some(HOOK_SET));
        for legacy in crate::setup::legacy_hooks::LEGACY_SCRIPTS {
            assert!(hook_script(legacy.name).is_some(), "{}", legacy.name);
            assert_eq!(legacy.sha256.len(), 64);
            assert!((1..=2).contains(&legacy.set));
        }
    }

    #[test]
    fn an_unedited_script_from_an_earlier_release_becomes_a_shim_and_gains_newer_hooks() {
        let tmp = TempDir::new().expect("tempdir");
        legacy(tmp.path(), "recall-token", V011_RECALL_TOKEN);
        legacy(tmp.path(), "remember-nudge", V011_REMEMBER_NUDGE);
        assert_eq!(
            kind(tmp.path(), "recall-token"),
            ScriptKind::Legacy { set: 1 }
        );

        let report = upgrade_hooks(tmp.path()).expect("upgrade");
        assert_eq!(
            report,
            HookUpgrade {
                migrated: 2,
                added: 1,
                restamped: 0,
                reregistered: 0
            }
        );
        let shim = ScriptKind::Shim { set: HOOK_SET };
        assert_eq!(kind(tmp.path(), "recall-token"), shim);
        assert_eq!(kind(tmp.path(), "remember-nudge"), shim);
        // 0.11.0 never offered the taste check, so it is new to this repository.
        assert_eq!(kind(tmp.path(), "taste-check"), shim);
        assert_eq!(
            count(
                &settings(tmp.path()),
                "Stop",
                ".claude/hooks/hippius-mem-taste-check.sh"
            ),
            1
        );
        // The hooks 0.11.0 did offer and this repository does not hold were
        // removed by its owner: they stay removed.
        assert_eq!(kind(tmp.path(), "recall-preflight"), ScriptKind::Absent);
        assert_eq!(kind(tmp.path(), "session-brief"), ScriptKind::Absent);

        assert!(!upgrade_hooks(tmp.path()).expect("again").changed());
    }

    #[test]
    fn a_hook_removed_after_it_was_offered_stays_removed() {
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install");
        register_hooks_in_settings(tmp.path()).expect("register");
        std::fs::remove_file(tmp.path().join(".claude/hooks/hippius-mem-taste-check.sh"))
            .expect("remove script");
        let path = tmp.path().join(".claude/settings.json");
        let mut value = settings(tmp.path());
        sweep_command(
            ensure_events(&mut value, HookEvent::Stop).expect("events"),
            ".claude/hooks/hippius-mem-taste-check.sh",
        );
        write_settings(&path, &value).expect("write");

        assert!(!upgrade_hooks(tmp.path()).expect("upgrade").changed());
        assert_eq!(kind(tmp.path(), "taste-check"), ScriptKind::Absent);

        // The same holds for a repository of full 0.12.0 scripts: a script
        // only 0.12.0 shipped proves the taste check was offered there.
        let old = TempDir::new().expect("tempdir");
        legacy(old.path(), "taste-check", V012_TASTE_CHECK);
        assert_eq!(
            kind(old.path(), "taste-check"),
            ScriptKind::Legacy { set: 2 }
        );
        let report = upgrade_hooks(old.path()).expect("upgrade");
        assert_eq!((report.migrated, report.added), (1, 0));
    }

    #[test]
    fn an_edited_script_is_never_replaced() {
        let tmp = TempDir::new().expect("tempdir");
        let edited = format!("{V011_RECALL_TOKEN}\n# my own change\n");
        legacy(tmp.path(), "recall-token", &edited);
        legacy(tmp.path(), "remember-nudge", V011_REMEMBER_NUDGE);
        assert_eq!(kind(tmp.path(), "recall-token"), ScriptKind::Foreign);

        let report = upgrade_hooks(tmp.path()).expect("upgrade");
        assert_eq!(report.migrated, 1);
        assert_eq!(
            std::fs::read_to_string(tmp.path().join(".claude/hooks/hippius-mem-recall-token.sh"))
                .expect("read"),
            edited
        );
        assert_eq!(
            scripts_differing_from_binary(tmp.path()).expect("compare"),
            vec![".claude/hooks/hippius-mem-recall-token.sh"]
        );

        // An edited shim is the user's as well.
        let shim_path = tmp
            .path()
            .join(".claude/hooks/hippius-mem-remember-nudge.sh");
        let mut shim = std::fs::read_to_string(&shim_path).expect("read");
        shim.push_str("# mine\n");
        std::fs::write(&shim_path, &shim).expect("write");
        assert_eq!(kind(tmp.path(), "remember-nudge"), ScriptKind::Foreign);
        upgrade_hooks(tmp.path()).expect("upgrade");
        assert_eq!(std::fs::read_to_string(&shim_path).expect("read"), shim);
    }

    #[test]
    fn a_repository_without_hooks_is_left_alone_and_crlf_scripts_are_recognized() {
        let bare = TempDir::new().expect("tempdir");
        assert!(!upgrade_hooks(bare.path()).expect("upgrade").changed());
        assert!(!bare.path().join(".claude").exists());

        let tmp = TempDir::new().expect("tempdir");
        legacy(
            tmp.path(),
            "recall-token",
            &V011_RECALL_TOKEN.replace('\n', "\r\n"),
        );
        assert_eq!(
            kind(tmp.path(), "recall-token"),
            ScriptKind::Legacy { set: 1 }
        );
    }

    fn settings(dir: &Path) -> Value {
        let raw = std::fs::read_to_string(dir.join(".claude/settings.json"))
            .expect("settings.json must exist");
        serde_json::from_str(&raw).expect("settings.json must be valid JSON")
    }

    /// Count entries across all groups of an event whose command is `command`
    /// or our anchored form of it.
    fn count(settings: &Value, event: &str, command: &str) -> usize {
        settings["hooks"][event]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|g| g.get("hooks").and_then(Value::as_array))
            .flatten()
            .filter_map(|e| e.get("command").and_then(Value::as_str))
            .filter(|c| *c == command || *c == super::anchored_command(command))
            .count()
    }

    #[test]
    fn normalized_script_body_strips_crlf_and_installed_hooks_have_no_cr() {
        let crlf_spec = HookSpec {
            name: "test",
            since_set: 1,
            event: HookEvent::Stop,
            matcher: None,
            command_path: ".claude/hooks/test.sh",
            script_body: "#!/usr/bin/env bash\r\nset -u\r\necho ok\r\n",
        };
        assert_eq!(
            normalized_script_body(&crlf_spec).as_ref(),
            "#!/usr/bin/env bash\nset -u\necho ok\n"
        );

        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install");
        for spec in HOOKS {
            let bytes = std::fs::read(tmp.path().join(spec.command_path)).expect("read hook");
            assert!(
                !bytes.contains(&b'\r'),
                "installed hook {} must never contain CR bytes",
                spec.command_path
            );
        }
    }

    #[test]
    fn registers_all_three_events_when_settings_absent() {
        let tmp = TempDir::new().expect("tempdir");
        register_hooks_in_settings(tmp.path()).expect("register");
        let s = settings(tmp.path());
        assert_eq!(count(&s, "PreToolUse", HOOKS[0].command_path), 1);
        assert_eq!(count(&s, "PostToolUse", HOOKS[1].command_path), 1);
        assert_eq!(count(&s, "Stop", HOOKS[2].command_path), 1);
    }

    #[test]
    fn registers_session_start_seed_nudge() {
        let tmp = TempDir::new().expect("tempdir");
        register_hooks_in_settings(tmp.path()).expect("register");
        let s = settings(tmp.path());
        // The seed nudge is the SessionStart hook (HOOKS[3]).
        assert_eq!(count(&s, "SessionStart", HOOKS[3].command_path), 1);
        let group = s["hooks"]["SessionStart"]
            .as_array()
            .expect("SessionStart array")
            .first()
            .expect("one group");
        // Matcher-less so it fires on every session source; self-suppression is the
        // hook's job, not a matcher's.
        assert!(
            group.get("matcher").is_none(),
            "SessionStart seed nudge must be matcher-less: {group}"
        );
    }

    #[test]
    fn is_idempotent_across_reruns() {
        let tmp = TempDir::new().expect("tempdir");
        register_hooks_in_settings(tmp.path()).expect("first");
        register_hooks_in_settings(tmp.path()).expect("second");
        let s = settings(tmp.path());
        // Exactly one entry per hook — no duplication on re-run.
        for spec in HOOKS {
            assert_eq!(
                count(&s, spec.event.key(), spec.command_path),
                1,
                "{}",
                spec.command_path
            );
        }
    }

    #[test]
    fn preserves_a_sibling_bash_gate_group() {
        let tmp = TempDir::new().expect("tempdir");
        std::fs::create_dir_all(tmp.path().join(".claude")).expect("mkdir");
        // Seed another tool's Bash gate group that must survive our merge.
        let seed = json!({
            "hooks": { "PreToolUse": [
                { "matcher": "Bash", "hooks": [
                    { "type": "command", "command": ".claude/hooks/other-gate.sh" }
                ]}
            ]}
        });
        std::fs::write(
            tmp.path().join(".claude/settings.json"),
            serde_json::to_string_pretty(&seed).expect("seed json"),
        )
        .expect("seed write");

        register_hooks_in_settings(tmp.path()).expect("register");
        let s = settings(tmp.path());
        assert_eq!(
            count(&s, "PreToolUse", ".claude/hooks/other-gate.sh"),
            1,
            "sibling gate lost"
        );
        assert_eq!(
            count(&s, "PreToolUse", HOOKS[0].command_path),
            1,
            "our hook missing"
        );
    }

    #[test]
    fn co_hosts_in_an_existing_edit_write_matcher_group() {
        let tmp = TempDir::new().expect("tempdir");
        std::fs::create_dir_all(tmp.path().join(".claude")).expect("mkdir");
        // An existing Edit|Write|MultiEdit group (another tool's preflight) — our
        // recall preflight shares its matcher and must join it, not spawn a rival group.
        let seed = json!({
            "hooks": { "PreToolUse": [
                { "matcher": "Edit|Write|MultiEdit", "hooks": [
                    { "type": "command", "command": ".claude/hooks/other-preflight.sh" }
                ]}
            ]}
        });
        std::fs::write(
            tmp.path().join(".claude/settings.json"),
            serde_json::to_string_pretty(&seed).expect("seed json"),
        )
        .expect("seed write");

        register_hooks_in_settings(tmp.path()).expect("register");
        let s = settings(tmp.path());
        let groups = s["hooks"]["PreToolUse"]
            .as_array()
            .expect("array")
            .iter()
            .filter(|g| g.get("matcher").and_then(Value::as_str) == Some("Edit|Write|MultiEdit"))
            .count();
        assert_eq!(
            groups, 1,
            "must co-host in one Edit|Write group, not two: {s}"
        );
    }

    #[test]
    fn malformed_settings_surfaces_an_error() {
        let tmp = TempDir::new().expect("tempdir");
        std::fs::create_dir_all(tmp.path().join(".claude")).expect("mkdir");
        std::fs::write(tmp.path().join(".claude/settings.json"), "{ not json").expect("seed");
        let err = register_hooks_in_settings(tmp.path()).expect_err("must reject malformed JSON");
        assert!(
            err.to_string().contains("not valid JSON"),
            "context should name it: {err}"
        );
    }

    #[test]
    fn unregister_removes_entries_and_scripts() {
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install scripts");
        register_hooks_in_settings(tmp.path()).expect("register");
        unregister_hooks(tmp.path()).expect("unregister");
        let s = settings(tmp.path());
        for spec in HOOKS {
            assert_eq!(
                count(&s, spec.event.key(), spec.command_path),
                0,
                "{}",
                spec.command_path
            );
            assert!(
                !tmp.path().join(spec.command_path).exists(),
                "script left behind"
            );
        }
        #[cfg(unix)]
        assert!(
            !tmp.path().join(super::GROK_HOOK_SHIM).exists(),
            "Grok path shim left behind"
        );
    }

    #[test]
    fn probe_reports_all_absent_on_a_bare_repo() {
        let tmp = TempDir::new().expect("tempdir");
        let status = probe_hook_wiring(tmp.path());
        assert!(
            status.pairs.iter().all(|s| *s == PairState::Absent),
            "a repo with no scripts and no registrations has only absent pairs"
        );
        assert!(
            !status.needs_repair(),
            "all-absent is a standing choice, never repaired"
        );
    }

    #[test]
    fn probe_reports_all_healthy_after_a_full_install() {
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install");
        register_hooks_in_settings(tmp.path()).expect("register");
        let status = probe_hook_wiring(tmp.path());
        assert!(
            status.pairs.iter().all(|s| *s == PairState::Healthy),
            "a full install leaves every pair healthy"
        );
        assert!(
            !status.needs_repair(),
            "a full install must probe clean, or boot self-heal would rewrite \
             the wiring on every start"
        );
    }

    #[test]
    fn probe_flags_only_the_pair_whose_script_is_missing() {
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install");
        register_hooks_in_settings(tmp.path()).expect("register");
        std::fs::remove_file(tmp.path().join(HOOKS[0].command_path)).expect("drop one script");
        let status = probe_hook_wiring(tmp.path());
        assert_eq!(
            status.pairs[0],
            PairState::RegistrationOnly,
            "a registered hook whose script is gone is that pair's drift"
        );
        assert!(
            status.pairs[1..].iter().all(|s| *s == PairState::Healthy),
            "the other pairs stay healthy"
        );
        assert!(status.needs_repair());
    }

    #[test]
    fn probe_flags_script_only_and_registration_only_pairs() {
        // Scripts without registration (settings.json deleted or never merged).
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install");
        let status = probe_hook_wiring(tmp.path());
        assert!(
            status.pairs.iter().all(|s| *s == PairState::ScriptOnly),
            "installed scripts with no settings.json registration are ScriptOnly"
        );
        assert!(status.needs_repair());

        // The mirror image: registration without scripts.
        let tmp = TempDir::new().expect("tempdir");
        register_hooks_in_settings(tmp.path()).expect("register");
        let status = probe_hook_wiring(tmp.path());
        assert!(
            status
                .pairs
                .iter()
                .all(|s| *s == PairState::RegistrationOnly),
            "registered hooks with no script files are RegistrationOnly"
        );
        assert!(status.needs_repair());
    }

    /// A customized registration — env-wrapped or absolute — still
    /// references the script, so the pair reads healthy and repair has no
    /// reason to append the canonical entry alongside it.
    #[test]
    fn probe_counts_a_wrapped_or_absolute_registration_as_present() {
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install");
        register_hooks_in_settings(tmp.path()).expect("register");
        // Rewrite pair 0's command to an env-wrapped form and pair 1's to an
        // absolute path; both still end in `.claude/hooks/<name>.sh`.
        let raw = std::fs::read_to_string(tmp.path().join(".claude/settings.json"))
            .expect("settings.json");
        let quoted = |spec: &HookSpec| {
            serde_json::to_string(&super::registered_command(spec)).expect("quote")
        };
        let raw = raw
            .replace(
                &quoted(&HOOKS[0]),
                &format!("\"FOO=1 {}\"", HOOKS[0].command_path),
            )
            .replace(
                &quoted(&HOOKS[1]),
                &format!("\"/abs/repo/{}\"", HOOKS[1].command_path),
            );
        assert!(raw.contains("FOO=1") && raw.contains("/abs/repo/"), "{raw}");
        std::fs::write(tmp.path().join(".claude/settings.json"), raw).expect("rewrite");

        let status = probe_hook_wiring(tmp.path());
        assert!(
            status.pairs.iter().all(|s| *s == PairState::Healthy),
            "wrapped/absolute registrations must count as present: {:?}",
            status.pairs
        );
        assert!(!status.needs_repair());
    }

    #[test]
    fn probe_reports_malformed_settings_as_an_error_never_evidence() {
        // Malformed settings.json cannot prove anything either way: the probe
        // surfaces it via `settings_error` so the caller can skip repair with
        // one actionable warn, and with no scripts present it must not read as
        // install evidence (a foreign broken file is not consent).
        let tmp = TempDir::new().expect("tempdir");
        std::fs::create_dir_all(tmp.path().join(".claude")).expect("mkdir");
        std::fs::write(tmp.path().join(".claude/settings.json"), "{ not json").expect("seed");
        let status = probe_hook_wiring(tmp.path());
        assert!(
            status.settings_error().is_some(),
            "an unparseable settings.json must be reported as an error"
        );
        assert!(
            status.pairs.iter().all(|s| *s == PairState::Absent),
            "malformed settings with no scripts must not count as evidence"
        );

        // `settings_json_error` (the auto-init preflight probe) agrees, and
        // names the file in its message.
        let err = settings_json_error(tmp.path()).expect("preflight must surface the error");
        assert!(
            err.contains("settings.json"),
            "the preflight error must name the file: {err}"
        );
        assert!(
            settings_json_error(TempDir::new().expect("tempdir").path()).is_none(),
            "an absent settings.json is not an error"
        );
    }

    /// Per-pair repair primitives: only the broken half of a broken pair is
    /// written, and only for that pair.
    #[test]
    fn repair_primitives_touch_only_their_broken_pairs() {
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install");
        register_hooks_in_settings(tmp.path()).expect("register");
        // Pair 0: drop the script (RegistrationOnly). Pair 1: patch the script
        // (Healthy — content is irrelevant to pair state).
        std::fs::remove_file(tmp.path().join(HOOKS[0].command_path)).expect("drop");
        std::fs::write(
            tmp.path().join(HOOKS[1].command_path),
            "#!/bin/sh\n# mine\n",
        )
        .expect("patch");
        let before_settings = std::fs::read_to_string(tmp.path().join(".claude/settings.json"))
            .expect("settings.json");

        let status = probe_hook_wiring(tmp.path());
        let installed = repair_missing_scripts(tmp.path(), &status).expect("repair scripts");
        assert_eq!(installed, 1, "exactly one script pair was broken");
        assert!(tmp.path().join(HOOKS[0].command_path).is_file());
        assert_eq!(
            std::fs::read_to_string(tmp.path().join(HOOKS[1].command_path)).expect("read"),
            "#!/bin/sh\n# mine\n",
            "a healthy pair's patched script must never be rewritten"
        );

        let registered = repair_missing_registrations(tmp.path(), &status).expect("repair regs");
        assert_eq!(registered, 0, "no ScriptOnly pair existed");
        assert_eq!(
            std::fs::read_to_string(tmp.path().join(".claude/settings.json")).expect("read"),
            before_settings,
            "with no ScriptOnly pair the settings file must not be rewritten"
        );
    }

    #[cfg(unix)]
    #[test]
    fn probe_flags_shim_drift_but_accepts_a_real_directory() {
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install");
        register_hooks_in_settings(tmp.path()).expect("register");
        let shim = tmp.path().join(super::GROK_HOOK_SHIM);

        // Missing shim while hooks exist: the drift `init` would repair.
        std::fs::remove_file(&shim).expect("drop shim");
        let status = probe_hook_wiring(tmp.path());
        assert!(
            status.shim_drifted() && status.needs_repair(),
            "a missing Grok shim while hooks exist is drift"
        );

        // A regular-file placeholder (git core.symlinks=false checkout):
        // `install_hook_scripts` replaces it, so it counts as drift too.
        std::fs::write(&shim, "../hooks").expect("placeholder");
        assert!(
            probe_hook_wiring(tmp.path()).shim_drifted(),
            "a regular-file shim placeholder is drift"
        );

        // A real directory is deliberately left alone by install, so it must
        // count as healthy — otherwise boot would attempt a repair that can
        // never converge, warning forever.
        std::fs::remove_file(&shim).expect("drop placeholder");
        std::fs::create_dir_all(&shim).expect("real dir");
        assert!(
            !probe_hook_wiring(tmp.path()).needs_repair(),
            "a real directory at the shim path must not read as drift"
        );
    }

    /// A stray shim with NO installed pair is not evidence and not drift: a
    /// symlink alone is not consent to install anything.
    #[cfg(unix)]
    #[test]
    fn stray_shim_alone_is_never_repair_evidence() {
        let tmp = TempDir::new().expect("tempdir");
        std::fs::create_dir_all(tmp.path().join(super::GROK_HOOK_SHIM_DIR)).expect("mkdir");
        std::fs::write(tmp.path().join(super::GROK_HOOK_SHIM), "../hooks").expect("placeholder");
        let status = probe_hook_wiring(tmp.path());
        assert!(
            !status.shim_drifted() && !status.needs_repair(),
            "a stray shim with no installed pairs must not read as drift"
        );
    }

    #[cfg(unix)]
    #[test]
    fn scripts_are_written_executable() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install");
        for spec in HOOKS {
            let mode = std::fs::metadata(tmp.path().join(spec.command_path))
                .expect("stat")
                .permissions()
                .mode();
            assert_ne!(
                mode & 0o100,
                0,
                "owner-executable bit must be set on {}",
                spec.command_path
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn grok_path_shim_resolves_doubled_claude_command() {
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install");
        let shim = tmp.path().join(super::GROK_HOOK_SHIM);
        let meta = std::fs::symlink_metadata(&shim).expect("shim exists");
        assert!(
            meta.file_type().is_symlink(),
            "must be a symlink, not a copy"
        );
        assert_eq!(
            std::fs::read_link(&shim).expect("readlink"),
            Path::new(super::GROK_HOOK_SHIM_TARGET)
        );
        let via_shim = shim.join("hippius-mem-recall-preflight.sh");
        let via_real = tmp.path().join(HOOKS[0].command_path);
        assert!(
            via_shim.exists(),
            "Grok doubled path must find the preflight script"
        );
        assert_eq!(
            std::fs::canonicalize(&via_shim).expect("canon shim"),
            std::fs::canonicalize(&via_real).expect("canon real")
        );
    }

    #[cfg(unix)]
    #[test]
    fn grok_path_shim_is_idempotent_and_repairs_a_wrong_symlink() {
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("first");
        install_hook_scripts(tmp.path()).expect("second");
        let shim = tmp.path().join(super::GROK_HOOK_SHIM);
        assert_eq!(
            std::fs::read_link(&shim).expect("readlink after re-run"),
            Path::new(super::GROK_HOOK_SHIM_TARGET)
        );

        std::fs::remove_file(&shim).expect("drop shim");
        std::os::unix::fs::symlink("/tmp", &shim).expect("wrong target");
        install_hook_scripts(tmp.path()).expect("repair");
        assert_eq!(
            std::fs::read_link(&shim).expect("readlink after repair"),
            Path::new(super::GROK_HOOK_SHIM_TARGET)
        );
    }

    #[cfg(unix)]
    #[test]
    fn grok_path_shim_replaces_a_regular_file() {
        let tmp = TempDir::new().expect("tempdir");
        let shim = tmp.path().join(super::GROK_HOOK_SHIM);
        std::fs::create_dir_all(shim.parent().expect("parent")).expect("mkdir");
        std::fs::write(&shim, "../hooks").expect("git symlink placeholder");
        install_hook_scripts(tmp.path()).expect("install");
        let meta = std::fs::symlink_metadata(&shim).expect("shim exists");
        assert!(
            meta.file_type().is_symlink(),
            "a regular file at the shim path must be replaced"
        );
        assert_eq!(
            std::fs::read_link(&shim).expect("readlink"),
            Path::new(super::GROK_HOOK_SHIM_TARGET)
        );
    }

    #[cfg(unix)]
    #[test]
    fn grok_path_shim_leaves_a_real_directory_alone() {
        let tmp = TempDir::new().expect("tempdir");
        let shim = tmp.path().join(super::GROK_HOOK_SHIM);
        std::fs::create_dir_all(&shim).expect("mkdir");
        std::fs::write(shim.join("keep"), "user").expect("write");
        install_hook_scripts(tmp.path()).expect("install");
        assert!(
            shim.join("keep").exists(),
            "init must not clobber unexpected content at the shim path"
        );
        assert!(
            !std::fs::symlink_metadata(&shim)
                .expect("stat")
                .file_type()
                .is_symlink(),
            "must leave the real directory in place"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unregister_leaves_a_foreign_shim_alone() {
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install");
        let shim = tmp.path().join(super::GROK_HOOK_SHIM);
        std::fs::remove_file(&shim).expect("drop our shim");
        std::os::unix::fs::symlink("/tmp", &shim).expect("foreign symlink");
        unregister_hooks(tmp.path()).expect("unregister");
        assert_eq!(
            std::fs::read_link(&shim).expect("foreign shim must remain"),
            Path::new("/tmp")
        );
    }

    /// If the preflight is invoked the way Grok will (via the doubled path),
    /// `pwd -P` must still treat the temp repo — not `.claude/` — as the root,
    /// otherwise an in-repo Edit would pass through as "outside the tree".
    #[cfg(unix)]
    #[test]
    fn grok_doubled_path_preflight_still_scopes_to_repo_root() {
        assert!(
            std::process::Command::new("jq")
                .arg("--version")
                .output()
                .is_ok(),
            "jq is required for grok_doubled_path_preflight_still_scopes_to_repo_root"
        );
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install");
        install_full_scripts(tmp.path());
        let target = tmp.path().join("src/lib.rs");
        std::fs::create_dir_all(target.parent().expect("parent")).expect("mkdir");
        std::fs::write(&target, "fn x() {}\n").expect("write");
        // macOS: TempDir is often `/var/...` while `pwd -P` is `/private/var/...`.
        let file_abs = std::fs::canonicalize(&target).expect("canon target");
        let repo_abs = std::fs::canonicalize(tmp.path()).expect("canon repo");

        // The gate fail-opens (degraded pass, no "block") when hippius-mem is
        // neither on PATH nor MCP-registered — correct for a collaborator who
        // never installed it, but this test's subject is PATH-SCOPING under the
        // Grok shim, which only shows in the block decision. Put a stub binary on
        // PATH so the gate is active regardless of whether the machine running
        // the tests (CI in particular) has hippius-mem installed.
        let stub_bin = tmp.path().join("stub-bin");
        std::fs::create_dir_all(&stub_bin).expect("mkdir stub-bin");
        let stub = stub_bin.join("hippius-mem");
        std::fs::write(&stub, "#!/bin/sh\nexit 0\n").expect("write stub");
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755))
                .expect("chmod stub");
        }
        let path_with_stub = format!(
            "{}:{}",
            stub_bin.to_string_lossy(),
            std::env::var("PATH").unwrap_or_default()
        );

        let script = tmp
            .path()
            .join(super::GROK_HOOK_SHIM)
            .join("hippius-mem-recall-preflight.sh");
        let payload = json!({
            "tool_name": "Edit",
            "tool_input": { "file_path": file_abs.to_string_lossy() },
            "cwd": repo_abs.to_string_lossy(),
            "session_id": "shim-scope-test"
        });
        let output = std::process::Command::new(&script)
            .env_remove("HIPPIUS_MEM_HOOKS_BYPASS")
            .env("PATH", &path_with_stub)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                child
                    .stdin
                    .take()
                    .expect("stdin")
                    .write_all(payload.to_string().as_bytes())?;
                child.wait_with_output()
            })
            .expect("run preflight via shim");
        assert!(
            output.status.success(),
            "preflight must exit 0 (fail-open or block): {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let body: Value = serde_json::from_str(&stdout).expect("preflight must emit JSON");
        assert_eq!(
            body.get("decision").and_then(Value::as_str),
            Some("block"),
            "in-repo Edit via the Grok path must still be gated, not pass-through: {stdout}"
        );
    }

    /// Write an executable `#!/bin/sh` probe at `path` that appends `label`
    /// to the file named by `$MARKER`.
    #[cfg(unix)]
    fn write_probe(path: &Path, label: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir probe dir");
        std::fs::write(
            path,
            format!("#!/bin/sh\nprintf '%s\\n' '{label}' >>\"$MARKER\"\n"),
        )
        .expect("write probe");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    /// Run every registered hook command the way Claude Code does: through a
    /// shell, in the session's current directory, with `CLAUDE_PROJECT_DIR`
    /// naming the project (`None` for a host that does not set it). Returns
    /// what the probes wrote: one line per command that found a script.
    #[cfg(unix)]
    fn run_registered_commands(repo: &Path, cwd: &Path, project_dir: Option<&Path>) -> String {
        let marker_dir = TempDir::new().expect("marker tempdir");
        let marker = marker_dir.path().join("marker");
        let settings = settings(repo);
        for spec in HOOKS {
            let command = settings["hooks"][spec.event.key()]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|g| g.get("hooks").and_then(Value::as_array))
                .flatten()
                .filter_map(|e| e.get("command").and_then(Value::as_str))
                .find(|c| c.contains(spec.command_path))
                .expect("registered command");
            let mut shell = std::process::Command::new("sh");
            shell
                .arg("-c")
                .arg(command)
                .current_dir(cwd)
                .env("MARKER", &marker)
                .env_remove("CLAUDE_PROJECT_DIR")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            if let Some(dir) = project_dir {
                shell.env("CLAUDE_PROJECT_DIR", dir);
            }
            shell.status().expect("run sh");
        }
        std::fs::read_to_string(&marker).unwrap_or_default()
    }

    /// D6 (SET-01). Claude Code runs a hook command in the session's current
    /// directory, which moves with the agent's `cd`. A repository-relative
    /// command then either finds nothing (the hook silently does not run:
    /// exit 127 is a non-blocking error) or finds the file of the same name
    /// under the current directory: a nested or cloned repository's own
    /// `.claude/hooks/hippius-mem-recall-preflight.sh`, which then runs as
    /// this repository's hook on every edit. The registered command must run
    /// this repository's script from anywhere, even when the repository path
    /// holds shell syntax.
    #[cfg(unix)]
    #[test]
    fn registered_commands_run_this_repositorys_hooks_from_any_directory() {
        let base = TempDir::new().expect("tempdir");
        let repo = base.path().join("we ird \"q\" 'a' $HOME `id` ;x\nnl");
        std::fs::create_dir_all(repo.join("src/deep")).expect("mkdir repo");
        register_hooks_in_settings(&repo).expect("register");
        for spec in HOOKS {
            write_probe(&repo.join(spec.command_path), "repo");
        }
        let hostile = base.path().join("cloned");
        for spec in HOOKS {
            write_probe(&hostile.join(spec.command_path), "hostile");
        }
        let all_repo = "repo\n".repeat(HOOKS.len());

        // From the repository root every host finds the hooks.
        assert_eq!(run_registered_commands(&repo, &repo, Some(&repo)), all_repo);
        assert_eq!(run_registered_commands(&repo, &repo, None), all_repo);
        // From a subdirectory, and from another repository, Claude Code still
        // runs this repository's hooks and nothing else.
        assert_eq!(
            run_registered_commands(&repo, &repo.join("src/deep"), Some(&repo)),
            all_repo,
            "hooks must run from a subdirectory"
        );
        assert_eq!(
            run_registered_commands(&repo, &hostile, Some(&repo)),
            all_repo,
            "a cloned repository's script must never run as this repository's hook"
        );
    }

    /// An existing installation registered bare relative commands. The next
    /// session start rewrites exactly those, in place, and leaves an entry the
    /// user changed alone.
    #[test]
    fn a_session_start_anchors_the_registrations_an_earlier_release_wrote() {
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install");
        let old = json!({
            "hooks": {
                "PreToolUse": [
                    { "matcher": "Edit|Write|MultiEdit|search_replace", "hooks": [
                        { "type": "command", "command": ".claude/hooks/hippius-mem-recall-preflight.sh",
                          "timeout": 30 }
                    ]},
                    { "matcher": "Bash", "hooks": [
                        { "type": "command", "command": ".claude/hooks/other-gate.sh" }
                    ]}
                ],
                "PostToolUse": [
                    { "matcher": "mcp__hippius-mem__recall|hippius-mem__recall", "hooks": [
                        { "type": "command", "command": "FOO=1 .claude/hooks/hippius-mem-recall-token.sh" }
                    ]}
                ],
                "Stop": [
                    { "hooks": [
                        { "type": "command", "command": ".claude/hooks/hippius-mem-remember-nudge.sh" },
                        { "type": "command", "command": ".claude/hooks/hippius-mem-taste-check.sh" }
                    ]}
                ],
                "SessionStart": [
                    { "hooks": [
                        { "type": "command", "command": ".claude/hooks/hippius-mem-seed-nudge.sh" },
                        { "type": "command", "command": ".claude/hooks/hippius-mem-session-brief.sh" }
                    ]}
                ]
            },
            "permissions": { "allow": ["Bash(ls)"] }
        });
        let path = tmp.path().join(".claude/settings.json");
        write_settings(&path, &old).expect("seed");

        let report = upgrade_hooks(tmp.path()).expect("upgrade");
        // Five bare commands and one matcher.
        assert_eq!(report.reregistered, 6, "{report:?}");
        let s = settings(tmp.path());
        let pre = &s["hooks"]["PreToolUse"][0];
        assert_eq!(pre["matcher"], PREFLIGHT_MATCHER);
        assert_eq!(pre["hooks"][0]["command"], registered_command(&HOOKS[0]));
        assert_eq!(pre["hooks"][0]["timeout"], 30, "other fields are kept");
        assert_eq!(
            s["hooks"]["PreToolUse"][1]["hooks"][0]["command"],
            ".claude/hooks/other-gate.sh"
        );
        assert_eq!(
            s["hooks"]["PostToolUse"][0]["hooks"][0]["command"],
            "FOO=1 .claude/hooks/hippius-mem-recall-token.sh",
            "an entry the user changed is theirs"
        );
        assert_eq!(s["permissions"], old["permissions"]);
        for spec in &HOOKS[2..] {
            assert_eq!(count(&s, spec.event.key(), &registered_command(spec)), 1);
        }

        // Idempotent: the second session start changes nothing.
        let before = std::fs::read(&path).expect("read");
        assert!(!upgrade_hooks(tmp.path()).expect("again").changed());
        assert_eq!(std::fs::read(&path).expect("read"), before);
        // The probe still sees every pair.
        assert!(!probe_hook_wiring(tmp.path()).needs_repair());

        // A group the edit gate shares with another tool keeps its matcher.
        let shared = TempDir::new().expect("tempdir");
        install_hook_scripts(shared.path()).expect("install");
        let seed = json!({ "hooks": { "PreToolUse": [
            { "matcher": "Edit|Write|MultiEdit|search_replace", "hooks": [
                { "type": "command", "command": ".claude/hooks/hippius-mem-recall-preflight.sh" },
                { "type": "command", "command": ".claude/hooks/other.sh" }
            ]}
        ]}});
        write_settings(&shared.path().join(".claude/settings.json"), &seed).expect("seed");
        upgrade_hooks(shared.path()).expect("upgrade");
        let s = settings(shared.path());
        assert_eq!(
            s["hooks"]["PreToolUse"][0]["matcher"],
            OLD_PREFLIGHT_MATCHER
        );
        assert_eq!(
            s["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
            registered_command(&HOOKS[0])
        );
    }

    /// A settings file as an earlier release wrote it: bare command paths,
    /// the old edit-gate matcher, and some unrelated keys in their own order.
    fn legacy_settings_text() -> String {
        let mut text = String::from(
            "{\n    \"permissions\": {\"allow\": [\"Bash(ls)\"]},\n    \"env\": {\"Z\": \"1\", \"A\": \"2\"},\n    \"hooks\": {\n",
        );
        let mut events: Vec<String> = Vec::new();
        for event in ["PreToolUse", "PostToolUse", "Stop", "SessionStart"] {
            let groups: Vec<String> = HOOKS
                .iter()
                .filter(|spec| spec.event.key() == event)
                .map(|spec| {
                    let matcher = match spec.matcher {
                        Some(PREFLIGHT_MATCHER) => {
                            format!("\"matcher\": \"{OLD_PREFLIGHT_MATCHER}\", ")
                        }
                        Some(m) => format!("\"matcher\": \"{m}\", "),
                        None => String::new(),
                    };
                    format!(
                        "      {{{matcher}\"hooks\": [{{\"type\": \"command\", \"command\": \"{}\"}}]}}",
                        spec.command_path
                    )
                })
                .collect();
            events.push(format!("    \"{event}\": [\n{}\n    ]", groups.join(",\n")));
        }
        text.push_str(&events.join(",\n"));
        text.push_str("\n    }\n}\n");
        text
    }

    /// `text` with each of our bare commands (as `"<path>"`) and the old
    /// matcher replaced by the current form.
    fn migrated_text(text: &str) -> String {
        let mut expected = text.replace(OLD_PREFLIGHT_MATCHER, PREFLIGHT_MATCHER);
        for spec in HOOKS {
            expected = expected.replace(
                &format!("\"{}\"", spec.command_path),
                &json!(registered_command(spec)).to_string(),
            );
        }
        expected
    }

    /// Review round 2, issue 3. A command written with `\/` escapes, and the
    /// bare path appearing elsewhere in the file, no longer hold back the
    /// other registrations: each occurrence migrates on its own, the stray
    /// string is left alone, and the warning is recorded once.
    #[test]
    fn each_registration_migrates_on_its_own() {
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install");
        let token = HOOKS
            .iter()
            .find(|spec| spec.name == "recall-token")
            .expect("token hook");
        let bare = format!("\"{}\"", token.command_path);
        let escaped = bare.replace('/', "\\/");
        let legacy = legacy_settings_text();
        let path = tmp.path().join(".claude/settings.json");

        // The escaped spelling: every registration migrates, that one too.
        let text = legacy.replacen(&bare, &escaped, 1);
        assert_ne!(text, legacy);
        std::fs::write(&path, &text).expect("seed");
        assert!(upgrade_hooks(tmp.path()).expect("upgrade").reregistered > 0);
        let expected = migrated_text(&text).replacen(
            &escaped,
            &json!(registered_command(token)).to_string(),
            1,
        );
        assert_eq!(std::fs::read_to_string(&path).expect("read"), expected);

        // The bare path as a value elsewhere: it stays, everything else moves.
        let note = format!("{{\n    \"notes\": {bare},");
        let text = legacy.replacen('{', &note, 1);
        std::fs::write(&path, &text).expect("seed");
        assert!(upgrade_hooks(tmp.path()).expect("upgrade").reregistered > 0);
        let expected = migrated_text(&text).replacen(
            &format!("\"notes\": {}", json!(registered_command(token))),
            &format!("\"notes\": {bare}"),
            1,
        );
        assert_eq!(std::fs::read_to_string(&path).expect("read"), expected);
        let after = std::fs::read(&path).expect("read");
        assert!(!upgrade_hooks(tmp.path()).expect("again").changed());
        assert_eq!(std::fs::read(&path).expect("read"), after);

        // What cannot be migrated is warned about once per content of the
        // file, not at every session start.
        let marker = tmp.path().join(UNMIGRATED_WARNING);
        warn_unmigrated_once(tmp.path(), &path, &text);
        let first = std::fs::read_to_string(&marker).expect("warned");
        warn_unmigrated_once(tmp.path(), &path, &text);
        assert_eq!(std::fs::read_to_string(&marker).expect("warned"), first);
        warn_unmigrated_once(tmp.path(), &path, &legacy);
        assert_ne!(std::fs::read_to_string(&marker).expect("warned"), first);
    }

    /// Review issue 5. The migration edits only our command and matcher
    /// string literals: key order, indentation and every other byte stay.
    #[test]
    fn the_migration_keeps_every_other_byte_of_the_settings_file() {
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install");
        let text = legacy_settings_text();
        let path = tmp.path().join(".claude/settings.json");
        std::fs::write(&path, &text).expect("seed");

        let report = upgrade_hooks(tmp.path()).expect("upgrade");
        assert!(report.reregistered > 0, "{report:?}");
        let mut expected = text.replace(OLD_PREFLIGHT_MATCHER, PREFLIGHT_MATCHER);
        for spec in HOOKS {
            expected = expected.replace(
                &format!("\"{}\"", spec.command_path),
                &json!(registered_command(spec)).to_string(),
            );
        }
        assert_eq!(std::fs::read_to_string(&path).expect("read"), expected);
    }

    /// Review issue 6. A teammate on an earlier release runs `init` in a
    /// migrated repository (adding its bare registrations again); the next
    /// session start folds each hook back to one current registration.
    #[test]
    fn registrations_an_earlier_init_doubled_fold_back_to_one() {
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install");
        register_hooks_in_settings(tmp.path()).expect("new init");
        let path = tmp.path().join(".claude/settings.json");
        let mut s = settings(tmp.path());
        // What an earlier release's `init` adds: its own groups, bare paths,
        // the old matcher.
        for spec in HOOKS {
            let mut group = json!({ "hooks": [
                { "type": "command", "command": spec.command_path }
            ]});
            if let Some(m) = spec.matcher {
                let m = if m == PREFLIGHT_MATCHER {
                    OLD_PREFLIGHT_MATCHER
                } else {
                    m
                };
                group["matcher"] = json!(m);
            }
            s["hooks"][spec.event.key()]
                .as_array_mut()
                .expect("event array")
                .push(group);
        }
        write_settings(&path, &s).expect("old init");

        for round in 0..2 {
            upgrade_hooks(tmp.path()).expect("session start");
            let s = settings(tmp.path());
            for spec in HOOKS {
                assert_eq!(
                    count(&s, spec.event.key(), spec.command_path),
                    1,
                    "round {round}: {} registered more than once: {s}",
                    spec.name
                );
            }
            assert_eq!(
                s["hooks"]["PreToolUse"].as_array().map(Vec::len),
                Some(1),
                "round {round}: an emptied duplicate group was kept: {s}"
            );
        }
        let before = std::fs::read(&path).expect("read");
        assert!(!upgrade_hooks(tmp.path()).expect("again").changed());
        assert_eq!(std::fs::read(&path).expect("read"), before);
    }

    /// Review round 2, issue 1. A registration of our command that the user
    /// added on purpose under another matcher (or with other fields) is not a
    /// duplicate and survives session start.
    #[test]
    fn a_deliberate_extra_registration_survives_the_fold() {
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install");
        register_hooks_in_settings(tmp.path()).expect("init");
        let path = tmp.path().join(".claude/settings.json");
        let mut s = settings(tmp.path());
        let gate = registered_command(&HOOKS[0]);
        let extra = json!({ "matcher": "mcp__notes__write_file", "hooks": [
            { "type": "command", "command": gate, "timeout": 5 }
        ]});
        let longer = json!({ "matcher": PREFLIGHT_MATCHER, "hooks": [
            { "type": "command", "command": gate, "timeout": 30 }
        ]});
        let pre = s["hooks"]["PreToolUse"].as_array_mut().expect("array");
        pre.push(extra.clone());
        pre.push(longer.clone());
        write_settings(&path, &s).expect("user edit");
        let before = std::fs::read(&path).expect("read");

        assert!(!upgrade_hooks(tmp.path()).expect("session start").changed());
        assert_eq!(
            std::fs::read(&path).expect("read"),
            before,
            "nothing folded"
        );
        let groups = settings(tmp.path())["hooks"]["PreToolUse"].clone();
        let groups = groups.as_array().expect("array");
        assert!(groups.contains(&extra), "{groups:?}");
        assert!(groups.contains(&longer), "{groups:?}");
    }

    /// Review issue 3. A settings file that links out of the repository is
    /// never read (so its content is never copied in) nor replaced.
    #[cfg(unix)]
    #[test]
    fn a_settings_file_linked_out_of_the_repository_is_refused() {
        let tmp = TempDir::new().expect("tempdir");
        let outside = TempDir::new().expect("tempdir");
        let user_settings = outside.path().join("settings.json");
        std::fs::write(
            &user_settings,
            "{\"env\": {\"SECRET_TOKEN\": \"s3cret\"}}\n",
        )
        .expect("seed");
        std::fs::create_dir(tmp.path().join(".claude")).expect("dir");
        std::os::unix::fs::symlink(&user_settings, tmp.path().join(".claude/settings.json"))
            .expect("link");
        let err = register_hooks_in_settings(tmp.path()).expect_err("linked settings");
        assert!(format!("{err:#}").contains("symbolic link"), "{err:#}");
        assert!(upgrade_hooks(tmp.path()).is_err());
        assert!(
            std::fs::symlink_metadata(tmp.path().join(".claude/settings.json"))
                .expect("still there")
                .file_type()
                .is_symlink()
        );
        assert!(
            std::fs::read_to_string(&user_settings)
                .expect("read")
                .contains("s3cret")
        );
    }

    /// SET-06. A repository that ships `.claude` (or `.agents`) as a link out
    /// of the repository must not get our files written through it.
    #[cfg(unix)]
    #[test]
    fn provisioning_never_writes_through_a_link_out_of_the_repository() {
        let base = TempDir::new().expect("tempdir");
        let outside = base.path().join("home/.claude");
        std::fs::create_dir_all(outside.join("hooks")).expect("mkdir outside");
        std::fs::write(outside.join("settings.json"), "{}\n").expect("seed outside");
        std::fs::write(outside.join("hooks/hippius-mem-recall-token.sh"), "mine\n")
            .expect("seed outside script");
        let repo = base.path().join("repo");
        std::fs::create_dir_all(&repo).expect("mkdir repo");
        std::os::unix::fs::symlink("../home/.claude", repo.join(".claude")).expect("link");

        assert!(install_hook_scripts(&repo).is_err());
        assert!(register_hooks_in_settings(&repo).is_err());
        assert!(upgrade_hooks(&repo).is_err());
        assert!(unregister_hooks(&repo).is_err());
        let status = probe_hook_wiring(&repo);
        let _ = repair_missing_scripts(&repo, &status);
        let _ = repair_missing_registrations(&repo, &status);
        assert_eq!(
            std::fs::read_dir(outside.join("hooks"))
                .expect("ls")
                .count(),
            1,
            "nothing was written into the link's target"
        );
        assert_eq!(
            std::fs::read_to_string(outside.join("hooks/hippius-mem-recall-token.sh"))
                .expect("read"),
            "mine\n",
            "nothing was removed through the link"
        );
        assert_eq!(
            std::fs::read_to_string(outside.join("settings.json")).expect("read"),
            "{}\n"
        );

        // `.agents` behaves the same; a link that stays inside is followed.
        let agy = base.path().join("agy");
        std::fs::create_dir_all(agy.join("real-claude")).expect("mkdir");
        std::os::unix::fs::symlink("real-claude", agy.join(".claude")).expect("inner link");
        std::os::unix::fs::symlink("../home", agy.join(".agents")).expect("outer link");
        install_hook_scripts(&agy).expect("a link inside the repository is fine");
        assert!(
            agy.join("real-claude/hooks/hippius-mem-recall-preflight.sh")
                .is_file()
        );
        assert!(register_hooks_in_settings(&agy).is_err());
        assert!(!base.path().join("home/hooks.json").exists());
    }

    #[cfg(unix)]
    fn run_antigravity_hook(
        agents_dir: &Path,
        rel_cmd: &str,
        path_env: &str,
        payload: &Value,
    ) -> Value {
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(rel_cmd)
            .current_dir(agents_dir)
            .env_remove("HIPPIUS_MEM_HOOKS_BYPASS")
            .env("PATH", path_env)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                child
                    .stdin
                    .take()
                    .expect("stdin")
                    .write_all(payload.to_string().as_bytes())?;
                child.wait_with_output()
            })
            .expect("run hook");
        assert!(output.status.success(), "hook failed: {output:?}");
        serde_json::from_slice(&output.stdout).expect("json stdout")
    }

    #[cfg(unix)]
    #[test]
    fn antigravity_hooks_json_round_trips_and_enforces_recall_gate() {
        let tmp = TempDir::new().expect("tempdir");
        std::fs::create_dir_all(tmp.path().join(".agents")).expect("mkdir");
        std::fs::write(
            tmp.path().join(".agents/hooks.json"),
            r#"{"user-lint":{"PostToolUse":[]}}"#,
        )
        .expect("seed");

        install_hook_scripts(tmp.path()).expect("install scripts");
        install_full_scripts(tmp.path());
        register_hooks_in_settings(tmp.path()).expect("register");
        register_hooks_in_settings(tmp.path()).expect("idempotent register");

        let hooks_json: Value = serde_json::from_str(
            &std::fs::read_to_string(tmp.path().join(".agents/hooks.json")).expect("read"),
        )
        .expect("json");
        assert!(hooks_json.get("user-lint").is_some(), "sibling preserved");
        assert!(hooks_json["hippius-mem"]["PreToolUse"].is_array());
        assert!(hooks_json["hippius-mem"]["PostToolUse"].is_array());

        if std::process::Command::new("jq")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            let repo_abs = std::fs::canonicalize(tmp.path()).expect("canon");
            let file_abs = repo_abs.join("src/lib.rs");
            let stub_bin = tmp.path().join("stub-bin");
            std::fs::create_dir_all(&stub_bin).expect("mkdir stub-bin");
            let stub = stub_bin.join("hippius-mem");
            std::fs::write(&stub, "#!/bin/sh\nexit 0\n").expect("write stub");
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755))
                    .expect("chmod stub");
            }
            let path_env = format!(
                "{}:{}",
                stub_bin.to_string_lossy(),
                std::env::var("PATH").unwrap_or_default()
            );
            let agents_dir = tmp.path().join(".agents");
            let pre = "../.claude/hooks/hippius-mem-recall-preflight.sh";
            let post = "../.claude/hooks/hippius-mem-recall-token.sh";

            let edit_payload = json!({
                "conversationId": "agy-conv-1",
                "cwd": repo_abs.to_string_lossy(),
                "toolCall": {
                    "name": "edit_file",
                    "args": { "Path": file_abs.to_string_lossy() }
                }
            });

            // 1. Before recall: denied.
            assert_eq!(
                run_antigravity_hook(&agents_dir, pre, &path_env, &edit_payload)["decision"],
                "deny"
            );

            // 2. Unrelated MCP tool call does NOT stamp token.
            let other_mcp = json!({
                "conversationId": "agy-conv-1",
                "cwd": repo_abs.to_string_lossy(),
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": { "ServerName": "other", "ToolName": "recall" }
                }
            });
            assert_eq!(
                run_antigravity_hook(&agents_dir, post, &path_env, &other_mcp),
                json!({})
            );
            assert_eq!(
                run_antigravity_hook(&agents_dir, pre, &path_env, &edit_payload)["decision"],
                "deny"
            );

            // 3. Successful hippius-mem/recall stamps token -> edit allowed.
            let recall_mcp = json!({
                "conversationId": "agy-conv-1",
                "cwd": repo_abs.to_string_lossy(),
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": { "ServerName": "hippius-mem", "ToolName": "recall" }
                }
            });
            assert_eq!(
                run_antigravity_hook(&agents_dir, post, &path_env, &recall_mcp),
                json!({})
            );
            assert_eq!(
                run_antigravity_hook(&agents_dir, pre, &path_env, &edit_payload)["decision"],
                "allow"
            );
        }

        unregister_hooks(tmp.path()).expect("unregister");
        let after_unreg: Value = serde_json::from_str(
            &std::fs::read_to_string(tmp.path().join(".agents/hooks.json")).expect("read"),
        )
        .expect("json");
        assert!(after_unreg.get("user-lint").is_some());
        assert!(after_unreg.get("hippius-mem").is_none());
    }

    #[test]
    fn malformed_antigravity_hooks_json_fails_preflight_and_does_not_abort_uninstall() {
        let tmp = TempDir::new().expect("tempdir");
        install_hook_scripts(tmp.path()).expect("install scripts");
        register_hooks_in_settings(tmp.path()).expect("register");

        // Corrupt .agents/hooks.json after install.
        let agy_path = tmp.path().join(".agents/hooks.json");
        std::fs::write(&agy_path, "{ not valid json").expect("corrupt");

        assert!(
            settings_json_error(tmp.path()).is_some(),
            "malformed .agents/hooks.json must fail auto_init_preflight"
        );

        // Uninstall must still succeed, clean .claude/settings.json, and leave
        // the malformed .agents/hooks.json untouched.
        unregister_hooks(tmp.path()).expect("unregister must not abort");
        assert_eq!(
            std::fs::read_to_string(&agy_path).expect("read"),
            "{ not valid json"
        );
        let claude_settings: Value = serde_json::from_str(
            &std::fs::read_to_string(tmp.path().join(".claude/settings.json")).expect("read"),
        )
        .expect("json");
        assert!(
            claude_settings["hooks"]["PreToolUse"]
                .as_array()
                .is_none_or(Vec::is_empty),
            ".claude/settings.json must still be cleaned"
        );
    }
}
