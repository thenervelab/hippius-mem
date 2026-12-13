//! `hippius-mem taste import`: turn the style rules a repository keeps in
//! agent instruction files (`CLAUDE.md`, `.cursor/rules/`, …) into coding taste.
//!
//! Deciding which prose line is a style rule, and for which language, is a
//! judgment, so the work is split. This module does the deterministic part:
//!
//! 1. [`discover`] finds the instruction files a repository holds, in every
//!    convention an agent host documents (see [`SourceKind`]);
//! 2. [`extract`] pulls candidate rule lines out of each (list items, and
//!    imperative sentences in paragraphs), skipping fenced code and the
//!    hippius-mem mandates block, and guesses each one's topic from the file's
//!    frontmatter globs, its name, the headings above the line, or the line
//!    itself;
//! 3. the result is a [`Plan`], printed as a table or as JSON, that writes
//!    nothing. An agent or a person edits the JSON (flip `include`, fix
//!    `topic`) and passes it back with `--plan-file`;
//! 4. `--apply` sends each included rule through the `taste` tool's `append`
//!    action on the loopback daemon, the same path `hippius-mem taste append`
//!    takes. So the owner's rules land at once, a member's become proposals,
//!    and a rule already in the profile is skipped by the tool's own
//!    normalization.
//!
//! Source files are only ever read. At most [`DEFAULT_LIMIT`] rules are sent
//! per run unless `--limit` says otherwise, and what was held back is reported,
//! so a large `CLAUDE.md` cannot flood the team's taste in one go.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context as _;
use hippius_mem_core::single_line;
use hippius_mem_core::taste::{self, TasteTopic};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::daemon_client::{self, Request, percent_encode};
use crate::taste_cmd::{self, Parsed};

/// Rules sent to the daemon per `--apply` run when `--limit` is not given.
pub(crate) const DEFAULT_LIMIT: usize = 50;

/// Candidates kept in one plan. Past this the plan says how many were dropped.
const MAX_CANDIDATES: usize = 500;

/// Instruction files read per run; a repository with more is unusual enough
/// that the rest are reported rather than read.
const MAX_SOURCES: usize = 200;

/// Largest instruction file read. Larger ones are listed as skipped.
const MAX_SOURCE_BYTES: u64 = 512 * 1024;

/// Directory depth the walk descends to (instruction files sit near the top).
const MAX_WALK_DEPTH: usize = 12;

/// Shortest and longest candidate kept, in characters. Shorter lines are
/// labels ("Errors"); longer ones are paragraphs, not rules.
const MIN_RULE_CHARS: usize = 12;
const MAX_RULE_CHARS: usize = 400;

/// Longest wait on one `append` through the daemon (matches `taste_cmd`).
const CALL_READ_TIMEOUT: Duration = Duration::from_secs(150);

/// Plan format version, bumped when a field changes meaning.
const PLAN_VERSION: u32 = 1;

const USAGE: &str = "\
usage:
  hippius-mem taste import [--root <dir>] [--repo <name|global>] [--json]
                           [--plan-file <path>] [--apply] [--limit <n>]
                           [--port <n>] [--token-file <path>] [--team <name>]

Finds style rules in this repository's agent instruction files (CLAUDE.md,
AGENTS.md, GEMINI.md, .claude/rules, .claude/skills/*/SKILL.md, .cursor/rules,
.cursorrules, .github/copilot-instructions.md, .github/instructions,
.windsurfrules, .windsurf/rules, .devin/rules, .clinerules, .grok/rules) and
prints a plan of the taste rules it would add. Nothing is written without
--apply, and the source files are never changed.

  --json              print the plan as JSON (save it, edit `include` / `topic` /
                      `section` / `repo` per rule, then pass it to --plan-file)
  --plan-file <path>  use this plan instead of scanning the repository
  --apply             append every included rule through the taste tool: the
                      team owner's land directly, anyone else's become proposals
  --limit <n>         most rules --apply sends in one run (default 50)
  --repo <name|global>  scope for the rules (default: this repository)";

/// Where an instruction file comes from: which host reads it and how.
///
/// Each convention below is one a host documents (checked 2026-12-08 against
/// the Claude Code memory docs, GitHub Copilot's repository-instructions docs,
/// the Cursor-style rules docs, the Devin Desktop (ex-Windsurf) rules docs and
/// the Gemini CLI `GEMINI.md` docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum SourceKind {
    /// `CLAUDE.md` at any depth (Claude Code).
    ClaudeMd,
    /// `AGENTS.md` at any depth (Codex, Copilot, Cursor, Devin, Claude Code).
    AgentsMd,
    /// `GEMINI.md` at any depth (Gemini CLI, Copilot).
    GeminiMd,
    /// `.claude/rules/**/*.md`, optionally scoped by a `paths:` frontmatter list.
    ClaudeRule,
    /// `.claude/skills/<name>/SKILL.md`.
    ClaudeSkill,
    /// `.cursor/rules/**/*.mdc` (or `.md`), scoped by `globs:`.
    CursorRule,
    /// The legacy single `.cursorrules` file.
    Cursorrules,
    /// `.github/copilot-instructions.md`.
    CopilotInstructions,
    /// `.github/instructions/**/*.instructions.md`, scoped by `applyTo:`.
    CopilotPathInstructions,
    /// The legacy single `.windsurfrules` file.
    Windsurfrules,
    /// `.windsurf/rules/*.md` and `.windsurf/global_rules.md`.
    WindsurfRule,
    /// `.devin/rules/*.md` and `.devin/global_rules.md`.
    DevinRule,
    /// `.clinerules` (a file, or a directory of `.md` files).
    Clinerules,
    /// `.grok/rules/*.md`.
    GrokRule,
}

impl SourceKind {
    /// Whether every line of such a file is meant as a rule. A dedicated rules
    /// file is; a general instruction file (`CLAUDE.md`) mixes rules with
    /// build commands, layout notes and workflow, so its lines need a stronger
    /// signal before they are included by default.
    fn is_dedicated_rules(self) -> bool {
        !matches!(self, Self::ClaudeMd | Self::AgentsMd | Self::GeminiMd)
    }
}

/// How sure the topic guess is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Confidence {
    /// No signal: the topic is the `general` fallback.
    #[default]
    Low,
    /// A cross-cutting keyword, or a language named only in the rule text.
    Medium,
    /// A frontmatter glob, file name, skill name or heading naming a language.
    High,
}

/// One instruction file the plan read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PlanSource {
    /// Repository-relative path, `/`-separated.
    pub(crate) path: String,
    /// Which convention it follows.
    pub(crate) kind: SourceKind,
    /// Candidate rules found in it.
    pub(crate) candidates: usize,
    /// Why it was not read, when it was not (too large, unreadable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) skipped: Option<String>,
}

/// One candidate rule in a [`Plan`]. Every field but `rule`, `topic` and
/// `source` may be omitted in a hand-written plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PlanRule {
    /// Whether `--apply` sends this rule.
    #[serde(default = "default_true")]
    pub(crate) include: bool,
    /// Taste topic (`rust`, `comments`, …); aliases such as `rs` are accepted.
    pub(crate) topic: String,
    /// The rule, one line.
    pub(crate) rule: String,
    /// Scope for this rule, overriding the plan's `repo`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) repo: Option<String>,
    /// `## ` section of the profile the rule goes under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) section: Option<String>,
    /// Repository-relative source file.
    pub(crate) source: String,
    /// 1-based line in `source`.
    #[serde(default)]
    pub(crate) line: usize,
    /// The headings above the line, outermost first, joined with ` > `.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) heading: Option<String>,
    /// How sure the topic guess is.
    #[serde(default)]
    pub(crate) confidence: Confidence,
    /// What the topic guess rests on.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) basis: String,
}

const fn default_true() -> bool {
    true
}

/// What `taste import` would do: the files it read and the rules it found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Plan {
    /// Format version ([`PLAN_VERSION`]).
    #[serde(default = "plan_version")]
    pub(crate) version: u32,
    /// Default scope for the rules: a repository name or `global`.
    pub(crate) repo: String,
    /// The files read.
    #[serde(default)]
    pub(crate) sources: Vec<PlanSource>,
    /// Candidate rules, included or not.
    pub(crate) rules: Vec<PlanRule>,
    /// Candidates or files left out because a cap was reached.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) truncated: usize,
}

const fn plan_version() -> u32 {
    PLAN_VERSION
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde's skip_serializing_if passes a reference"
)]
const fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// One instruction file found by [`discover`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Discovered {
    /// Repository-relative path, `/`-separated.
    pub(crate) rel: String,
    /// Which convention it follows.
    pub(crate) kind: SourceKind,
}

/// Directories never descended into: build output, dependencies, VCS data,
/// hippius-mem's own cache, and agent worktrees (whole copies of the repo
/// whose files would all be found twice).
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hippius-mem",
    "node_modules",
    "target",
    "vendor",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
];

/// Hidden directories that hold instruction files; every other hidden
/// directory is skipped.
const HIDDEN_DIRS_KEPT: &[&str] = &[
    ".claude",
    ".cursor",
    ".github",
    ".windsurf",
    ".devin",
    ".clinerules",
    ".grok",
];

/// Classify a repository-relative path, or `None` when it is not an
/// instruction file.
fn classify(rel: &str) -> Option<SourceKind> {
    let parts: Vec<&str> = rel.split('/').collect();
    let name = *parts.last()?;
    let under = |dir: &[&str]| {
        parts
            .windows(dir.len())
            .take(parts.len().saturating_sub(dir.len()))
            .any(|w| w == dir)
    };
    let lower = name.to_ascii_lowercase();
    let extension = Path::new(name).extension().and_then(|e| e.to_str());
    let is_md = extension.is_some_and(|e| e.eq_ignore_ascii_case("md"));
    match name {
        "CLAUDE.md" => return Some(SourceKind::ClaudeMd),
        "AGENTS.md" => return Some(SourceKind::AgentsMd),
        "GEMINI.md" => return Some(SourceKind::GeminiMd),
        ".cursorrules" => return Some(SourceKind::Cursorrules),
        ".windsurfrules" => return Some(SourceKind::Windsurfrules),
        ".clinerules" => return Some(SourceKind::Clinerules),
        _ => {}
    }
    if rel == ".github/copilot-instructions.md" {
        return Some(SourceKind::CopilotInstructions);
    }
    if lower.ends_with(".instructions.md") && under(&[".github", "instructions"]) {
        return Some(SourceKind::CopilotPathInstructions);
    }
    if is_md && under(&[".claude", "rules"]) {
        return Some(SourceKind::ClaudeRule);
    }
    if name == "SKILL.md" && under(&[".claude", "skills"]) {
        return Some(SourceKind::ClaudeSkill);
    }
    if (is_md || extension.is_some_and(|e| e.eq_ignore_ascii_case("mdc")))
        && under(&[".cursor", "rules"])
    {
        return Some(SourceKind::CursorRule);
    }
    if is_md && (under(&[".windsurf", "rules"]) || rel == ".windsurf/global_rules.md") {
        return Some(SourceKind::WindsurfRule);
    }
    if is_md && (under(&[".devin", "rules"]) || rel == ".devin/global_rules.md") {
        return Some(SourceKind::DevinRule);
    }
    if is_md && under(&[".clinerules"]) {
        return Some(SourceKind::Clinerules);
    }
    if is_md && under(&[".grok", "rules"]) {
        return Some(SourceKind::GrokRule);
    }
    None
}

/// Find the instruction files under `root`, sorted by path.
///
/// Symbolic links are not followed, so a link out of the repository is never
/// read. Returns the files and how many were left out past [`MAX_SOURCES`].
///
/// # Errors
///
/// Returns an error if `root` itself cannot be read.
pub(crate) fn discover(root: &Path) -> anyhow::Result<(Vec<Discovered>, usize)> {
    let mut found = Vec::new();
    std::fs::read_dir(root).with_context(|| format!("cannot read {}", root.display()))?;
    walk(root, "", 0, &mut found);
    found.sort_by(|a, b| a.rel.cmp(&b.rel));
    let dropped = found.len().saturating_sub(MAX_SOURCES);
    found.truncate(MAX_SOURCES);
    Ok((found, dropped))
}

fn walk(dir: &Path, rel_dir: &str, depth: usize, found: &mut Vec<Discovered>) {
    if depth > MAX_WALK_DEPTH {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let rel = if rel_dir.is_empty() {
            name.to_owned()
        } else {
            format!("{rel_dir}/{name}")
        };
        if file_type.is_dir() {
            let hidden_skipped = name.starts_with('.') && !HIDDEN_DIRS_KEPT.contains(&name);
            let worktrees = name == "worktrees" && rel_dir.rsplit('/').next() == Some(".claude");
            if SKIP_DIRS.contains(&name) || hidden_skipped || worktrees {
                continue;
            }
            walk(&entry.path(), &rel, depth + 1, found);
        } else if file_type.is_file()
            && let Some(kind) = classify(&rel)
        {
            found.push(Discovered { rel, kind });
        }
    }
}

/// The frontmatter fields the topic guess reads.
#[derive(Debug, Default, PartialEq, Eq)]
struct Frontmatter {
    /// `globs` (Cursor, Windsurf), `paths` (Claude Code) and `applyTo`
    /// (Copilot) patterns, split on commas.
    globs: Vec<String>,
    /// `name` (skills).
    name: Option<String>,
    /// `description`.
    description: Option<String>,
}

/// Split a leading `---` … `---` block off `text`. Returns the parsed fields,
/// the body, and how many lines the block took (for line numbers).
fn split_frontmatter(text: &str) -> (Frontmatter, &str, usize) {
    let mut fm = Frontmatter::default();
    let Some(rest) = text.strip_prefix("---\n") else {
        return (fm, text, 0);
    };
    let mut offset = 0;
    let mut bounds = None;
    for line in rest.split_inclusive('\n') {
        if line.trim_end() == "---" {
            bounds = Some((offset, offset + line.len()));
            break;
        }
        offset += line.len();
    }
    let Some((end, body_start)) = bounds else {
        return (fm, text, 0);
    };
    let block = &rest[..end];
    let after = &rest[body_start..];
    let consumed = block.lines().count() + 2;

    let mut list_key: Option<String> = None;
    for line in block.lines() {
        let trimmed = line.trim();
        if let Some(item) = trimmed.strip_prefix("- ") {
            if let Some(key) = &list_key {
                assign_frontmatter(&mut fm, key, item);
            }
            continue;
        }
        let Some((key, value)) = trimmed.split_once(':') else {
            list_key = None;
            continue;
        };
        let key = key.trim().to_owned();
        let value = value.trim();
        if value.is_empty() {
            list_key = Some(key);
        } else {
            list_key = None;
            assign_frontmatter(&mut fm, &key, value);
        }
    }
    (fm, after, consumed)
}

fn assign_frontmatter(fm: &mut Frontmatter, key: &str, raw: &str) {
    let value = unquote(raw);
    match key {
        "globs" | "paths" | "applyTo" => {
            let value = value.trim_start_matches('[').trim_end_matches(']');
            fm.globs.extend(
                split_globs(value)
                    .into_iter()
                    .map(|g| unquote(g).to_owned())
                    .filter(|g| !g.is_empty()),
            );
        }
        "name" => fm.name = Some(value.to_owned()),
        "description" => fm.description = Some(value.to_owned()),
        _ => {}
    }
}

/// Split a comma-separated glob list, keeping the commas inside a brace
/// group (`*.{ts,tsx}`) with their glob.
fn split_globs(value: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0_usize;
    let mut start = 0;
    for (idx, c) in value.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(&value[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    out.push(&value[start..]);
    out
}

fn unquote(raw: &str) -> &str {
    let t = raw.trim();
    t.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
        .unwrap_or(t)
        .trim()
}

/// A rule line found in one file, before the topic guess.
#[derive(Debug, PartialEq, Eq)]
struct RawCandidate {
    rule: String,
    line: usize,
    /// `(level, title)` of each heading above, outermost first.
    headings: Vec<(usize, String)>,
}

/// Remove the regions hippius-mem itself writes into instruction files: the
/// `<TEAM_MEMORY_MANDATES>` block and the `<!-- hippius-mem:start -->` …
/// `<!-- hippius-mem:end -->` region. They describe this tool, not the
/// team's style. Lines are blanked rather than removed so line numbers hold;
/// a block left open runs to the end of the file.
fn blank_managed_regions(lines: &mut [String]) {
    const REGIONS: &[(&str, &str)] = &[
        ("<TEAM_MEMORY_MANDATES>", "</TEAM_MEMORY_MANDATES>"),
        ("<!-- hippius-mem:start -->", "<!-- hippius-mem:end -->"),
    ];
    let mut open: Option<&str> = None;
    for line in lines.iter_mut() {
        if let Some(close) = open {
            if line.contains(close) {
                open = None;
            }
            line.clear();
            continue;
        }
        if let Some(&(_, close)) = REGIONS.iter().find(|(start, _)| line.contains(start)) {
            if !line.contains(close) {
                open = Some(close);
            }
            line.clear();
        }
    }
}

/// The text after a list marker (`- `, `* `, `+ `, `1. `, `1) `), or `None`.
fn list_item(trimmed: &str) -> Option<&str> {
    if let Some(rest) = trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
        .or_else(|| trimmed.strip_prefix("+ "))
    {
        return Some(rest);
    }
    let digits = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if !(1..=9).contains(&digits) {
        return None;
    }
    let rest = &trimmed[digits..];
    rest.strip_prefix(". ").or_else(|| rest.strip_prefix(") "))
}

/// ATX heading `(level, title)`, or `None`, read as taste profile bodies read
/// it ([`taste::heading_title`]), so `## C#` names the section `C#`.
fn heading(trimmed: &str) -> Option<(usize, String)> {
    taste::heading_title(trimmed).map(|(level, title)| (level, title.to_owned()))
}

/// First words of a sentence that make it an instruction.
const IMPERATIVE_STARTERS: &[&str] = &[
    "always", "never", "prefer", "avoid", "use", "don't", "do", "keep", "write", "name", "put",
    "make", "ensure", "place", "return", "wrap", "comment", "document", "add", "favor", "favour",
    "limit", "split", "group", "mark", "treat", "throw", "handle", "test", "follow", "only", "no",
    "every", "each",
];

/// Words that make a sentence a rule wherever they appear.
const RULE_WORDS: &[&str] = &["must", "never", "always", "should", "prefer", "avoid"];

fn is_instruction_sentence(sentence: &str) -> bool {
    let words: Vec<String> = sentence
        .split_whitespace()
        .map(|w| {
            w.trim_matches(|c: char| !c.is_alphanumeric() && c != '\'')
                .to_ascii_lowercase()
        })
        .collect();
    let Some(first) = words.first() else {
        return false;
    };
    IMPERATIVE_STARTERS.contains(&first.as_str())
        || words.iter().any(|w| RULE_WORDS.contains(&w.as_str()))
}

/// Split a paragraph into sentences at `. `, `! ` and `? ` (not inside
/// backticks, so `e.g. foo.rs` in code survives).
fn sentences(paragraph: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_code = false;
    let mut chars = paragraph.chars().peekable();
    while let Some(c) = chars.next() {
        current.push(c);
        if c == '`' {
            in_code = !in_code;
        }
        if !in_code && matches!(c, '.' | '!' | '?') && chars.peek().is_some_and(|n| *n == ' ') {
            let ends_abbrev = ["e.g.", "i.e.", "etc.", "vs."]
                .iter()
                .any(|a| current.to_ascii_lowercase().ends_with(a));
            if !ends_abbrev {
                out.push(std::mem::take(&mut current).trim().to_owned());
            }
        }
    }
    if !current.trim().is_empty() {
        out.push(current.trim().to_owned());
    }
    out
}

/// Clean a candidate and decide whether it is worth keeping.
fn clean_rule(raw: &str) -> Option<String> {
    let rule = taste::normalize_rule_text(raw)?;
    let chars = rule.chars().count();
    if !(MIN_RULE_CHARS..=MAX_RULE_CHARS).contains(&chars) {
        return None;
    }
    // A lead-in to a nested list ("Sources to discover:") is not a rule; its
    // children are.
    if rule.ends_with(':') {
        return None;
    }
    if rule.split_whitespace().count() < 3 {
        return None;
    }
    Some(rule)
}

/// The list item or paragraph being collected: (first line number, indent,
/// is a list item, text so far).
type Pending = (usize, usize, bool, String);

/// Turn the collected item or paragraph into candidates: a list item is one
/// candidate, a paragraph gives one per instruction sentence.
fn flush(pending: &mut Option<Pending>, headings: &[(usize, String)], out: &mut Vec<RawCandidate>) {
    let Some((line, _, is_item, text)) = pending.take() else {
        return;
    };
    let pieces = if is_item {
        vec![text]
    } else {
        sentences(&text)
            .into_iter()
            .filter(|s| is_instruction_sentence(s))
            .collect()
    };
    for piece in pieces {
        if let Some(rule) = clean_rule(&piece) {
            out.push(RawCandidate {
                rule,
                line,
                headings: headings.to_vec(),
            });
        }
    }
}

/// Extract candidate rule lines from one file's body. `line_offset` is the
/// number of lines before `body` in the file (a frontmatter block).
fn extract_candidates(body: &str, line_offset: usize) -> Vec<RawCandidate> {
    let mut lines: Vec<String> = body.lines().map(str::to_owned).collect();
    blank_managed_regions(&mut lines);

    let mut out = Vec::new();
    let mut headings: Vec<(usize, String)> = Vec::new();
    let mut fence: Option<String> = None;
    let mut in_comment = false;
    let mut pending: Option<Pending> = None;

    for (idx, line) in lines.iter().enumerate() {
        let number = idx + 1 + line_offset;
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start().len();

        if let Some(marker) = &fence {
            if trimmed.starts_with(marker.as_str()) {
                fence = None;
            }
            continue;
        }
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            flush(&mut pending, &headings, &mut out);
            fence = Some(trimmed.chars().take(3).collect());
            continue;
        }
        if in_comment {
            if trimmed.contains("-->") {
                in_comment = false;
            }
            continue;
        }
        if trimmed.starts_with("<!--") {
            flush(&mut pending, &headings, &mut out);
            in_comment = !trimmed.contains("-->");
            continue;
        }
        if trimmed.is_empty() {
            flush(&mut pending, &headings, &mut out);
            continue;
        }
        if let Some((level, title)) = heading(trimmed) {
            flush(&mut pending, &headings, &mut out);
            headings.retain(|(l, _)| *l < level);
            headings.push((level, title));
            continue;
        }
        // Tables, block quotes, HTML and horizontal rules carry no rules.
        if trimmed.starts_with('|')
            || trimmed.starts_with('>')
            || trimmed.starts_with('<')
            || trimmed.chars().all(|c| matches!(c, '-' | '*' | '_' | ' '))
        {
            flush(&mut pending, &headings, &mut out);
            continue;
        }
        if let Some(item) = list_item(trimmed) {
            flush(&mut pending, &headings, &mut out);
            pending = Some((number, indent, true, item.to_owned()));
            continue;
        }
        // A continuation of the open item (indented under it) or paragraph.
        match &mut pending {
            Some((_, item_indent, true, text)) if indent > *item_indent => {
                text.push(' ');
                text.push_str(trimmed);
            }
            Some((_, _, false, text)) => {
                text.push(' ');
                text.push_str(trimmed);
            }
            _ => {
                flush(&mut pending, &headings, &mut out);
                pending = Some((number, indent, false, trimmed.to_owned()));
            }
        }
    }
    flush(&mut pending, &headings, &mut out);
    out
}

/// Every language topic `language_for_path` can return.
fn language_topics() -> BTreeSet<&'static str> {
    taste::LANGUAGE_EXTENSIONS
        .iter()
        .chain(taste::LANGUAGE_FILENAMES)
        .map(|&(_, lang)| lang)
        .collect()
}

/// Language topics that are also ordinary English words; naming one in a
/// heading or rule says nothing about the language.
const AMBIGUOUS_LANGUAGE_WORDS: &[&str] = &["c", "r", "just", "make", "go", "less", "sc"];

/// Cross-cutting topics and the words that name them.
const CROSS_CUTTING_WORDS: &[(&str, &[&str])] = &[
    (
        "comments",
        &["comment", "comments", "docstring", "docstrings"],
    ),
    ("naming", &["naming", "names"]),
    ("testing", &["test", "tests", "testing"]),
    ("errors", &["error", "errors", "panics", "exceptions"]),
    ("git", &["git", "commit", "commits", "branch", "branches"]),
    (
        "structure",
        &["structure", "modules", "layout", "architecture"],
    ),
    (
        "general",
        &[
            "style",
            "conventions",
            "convention",
            "guidelines",
            "taste",
            "idioms",
            "formatting",
        ],
    ),
];

/// Short names people write for a language in prose (`TS`, `golang`). Other
/// file extensions are not accepted as words: `CLAUDE.md` names no language.
const LANGUAGE_NICKNAMES: &[&str] = &[
    "golang", "js", "ts", "py", "bash", "sh", "zsh", "c++", "c#", "cpp",
];

/// Lowercased words of `text`, split on anything but letters, digits, `+`
/// and `#` (so `rust-style` gives `rust` and `style`, and `C++` survives).
fn words_of(text: &str) -> Vec<String> {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '#')))
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

/// The language named by a word in `text` (`Rust`, `TypeScript`, `TS`), if any.
fn language_word(text: &str, languages: &BTreeSet<&'static str>) -> Option<String> {
    words_of(text).into_iter().find_map(|word| {
        if AMBIGUOUS_LANGUAGE_WORDS.contains(&word.as_str()) {
            return None;
        }
        let topic = TasteTopic::parse(&word).ok()?;
        let name = topic.as_str();
        let named = name == word || LANGUAGE_NICKNAMES.contains(&word.as_str());
        (named && languages.contains(name)).then(|| name.to_owned())
    })
}

fn cross_cutting_word(text: &str) -> Option<&'static str> {
    let words = words_of(text);
    CROSS_CUTTING_WORDS
        .iter()
        .find(|(_, names)| words.iter().any(|w| names.contains(&w.as_str())))
        .map(|&(topic, _)| topic)
}

/// The language a glob targets (`**/*.rs` → `rust`, `src/*.{ts,tsx}` →
/// `typescript`), or `None` for a directory glob.
fn glob_language(glob: &str) -> Option<&'static str> {
    let last = glob.trim().rsplit('/').next()?;
    let expanded = match (last.find('{'), last.find('}')) {
        (Some(open), Some(close)) if open < close => {
            let first = last[open + 1..close].split(',').next().unwrap_or("");
            format!("{}{first}{}", &last[..open], &last[close + 1..])
        }
        _ => last.to_owned(),
    };
    let probe = expanded.replace('*', "x");
    taste::language_for_path(&probe)
}

/// A topic guess: the topic, how sure, and what it rests on.
struct Guess {
    topic: String,
    confidence: Confidence,
    basis: String,
    /// Index into the candidate's headings of the heading the guess came
    /// from, so that heading is not also used as the section.
    from_heading: Option<usize>,
}

/// Guess one candidate's topic. Strongest signal first: frontmatter globs,
/// the skill or file name, the headings above (innermost first), then the
/// rule's own words.
fn guess_topic(
    fm: &Frontmatter,
    rel: &str,
    candidate: &RawCandidate,
    languages: &BTreeSet<&'static str>,
) -> Option<Guess> {
    let glob_langs: BTreeSet<&str> = fm.globs.iter().filter_map(|g| glob_language(g)).collect();
    if let Some(&lang) = glob_langs.iter().next() {
        let confidence = if glob_langs.len() == 1 {
            Confidence::High
        } else {
            Confidence::Medium
        };
        return Some(Guess {
            topic: lang.to_owned(),
            confidence,
            basis: format!("frontmatter globs `{}`", fm.globs.join(", ")),
            from_heading: None,
        });
    }
    let stem = rel
        .rsplit('/')
        .next()
        .unwrap_or(rel)
        .split('.')
        .next()
        .unwrap_or("");
    // A SKILL.md is named by its directory and `name:`; any other file by its stem.
    let file_label = if rel.ends_with("/SKILL.md") {
        let dir = rel.rsplit('/').nth(1).unwrap_or("");
        format!("{dir} {}", fm.name.as_deref().unwrap_or(""))
    } else {
        stem.to_owned()
    };
    let generic_name = matches!(
        stem,
        "CLAUDE" | "AGENTS" | "GEMINI" | "" | "copilot-instructions" | "global_rules"
    );
    if !generic_name {
        if let Some(lang) = language_word(&file_label, languages) {
            return Some(Guess {
                topic: lang,
                confidence: Confidence::High,
                basis: format!("file name `{file_label}`").replace("  ", " "),
                from_heading: None,
            });
        }
        if let Some(topic) = cross_cutting_word(&file_label) {
            return Some(Guess {
                topic: topic.to_owned(),
                confidence: Confidence::Medium,
                basis: format!("file name `{}`", file_label.trim()),
                from_heading: None,
            });
        }
    }
    for (idx, (_, title)) in candidate.headings.iter().enumerate().rev() {
        if let Some(lang) = language_word(title, languages) {
            return Some(Guess {
                topic: lang,
                confidence: Confidence::High,
                basis: format!("heading `{title}`"),
                from_heading: Some(idx),
            });
        }
    }
    for (idx, (_, title)) in candidate.headings.iter().enumerate().rev() {
        if let Some(topic) = cross_cutting_word(title) {
            return Some(Guess {
                topic: topic.to_owned(),
                confidence: Confidence::Medium,
                basis: format!("heading `{title}`"),
                from_heading: Some(idx),
            });
        }
    }
    // In a rule's own text only a capitalized name counts (`In Rust, …`):
    // lowercase `json` or `rust` there is usually a flag, file or crate.
    let capitalized: String = candidate
        .rule
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '#')))
        .filter(|w| w.starts_with(|c: char| c.is_ascii_uppercase()))
        .collect::<Vec<_>>()
        .join(" ");
    if let Some(lang) = language_word(&capitalized, languages) {
        return Some(Guess {
            topic: lang,
            confidence: Confidence::Medium,
            basis: "language named in the rule".to_owned(),
            from_heading: None,
        });
    }
    if let Some(desc) = fm.description.as_deref()
        && let Some(lang) = language_word(desc, languages)
    {
        return Some(Guess {
            topic: lang,
            confidence: Confidence::Medium,
            basis: "frontmatter description".to_owned(),
            from_heading: None,
        });
    }
    cross_cutting_word(&candidate.rule).map(|topic| Guess {
        topic: topic.to_owned(),
        confidence: Confidence::Low,
        basis: "keyword in the rule".to_owned(),
        from_heading: None,
    })
}

/// Turn one file's text into plan rules.
///
/// A rule is included by default when its topic guess is at least
/// [`Confidence::Medium`], or when it comes from a dedicated rules file
/// (every line of `.cursor/rules/*.mdc` is meant as a rule). The rest are
/// listed with `include: false` for a reviewer to flip.
pub(crate) fn extract(text: &str, kind: SourceKind, rel: &str) -> Vec<PlanRule> {
    let normalized = text.replace("\r\n", "\n");
    let (fm, body, offset) = split_frontmatter(&normalized);
    let languages = language_topics();
    extract_candidates(body, offset)
        .into_iter()
        .map(|candidate| {
            let guess = guess_topic(&fm, rel, &candidate, &languages);
            let (topic, confidence, basis, from_heading) = match guess {
                Some(g) => (g.topic, g.confidence, g.basis, g.from_heading),
                None => (
                    "general".to_owned(),
                    Confidence::Low,
                    "no signal".to_owned(),
                    None,
                ),
            };
            let include = confidence >= Confidence::Medium
                || (kind.is_dedicated_rules() && basis != "no signal");
            // The innermost sub-heading becomes the profile section, unless
            // it is the heading that named the topic or the file's title.
            let section = candidate
                .headings
                .iter()
                .enumerate()
                .next_back()
                .filter(|&(idx, (level, _))| *level >= 2 && Some(idx) != from_heading)
                .map(|(_, (_, title))| title.clone())
                .filter(|t| !t.is_empty());
            let heading = (!candidate.headings.is_empty()).then(|| {
                candidate
                    .headings
                    .iter()
                    .map(|(_, t)| t.as_str())
                    .collect::<Vec<_>>()
                    .join(" > ")
            });
            PlanRule {
                include,
                topic,
                rule: candidate.rule,
                repo: None,
                section,
                source: rel.to_owned(),
                line: candidate.line,
                heading,
                confidence,
                basis,
            }
        })
        .collect()
}

/// Scan `root` and build the plan for scope `repo`. Reads files; writes nothing.
///
/// # Errors
///
/// Returns an error if `root` cannot be read.
pub(crate) fn build_plan(root: &Path, repo: &str) -> anyhow::Result<Plan> {
    let (found, mut truncated) = discover(root)?;
    let mut sources = Vec::with_capacity(found.len());
    let mut rules: Vec<PlanRule> = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for Discovered { rel, kind } in found {
        let path = root.join(&rel);
        let skipped = match std::fs::metadata(&path) {
            Ok(meta) if meta.len() > MAX_SOURCE_BYTES => {
                Some(format!("larger than {MAX_SOURCE_BYTES} bytes"))
            }
            Ok(_) => None,
            Err(err) => Some(format!("unreadable: {err}")),
        };
        let text = match (&skipped, std::fs::read_to_string(&path)) {
            (None, Ok(text)) => Some(text),
            _ => None,
        };
        let skipped = skipped.or_else(|| text.is_none().then(|| "not UTF-8 text".to_owned()));
        let mut count = 0;
        for rule in text
            .as_deref()
            .map(|t| extract(t, kind, &rel))
            .unwrap_or_default()
        {
            let Some(key) = taste::rule_key(&rule.rule) else {
                continue;
            };
            if !seen.insert((rule.topic.clone(), key)) {
                continue;
            }
            count += 1;
            if rules.len() < MAX_CANDIDATES {
                rules.push(rule);
            } else {
                truncated += 1;
            }
        }
        sources.push(PlanSource {
            path: rel,
            kind,
            candidates: count,
            skipped,
        });
    }
    Ok(Plan {
        version: PLAN_VERSION,
        repo: repo.to_owned(),
        sources,
        rules,
        truncated,
    })
}

/// Read and check a plan written by `--json` (and perhaps edited).
///
/// # Errors
///
/// Returns an error if the file cannot be read, is not a plan, or holds an
/// included rule with an invalid topic or an empty rule.
pub(crate) fn read_plan(path: &Path) -> anyhow::Result<Plan> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read plan file {}", path.display()))?;
    let plan: Plan = serde_json::from_str(&text)
        .with_context(|| format!("{} is not a taste import plan", path.display()))?;
    anyhow::ensure!(
        plan.version <= PLAN_VERSION,
        "plan version {} is newer than this hippius-mem understands ({PLAN_VERSION})",
        plan.version
    );
    for (idx, rule) in plan.rules.iter().enumerate().filter(|(_, r)| r.include) {
        TasteTopic::parse(&rule.topic)
            .map_err(|err| anyhow::anyhow!("rule {} (`{}`): {err}", idx + 1, rule.rule))?;
        anyhow::ensure!(
            taste::normalize_rule_text(&rule.rule).is_some(),
            "rule {} is empty",
            idx + 1
        );
    }
    Ok(plan)
}

/// Render `plan` as a readable table.
fn render_table(plan: &Plan, root: &Path) -> String {
    let included = plan.rules.iter().filter(|r| r.include).count();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "taste import plan for {} (scope: {}): {} source file(s), {} candidate rule(s), {} included",
        single_line(&root.display().to_string()),
        plan.repo,
        plan.sources.len(),
        plan.rules.len(),
        included
    );
    if plan.sources.is_empty() {
        let _ = writeln!(out, "\nNo agent instruction files found.");
        return out;
    }
    let _ = writeln!(out, "\nSources:");
    for source in &plan.sources {
        let kind = serde_json::to_value(source.kind)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        match &source.skipped {
            Some(why) => {
                let _ = writeln!(
                    out,
                    "  {} ({kind}): skipped, {why}",
                    single_line(&source.path)
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "  {} ({kind}): {} candidate(s)",
                    single_line(&source.path),
                    source.candidates
                );
            }
        }
    }
    if !plan.rules.is_empty() {
        let _ = writeln!(out, "\nRules ([x] = sent by --apply):");
        for rule in &plan.rules {
            let mark = if rule.include { "[x]" } else { "[ ]" };
            let confidence = format!("{:?}", rule.confidence).to_ascii_lowercase();
            let text: String = rule.rule.chars().take(100).collect();
            let ellipsis = if rule.rule.chars().count() > 100 {
                "…"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "  {mark} {:<11} {:<6} {}:{}  {text}{ellipsis}",
                rule.topic,
                confidence,
                single_line(&rule.source),
                rule.line
            );
        }
    }
    if plan.truncated > 0 {
        let _ = writeln!(
            out,
            "\n{} more candidate(s) or file(s) left out (cap reached); import in parts with --plan-file.",
            plan.truncated
        );
    }
    let _ = writeln!(
        out,
        "\nNothing was written. To review: `hippius-mem taste import --json > plan.json`, edit each \
         rule's `include` / `topic` / `section`, then `hippius-mem taste import --apply --plan-file \
         plan.json`. Low-confidence lines are left out unless you include them."
    );
    out
}

/// What one `append` did.
#[derive(Debug, Default)]
struct ApplyTally {
    /// `(outcome, count)` in first-seen order.
    outcomes: Vec<(String, usize)>,
    errors: Vec<String>,
}

impl ApplyTally {
    fn count(&mut self, outcome: &str) {
        if let Some(entry) = self.outcomes.iter_mut().find(|(o, _)| o == outcome) {
            entry.1 += 1;
        } else {
            self.outcomes.push((outcome.to_owned(), 1));
        }
    }
}

/// The `taste` tool arguments that append `rule`.
///
/// A `(why: …)` the source rule already ends with is sent as the rule's
/// `rationale`; otherwise none is sent. Where the rule came from is never
/// sent: a rationale is stored in the profile with the rule, so provenance
/// there would cost delivery budget on every edit, override the source's own
/// reason and rewrite every rule's reason when line numbers shift. The plan
/// and the `--apply` output name the source instead ([`provenance`]).
fn append_arguments(plan: &Plan, rule: &PlanRule) -> Value {
    let repo = rule.repo.as_deref().unwrap_or(&plan.repo);
    let (bare, why) = hippius_mem_core::split_rationale(&rule.rule);
    let mut args = json!({
        "action": "append",
        "topic": rule.topic,
        "rule": bare.trim(),
        "repo": repo,
    });
    if let Some(map) = args.as_object_mut() {
        if let Some(why) = why {
            map.insert("rationale".to_owned(), Value::String(why.to_owned()));
        }
        if let Some(section) = rule.section.as_deref() {
            map.insert("section".to_owned(), Value::String(section.to_owned()));
        }
    }
    args
}

/// Where `rule` came from: its source file, with `:<line>` when known, on
/// one line whatever the file is called.
fn provenance(rule: &PlanRule) -> String {
    let source = single_line(&rule.source);
    if rule.line > 0 {
        format!("{source}:{}", rule.line)
    } else {
        source
    }
}

/// Send the plan's included rules (at most `limit`) through the daemon.
fn apply(
    plan: &Plan,
    limit: usize,
    port: u16,
    token: &str,
    team: Option<&str>,
    out: &mut impl std::io::Write,
) -> anyhow::Result<()> {
    let included: Vec<&PlanRule> = plan.rules.iter().filter(|r| r.include).collect();
    let mut target = "/call/taste".to_owned();
    if let Some(team) = team {
        let _ = write!(target, "?team={}", percent_encode(team));
    }
    let mut tally = ApplyTally::default();
    for rule in included.iter().take(limit) {
        let payload = serde_json::to_string(&append_arguments(plan, rule))?;
        let request = Request {
            port,
            target: &target,
            body: Some(&payload),
            read_timeout: CALL_READ_TIMEOUT,
        };
        // A transport failure (daemon gone) stops the run: every later rule
        // would fail the same way. A refused rule does not.
        let (status, body) = daemon_client::send(&request, token)?;
        if status != 200 {
            let why = body.trim().chars().take(200).collect::<String>();
            writeln!(
                out,
                "  error      {:<11} {}  [{}]  ({why})",
                rule.topic,
                rule.rule,
                provenance(rule)
            )?;
            tally.errors.push(rule.rule.clone());
            continue;
        }
        let answer: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        let outcome = answer["outcome"]
            .as_str()
            .or_else(|| {
                answer["deduplicated"]
                    .as_bool()
                    .and_then(|d| d.then_some("unchanged"))
            })
            .unwrap_or("saved");
        writeln!(
            out,
            "  {outcome:<10} {:<11} {}  [{}]",
            rule.topic,
            rule.rule,
            provenance(rule)
        )?;
        tally.count(outcome);
    }
    let sent = included.len().min(limit);
    let mut summary = format!("taste import: sent {sent} rule(s)");
    for (outcome, n) in &tally.outcomes {
        let _ = write!(summary, ", {n} {outcome}");
    }
    if !tally.errors.is_empty() {
        let _ = write!(summary, ", {} refused", tally.errors.len());
    }
    writeln!(out, "{summary}.")?;
    if tally
        .outcomes
        .iter()
        .any(|(o, _)| o == "proposed" || o == "seconded")
    {
        writeln!(
            out,
            "Rules marked `proposed` wait for the team owner: `hippius-mem taste proposals` lists them."
        )?;
    }
    if included.len() > limit {
        writeln!(
            out,
            "{} included rule(s) were NOT sent (limit {limit}). Review what landed, then re-run with \
             a larger --limit, or trim the plan with --plan-file.",
            included.len() - limit
        )?;
    }
    Ok(())
}

/// `hippius-mem taste import ...`.
///
/// # Errors
///
/// Returns an error for invalid arguments, an unreadable root or plan file,
/// or (with `--apply`) an unreachable daemon.
pub(crate) fn run(args: &[String]) -> anyhow::Result<()> {
    let parsed: Parsed = taste_cmd::parse(
        args,
        &[
            "--root",
            "--repo",
            "--plan-file",
            "--limit",
            "--port",
            "--token-file",
            "--team",
        ],
        &["--apply", "--json"],
    )?;
    let mut stdout = std::io::stdout().lock();
    if parsed.help {
        writeln!(stdout, "{USAGE}")?;
        return Ok(());
    }
    anyhow::ensure!(
        parsed.words.is_empty(),
        "`taste import` takes no positional arguments\n{USAGE}"
    );
    let limit = match parsed.value("--limit") {
        None => DEFAULT_LIMIT,
        Some(raw) => raw
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid --limit value `{raw}`\n{USAGE}"))?,
    };
    let root = match parsed.value("--root") {
        Some(dir) => PathBuf::from(dir),
        None => std::env::current_dir().context("cannot read the current directory")?,
    };
    // The repository root, so `taste import` run from a subdirectory still
    // finds the root CLAUDE.md.
    let root = git_toplevel(&root).unwrap_or(root);

    let explicit_repo = parsed.value("--repo");
    if let Some(repo) = explicit_repo {
        anyhow::ensure!(!repo.trim().is_empty(), "--repo requires a value\n{USAGE}");
    }
    let mut plan = if let Some(path) = parsed.value("--plan-file") {
        read_plan(Path::new(path))?
    } else {
        build_plan(&root, &plan_repo(explicit_repo, &root)?)?
    };
    if let Some(repo) = explicit_repo {
        repo.clone_into(&mut plan.repo);
    }

    if !parsed.has_switch("--apply") {
        if parsed.has_switch("--json") {
            serde_json::to_writer_pretty(&mut stdout, &plan)?;
            writeln!(stdout)?;
        } else {
            stdout.write_all(render_table(&plan, &root).as_bytes())?;
        }
        return Ok(());
    }

    if !plan.rules.iter().any(|r| r.include) {
        writeln!(stdout, "taste import: no included rules; nothing to apply.")?;
        return Ok(());
    }
    let port = taste_cmd::parse_port(parsed.value("--port"))?;
    let token = daemon_client::token(&daemon_client::token_path(parsed.value("--token-file")))?;
    let team = taste_cmd::resolve_cli_team(parsed.value("--team"), Some(&root))?;
    apply(&plan, limit, port, &token, team.as_deref(), &mut stdout)
}

/// The scope a new plan imports into: `--repo` when given, else the
/// repository at `root` (its `origin` name or directory), else team-wide
/// outside a repository.
///
/// # Errors
///
/// Returns an error when the repository's derived name is `global` in any
/// case: that name always means team-wide, so the repository's own rules
/// would land as every repository's taste. `--repo` must name it.
fn plan_repo(explicit: Option<&str>, root: &Path) -> anyhow::Result<String> {
    if let Some(repo) = explicit {
        return Ok(repo.to_owned());
    }
    match taste_cmd::resolve_read_repo(None, Some(root)) {
        Some(name) if hippius_mem::server::is_reserved_repo_name(&name) => {
            Err(crate::call::reserved_repo_error(&name))
        }
        Some(name) => Ok(name),
        None => Ok("global".to_owned()),
    }
}

/// `git rev-parse --show-toplevel` of `dir`, or `None` outside a repository.
pub(crate) fn git_toplevel(dir: &Path) -> Option<PathBuf> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "--show-toplevel"])
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim_end_matches(['\n', '\r']);
    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        reason = "tests assert directly on fixture-built plans"
    )]

    use super::*;

    fn write(root: &Path, rel: &str, body: &str) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }

    /// A checkout named `global` (any case) does not import its rules as
    /// team-wide taste by default: `--repo` must name it.
    #[test]
    fn a_checkout_named_global_needs_an_explicit_repo() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("GLOBAL");
        std::fs::create_dir(&root).unwrap();
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(["init", "-q"])
            .status()
            .unwrap();
        assert!(status.success());
        write(&root, "CLAUDE.md", "# Style\n\n- Prefer early returns.\n");

        let args = ["--root".to_owned(), root.display().to_string()];
        let err = run(&args).unwrap_err();
        assert!(err.to_string().contains("pass --repo <name>"), "{err}");
        assert_eq!(plan_repo(Some("widget"), &root).unwrap(), "widget");
        assert_eq!(plan_repo(Some("global"), &root).unwrap(), "global");

        let named = tmp.path().join("widget");
        std::fs::create_dir(&named).unwrap();
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(&named)
            .args(["init", "-q"])
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(plan_repo(None, &named).unwrap(), "widget");
        assert_eq!(plan_repo(None, tmp.path()).unwrap(), "global");
    }

    #[test]
    fn classify_recognizes_each_documented_convention() {
        let cases = [
            ("CLAUDE.md", Some(SourceKind::ClaudeMd)),
            ("pkg/api/CLAUDE.md", Some(SourceKind::ClaudeMd)),
            ("AGENTS.md", Some(SourceKind::AgentsMd)),
            ("web/GEMINI.md", Some(SourceKind::GeminiMd)),
            (".claude/rules/rust.md", Some(SourceKind::ClaudeRule)),
            (".claude/rules/backend/api.md", Some(SourceKind::ClaudeRule)),
            (
                ".claude/skills/rust-style/SKILL.md",
                Some(SourceKind::ClaudeSkill),
            ),
            (".claude/skills/rust-style/reference.md", None),
            (".cursor/rules/ts.mdc", Some(SourceKind::CursorRule)),
            (".cursorrules", Some(SourceKind::Cursorrules)),
            (
                ".github/copilot-instructions.md",
                Some(SourceKind::CopilotInstructions),
            ),
            (
                ".github/instructions/py.instructions.md",
                Some(SourceKind::CopilotPathInstructions),
            ),
            (".github/instructions/notes.md", None),
            (".windsurfrules", Some(SourceKind::Windsurfrules)),
            (".windsurf/rules/go.md", Some(SourceKind::WindsurfRule)),
            (".devin/global_rules.md", Some(SourceKind::DevinRule)),
            (".clinerules/style.md", Some(SourceKind::Clinerules)),
            (".grok/rules/style.md", Some(SourceKind::GrokRule)),
            ("README.md", None),
            ("docs/rules/x.md", None),
        ];
        for (rel, want) in cases {
            assert_eq!(classify(rel), want, "{rel}");
        }
    }

    #[test]
    fn discover_walks_the_tree_and_skips_build_output_hidden_dirs_and_worktrees() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write(root, "CLAUDE.md", "# x\n");
        write(root, "crates/core/AGENTS.md", "# x\n");
        write(root, ".claude/rules/rust.md", "- x\n");
        write(root, ".cursor/rules/ts.mdc", "- x\n");
        write(root, "node_modules/pkg/CLAUDE.md", "# no\n");
        write(root, "target/CLAUDE.md", "# no\n");
        write(root, ".claude/worktrees/agent-1/CLAUDE.md", "# no\n");
        write(root, ".idea/CLAUDE.md", "# no\n");
        let (found, dropped) = discover(root).unwrap();
        let rels: Vec<&str> = found.iter().map(|d| d.rel.as_str()).collect();
        assert_eq!(
            rels,
            [
                ".claude/rules/rust.md",
                ".cursor/rules/ts.mdc",
                "CLAUDE.md",
                "crates/core/AGENTS.md"
            ]
        );
        assert_eq!(dropped, 0);
    }

    #[test]
    fn extraction_skips_the_mandates_block_code_fences_and_prose() {
        let text = "\
# CLAUDE.md

This repository builds a widget server. It has three crates.

<TEAM_MEMORY_MANDATES>
## Team memory (hippius-mem)
- Always pass `repo` on recall and remember calls
</TEAM_MEMORY_MANDATES>

## Rust style

- Prefer `thiserror` enums for library errors
- Never call `unwrap` in library code;
  tests may use it.
- Sources:
  - Keep modules under 500 lines each

```rust
// - not a rule inside a fence
```

## Workflow

Run `cargo test` before pushing. Always squash fixup commits before merging.
<!-- hippius-mem:start -->
- Generated line that must not appear
<!-- hippius-mem:end -->
";
        let rules = extract(text, SourceKind::ClaudeMd, "CLAUDE.md");
        let texts: Vec<&str> = rules.iter().map(|r| r.rule.as_str()).collect();
        assert_eq!(
            texts,
            [
                "Prefer `thiserror` enums for library errors",
                "Never call `unwrap` in library code; tests may use it.",
                "Keep modules under 500 lines each",
                "Always squash fixup commits before merging.",
            ],
            "{rules:#?}"
        );
        assert!(rules[..3].iter().all(|r| r.topic == "rust" && r.include));
        assert_eq!(rules[0].confidence, Confidence::High);
        assert_eq!(rules[0].line, 12);
        assert_eq!(rules[0].heading.as_deref(), Some("CLAUDE.md > Rust style"));
        // The heading that named the topic is not repeated as a section.
        assert_eq!(rules[0].section, None);
        // `commits` names the git topic, but only as a keyword in the rule.
        assert_eq!(rules[3].topic, "git");
        assert_eq!(rules[3].confidence, Confidence::Low);
        assert!(!rules[3].include);
        assert_eq!(rules[3].section.as_deref(), Some("Workflow"));
    }

    #[test]
    fn frontmatter_globs_and_names_decide_the_topic() {
        let cursor = "---\ndescription: TS rules\nglobs: src/**/*.ts, src/**/*.tsx\nalwaysApply: false\n---\n- Use named exports only for modules\n";
        let rules = extract(cursor, SourceKind::CursorRule, ".cursor/rules/frontend.mdc");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].topic, "typescript");
        assert_eq!(rules[0].confidence, Confidence::High);
        assert_eq!(rules[0].line, 6);

        let claude_rule = "---\npaths:\n  - \"src/**/*.{rs,toml}\"\n---\n# API\n- Return `Result` from every handler\n";
        let rules = extract(claude_rule, SourceKind::ClaudeRule, ".claude/rules/api.md");
        assert_eq!(rules[0].topic, "rust");

        let copilot = "---\napplyTo: \"**/*.py\"\n---\nPrefer f-strings over `%` formatting.\n";
        let rules = extract(
            copilot,
            SourceKind::CopilotPathInstructions,
            ".github/instructions/py.instructions.md",
        );
        assert_eq!(rules[0].topic, "python");

        let skill = "---\nname: go-style\ndescription: Team Go idioms\n---\n- Return early instead of nesting else blocks\n";
        let rules = extract(
            skill,
            SourceKind::ClaudeSkill,
            ".claude/skills/go-style/SKILL.md",
        );
        // `go` alone is too ambiguous to name the language; `style` is general.
        assert_eq!(rules[0].topic, "general");
        assert_eq!(rules[0].confidence, Confidence::Medium);
        assert!(rules[0].include);

        let named = "- Comment why, not what, on every public item\n";
        let rules = extract(named, SourceKind::ClaudeRule, ".claude/rules/comments.md");
        assert_eq!(rules[0].topic, "comments");
        assert!(rules[0].include);

        let shell = "## Bash scripts\n- Quote every variable expansion in scripts\n";
        let rules = extract(shell, SourceKind::AgentsMd, "AGENTS.md");
        assert_eq!(rules[0].topic, "shell");
    }

    #[test]
    fn glob_language_handles_braces_and_directory_globs() {
        assert_eq!(glob_language("**/*.rs"), Some("rust"));
        assert_eq!(glob_language("src/*.{ts,tsx}"), Some("typescript"));
        assert_eq!(glob_language("src/api/**"), None);
        assert_eq!(glob_language("Dockerfile"), Some("docker"));
    }

    #[test]
    fn build_plan_dedups_and_round_trips_through_a_plan_file() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write(
            root,
            "CLAUDE.md",
            "## Rust\n- Prefer enums over bool flags\n",
        );
        write(
            root,
            "AGENTS.md",
            "## Rust\n- prefer enums over bool flags\n- Use `anyhow` only in binaries\n",
        );
        let plan = build_plan(root, "widget").unwrap();
        assert_eq!(plan.rules.len(), 2, "{plan:#?}");
        assert_eq!(plan.sources.len(), 2);
        assert_eq!(plan.sources[0].path, "AGENTS.md");
        assert_eq!(plan.sources[0].candidates, 2);
        assert_eq!(
            plan.sources[1].candidates, 0,
            "the duplicate is counted once"
        );

        let mut edited = plan.clone();
        edited.rules[1].include = false;
        "rs".clone_into(&mut edited.rules[0].topic);
        let file = root.join("plan.json");
        std::fs::write(&file, serde_json::to_string_pretty(&edited).unwrap()).unwrap();
        let read = read_plan(&file).unwrap();
        assert_eq!(read, edited);
        let args = append_arguments(&read, &read.rules[0]);
        assert_eq!(args["topic"], "rs");
        assert_eq!(args["repo"], "widget");
        assert_eq!(args["action"], "append");
        assert!(
            args.get("rationale").is_none(),
            "provenance is never stored as a rule's reason: {args}"
        );
        assert_eq!(provenance(&read.rules[0]), "AGENTS.md:2");
        let mut hostile = read.rules[0].clone();
        hostile.source = "a\n[x] rust fake.md".to_owned();
        assert_eq!(provenance(&hostile), "a [x] rust fake.md:2");
        let mut renamed = read.clone();
        renamed.rules[0].source.clone_from(&hostile.source);
        assert!(!render_table(&renamed, root).contains("\n[x] rust fake.md"));

        // A hand-written minimal plan is accepted; a bad topic is not.
        std::fs::write(
            &file,
            r#"{"repo":"global","rules":[{"topic":"rust","rule":"Use thiserror","source":"x"}]}"#,
        )
        .unwrap();
        let minimal = read_plan(&file).unwrap();
        assert!(minimal.rules[0].include);
        std::fs::write(
            &file,
            r#"{"repo":"global","rules":[{"topic":"no spaces!","rule":"x","source":"x"}]}"#,
        )
        .unwrap();
        assert!(read_plan(&file).is_err());

        // Nothing under the root was changed.
        assert_eq!(
            std::fs::read_to_string(root.join("CLAUDE.md")).unwrap(),
            "## Rust\n- Prefer enums over bool flags\n"
        );
        let table = render_table(&plan, root);
        assert!(table.contains("[x] rust"), "{table}");
        assert!(table.contains("Nothing was written"), "{table}");
    }

    #[test]
    fn a_source_rules_own_reason_becomes_its_rationale() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write(
            root,
            ".claude/rules/rust.md",
            "---\nglobs: \"**/*.rs\"\n---\n## C#\n- Never call unwrap in library code (why: a panic takes the daemon down)\n",
        );
        let plan = build_plan(root, "widget").unwrap();
        assert_eq!(plan.rules.len(), 1, "{plan:#?}");
        let rule = &plan.rules[0];
        assert_eq!(rule.section.as_deref(), Some("C#"), "{rule:#?}");
        let args = append_arguments(&plan, rule);
        assert_eq!(args["rule"], "Never call unwrap in library code");
        assert_eq!(args["rationale"], "a panic takes the daemon down");
        assert_eq!(args["section"], "C#");
    }
}
