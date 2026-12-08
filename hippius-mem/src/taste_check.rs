//! `hippius-mem taste check`: a review packet pairing the working tree's
//! changes with the coding taste that applies to them.
//!
//! Whether a hunk breaks a style rule is a judgment, so this does not decide
//! it. It gathers what the judge needs, deterministically and within a token
//! budget:
//!
//! - the changed files (`git diff <base>`, default `HEAD`: staged and
//!   unstaged changes, plus untracked files that are not ignored);
//! - for each language among them, the taste profiles that apply (repository
//!   override, then team-global), and once the cross-cutting ones, fetched
//!   from the daemon's `/taste-for-file` route, the same resolution the edit
//!   hook uses;
//! - the changed hunks of each language with rules.
//!
//! It ends with an instruction for the agent to review the hunks against the
//! rules and fix or report what breaks them. The Stop hook
//! `hippius-mem-taste-check.sh` hands this packet to the agent once per
//! session.
//!
//! It exits 0 with no output when nothing changed, no taste applies, or the
//! daemon cannot be asked: a check that cannot run must never fail a session.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use hippius_mem::server::TasteForFileDto;
use hippius_mem_core::taste;

use crate::daemon_client::{self, Request, percent_encode};
use crate::taste_cmd;

/// Default token budget of the whole packet.
const DEFAULT_TOKENS: usize = 6000;

/// Smallest budget accepted: below it no rule block fits beside a hunk.
const MIN_TOKENS: usize = 800;

/// Longest wait on one `/taste-for-file` answer. Longer than the edit hook's
/// (this runs once, when the agent stops), short enough to keep a stop quick.
const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// A path with no detectable language: asking `/taste-for-file` about it
/// returns the cross-cutting profiles alone.
const CROSS_CUTTING_PROBE: &str = "CHANGES";

/// Largest untracked file shown whole, in bytes.
const MAX_NEW_FILE_BYTES: u64 = 256 * 1024;

/// Context lines around each change in a hunk.
const CONTEXT_LINES: &str = "-U2";

/// The tree `git diff` compares against when the repository has no commit.
const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

const USAGE: &str = "\
usage:
  hippius-mem taste check [--base <ref>] [--repo-root <dir>] [--tokens <n>]
                          [--port <n>] [--token-file <path>] [--team <name>]

Prints a review packet: the coding taste that applies to each language among
the working tree's changes (against --base, default HEAD, staged and unstaged,
plus untracked files), and those changes. Review the hunks against the rules
and fix or report violations. Prints nothing and exits 0 when nothing changed,
no taste applies, or the daemon is not reachable.";

/// Rough token cost of `text` (four bytes a token, as the core's estimate).
fn tokens_of(text: &str) -> usize {
    text.len().div_ceil(4)
}

/// One changed file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Changed {
    /// Repository-relative path, `/`-separated.
    pub(crate) path: String,
    /// Not tracked by git: shown whole rather than as a diff.
    pub(crate) untracked: bool,
}

fn git(root: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    output.status.success().then_some(output.stdout)
}

fn nul_separated(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .filter_map(|p| std::str::from_utf8(p).ok().map(str::to_owned))
        .collect()
}

/// The base to diff against: `base` when given, else `HEAD`, else (no
/// commit yet) the empty tree.
fn resolve_base(root: &Path, base: Option<&str>) -> String {
    if let Some(base) = base {
        return base.to_owned();
    }
    if git(root, &["rev-parse", "--verify", "--quiet", "HEAD"]).is_some() {
        "HEAD".to_owned()
    } else {
        EMPTY_TREE.to_owned()
    }
}

/// Files changed against `base` (deleted files left out: there is nothing
/// left to review), then untracked files, each list sorted.
///
/// # Errors
///
/// Returns an error if `git diff` fails (for example an unknown `--base`).
pub(crate) fn changed_files(root: &Path, base: &str) -> anyhow::Result<Vec<Changed>> {
    let diff = git(
        root,
        &[
            "diff",
            "--name-only",
            "-z",
            "--no-renames",
            "--diff-filter=d",
            base,
            "--",
        ],
    )
    .ok_or_else(|| anyhow::anyhow!("`git diff {base}` failed; is `{base}` a valid ref?"))?;
    let mut tracked = nul_separated(&diff);
    tracked.sort();
    let mut untracked = git(root, &["ls-files", "--others", "--exclude-standard", "-z"])
        .map(|out| nul_separated(&out))
        .unwrap_or_default();
    untracked.sort();
    Ok(tracked
        .into_iter()
        .map(|path| Changed {
            path,
            untracked: false,
        })
        .chain(untracked.into_iter().map(|path| Changed {
            path,
            untracked: true,
        }))
        .collect())
}

/// The hunks of one tracked file, without the `diff --git` / `index` /
/// `---` / `+++` header lines (the packet names the file itself).
fn tracked_hunks(root: &Path, base: &str, path: &str) -> String {
    let Some(out) = git(
        root,
        &[
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--no-renames",
            CONTEXT_LINES,
            base,
            "--",
            path,
        ],
    ) else {
        return String::new();
    };
    let text = String::from_utf8_lossy(&out);
    let mut hunks = String::new();
    let mut in_hunk = false;
    for line in text.lines() {
        if line.starts_with("@@") {
            in_hunk = true;
        } else if line.starts_with("diff --git") {
            in_hunk = false;
        }
        if in_hunk {
            hunks.push_str(line);
            hunks.push('\n');
        }
    }
    hunks
}

/// An untracked file as one all-added hunk, or empty when it is binary or
/// too large to show.
fn untracked_hunk(root: &Path, path: &str) -> String {
    let full = root.join(path);
    let Ok(meta) = std::fs::metadata(&full) else {
        return String::new();
    };
    if meta.len() > MAX_NEW_FILE_BYTES {
        return String::new();
    }
    let Ok(text) = std::fs::read_to_string(&full) else {
        return String::new();
    };
    if text.contains('\0') {
        return String::new();
    }
    let count = text.lines().count();
    let mut hunk = format!("@@ new file, {count} lines @@\n");
    for line in text.lines() {
        hunk.push('+');
        hunk.push_str(line);
        hunk.push('\n');
    }
    hunk
}

/// A code fence longer than any backtick run in `content`, so a hunk that
/// itself holds a fence cannot close the packet's.
fn fence_for(content: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for c in content.chars() {
        if c == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    "`".repeat((longest + 1).max(3))
}

/// Cut `hunks` to at most `budget` tokens at a line boundary. Returns the
/// kept text and how many lines were cut.
fn cut_to_budget(hunks: &str, budget: usize) -> (String, usize) {
    let mut kept = String::new();
    let mut used = 0;
    let mut cut = 0;
    for line in hunks.lines() {
        let cost = tokens_of(line) + 1;
        if cut == 0 && used + cost <= budget {
            kept.push_str(line);
            kept.push('\n');
            used += cost;
        } else {
            cut += 1;
        }
    }
    (kept, cut)
}

/// What one language group contributes to the packet.
struct Group {
    /// Canonical language, or `None` for files with no detected language.
    language: Option<&'static str>,
    files: Vec<Changed>,
    /// Rendered taste block for the language, when any applies.
    rules: Option<String>,
}

/// Where and how to ask the daemon.
pub(crate) struct DaemonTarget {
    pub(crate) port: u16,
    pub(crate) token: String,
    pub(crate) repo: String,
    pub(crate) team: Option<String>,
}

/// Ask `/taste-for-file` for `path`'s taste. `Err` means the daemon could
/// not answer (down, warming, refused); `Ok(None)` that no taste applies.
fn fetch_rules(
    target: &DaemonTarget,
    path: &str,
    include_cross_cutting: bool,
    tokens: usize,
) -> anyhow::Result<Option<String>> {
    let mut query = format!(
        "/taste-for-file?repo={}&path={}&include_cross_cutting={include_cross_cutting}&tokens={tokens}",
        percent_encode(&target.repo),
        percent_encode(path),
    );
    if let Some(team) = &target.team {
        let _ = write!(query, "&team={}", percent_encode(team));
    }
    let request = Request {
        port: target.port,
        target: &query,
        body: None,
        read_timeout: READ_TIMEOUT,
    };
    let (status, body) = daemon_client::send(&request, &target.token)?;
    anyhow::ensure!(status == 200, "the hippius-mem daemon answered {status}");
    let dto: TasteForFileDto = serde_json::from_str(&body)?;
    Ok(dto.rendered.filter(|r| !r.trim().is_empty()))
}

/// Build the review packet, or `None` when there is nothing to review.
///
/// `fetch(path, include_cross_cutting, tokens)` returns the rendered taste
/// block for `path` (see [`fetch_rules`]); any error from it abandons the
/// check with `None`, so a daemon that is down never produces a partial
/// packet that reads as "no rules apply".
pub(crate) fn build_packet(
    root: &Path,
    base: &str,
    changed: Vec<Changed>,
    tokens: usize,
    mut fetch: impl FnMut(&str, bool, usize) -> anyhow::Result<Option<String>>,
) -> Option<String> {
    if changed.is_empty() {
        return None;
    }
    let mut by_language: BTreeMap<Option<&'static str>, Vec<Changed>> = BTreeMap::new();
    for file in changed {
        by_language
            .entry(taste::language_for_path(&file.path))
            .or_default()
            .push(file);
    }
    let languages = by_language.keys().filter(|l| l.is_some()).count();
    // Rules get at most two fifths of the budget, shared by the
    // cross-cutting block and one block per language.
    let rule_tokens = (tokens * 2 / 5 / (languages + 1)).max(200);

    let cross_cutting = fetch(CROSS_CUTTING_PROBE, true, rule_tokens).ok()?;
    let mut groups = Vec::new();
    for (language, files) in by_language {
        let rules = match (language, files.first()) {
            (Some(_), Some(first)) => fetch(&first.path, false, rule_tokens).ok()?,
            _ => None,
        };
        groups.push(Group {
            language,
            files,
            rules,
        });
    }
    // Cross-cutting taste covers every file; otherwise only languages with
    // rules of their own are worth showing.
    if cross_cutting.is_none() {
        groups.retain(|g| g.rules.is_some());
    }
    if groups.is_empty() {
        return None;
    }

    let mut out = String::new();
    let file_count: usize = groups.iter().map(|g| g.files.len()).sum();
    let summary = groups
        .iter()
        .map(|g| format!("{}: {}", g.language.unwrap_or("other"), g.files.len()))
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(
        out,
        "[hippius-mem taste check]\n\nYour changes against {base} touch {file_count} file(s) \
         with team coding taste ({summary}). Review them against that taste before finishing.\n"
    );
    if let Some(block) = &cross_cutting {
        let _ = writeln!(out, "Rules for every language:\n{block}");
    }
    for group in &groups {
        if let Some(block) = &group.rules {
            let _ = writeln!(out, "{block}");
        }
    }
    let remaining = tokens.saturating_sub(tokens_of(&out) + 200);
    let _ = writeln!(out, "Changes:");
    write_changes(&mut out, root, base, &groups, remaining);
    let _ = write!(
        out,
        "\nReview each change above against the coding taste shown for its language and the \
         rules for every language. Fix each violation in place. If a rule should not apply to a \
         change, leave it and tell the user which rule and why. Then say \"taste check: no \
         violations\" or list what you fixed. Judge only the changed lines, and only against \
         these rules.\n"
    );
    Some(out)
}

/// Append each group's hunks to `out` within `remaining` tokens, cutting
/// long files and naming those left out.
fn write_changes(
    out: &mut String,
    root: &Path,
    base: &str,
    groups: &[Group],
    mut remaining: usize,
) {
    let mut omitted: Vec<&str> = Vec::new();
    for group in groups {
        for file in &group.files {
            let hunks = if file.untracked {
                untracked_hunk(root, &file.path)
            } else {
                tracked_hunks(root, base, &file.path)
            };
            if hunks.is_empty() {
                continue;
            }
            let label = group.language.unwrap_or("other");
            let title = if file.untracked {
                format!("\n{} ({label}, new file)\n", file.path)
            } else {
                format!("\n{} ({label})\n", file.path)
            };
            if remaining <= tokens_of(&title) + 20 {
                omitted.push(&file.path);
                continue;
            }
            remaining -= tokens_of(&title);
            let (kept, cut) = cut_to_budget(&hunks, remaining.saturating_sub(10));
            remaining = remaining.saturating_sub(tokens_of(&kept) + 10);
            let fence = fence_for(&kept);
            let _ = write!(out, "{title}{fence}diff\n{kept}{fence}\n");
            if cut > 0 {
                let _ = writeln!(
                    out,
                    "({cut} more line(s) not shown: `git diff {base} -- {}`)",
                    file.path
                );
            }
        }
    }
    if !omitted.is_empty() {
        let _ = writeln!(
            out,
            "\nNot shown (token budget): {}. Read them with `git diff {base} -- <file>`.",
            omitted.join(", ")
        );
    }
}

/// `hippius-mem taste check ...`.
///
/// # Errors
///
/// Returns an error only for invalid arguments. Every other failure (not a
/// git repository, daemon down, unknown base) prints a note on stderr and
/// exits 0, so the Stop hook never fails a session on it.
pub(crate) fn run(args: &[String]) -> anyhow::Result<()> {
    let parsed = taste_cmd::parse(
        args,
        &[
            "--base",
            "--repo-root",
            "--tokens",
            "--port",
            "--token-file",
            "--team",
        ],
        &[],
    )?;
    if parsed.help {
        writeln!(std::io::stdout(), "{USAGE}")?;
        return Ok(());
    }
    anyhow::ensure!(
        parsed.words.is_empty(),
        "`taste check` takes no positional arguments\n{USAGE}"
    );
    let tokens = match parsed.value("--tokens") {
        None => DEFAULT_TOKENS,
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| anyhow::anyhow!("invalid --tokens value `{raw}`\n{USAGE}"))?
            .max(MIN_TOKENS),
    };
    let port = taste_cmd::parse_port(parsed.value("--port"))?;
    let start = match parsed.value("--repo-root") {
        Some(dir) => PathBuf::from(dir),
        None => std::env::current_dir()?,
    };
    if let Err(err) = check(&start, &parsed, tokens, port) {
        let _ = writeln!(
            std::io::stderr(),
            "hippius-mem taste check skipped: {err:#}"
        );
    }
    Ok(())
}

fn check(start: &Path, parsed: &taste_cmd::Parsed, tokens: usize, port: u16) -> anyhow::Result<()> {
    let Some(root) = crate::taste_import::git_toplevel(start) else {
        return Ok(());
    };
    let base = resolve_base(&root, parsed.value("--base"));
    let changed = changed_files(&root, &base)?;
    if changed.is_empty() {
        return Ok(());
    }
    let (repo, team) = taste_cmd::resolve_repo_and_team(&root, parsed.value("--team"));
    let Some(repo) = repo else {
        // Memory is disabled for this repository.
        return Ok(());
    };
    let token = daemon_client::token(&daemon_client::token_path(parsed.value("--token-file")))?;
    let target = DaemonTarget {
        port,
        token,
        repo,
        team,
    };
    let mut failure: Option<anyhow::Error> = None;
    let packet = build_packet(&root, &base, changed, tokens, |path, cc, budget| {
        fetch_rules(&target, path, cc, budget).inspect_err(|err| {
            failure.get_or_insert_with(|| anyhow::anyhow!("{err:#}"));
        })
    });
    if let Some(err) = failure {
        return Err(err);
    }
    if let Some(packet) = packet {
        std::io::stdout().write_all(packet.as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        reason = "tests assert directly on fixture repositories"
    )]

    use super::*;

    fn git_ok(root: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "git {args:?}");
    }

    /// A repository with one commit holding `src/lib.rs` and `run.sh`.
    fn fixture() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        git_ok(root, &["init", "-q"]);
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(root.join("src/lib.rs"), "pub fn a() {}\n").unwrap();
        std::fs::write(root.join("run.sh"), "echo hi\n").unwrap();
        git_ok(root, &["add", "."]);
        git_ok(root, &["commit", "-q", "-m", "init"]);
        tmp
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "stands in for the daemon fetch, whose signature is fallible"
    )]
    fn rules_for(path: &str, cc: bool, _tokens: usize) -> anyhow::Result<Option<String>> {
        Ok(if cc {
            Some("[comments] Explain why, not what".to_owned())
        } else if taste::language_for_path(path) == Some("rust") {
            Some("[rust] Prefer enums over bool flags".to_owned())
        } else {
            None
        })
    }

    #[test]
    fn nothing_changed_means_no_packet() {
        let tmp = fixture();
        let changed = changed_files(tmp.path(), "HEAD").unwrap();
        assert!(changed.is_empty());
        assert!(build_packet(tmp.path(), "HEAD", changed, 6000, rules_for).is_none());
    }

    #[test]
    fn the_packet_pairs_each_language_with_its_rules_and_hunks() {
        let tmp = fixture();
        let root = tmp.path();
        std::fs::write(root.join("src/lib.rs"), "pub fn a(flag: bool) {}\n").unwrap();
        std::fs::write(root.join("src/new.rs"), "pub fn b() {}\n").unwrap();
        std::fs::write(root.join("run.sh"), "echo bye\n").unwrap();
        git_ok(root, &["add", "run.sh"]);
        let changed = changed_files(root, "HEAD").unwrap();
        assert_eq!(
            changed,
            [
                Changed {
                    path: "run.sh".to_owned(),
                    untracked: false
                },
                Changed {
                    path: "src/lib.rs".to_owned(),
                    untracked: false
                },
                Changed {
                    path: "src/new.rs".to_owned(),
                    untracked: true
                },
            ]
        );
        let packet = build_packet(root, "HEAD", changed, 6000, rules_for).unwrap();
        assert!(packet.starts_with("[hippius-mem taste check]"), "{packet}");
        assert!(packet.contains("[comments] Explain why"), "{packet}");
        assert!(packet.contains("[rust] Prefer enums"), "{packet}");
        assert!(packet.contains("+pub fn a(flag: bool) {}"), "{packet}");
        assert!(packet.contains("src/new.rs (rust, new file)"), "{packet}");
        assert!(packet.contains("+echo bye"), "{packet}");
        assert!(!packet.contains("diff --git"), "{packet}");
        assert!(packet.contains("taste check: no violations"), "{packet}");

        // With no cross-cutting taste, the shell file (no rules) drops out.
        let only_lang = |p: &str, cc: bool, t: usize| {
            if cc { Ok(None) } else { rules_for(p, cc, t) }
        };
        let changed = changed_files(root, "HEAD").unwrap();
        let packet = build_packet(root, "HEAD", changed, 6000, only_lang).unwrap();
        assert!(!packet.contains("echo bye"), "{packet}");
        assert!(packet.contains("[rust] Prefer enums"), "{packet}");

        // No taste at all: no packet.
        let changed = changed_files(root, "HEAD").unwrap();
        assert!(build_packet(root, "HEAD", changed, 6000, |_, _, _| Ok(None)).is_none());

        // The daemon failing mid-way abandons the packet instead of
        // pretending no rules apply.
        let changed = changed_files(root, "HEAD").unwrap();
        let down = |_: &str, _: bool, _: usize| -> anyhow::Result<Option<String>> {
            anyhow::bail!("no daemon")
        };
        assert!(build_packet(root, "HEAD", changed, 6000, down).is_none());
    }

    #[test]
    fn the_budget_cuts_long_hunks_and_says_so() {
        let tmp = fixture();
        let root = tmp.path();
        let long: String = (0..2000).fold(String::new(), |mut s, i| {
            let _ = writeln!(s, "pub fn f{i}() {{}}");
            s
        });
        std::fs::write(root.join("src/lib.rs"), long).unwrap();
        let changed = changed_files(root, "HEAD").unwrap();
        let packet = build_packet(root, "HEAD", changed, 1500, rules_for).unwrap();
        assert!(packet.contains("more line(s) not shown"), "{packet}");
        assert!(tokens_of(&packet) < 1800, "{}", tokens_of(&packet));
    }

    #[test]
    fn a_repository_without_commits_diffs_against_the_empty_tree() {
        let tmp = tempfile::tempdir().unwrap();
        git_ok(tmp.path(), &["init", "-q"]);
        std::fs::write(tmp.path().join("a.rs"), "fn x() {}\n").unwrap();
        let base = resolve_base(tmp.path(), None);
        assert_eq!(base, EMPTY_TREE);
        let changed = changed_files(tmp.path(), &base).unwrap();
        assert_eq!(changed.len(), 1);
        assert!(changed[0].untracked);
    }

    #[test]
    fn fences_outgrow_backticks_in_the_hunk() {
        assert_eq!(fence_for("plain"), "```");
        assert_eq!(fence_for("+```rust"), "````");
    }
}
