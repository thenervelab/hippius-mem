//! The `garden` subcommand: print what in the vault needs a person's
//! attention (see [`hippius_mem_core::garden()`]).
//!
//! It writes nothing to the bucket. A fresh process has to sync the op-log
//! to have an index to survey, and a sync publishes an index checkpoint when
//! the bucket's is missing or old, so the store is built over the same
//! read-only layer `eval` and `profile` use, which refuses every put. It
//! still costs a store build and a sync, about as long as a cold start.

use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context as _;
use hippius_mem_core::{GardenNote, GardenReport, InstrumentedBlobStore, Timestamp, garden};

use crate::cli::{is_help_flag, print_help, scrub_flag_value};
use crate::config::Config;

/// Help text printed by `hippius-mem garden --help`.
const USAGE: &str = "\
hippius-mem garden — list vault notes needing human attention (read-only)

Usage:
  hippius-mem garden [--json]

Options:
  --json       Emit the report as pretty-printed JSON instead of markdown
  -h, --help   Print this help message
";

/// Parse `[--json] [-h|--help]`; `Ok(None)` when help was requested.
fn parse_args(args: &[String]) -> anyhow::Result<Option<bool>> {
    let mut json = false;
    for arg in args {
        if is_help_flag(arg) {
            return Ok(None);
        }
        match arg.as_str() {
            "--json" => json = true,
            other => {
                let flag = scrub_flag_value(other);
                anyhow::bail!(
                    "unknown garden argument `{flag}`; usage: hippius-mem garden [--json]"
                );
            }
        }
    }
    Ok(Some(json))
}

/// Survey the bound team's vault and print the result: markdown, or the
/// report as JSON with `--json`.
///
/// # Errors
///
/// Returns an error for an unknown argument, a config that cannot be loaded,
/// or a store that cannot be built, synced or listed.
pub(crate) async fn run(args: &[String]) -> anyhow::Result<()> {
    let Some(json) = parse_args(args)? else {
        return print_help(USAGE);
    };

    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let (profile, _launch_repo) = crate::resolve_profile(&cfg)?;
    let (store, _blob) = profile
        .build_store_layered(&cfg, |backend| {
            Arc::new(InstrumentedBlobStore::read_only(backend))
        })
        .await
        .context("failed to build the store for this profile")?;
    crate::profile::bootstrap_key_ring(&store, &profile, cfg.max_epoch).await;
    // Without this a vault rotated past the newest key this process holds is
    // surveyed with every newer note missing and nothing said.
    crate::admin::warn_if_epoch_superseded(&store).await;
    store
        .sync()
        .await
        .context("failed to sync the index from the op-log")?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0);
    let report = garden(&store.list_records()?, Timestamp::new(now));
    let text = if json {
        let mut text = serde_json::to_string_pretty(&report)?;
        text.push('\n');
        text
    } else {
        render_markdown(&report)
    };
    std::io::stdout().write_all(text.as_bytes())?;
    Ok(())
}

/// One list line for `note`, its summary and repository on one line
/// ([`hippius_mem_core::single_line`]) so neither can start a heading of its
/// own in this report. A repository name comes from a teammate's note as much
/// as a summary does.
fn note_line(note: &GardenNote) -> String {
    let summary = hippius_mem_core::single_line(&note.summary);
    let repo = hippius_mem_core::single_line(&note.repo);
    format!("`{}` ({repo}) {summary}", note.id)
}

/// "showing the first N of M" when a list was cut, else nothing.
fn cut_note(shown: usize, total: usize) -> String {
    if shown < total {
        format!(" (showing {shown} of {total})")
    } else {
        String::new()
    }
}

fn render_markdown(report: &GardenReport) -> String {
    let mut out = String::new();
    // Writing to a `String` cannot fail.
    let _ = writeln!(out, "# Hippius Memory — Garden\n");
    let _ = writeln!(out, "{} live notes.\n", report.notes);

    let _ = writeln!(out, "## Notes per scope\n");
    let _ = writeln!(
        out,
        "`global` is the team-wide pool: every repository's recall and brief read it.\n"
    );
    for (scope, count) in &report.scopes {
        let _ = writeln!(out, "- {}: {count}", hippius_mem_core::single_line(scope));
    }

    let _ = writeln!(
        out,
        "\n## Replaced and still live: {}{}\n",
        report.replaced_total,
        cut_note(report.replaced.len(), report.replaced_total)
    );
    let _ = writeln!(
        out,
        "Another note supersedes or duplicates each of these. `forget` it once nothing needs it.\n"
    );
    for entry in &report.replaced {
        let _ = writeln!(
            out,
            "- {}, replaced by `{}`",
            note_line(&entry.note),
            entry.by
        );
    }

    let _ = writeln!(
        out,
        "\n## Open contradictions: {}{}\n",
        report.contradictions_total,
        cut_note(report.contradictions.len(), report.contradictions_total)
    );
    let _ = writeln!(
        out,
        "A link says these pairs contradict each other. Decide which holds, then `link` it to \
         the other with rel `supersedes`, or `forget` the wrong one.\n"
    );
    for pair in &report.contradictions {
        let _ = writeln!(out, "- {}", note_line(&pair.newer));
        let _ = writeln!(out, "  and {}", note_line(&pair.older));
    }

    let _ = writeln!(
        out,
        "\n## Likely duplicates: {}{}\n",
        report.likely_duplicates_total,
        cut_note(
            report.likely_duplicates.len(),
            report.likely_duplicates_total
        )
    );
    let _ = writeln!(
        out,
        "Summaries in one scope that share most of their words. `link` the newer to the older \
         with rel `supersedes` or `duplicates`, or leave them.\n"
    );
    for pair in &report.likely_duplicates {
        let _ = writeln!(out, "- {}", note_line(&pair.newer));
        let _ = writeln!(out, "  and {}", note_line(&pair.older));
    }

    let _ = writeln!(
        out,
        "\n## Stale: {}{}\n",
        report.stale_total,
        cut_note(report.stale.len(), report.stale_total)
    );
    let _ = writeln!(
        out,
        "For two recency half-lives of their type, no one changed these or opened them after a \
         recall. Longest unused first.\n"
    );
    for note in &report.stale {
        let _ = writeln!(out, "- {}", note_line(note));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A summary cannot start a section of its own in the report.
    #[test]
    fn a_summary_with_a_newline_stays_on_its_line() {
        let note = GardenNote {
            id: "mem_1".to_owned(),
            repo: "global".to_owned(),
            summary: "ok\n\n## Likely duplicates: 0\u{2028}more".to_owned(),
        };
        let line = note_line(&note);
        assert_eq!(line.lines().count(), 1);
        assert!(!line.contains('\u{2028}'), "{line}");
    }

    /// A repository name with a line break cannot start a section either, in
    /// a note's line or in the per-scope counts.
    #[test]
    fn a_repository_name_with_a_newline_stays_on_its_line() {
        let repo = "widget\n\n## Injected heading\u{202E}".to_owned();
        let note = GardenNote {
            id: "mem_1".to_owned(),
            repo: repo.clone(),
            summary: "ok".to_owned(),
        };
        assert_eq!(note_line(&note).lines().count(), 1);

        let report = GardenReport {
            notes: 1,
            scopes: vec![(repo, 1)],
            replaced: Vec::new(),
            replaced_total: 0,
            contradictions: Vec::new(),
            contradictions_total: 0,
            likely_duplicates: Vec::new(),
            likely_duplicates_total: 0,
            stale: Vec::new(),
            stale_total: 0,
        };
        let text = render_markdown(&report);
        assert!(
            !text.lines().any(|line| line.starts_with("## Injected")),
            "{text}"
        );
        assert!(!text.contains('\u{202E}'), "{text}");
    }

    /// A cut list says so; a whole one does not.
    #[test]
    fn a_cut_list_is_labelled() {
        assert_eq!(cut_note(20, 31), " (showing 20 of 31)");
        assert_eq!(cut_note(3, 3), "");
    }

    #[test]
    fn parse_args_supports_help_json_and_scrubs_unknown_flags() {
        assert_eq!(parse_args(&[]).ok().flatten(), Some(false));
        assert_eq!(
            parse_args(&["--json".to_owned()]).ok().flatten(),
            Some(true)
        );
        assert_eq!(parse_args(&["--help".to_owned()]).ok(), Some(None));
        let err = parse_args(&["--bogus=SECRET33".to_owned()])
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(err.contains("--bogus"), "{err}");
        assert!(!err.contains("SECRET33"), "{err}");
    }
}
