//! The `hippius-mem import claude-mem` subcommand.
//!
//! Lifts durable observations from a local claude-mem `SQLite` store
//! (`~/.claude-mem/claude-mem.db`) into shared team memory as hippius-mem notes.
//!
//! claude-mem records per-session *observations* — decisions, bugfixes,
//! discoveries — in a local `SQLite` `observations` table. This subcommand maps the
//! genuinely team-durable ones (by default only `decision` and `bugfix`, the two
//! that carry a lasting lesson rather than per-session narration) onto hippius-mem
//! notes and appends them through the same signed op-log every `remember` uses.
//!
//! # Why a filter, not a firehose
//!
//! A single project can hold thousands of observations, ~75% of which are
//! `discovery`/`change` session narration that would drown recall. So the default
//! is the durable subset; `--all` / `--type` widen it deliberately. Team-relevance
//! is the one judgment a mechanical importer cannot make, so the safe default is
//! narrow and the operator opts into more.
//!
//! # Idempotency
//!
//! Every imported note carries a provenance tag `cmem:<session>:<obs_id>` (plus a
//! flat `source:claude-mem`). Before importing, the store is synced and its
//! existing notes scanned for those tags, so a re-run — or an incremental
//! `--since` run as claude-mem grows — never duplicates a note already lifted.
//!
//! The live-index scan alone is not enough: `forget`-tombstoning a note removes
//! it from the converged index, so a later re-run would read its tag as "never
//! imported" and resurrect it under a brand-new id. A local ledger file (see
//! [`load_ledger`]/[`save_ledger`]) records every provenance tag this command has
//! ever written, independent of whether the note is still live, closing that
//! gap — see the module's tests for the resurrection scenario this prevents.
//!
//! The ledger is saved for whatever imported durably even when a LATER note in
//! the same batch aborts the run (see [`ingest_and_persist_ledger`]): the notes
//! before the failure already reached the op-log, so losing their ledger entries
//! would reopen the exact resurrection gap above the moment an operator
//! `forget`s one of them and re-runs the import.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::io::{IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use hippius_mem_core::{MemError, MemoryStore, NoteType, RememberInput, RepoScope, breaks_a_line};
use rusqlite::config::DbConfig;
use rusqlite::types::Value;
use rusqlite::{Connection, OpenFlags};

use crate::calendar::days_from_civil;
use crate::cli::{is_help_flag, print_help, scrub_flag_value, split_flag_value};
use crate::config::{Config, StorageBackend, TeamProfile, VaultLock, VaultLockAttempt};

/// claude-mem `SQLite` path relative to `$HOME` when `--db` is not given.
const DEFAULT_DB_REL: &str = ".claude-mem/claude-mem.db";

/// Longest text field read from a claude-mem row, in characters. Longer
/// fields are cut when read; the note-building caps apply after that.
const MAX_FIELD_CHARS: i64 = 64 * 1024;

/// Most matching rows one run reads from the claude-mem database.
const MAX_SCANNED_ROWS: i64 = 200_000;

/// Most text, in bytes, one run reads from the claude-mem database.
const MAX_TOTAL_TEXT_BYTES: usize = 256 * 1024 * 1024;

/// Help text printed by `hippius-mem import --help` and `hippius-mem import claude-mem --help`.
const USAGE: &str = "\
hippius-mem import claude-mem — lift durable claude-mem observations into team memory

Usage:
  hippius-mem import claude-mem [--project <name>]... | [--all-projects]
                                [--type <t,...>] [--all]
                                [--since <YYYY-MM-DD>] [--query <text>]
                                [--limit <n>] [--db <path>] [--dry-run] [--yes]

Options:
  --project <name>      Include only this project/repo (repeatable; default: the
                        repository you run the command in)
  --all-projects        Include every project in the claude-mem database
  --type <t,...>        Comma-separated observation types (default: decision,bugfix)
  --all                 Include all observation types (decision,bugfix,feature,
                        refactor,discovery,change)
  --since <YYYY-MM-DD>  Import observations created on or after UTC midnight
  --query <text>        Case-insensitive substring filter over title/narrative/text
  --limit <n>           Maximum number of new observations to import (counted
                        after already-imported ones are skipped)
  --db <path>           Path to claude-mem SQLite DB (default: ~/.claude-mem/claude-mem.db)
  --dry-run             Report what would be imported without writing anything
  --yes                 Import without asking for confirmation (needed when
                        stdin is not a terminal)
  --ledger-vault-ok     Apply the local import ledger although it was written
                        for another vault identity: the same vault moved to
                        a bucket by `upgrade`, or its gateway or directory
                        spelled another way (the import refuses otherwise)
  -h, --help            Print this help message

The command prints how many observations it would import per project and asks
before the first write. Observations that look like they hold a credential or
key are never imported; their ids are listed instead.
";

/// The observation types imported by default: the two that carry a durable lesson
/// (a decision and its rationale, a bug and its fix) rather than session narration.
const DEFAULT_TYPES: &[&str] = &["decision", "bugfix"];

/// Every claude-mem observation type, selected by `--all`. Mirrors the `CHECK`
/// constraint on `observations.type`; an unknown `--type` is rejected against it.
const ALL_TYPES: &[&str] = &[
    "decision",
    "bugfix",
    "feature",
    "refactor",
    "discovery",
    "change",
];

/// Run the `import claude-mem` subcommand over the args following `import`.
///
/// Loads the same [`Config`] the server boots from, builds the routed team's
/// store, and appends a note per selected observation — skipping any already
/// imported (by provenance tag) so the command is safe to re-run. With
/// `--dry-run` it reports what it would import and writes nothing.
///
/// # Errors
///
/// Returns an error if the first positional argument is not `claude-mem`, an
/// argument is malformed, the configuration is missing/malformed, the store
/// cannot be built, a local trial vault is currently being migrated by
/// `upgrade`, the `SQLite` database cannot be opened or queried, or a note
/// write fails.
pub(crate) async fn run(args: &[String]) -> anyhow::Result<()> {
    // The only supported source today is claude-mem; require it explicitly so a
    // future `import <other>` cannot silently resolve to this path.
    match args.first().map(String::as_str) {
        Some(arg) if is_help_flag(arg) => return print_help(USAGE),
        Some("claude-mem") => {}
        Some(other) => {
            let flag = scrub_flag_value(other);
            bail!(
                "unknown import source `{flag}`; usage: import claude-mem [--project P]... \
                 [--type T,...] [--all] [--since YYYY-MM-DD] [--query TEXT] [--limit N] \
                 [--db PATH] [--dry-run] [--yes] [--all-projects]"
            );
        }
        None => bail!(
            "import needs a source; usage: import claude-mem [--project P]... [--type T,...] \
             [--all] [--since YYYY-MM-DD] [--query TEXT] [--limit N] [--db PATH] [--dry-run] [--yes] [--all-projects]"
        ),
    }
    let Some(mut opts) = Options::parse(&args[1..])? else {
        return print_help(USAGE);
    };

    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    // This never touches the local trial vault's exclusive writer lock:
    // `import`'s writes land on a concurrent
    // multi-writer op-log, so it succeeds alongside a live `serve` session. For
    // a `storage = "local"` profile we take the SHARED liveness lock so
    // `hippius-mem upgrade` refuses to migrate the vault mid-import.
    // Taken before the store build, which can spend seconds loading the
    // embedding model: an `upgrade` finishing in that time would leave this
    // import writing to the vault it migrated away from.
    let (profile, launch_repo) = crate::resolve_profile(&cfg)?;
    // Without `--project` or `--all-projects`, only the repository the command
    // runs in is lifted: a machine's claude-mem database holds every project
    // its owner ever worked on, and the routed team is not the place for all
    // of them.
    opts.projects = resolve_projects(&opts, launch_repo.as_deref())?;
    let _vault_liveness = acquire_import_vault_liveness(&profile)?;
    let store = profile.build_store(&cfg).await?;

    // Load the epoch key-ring before the dedup sync AND before writing. Two
    // reasons: (1) without it the dedup view below misses rotated-epoch notes,
    // so a re-import can duplicate them; (2) `bootstrap_epochs_for_profile`
    // advances the write epoch to the newest ring key, so imported notes seal
    // under the CURRENT epoch instead of epoch 0 — otherwise imports would
    // re-expose fresh content to a removed member holding the founding key.
    crate::admin::bootstrap_epochs_for_profile(&store, &profile, cfg.max_epoch).await;

    // Sync first so idempotency sees teammates' and prior-run notes, not just this
    // machine's local index. Best-effort: a fresh/empty bucket or transient read
    // error must not abort the import — it only means dedup is done against
    // whatever is already indexed, so we warn rather than fail.
    match store.sync().await {
        Ok(count) => tracing::info!(count, "synced index from op-log before import"),
        Err(err) => tracing::warn!(
            error = %err,
            "op-log sync failed; dedup runs against the local index only (a re-run may re-add notes)"
        ),
    }
    let mut already: HashSet<String> = store
        .list_records()
        .context("listing existing notes for dedup failed")?
        .into_iter()
        .flat_map(|record| record.tags.into_iter())
        .filter(|tag| tag.starts_with("cmem:"))
        .collect();

    // The live-index scan misses a note the operator `forget`-tombstoned since it
    // was imported: a tombstone drops the note from the converged index, so its
    // tag vanishes from `already` even though it was genuinely imported before.
    // The local ledger is this command's own durable memory of every tag it has
    // ever written, independent of the shared index's current membership — union
    // it in so a re-run never resurrects a tombstoned note as a new one. It is
    // keyed by the vault it was written for, so a ledger left by an earlier
    // vault of the same team name is not applied to this one.
    let ledger_file = resolved_ledger_path(store.team()).map(|path| LedgerFile {
        path,
        vault: vault_identity(&cfg, &profile),
        accept_other_vault: opts.ledger_vault == LedgerVault::AcceptOther,
    });
    let ledger = match &ledger_file {
        Some(file) => load_ledger(file)?,
        None => BTreeSet::new(),
    };
    already.extend(ledger.iter().cloned());
    tracing::info!(
        existing = already.len(),
        ledgered = ledger.len(),
        "found already-imported claude-mem notes"
    );

    let observations = read_observations(&opts)?;
    tracing::info!(
        matched = observations.len(),
        types = opts.types.join(","),
        dry_run = opts.dry_run,
        "matched claude-mem observations"
    );
    let mut out = std::io::stdout();
    if observations.is_empty() && !opts.all_projects {
        let present = project_counts(&open_claude_mem_db(&opts.db)?)?;
        out.write_all(render_empty_selection_hint(&opts.projects, &present).as_bytes())?;
    }
    let plan = plan_import(observations, &already, opts.limit);
    out.write_all(render_plan(store.team(), &plan).as_bytes())?;
    out.flush()?;
    if plan.selected.is_empty() {
        return Ok(());
    }
    if !opts.dry_run && !opts.yes {
        confirm_import(plan.selected.len())?;
    }

    // Ingest the selected observations, then persist the ledger — even if the
    // batch aborted partway through (see `ingest_and_persist_ledger`'s doc):
    // the per-observation dedup/dry-run/remember/skip logic plus the
    // save-before-propagate ledger write are a cohesive unit, and lifting them
    // out keeps `run`'s orchestration (config, sync, ledger load, reporting)
    // readable in one place.
    let ImportCounts { imported, skipped } = ingest_and_persist_ledger(
        &store,
        &opts,
        &plan.selected,
        &already,
        ledger,
        ledger_file.as_ref(),
    )
    .await?;

    let line = if opts.dry_run {
        format!("dry run: would import {imported} observation(s); nothing was written\n")
    } else {
        format!(
            "imported {imported} observation(s) into team `{team}`; {skipped} rejected by the \
             store as malformed\n",
            team = store.team()
        )
    };
    out.write_all(line.as_bytes())?;
    out.flush()?;
    Ok(())
}

/// The projects an import reads: the ones named with `--project`, every
/// project (an empty list) under `--all-projects`, and otherwise only
/// `launch_repo`, the repository the command runs in.
///
/// # Errors
///
/// Returns an error when neither flag was given and there is no launch
/// repository to default to.
fn resolve_projects(opts: &Options, launch_repo: Option<&str>) -> anyhow::Result<Vec<String>> {
    if opts.all_projects || !opts.projects.is_empty() {
        return Ok(opts.projects.clone());
    }
    match launch_repo.map(str::trim) {
        Some(repo) if !repo.is_empty() => Ok(vec![repo.to_owned()]),
        _ => bail!(
            "cannot tell which project to import: this directory is not a repository with a \
             name. Pass `--project <name>` (repeatable), or `--all-projects` to import every \
             project in the claude-mem database"
        ),
    }
}

/// Lower-case text markers that mark an observation as possibly holding a
/// credential or key, each with the reason shown for it. Matched against the
/// lower-cased text, so case does not matter.
const SECRET_MARKERS: &[(&str, &str)] = &[
    ("-----begin", "a PEM block"),
    ("private key", "a private key"),
    ("hmem1:", "a hippius-mem invite"),
    ("team_key_hex", "a hippius-mem team key"),
    ("author_seed_hex", "a hippius-mem signing seed"),
    ("secret_access_key", "an S3 secret key"),
    ("ghp_", "a GitHub token"),
    ("gho_", "a GitHub token"),
    ("github_pat_", "a GitHub token"),
    ("glpat-", "a GitLab token"),
    ("xoxb-", "a Slack token"),
    ("xoxp-", "a Slack token"),
    ("sk-ant-", "an Anthropic API key"),
    ("sk_live_", "a Stripe key"),
];

/// Why `text` looks like it holds a credential or key, or `None`.
///
/// A heuristic: deliberately broad, because a false positive only keeps one
/// observation out of team memory, and the operator sees its id and this
/// reason (never the text) and can import it by hand. It finds the
/// [`SECRET_MARKERS`], AWS-style access key ids, `sk-` API keys, JWTs,
/// `Bearer` tokens, bare 40-character S3 secrets, and BIP-39 recovery
/// phrases. It cannot find a secret of a shape it does not know.
fn secret_reason(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    if let Some((_, why)) = SECRET_MARKERS
        .iter()
        .find(|(marker, _)| lower.contains(marker))
    {
        return Some(why);
    }
    let bytes = text.as_bytes();
    if bytes.windows(20).any(|window| {
        (window.starts_with(b"AKIA") || window.starts_with(b"ASIA"))
            && window[4..]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    }) {
        return Some("an AWS access key id");
    }
    let tokens: Vec<&str> = text
        .split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>'
                )
        })
        .filter(|t| !t.is_empty())
        .collect();
    for (pos, raw_token) in tokens.iter().enumerate() {
        let token = raw_token.trim_end_matches(['.', ':']);
        // Also inspect the RHS of `KEY=value` or `Header:value` assignments
        // (preserving trailing `=` base64 padding by splitting on the first
        // separator when the LHS is an identifier/header name).
        let mut candidates = [token, ""];
        let mut count = 1_usize;
        if let Some((lhs, rhs)) = token.split_once('=').or_else(|| token.split_once(':'))
            && !lhs.is_empty()
            && !rhs.is_empty()
            && lhs
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            candidates[1] = rhs;
            count = 2;
        }
        let body_len = |rest: &str| {
            rest.bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                .count()
        };
        for &candidate in &candidates[..count] {
            if candidate
                .as_bytes()
                .get(..3)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"sk-"))
                && body_len(&candidate[3..]) >= 20
            {
                return Some("an API key (sk-...)");
            }
            if looks_like_jwt(candidate) {
                return Some("a JWT");
            }
            if candidate.eq_ignore_ascii_case("bearer")
                && tokens.get(pos + 1).is_some_and(|next| {
                    next.len() >= 20
                        && next.bytes().all(|b| {
                            b.is_ascii_alphanumeric()
                                || matches!(b, b'-' | b'_' | b'.' | b'~' | b'+' | b'/' | b'=')
                        })
                })
            {
                return Some("a Bearer token");
            }
            if looks_like_s3_secret(candidate) {
                return Some("an S3 secret key");
            }
        }
    }
    if contains_recovery_phrase(text) {
        return Some("a recovery phrase");
    }
    None
}

/// A JWT: three base64url segments separated by dots, the first starting
/// with `eyJ` (base64 of `{"`).
fn looks_like_jwt(token: &str) -> bool {
    let segments: Vec<&str> = token.split('.').collect();
    segments.len() == 3
        && segments[0].starts_with("eyJ")
        && segments.iter().all(|seg| {
            seg.len() >= 10
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

/// An S3 secret key's shape: exactly 40 characters of base64 (`A-Z a-z 0-9
/// / +`) with upper case, lower case and a digit, which a hex hash or a word
/// does not have.
fn looks_like_s3_secret(token: &str) -> bool {
    token.len() == 40
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'+'))
        && token.bytes().any(|b| b.is_ascii_uppercase())
        && token.bytes().any(|b| b.is_ascii_lowercase())
        && token.bytes().any(|b| b.is_ascii_digit())
}

/// Whether `text` holds a BIP-39 recovery phrase on the English wordlist
/// (the only one recognised).
///
/// Whitespace-separated tokens are grouped into maximal runs of wordlist
/// words, in any case; a token ending in `.`, `,`, `;` or `:` still counts but
/// ends its run, and list numbers such as `1.` or `2)` are skipped. In each
/// run, only the windows of 12, 15, 18, 21 or 24 words that start at the
/// run's first word or end at its last are checked (wordlist and checksum, by
/// [`hippius_mem_core::derive_identity`]): at most ten per run, never the
/// windows in between.
///
/// Many ordinary words are on the list (`seed`, `phrase`, `use`, `test`,
/// `account`), so a phrase written next to them ("old seed phrase <words>",
/// "use <words> for the test account") sits at one end of a longer run; the
/// end windows find it. A random window passes the checksum with odds of 1
/// in 16 (12 words) to 1 in 256 (24 words), and tag lists
/// (`["build","change"]`, whose tokens are not bare words) form no runs, so
/// the false positives left are runs of 12 or more bare wordlist words. Missed:
/// a phrase with wordlist words on both sides, one written with commas
/// between its words, or one with a mistyped word.
fn contains_recovery_phrase(text: &str) -> bool {
    let mut run: Vec<String> = Vec::new();
    for token in text.split_whitespace() {
        if is_list_number(token) {
            continue;
        }
        // Strip leading `VAR=` / quotes / backticks on the first word of a
        // candidate run so `"bottom drive ... walk"` and
        // `HIPPIUS_MEM_MNEMONIC="bottom drive ... walk"` are caught too.
        let mut stripped = token;
        if let Some((lhs, rhs)) = stripped.split_once('=')
            && !lhs.is_empty()
            && lhs
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            if !run.is_empty() {
                if run_holds_phrase(&run) {
                    return true;
                }
                run.clear();
            }
            stripped = rhs;
        }
        let after_open = stripped.trim_start_matches(['"', '\'', '`', '(']);
        if after_open.len() != stripped.len() && !run.is_empty() {
            if run_holds_phrase(&run) {
                return true;
            }
            run.clear();
        }
        let word = after_open.trim_end_matches(['.', ',', ';', ':', '"', '\'', '`', ')']);
        let ends_run = word.len() != after_open.len();
        let lower = word.to_ascii_lowercase();
        if !word.is_empty()
            && word.bytes().all(|b| b.is_ascii_alphabetic())
            && hippius_mem_core::is_bip39_english_word(&lower)
        {
            run.push(lower);
            if !ends_run {
                continue;
            }
        }
        if run_holds_phrase(&run) {
            return true;
        }
        run.clear();
    }
    run_holds_phrase(&run)
}

/// Whether a window of a real phrase length at either end of `run` is a
/// valid BIP-39 phrase (see [`contains_recovery_phrase`]).
fn run_holds_phrase(run: &[String]) -> bool {
    [12, 15, 18, 21, 24]
        .into_iter()
        .filter(|&size| size <= run.len())
        .any(|size| {
            is_recovery_phrase(&run[..size]) || is_recovery_phrase(&run[run.len() - size..])
        })
}

/// Whether `words` is a valid BIP-39 phrase: wordlist and checksum, which
/// [`hippius_mem_core::derive_identity`] checks before any key derivation.
fn is_recovery_phrase(words: &[String]) -> bool {
    hippius_mem_core::derive_identity(&words.join(" "), hippius_mem_core::NetworkPrefix::HIPPIUS)
        .is_ok()
}

/// A list number written before a phrase word: one or two digits, optionally
/// followed by `.`, `)` or `:`.
fn is_list_number(token: &str) -> bool {
    let digits = token.trim_end_matches(['.', ')', ':']);
    (1..=2).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Why any text field of `obs` that would reach the note looks like it
/// holds a credential or key (see [`secret_reason`]), or `None`.
fn observation_secret_reason(obs: &Observation) -> Option<&'static str> {
    [
        &obs.title,
        &obs.subtitle,
        &obs.text,
        &obs.facts,
        &obs.narrative,
        &obs.concepts,
        &obs.files_modified,
    ]
    .into_iter()
    .flatten()
    .find_map(|field| secret_reason(field))
}

/// What one import run would write, worked out before the first write.
struct ImportPlan {
    /// Observations to import, newest first, at most `--limit` of them.
    selected: Vec<Observation>,
    /// Matched observations skipped because an earlier run imported them.
    already_imported: usize,
    /// Matched observations kept out because they look like they hold a
    /// credential or key: their id and why.
    screened: Vec<(i64, &'static str)>,
    /// New observations left for a later run by `--limit`.
    held_back: usize,
    /// How many of `selected` come from each project.
    per_project: BTreeMap<String, usize>,
}

/// Split `observations` (newest first) into what this run imports: skip what
/// `already` holds and what looks like a secret, then apply `limit` to what is
/// left, so an incremental `--limit` run always makes progress.
fn plan_import(
    observations: Vec<Observation>,
    already: &HashSet<String>,
    limit: Option<i64>,
) -> ImportPlan {
    let cap = limit.map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX));
    let mut plan = ImportPlan {
        selected: Vec::new(),
        already_imported: 0,
        screened: Vec::new(),
        held_back: 0,
        per_project: BTreeMap::new(),
    };
    for obs in observations {
        if already.contains(&provenance_tag(&obs.session, obs.id)) {
            plan.already_imported += 1;
        } else if let Some(why) = observation_secret_reason(&obs) {
            plan.screened.push((obs.id, why));
        } else if plan.selected.len() >= cap {
            plan.held_back += 1;
        } else {
            *plan.per_project.entry(obs.project.clone()).or_default() += 1;
            plan.selected.push(obs);
        }
    }
    plan
}

/// The operator-facing summary of `plan` for `team`. Project names come from
/// the claude-mem database, so they are shown escaped.
fn render_plan(team: &str, plan: &ImportPlan) -> String {
    let mut text = format!(
        "team `{team}`: {} observation(s) to import, {} already imported\n",
        plan.selected.len(),
        plan.already_imported
    );
    for (project, count) in &plan.per_project {
        let shown = if project.is_empty() {
            "(no project: team-wide)".to_owned()
        } else {
            project.escape_debug().to_string()
        };
        let _ = writeln!(text, "  {shown}: {count}");
    }
    if plan.held_back > 0 {
        let _ = writeln!(
            text,
            "{} more left for a later run by --limit",
            plan.held_back
        );
    }
    if !plan.screened.is_empty() {
        let _ = writeln!(
            text,
            "not importing {} observation(s) that look like they hold a credential or key (a \
             heuristic; check each in claude-mem and import a false positive by hand):",
            plan.screened.len()
        );
        for (id, why) in &plan.screened {
            let _ = writeln!(text, "  claude-mem id {id}: looks like {why}");
        }
    }
    text
}

/// Ask on the terminal before the first write.
///
/// # Errors
///
/// Returns an error when stdin is not a terminal (the caller must pass
/// `--yes`), or when the operator does not answer yes.
fn confirm_import(count: usize) -> anyhow::Result<()> {
    if !std::io::stdin().is_terminal() {
        bail!(
            "refusing to import {count} observation(s) without confirmation: stdin is not a \
             terminal. Check the counts above (or run with --dry-run), then re-run with --yes"
        );
    }
    let mut err = std::io::stderr();
    err.write_all(format!("Import {count} observation(s) into team memory? [y/N] ").as_bytes())?;
    err.flush()?;
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .context("reading the confirmation failed")?;
    if matches!(answer.trim(), "y" | "Y" | "yes" | "Yes" | "YES") {
        Ok(())
    } else {
        bail!("import cancelled; nothing was written")
    }
}

/// The vault a ledger belongs to: the bucket (with its normalized gateway,
/// see [`normalize_endpoint`]) for S3 storage, the resolved vault directory
/// for a local trial vault.
fn vault_identity(cfg: &Config, profile: &TeamProfile) -> String {
    match (&profile.storage, &profile.local_root) {
        (StorageBackend::Local, Some(root)) => {
            let resolved = std::fs::canonicalize(root).unwrap_or_else(|_| root.clone());
            format!("local:{}", resolved.display())
        }
        _ => format!(
            "s3:{}/{}",
            normalize_endpoint(&cfg.s3_endpoint),
            profile.bucket
        ),
    }
}

/// One spelling for one gateway: surrounding whitespace and trailing `/`
/// dropped, the scheme and host lower-cased, and the scheme's default port
/// (`:443` for https, `:80` for http) removed. The path, if any, keeps its
/// case. Used for the ledger key only, so two spellings of the same gateway
/// never read as two vaults.
fn normalize_endpoint(endpoint: &str) -> String {
    let trimmed = endpoint.trim().trim_end_matches('/');
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return trimmed.to_ascii_lowercase();
    };
    let scheme = scheme.to_ascii_lowercase();
    let (authority, path) = rest.find('/').map_or((rest, ""), |at| rest.split_at(at));
    let mut host = authority.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" => Some(":443"),
        "http" => Some(":80"),
        _ => None,
    };
    if let Some(port) = default_port
        && host.ends_with(port)
    {
        host.truncate(host.len() - port.len());
    }
    format!("{scheme}://{host}{path}")
}

/// Counts from one [`ingest_observations`] pass: notes newly written vs. skipped
/// (already-imported, malformed, or -- under `--dry-run` -- counted-but-unwritten).
/// A named struct rather than a bare `(usize, usize)` so the two same-typed counts
/// cannot be transposed at the call site or the return.
struct ImportCounts {
    imported: usize,
    skipped: usize,
}

/// Walk `observations`, remembering each one whose provenance tag is not already in
/// `already`, and record every tag actually written into `ledger`.
///
/// A note the store rejects as [`MemError::Malformed`] (e.g. a body over the
/// ingestion cap) is skipped, not fatal: one oversized observation must not abandon
/// the rest of the batch, and because `ledger` only records notes that imported, a
/// fatal error there would leave a re-run re-hitting the same note forever. Any
/// other store error aborts. `--dry-run` counts what WOULD import and writes nothing
/// -- neither notes nor `ledger`.
async fn ingest_observations(
    store: &MemoryStore,
    opts: &Options,
    observations: &[Observation],
    already: &HashSet<String>,
    ledger: &mut BTreeSet<String>,
) -> anyhow::Result<ImportCounts> {
    let mut imported = 0_usize;
    let mut skipped = 0_usize;
    for obs in observations {
        let tag = provenance_tag(&obs.session, obs.id);
        let input = to_remember_input(obs);
        if already.contains(&tag) {
            skipped += 1;
            continue;
        }
        if opts.dry_run {
            imported += 1;
            // Sample the first few so a dry run shows the shape of what would land,
            // not just a count. All output goes through tracing (stdout is reserved
            // for the MCP protocol channel).
            if imported <= 10 {
                tracing::info!(note_type = ?input.note_type, summary = %input.summary, "would import");
            }
            continue;
        }
        match store.remember(input).await {
            Ok(_) => {}
            Err(MemError::Malformed(reason)) => {
                tracing::warn!(
                    id = obs.id,
                    reason = %reason,
                    "skipping an observation the store rejected as malformed (e.g. oversized body/tags)"
                );
                skipped += 1;
                continue;
            }
            Err(e) => {
                return Err(e).context(format!("importing observation {} failed", obs.id));
            }
        }
        ledger.insert(tag);
        imported += 1;
        if imported.is_multiple_of(50) {
            tracing::info!(imported, "import progress");
        }
    }
    Ok(ImportCounts { imported, skipped })
}

/// Run [`ingest_observations`] over `ledger`, then persist `ledger` to
/// `ledger_file` BEFORE propagating any error the ingest pass returned.
///
/// This save-before-propagate order is the fix for the mid-batch
/// resurrection-guard gap: a batch that aborts partway through (a later
/// note's `store.remember` failing) must not lose the ledger entries for the
/// notes that DID durably import before it — those notes' ops already
/// reached the op-log, so if the ledger never records them, a `forget` +
/// re-import of one of them later resurrects it under a new id, exactly the
/// failure the ledger exists to prevent. `ingest_observations` only inserts a
/// tag into `ledger` once `store.remember` has actually returned success (see
/// its doc), so saving here — on success OR on abort — never records a note
/// whose op did not land.
///
/// `--dry-run` still writes nothing (per [`ingest_observations`]'s contract):
/// it never reaches `store.remember`, so it cannot abort here either, but the
/// guard is kept explicit rather than relying on that absence of failure.
///
/// Split out of [`run`] so this behavior is directly unit-testable without a
/// live `Config`/store-building round trip.
///
/// # Errors
///
/// Returns the first non-[`MemError::Malformed`] error [`ingest_observations`]
/// hits, after the ledger save attempt (itself best-effort — see [`save_ledger`]).
async fn ingest_and_persist_ledger(
    store: &MemoryStore,
    opts: &Options,
    observations: &[Observation],
    already: &HashSet<String>,
    mut ledger: BTreeSet<String>,
    ledger_file: Option<&LedgerFile>,
) -> anyhow::Result<ImportCounts> {
    let result = ingest_observations(store, opts, observations, already, &mut ledger).await;

    if !opts.dry_run
        && let Some(file) = ledger_file
        && let Err(err) = save_ledger(file, &ledger)
    {
        tracing::warn!(
            error = %err,
            path = %file.path.display(),
            "failed to persist the import ledger; a future re-run's dedup falls back to \
             the live index only, so a note tombstoned before that re-run may be resurrected"
        );
    }

    result
}

/// Where the local claude-mem import ledger for `team` lives, honoring
/// `XDG_STATE_HOME` then `$HOME` — application state that must survive a cache
/// wipe, so it is deliberately NOT under `Config::blob_cache_dir`'s cache root
/// (whose whole purpose is to be safely disposable; disposing of the ledger
/// would defeat the fix this file exists to make). `None` when neither var
/// yields a usable base dir, in which case dedup falls back to the live-index
/// scan alone — the pre-existing behavior — rather than erroring.
fn ledger_path(
    team: &str,
    xdg_state_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    let base = xdg_state_home
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            home.filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".local/state"))
        })?;
    Some(
        base.join("hippius-mem")
            .join("import-claude-mem")
            .join(format!("{team}.json")),
    )
}

/// [`ledger_path`] resolved from the current environment, for `team`.
fn resolved_ledger_path(team: &str) -> Option<PathBuf> {
    let home = crate::config::user_home_dir();
    ledger_path(
        team,
        std::env::var_os("XDG_STATE_HOME").as_deref(),
        home.as_deref().map(Path::as_os_str),
    )
}

/// Load the local import ledger: provenance tags (`cmem:<session>:<id>`) of
/// observations imported in a PRIOR run of this command, live or tombstoned.
///
/// A missing ledger is the normal first run: an empty set. Anything else that
/// keeps the ledger from applying is refused rather than skipped, because an
/// import without it re-imports every note the team deleted since it was
/// imported: a ledger that cannot be read or parsed, or one written for
/// another vault identity. `file.accept_other_vault` (`--ledger-vault-ok`)
/// applies a ledger of another identity, for the same vault spelled another
/// way, and the next save re-keys it.
///
/// # Errors
///
/// When the ledger exists but cannot be read or parsed, or names another
/// vault without `accept_other_vault`.
fn load_ledger(file: &LedgerFile) -> anyhow::Result<BTreeSet<String>> {
    let path = file.path.as_path();
    let body = match std::fs::read_to_string(path) {
        Ok(body) => body,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "reading the import ledger {} failed; it records which notes were imported \
                     (and possibly deleted since), so the import stops rather than re-import \
                     them",
                    path.display()
                )
            });
        }
    };
    if let Ok(keyed) = serde_json::from_str::<LedgerBody>(&body) {
        if keyed.vault == file.vault || file.accept_other_vault {
            return Ok(keyed.tags.into_iter().collect());
        }
        // `upgrade` copies a local trial vault, tombstones included, into a
        // bucket under the same team name, so a trial ledger met by an S3
        // profile is most likely that same vault.
        let upgraded = if keyed.vault.starts_with("local:") && file.vault.starts_with("s3:") {
            "If you moved this trial vault to the bucket with `hippius-mem upgrade`, it is the \
             same vault. "
        } else {
            ""
        };
        bail!(
            "the import ledger {path} was written for vault `{theirs}`, but this profile points \
             at `{ours}`. {upgraded}For the same vault (moved by `hippius-mem upgrade`, or the \
             gateway or directory spelled another way), re-run with --ledger-vault-ok: it \
             applies the ledger's {count} entries and re-keys it, so notes deleted since they \
             were imported stay out. Do not move the ledger aside for the same vault: the \
             import then forgets those entries and imports the deleted notes again. Move \
             {path} aside only when this is a different vault that never received those \
             imports",
            path = path.display(),
            theirs = keyed.vault.escape_debug(),
            ours = file.vault.escape_debug(),
            count = keyed.tags.len()
        );
    }
    // A ledger written before ledgers were keyed by vault: a plain JSON array
    // of tags. It is taken as this vault's, the only vault it could have been
    // written for unless the team name was reused, and rewritten keyed.
    serde_json::from_str::<Vec<String>>(&body)
        .map(|tags| tags.into_iter().collect())
        .with_context(|| {
            format!(
                "the import ledger {} is malformed (corrupt or hand-edited); move it aside to \
                 start a new one, knowing that notes deleted since they were imported may then \
                 be imported again",
                path.display()
            )
        })
}

/// Where a ledger lives and the vault it belongs to (see [`vault_identity`]).
struct LedgerFile {
    /// The ledger file (see [`ledger_path`]).
    path: PathBuf,
    /// The vault the ledger's tags were imported into.
    vault: String,
    /// `--ledger-vault-ok`: apply a ledger keyed to another vault identity.
    accept_other_vault: bool,
}

/// The ledger's on-disk shape: the vault it belongs to and its tags.
#[derive(serde::Serialize, serde::Deserialize)]
struct LedgerBody {
    /// [`vault_identity`] of the vault the tags were imported into.
    vault: String,
    /// Provenance tags, sorted.
    tags: Vec<String>,
}

/// Acquire `profile`'s shared local-vault liveness lock for the duration of an
/// `import` run when `profile.storage == StorageBackend::Local`.
///
/// A shared take never contends with a live `serve` session (which also holds
/// the liveness file shared), while preventing `hippius-mem upgrade` from
/// migrating the vault out from under an active import (`upgrade` requires an
/// exclusive liveness lock) and refusing `import` if an `upgrade` is already
/// mid-migration.
fn acquire_import_vault_liveness(profile: &TeamProfile) -> anyhow::Result<Option<VaultLock>> {
    if profile.storage != StorageBackend::Local {
        return Ok(None);
    }
    match profile.try_lock_vault_liveness_shared()? {
        VaultLockAttempt::NotLocal => Ok(None),
        VaultLockAttempt::Acquired(lock) => Ok(Some(lock)),
        VaultLockAttempt::Held => bail!(
            "the local trial vault for profile `{name}` is currently being migrated by \
             `hippius-mem upgrade`; wait for the upgrade to finish before running `import`",
            name = profile.name
        ),
    }
}

/// Persist `tags` (the ledger) to `file`, keyed by its vault, atomically, creating parent directories as needed.
///
/// # Errors
///
/// Returns an error if the parent directory cannot be created or the atomic
/// write/rename fails. Callers treat this as best-effort (see [`run`]): a
/// note already imported into the shared store is not lost if the LOCAL ledger
/// write fails, only this command's own resurrection guard for a future run.
fn save_ledger(file: &LedgerFile, tags: &BTreeSet<String>) -> anyhow::Result<()> {
    let path = file.path.as_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {} failed", parent.display()))?;
    }
    let body = serde_json::to_string_pretty(&LedgerBody {
        vault: file.vault.clone(),
        tags: tags.iter().cloned().collect(),
    })
    .context("serializing import ledger failed")?;
    hippius_mem_core::atomic_file::write_atomically(path, "import-ledger-", ".tmp", body.as_bytes())
        .with_context(|| format!("writing {} failed", path.display()))
}

/// Whether an import ledger written for another vault identity is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LedgerVault {
    /// Refuse it (the default).
    MustMatch,
    /// `--ledger-vault-ok`: apply it.
    AcceptOther,
}

/// Parsed `import claude-mem` arguments.
#[derive(Debug)]
struct Options {
    /// `SQLite` database to read (resolved: `--db` or `$HOME/.claude-mem/...`).
    db: PathBuf,
    /// Project (repo) names to include; empty means every project, which only
    /// `--all-projects` selects (see [`resolve_projects`]).
    projects: Vec<String>,
    /// `--all-projects`: include every project in the database.
    all_projects: bool,
    /// `--yes`: write without asking for confirmation.
    yes: bool,
    /// Whether `--ledger-vault-ok` accepts an import ledger keyed to another
    /// spelling of this vault (see [`load_ledger`]).
    ledger_vault: LedgerVault,
    /// Resolved claude-mem observation types to import.
    types: Vec<String>,
    /// Lower bound on `created_at_epoch` (Unix millis), from `--since`.
    since_epoch_ms: Option<i64>,
    /// Case-insensitive substring filter over title/narrative/text.
    query: Option<String>,
    /// Cap on the number of NEW observations imported, applied after the
    /// already-imported ones are skipped (see [`plan_import`]).
    limit: Option<i64>,
    /// Report what would be imported without writing anything.
    dry_run: bool,
}

impl Options {
    /// Parse the flags after `import claude-mem`.
    ///
    /// Returns `Ok(None)` when `-h` / `--help` was requested.
    ///
    /// `--all` and `--type` both set the type list; the last one on the command
    /// line wins (so `--all --type decision` narrows back to decisions). Absent
    /// both, the durable default ([`DEFAULT_TYPES`]) applies.
    ///
    /// # Errors
    ///
    /// Returns an error on an unknown flag, a flag missing its value, a `--type`
    /// naming an unknown observation type, or a malformed `--since` / `--limit`.
    fn parse(args: &[String]) -> anyhow::Result<Option<Self>> {
        let mut db: Option<PathBuf> = None;
        let mut projects = Vec::new();
        let mut types: Option<Vec<String>> = None;
        let mut since_epoch_ms = None;
        let mut query = None;
        let mut limit = None;
        let mut dry_run = false;
        let mut all_projects = false;
        let mut yes = false;
        let mut ledger_vault = LedgerVault::MustMatch;

        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if is_help_flag(arg) {
                return Ok(None);
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--db")? {
                if val.trim().is_empty() {
                    bail!("`--db` requires a non-empty path");
                }
                db = Some(PathBuf::from(val));
                continue;
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--project")? {
                if val.trim().is_empty() {
                    bail!("`--project` requires a non-empty project name");
                }
                projects.push(val.to_owned());
                continue;
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--type")? {
                types = Some(parse_types(val)?);
                continue;
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--since")? {
                since_epoch_ms = Some(parse_since(val)?);
                continue;
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--query")? {
                if val.is_empty() {
                    bail!("`--query` requires a non-empty search string");
                }
                query = Some(val.to_owned());
                continue;
            }
            if let Some(val) = split_flag_value(arg, &mut iter, "--limit")? {
                limit = Some(parse_limit(val)?);
                continue;
            }

            match arg.as_str() {
                "--all" => types = Some(ALL_TYPES.iter().map(|t| (*t).to_owned()).collect()),
                "--dry-run" => dry_run = true,
                "--all-projects" => all_projects = true,
                "--yes" => yes = true,
                "--ledger-vault-ok" => ledger_vault = LedgerVault::AcceptOther,
                other => {
                    let flag = scrub_flag_value(other);
                    bail!("unknown import argument `{flag}`");
                }
            }
        }

        let db = if let Some(path) = db {
            path
        } else {
            let home = crate::config::user_home_dir().context(
                "HOME/USERPROFILE is unset; pass --db to point at the claude-mem database",
            )?;
            home.join(DEFAULT_DB_REL)
        };
        let types =
            types.unwrap_or_else(|| DEFAULT_TYPES.iter().map(|t| (*t).to_owned()).collect());
        if all_projects && !projects.is_empty() {
            bail!("`--all-projects` and `--project` contradict each other; pass one of them");
        }

        Ok(Some(Self {
            db,
            projects,
            all_projects,
            yes,
            ledger_vault,
            types,
            since_epoch_ms,
            query,
            limit,
            dry_run,
        }))
    }
}

/// Parse a non-negative integer `--limit` value.
fn parse_limit(raw: &str) -> anyhow::Result<i64> {
    let n = raw
        .parse::<i64>()
        .with_context(|| format!("`--limit` must be an integer, got `{raw}`"))?;
    // A negative LIMIT means "no limit" in SQLite — a silent surprise
    // for someone who fat-fingered a `-`, so reject it here.
    if n < 0 {
        bail!("`--limit` must be non-negative, got {n}");
    }
    Ok(n)
}

/// Validate a comma-separated `--type` list against the known observation types.
///
/// # Errors
///
/// Returns an error naming the offending value if any entry is not one of
/// [`ALL_TYPES`], so a typo (`--type bugfixes`) fails loudly instead of silently
/// matching nothing.
fn parse_types(raw: &str) -> anyhow::Result<Vec<String>> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if !ALL_TYPES.contains(&part) {
            bail!(
                "unknown observation type `{part}`; valid types: {}",
                ALL_TYPES.join(", ")
            );
        }
        out.push(part.to_owned());
    }
    if out.is_empty() {
        bail!("`--type` listed no valid types");
    }
    Ok(out)
}

/// Parse a `YYYY-MM-DD` date into Unix epoch **milliseconds** at UTC midnight —
/// the unit claude-mem stores in `created_at_epoch`.
///
/// # Errors
///
/// Returns an error if the string is not exactly three `-`-separated integer
/// fields, the year falls outside `1970..=9999`, or the month/day is not a real
/// calendar date (leap years respected — `2026-02-31` is rejected, not silently
/// shifted into March).
fn parse_since(raw: &str) -> anyhow::Result<i64> {
    let parts: Vec<&str> = raw.split('-').collect();
    let [y, m, d] = parts.as_slice() else {
        bail!("`--since` must be YYYY-MM-DD, got `{raw}`");
    };
    let year: i64 = y.parse().with_context(|| format!("bad year in `{raw}`"))?;
    let month: i64 = m.parse().with_context(|| format!("bad month in `{raw}`"))?;
    let day: i64 = d.parse().with_context(|| format!("bad day in `{raw}`"))?;
    // claude-mem timestamps are Unix-epoch milliseconds, so a pre-1970 filter is
    // meaningless and a five-digit year is a typo. The bound also keeps
    // `days_from_civil`'s era arithmetic far from i64 overflow — without it, an
    // absurd year overflows `era * 146_097` (panic under debug, wrap in release).
    if !(1970..=9999).contains(&year) {
        bail!("`--since` year must be within 1970..=9999 in `{raw}`");
    }
    if !(1..=12).contains(&month) {
        bail!("`--since` month out of range in `{raw}`");
    }
    // Validate against the REAL month length: `days_from_civil` is exact for any
    // (y, m, d) triple but happily maps an impossible day (2026-02-31) into the
    // next month, silently shifting the operator's filter by days.
    if !(1..=days_in_month(year, month)).contains(&day) {
        bail!("`--since` day {day} is not a real date in {year}-{month:02} (`{raw}`)");
    }
    Ok(days_from_civil(year, month, day) * 86_400_000)
}

/// Days in `month` (`1..=12`) of proleptic-Gregorian `year`, leap-aware —
/// the input-validation gate in front of [`days_from_civil`].
fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        // February — the only month whose length depends on the year. The
        // caller has already bounded month to 1..=12.
        _ => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap { 29 } else { 28 }
        }
    }
}

/// Escape `%`, `_`, and `\` in operator text bound into a `LIKE ? ESCAPE '\'`
/// pattern, so those characters match literally instead of as `SQLite` LIKE
/// wildcards. Parameterization already prevents injection; this preserves the
/// literal-substring meaning the `--query` flag promises.
fn escape_like(q: &str) -> String {
    let mut out = String::with_capacity(q.len());
    for ch in q.chars() {
        if ch == '%' || ch == '_' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// One claude-mem observation row, before mapping to a note.
struct Observation {
    /// Primary key in the `observations` table.
    id: i64,
    /// The memory-session this observation belongs to (provenance tag component).
    session: String,
    /// Project name → note `repo` scope.
    project: String,
    /// claude-mem observation type (`decision`/`bugfix`/…) → [`NoteType`].
    cmem_type: String,
    /// Short headline → note summary.
    title: Option<String>,
    /// Optional one-line elaboration.
    subtitle: Option<String>,
    /// Free text body, if any.
    text: Option<String>,
    /// JSON array of fact strings, if any.
    facts: Option<String>,
    /// The main narrative body.
    narrative: Option<String>,
    /// JSON array of concept tags, if any.
    concepts: Option<String>,
    /// JSON array of modified file paths, if any.
    files_modified: Option<String>,
    /// ISO-8601 creation timestamp (for the note's provenance footer).
    created_at: String,
}

/// Read the selected observations from the claude-mem `SQLite` store.
///
/// Opens the database read-only (we never mutate claude-mem's store) and builds a
/// parameterized query from `opts` — type/project `IN` lists, an optional
/// `created_at_epoch` floor, and an optional case-insensitive text filter.
///
/// # Errors
///
/// Returns an error if the database cannot be opened (e.g. missing file) or the
/// query fails.
fn read_observations(opts: &Options) -> anyhow::Result<Vec<Observation>> {
    let conn = open_claude_mem_db(&opts.db)?;
    query_observations(&conn, opts)
}

/// Open the claude-mem database at `db` read-only and restricted (see
/// [`read_observations`]).
///
/// # Errors
///
/// When `db` is missing, a symbolic link or not a regular file, or cannot be
/// opened or restricted.
fn open_claude_mem_db(db: &Path) -> anyhow::Result<Connection> {
    // Read-only: the -wal/-shm files are our own (0644, same uid), so `SQLite` can
    // map the shared-memory index without write access to the main db, and we
    // never issue a write. This keeps the importer safe to run while claude-mem's
    // own process is live.
    //
    // The file is another tool's data and is treated as untrusted: a symlink
    // in its final component is refused, the schema's views and triggers may
    // not call functions with side effects, and the connection is query-only.
    let meta = std::fs::symlink_metadata(db)
        .with_context(|| format!("opening claude-mem database at {} failed", db.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to read the claude-mem database at {}: it is a symbolic link; pass the \
             file it points to with --db",
            db.display()
        );
    }
    if !meta.is_file() {
        bail!(
            "the claude-mem database at {} is not a regular file",
            db.display()
        );
    }
    // Directories above the file may be links (macOS `/tmp`, a linked home),
    // so the path is resolved first; `NOFOLLOW` then refuses a link swapped in
    // after `canonicalize`. A link swapped in between the check above and
    // `canonicalize` is followed by `canonicalize` itself: this guards against
    // a mistake in the user's own files, not against a race on them.
    let real =
        std::fs::canonicalize(db).with_context(|| format!("resolving {} failed", db.display()))?;
    let conn = Connection::open_with_flags(
        &real,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .with_context(|| format!("opening claude-mem database at {} failed", db.display()))?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)
        .context("restricting the claude-mem database schema failed")?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .context("restricting the claude-mem database schema failed")?;
    conn.pragma_update(None, "query_only", true)
        .context("making the claude-mem connection query-only failed")?;
    Ok(conn)
}

/// The projects in the claude-mem database with their observation counts,
/// most first, at most 20.
fn project_counts(conn: &Connection) -> anyhow::Result<Vec<(String, i64)>> {
    let mut stmt = conn
        .prepare(
            "SELECT COALESCE(substr(project, 1, 256), ''), count(*) FROM observations \
             GROUP BY project ORDER BY count(*) DESC LIMIT 20",
        )
        .context("listing the claude-mem projects failed")?;
    let rows = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .context("listing the claude-mem projects failed")?;
    rows.collect::<Result<Vec<_>, _>>()
        .context("reading a claude-mem project failed")
}

/// The hint shown when the selected projects matched nothing: which projects
/// the database holds, escaped, and how to pick one.
fn render_empty_selection_hint(wanted: &[String], present: &[(String, i64)]) -> String {
    let wanted: Vec<String> = wanted
        .iter()
        .map(|p| format!("`{}`", p.escape_debug()))
        .collect();
    let mut text = format!(
        "no claude-mem observations matched project {}.",
        wanted.join(", ")
    );
    if present.is_empty() {
        text.push_str(" The database holds no observations.\n");
    } else {
        text.push_str(" Projects in the database:\n");
        for (project, count) in present {
            let _ = writeln!(text, "  {}: {count}", project.escape_debug());
        }
        text.push_str("Pass --project <name> (repeatable), or --all-projects.\n");
    }
    text
}

/// Build and run the parameterized observations query against `conn`.
///
/// Split from [`read_observations`] (which owns opening the file read-only) so the
/// query construction — the `IN` lists, the `created_at_epoch` floor, the text
/// filter, ordering, and `LIMIT` — is exercised directly against an in-memory
/// database in tests, with no file or claude-mem process involved.
///
/// # Errors
///
/// Returns an error if the statement cannot be prepared or a row cannot be read.
fn query_observations(conn: &Connection, opts: &Options) -> anyhow::Result<Vec<Observation>> {
    let mut sql = String::from(
        "SELECT id, substr(memory_session_id, 1, 256), substr(project, 1, 256), type, \
         substr(title, 1, ?), substr(subtitle, 1, ?), substr(text, 1, ?), substr(facts, 1, ?), \
         substr(narrative, 1, ?), substr(concepts, 1, ?), substr(files_modified, 1, ?), \
         substr(created_at, 1, 64) FROM observations WHERE ",
    );
    let mut params: Vec<Value> = std::iter::repeat_n(Value::Integer(MAX_FIELD_CHARS), 7).collect();

    // type IN (?, ?, ...)
    sql.push_str("type IN (");
    push_placeholders(&mut sql, opts.types.len());
    sql.push(')');
    for t in &opts.types {
        params.push(Value::Text(t.clone()));
    }

    if !opts.projects.is_empty() {
        sql.push_str(" AND project IN (");
        push_placeholders(&mut sql, opts.projects.len());
        sql.push(')');
        for p in &opts.projects {
            params.push(Value::Text(p.clone()));
        }
    }
    if let Some(since) = opts.since_epoch_ms {
        sql.push_str(" AND created_at_epoch >= ?");
        params.push(Value::Integer(since));
    }
    if let Some(q) = &opts.query {
        // LIKE is case-insensitive for ASCII in `SQLite` by default; a bounded
        // substring match is enough for the operator's topic filter here. The
        // operator's text is escaped (and ESCAPE declared) so `%`/`_` match
        // literally — SQLite gives them wildcard meaning inside LIKE, which
        // would silently turn `--query "100%"` into a prefix match.
        sql.push_str(
            " AND (title LIKE ? ESCAPE '\\' OR narrative LIKE ? ESCAPE '\\' \
             OR text LIKE ? ESCAPE '\\')",
        );
        let pattern = format!("%{}%", escape_like(q));
        params.push(Value::Text(pattern.clone()));
        params.push(Value::Text(pattern.clone()));
        params.push(Value::Text(pattern));
    }
    // `--limit` is NOT applied here: it counts new observations, and which
    // ones are new is only known after the dedup in [`plan_import`]. Rows
    // are streamed from SQLite, and reading stops with an error past
    // MAX_SCANNED_ROWS rows or MAX_TOTAL_TEXT_BYTES of text, so the importer
    // holds at most about that much text plus per-row overhead.
    sql.push_str(" ORDER BY created_at_epoch DESC LIMIT ?");
    params.push(Value::Integer(MAX_SCANNED_ROWS + 1));

    let mut stmt = conn
        .prepare(&sql)
        .context("preparing the observations query failed")?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(params), |row| {
            Ok(Observation {
                id: row.get(0)?,
                session: row.get(1)?,
                project: row.get(2)?,
                cmem_type: row.get(3)?,
                title: row.get(4)?,
                subtitle: row.get(5)?,
                text: row.get(6)?,
                facts: row.get(7)?,
                narrative: row.get(8)?,
                concepts: row.get(9)?,
                files_modified: row.get(10)?,
                created_at: row.get(11)?,
            })
        })
        .context("running the observations query failed")?;

    let mut out: Vec<Observation> = Vec::new();
    let mut text_bytes = 0_usize;
    for row in rows {
        let obs = row.context("reading an observation row failed")?;
        text_bytes = text_bytes.saturating_add(observation_text_bytes(&obs));
        if text_bytes > MAX_TOTAL_TEXT_BYTES {
            bail!(
                "the matching claude-mem observations hold more than {} MiB of text; narrow \
                 the selection with --since, --project or --type",
                MAX_TOTAL_TEXT_BYTES / (1024 * 1024)
            );
        }
        out.push(obs);
        if out.len() > usize::try_from(MAX_SCANNED_ROWS).unwrap_or(usize::MAX) {
            bail!(
                "more than {MAX_SCANNED_ROWS} claude-mem observations match; narrow the \
                 selection with --since, --project or --type"
            );
        }
    }
    Ok(out)
}

/// The bytes of text `obs` holds, counted against [`MAX_TOTAL_TEXT_BYTES`].
fn observation_text_bytes(obs: &Observation) -> usize {
    [
        &obs.title,
        &obs.subtitle,
        &obs.text,
        &obs.facts,
        &obs.narrative,
        &obs.concepts,
        &obs.files_modified,
    ]
    .into_iter()
    .flatten()
    .map(String::len)
    .sum::<usize>()
        + obs.session.len()
        + obs.project.len()
        + obs.cmem_type.len()
        + obs.created_at.len()
}

/// Append `count` comma-separated `?` placeholders to `sql`.
fn push_placeholders(sql: &mut String, count: usize) {
    for i in 0..count {
        if i > 0 {
            sql.push(',');
        }
        sql.push('?');
    }
}

/// The provenance tag uniquely identifying a claude-mem observation, used both to
/// stamp an imported note and to detect it on a re-run.
fn provenance_tag(session: &str, id: i64) -> String {
    format!("cmem:{session}:{id}")
}

/// Map a claude-mem observation type onto a hippius-mem [`NoteType`].
///
/// `decision` and `bugfix` carry the two durable shapes team memory most wants (a
/// decision + rationale, a gotcha + fix); everything else is narration mapped to
/// the neutral `context` bucket.
fn map_note_type(cmem_type: &str) -> NoteType {
    match cmem_type {
        "decision" => NoteType::Decision,
        "bugfix" => NoteType::Gotcha,
        // feature / refactor / change / discovery: durable-but-not-a-lesson.
        _ => NoteType::Context,
    }
}

/// Map an [`Observation`] onto the caller half of a note.
///
/// Pure and total (no I/O, never fails): summary falls back through
/// title → subtitle → narrative so a note is never empty-titled, the body
/// concatenates the observation's prose plus a provenance footer, and the tags
/// carry the concept list plus the two provenance markers that make re-runs
/// idempotent.
fn to_remember_input(obs: &Observation) -> RememberInput {
    let mut tags: BTreeSet<String> = parse_json_string_array(obs.concepts.as_deref());
    tags.insert("source:claude-mem".to_owned());
    tags.insert(format!("cmem-type:{}", obs.cmem_type));
    tags.insert(provenance_tag(&obs.session, obs.id));

    let repo = if obs.project.is_empty() {
        RepoScope::Global
    } else {
        RepoScope::Repo(obs.project.clone())
    };

    RememberInput {
        note_type: map_note_type(&obs.cmem_type),
        repo,
        tags,
        summary: build_summary(obs),
        body: build_body(obs),
        // A bulk import is a trusted, one-shot lift of an existing store, so it
        // bypasses the write-time dedup gate: the gate would abort the import loop
        // on the first near-duplicate, and the source already curated these notes.
        // De-duplication of imported content, if wanted, is a later `gardener` pass.
        force: true,
    }
}

/// One-line summary for the note: the first non-empty of title, subtitle, or the
/// leading line of the narrative, truncated to a sane length so `recall`'s pointer
/// list stays readable.
///
/// The result must satisfy `store::validate_summary` — a single, non-blank
/// line free of the characters [`breaks_a_line`] names — because ingestion rejects anything else and
/// `run` aborts the whole import on a rejected observation. So each candidate is
/// reduced to its FIRST line before the non-empty pick (a multi-line title would
/// otherwise reach ingestion), and any stray control character is dropped from
/// the winner. The body carries the full multi-line text; this is only the
/// headline.
fn build_summary(obs: &Observation) -> String {
    let raw = first_non_empty(&[
        obs.title.as_deref().map(first_line),
        obs.subtitle.as_deref().map(first_line),
        obs.narrative.as_deref().map(first_line),
    ]);
    // Strip line-breaking chars from the chosen first line, THEN fall back to the
    // placeholder if nothing printable survives. The fallback has to run after
    // the strip, not before: `first_non_empty` rejects a candidate only when it
    // is WHITESPACE-empty (`str::trim`), so a title of all non-whitespace control
    // characters (NUL/BEL/ESC/DEL) wins selection yet strips to "" — and a blank
    // summary aborts the whole import at `validate_summary`.
    let headline: String = raw
        .unwrap_or("")
        .chars()
        .filter(|&c| !breaks_a_line(c))
        .collect();
    let headline = headline.trim();
    let headline = if headline.is_empty() {
        "(untitled claude-mem observation)"
    } else {
        headline
    };
    truncate_chars(headline, 200)
}

/// Assemble the note body from the observation's prose, ending with a provenance
/// footer naming the source so a reader can trace it back to claude-mem.
fn build_body(obs: &Observation) -> String {
    let mut body = String::new();
    let mut section = |label: &str, value: &str| {
        let value = value.trim();
        if !value.is_empty() {
            if !body.is_empty() {
                body.push_str("\n\n");
            }
            body.push_str(label);
            body.push_str(value);
        }
    };

    if let Some(subtitle) = obs.subtitle.as_deref() {
        section("", subtitle);
    }
    if let Some(narrative) = obs.narrative.as_deref() {
        section("", narrative);
    }
    let facts = parse_json_string_array(obs.facts.as_deref());
    if !facts.is_empty() {
        let bullets = facts
            .iter()
            .map(|f| format!("- {f}"))
            .collect::<Vec<_>>()
            .join("\n");
        section("Facts:\n", &bullets);
    }
    if let Some(text) = obs.text.as_deref() {
        // Skip text that merely repeats the narrative verbatim.
        if obs.narrative.as_deref() != Some(text) {
            section("", text);
        }
    }
    let files = parse_json_string_array(obs.files_modified.as_deref());
    if !files.is_empty() {
        section(
            "Files modified:\n",
            &files.iter().cloned().collect::<Vec<_>>().join("\n"),
        );
    }

    let footer = format!(
        "(imported from claude-mem: project={}, type={}, observation={}, session={}, created={})",
        obs.project, obs.cmem_type, obs.id, obs.session, obs.created_at
    );
    section("", &footer);
    body
}

/// Parse a claude-mem JSON string-array column (`concepts`, `facts`,
/// `files_modified`) into a set. Best-effort: a NULL, empty, or non-array value
/// yields an empty set rather than an error — the columns are advisory metadata,
/// not load-bearing, so a malformed one must not abort an import.
fn parse_json_string_array(raw: Option<&str>) -> BTreeSet<String> {
    let Some(raw) = raw else {
        return BTreeSet::new();
    };
    match serde_json::from_str::<Vec<String>>(raw) {
        Ok(items) => items
            .into_iter()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect(),
        Err(_) => BTreeSet::new(),
    }
}

/// First `Some(non-empty-after-trim)` string from the candidates, if any.
fn first_non_empty<'a>(candidates: &[Option<&'a str>]) -> Option<&'a str> {
    candidates
        .iter()
        .flatten()
        .copied()
        .find(|s| !s.trim().is_empty())
}

/// The first line of `text` (up to the first `\n`), for a headline fallback.
fn first_line(text: &str) -> &str {
    text.split('\n').next().unwrap_or(text)
}

/// Truncate to at most `max` characters on a char boundary, appending `…` when
/// cut. Operates on `char`s (not bytes) so a multibyte character is never split.
fn truncate_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests assert success/failure of Result-returning helpers"
    )]
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
    )]

    use std::collections::{BTreeMap, BTreeSet, HashSet};
    use std::ffi::OsStr;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use proptest::prelude::*;
    use proptest::test_runner::TestCaseError;

    use super::{
        ALL_TYPES, DEFAULT_TYPES, LedgerFile, MAX_FIELD_CHARS, Observation, Options,
        acquire_import_vault_liveness, build_body, build_summary, days_from_civil, days_in_month,
        escape_like, ingest_and_persist_ledger, ledger_path, load_ledger, map_note_type,
        normalize_endpoint, parse_json_string_array, parse_since, parse_types, plan_import,
        project_counts, provenance_tag, query_observations, read_observations,
        render_empty_selection_hint, render_plan, resolve_projects, save_ledger, to_remember_input,
        truncate_chars,
    };
    use crate::config::{StorageBackend, TeamProfile, VaultLockAttempt};
    use hippius_mem_core::{
        BlobStore, HashEmbedder, InMemoryIndex, MemError, MemoryBlobStore, MemoryStore,
        NetworkPrefix, NoopAnchor, NoteType, OpLogStore, RepoScope, SecretKey, Signer,
        Sr25519Signer,
    };
    use rusqlite::Connection;
    use tempfile::TempDir;

    /// A ledger at `path` for a fixed test vault.
    fn ledger_at(path: &std::path::Path) -> LedgerFile {
        LedgerFile {
            path: path.to_path_buf(),
            vault: "s3:https://gateway.test/bucket".to_owned(),
            accept_other_vault: false,
        }
    }

    /// Build a `Vec<String>` args slice for [`Options::parse`] from string literals.
    fn args(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|p| (*p).to_owned()).collect()
    }

    /// An [`Options`] with explicit filters, for driving `query_observations` in
    /// tests without touching the filesystem or `HOME`.
    fn opts(
        types: &[&str],
        projects: &[&str],
        since_epoch_ms: Option<i64>,
        query: Option<&str>,
        limit: Option<i64>,
    ) -> Options {
        Options {
            db: PathBuf::from(":memory:"),
            projects: projects.iter().map(|p| (*p).to_owned()).collect(),
            all_projects: projects.is_empty(),
            yes: true,
            ledger_vault: super::LedgerVault::MustMatch,
            types: types.iter().map(|t| (*t).to_owned()).collect(),
            since_epoch_ms,
            query: query.map(str::to_owned),
            limit,
            dry_run: false,
        }
    }

    /// An in-memory claude-mem-shaped `observations` table for query tests.
    fn seed_db() -> Connection {
        let conn = Connection::open_in_memory().expect("open in-memory db");
        conn.execute_batch(
            "CREATE TABLE observations (
                id INTEGER PRIMARY KEY,
                memory_session_id TEXT NOT NULL,
                project TEXT NOT NULL,
                type TEXT NOT NULL,
                title TEXT,
                subtitle TEXT,
                text TEXT,
                facts TEXT,
                narrative TEXT,
                concepts TEXT,
                files_modified TEXT,
                created_at TEXT NOT NULL,
                created_at_epoch INTEGER NOT NULL
            );",
        )
        .expect("create observations table");
        conn
    }

    /// Insert one observation row; the columns not exercised by a given test are
    /// left NULL to prove the reader tolerates them.
    fn insert(conn: &Connection, id: i64, project: &str, typ: &str, title: &str, epoch: i64) {
        conn.execute(
            "INSERT INTO observations
                (id, memory_session_id, project, type, title, created_at, created_at_epoch)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            rusqlite::params![
                id,
                "sess",
                project,
                typ,
                title,
                "2026-01-01T00:00:00Z",
                epoch
            ],
        )
        .expect("insert observation");
    }

    fn sample(cmem_type: &str) -> Observation {
        Observation {
            id: 42,
            session: "sess-abc".to_owned(),
            project: "hippius-s3".to_owned(),
            cmem_type: cmem_type.to_owned(),
            title: Some("Fixed the janitor I/O storm".to_owned()),
            subtitle: Some("full-scan replaced by an index".to_owned()),
            text: None,
            facts: Some(r#"["query full-scanned 52M rows","added a partial index"]"#.to_owned()),
            narrative: Some("The delete query full-scanned three tables.".to_owned()),
            concepts: Some(r#"["problem-solution","pattern"]"#.to_owned()),
            files_modified: Some(r#"["hippius_s3/sql/find.sql"]"#.to_owned()),
            created_at: "2026-02-03T15:02:11.189Z".to_owned(),
        }
    }

    #[test]
    fn note_type_mapping() {
        assert_eq!(map_note_type("decision"), NoteType::Decision);
        assert_eq!(map_note_type("bugfix"), NoteType::Gotcha);
        assert_eq!(map_note_type("discovery"), NoteType::Context);
        assert_eq!(map_note_type("anything-else"), NoteType::Context);
    }

    #[test]
    fn maps_observation_with_provenance_and_scope() {
        let input = to_remember_input(&sample("bugfix"));
        assert_eq!(input.note_type, NoteType::Gotcha);
        assert_eq!(input.repo, RepoScope::Repo("hippius-s3".to_owned()));
        assert_eq!(input.summary, "Fixed the janitor I/O storm");
        // Provenance + source markers make re-runs idempotent and traceable.
        assert!(input.tags.contains("source:claude-mem"));
        assert!(input.tags.contains("cmem-type:bugfix"));
        assert!(input.tags.contains(&provenance_tag("sess-abc", 42)));
        // Concept tags are carried across.
        assert!(input.tags.contains("problem-solution"));
        // Body carries the prose, the facts, and a provenance footer.
        assert!(input.body.contains("full-scanned three tables"));
        assert!(input.body.contains("- query full-scanned 52M rows"));
        assert!(input.body.contains("imported from claude-mem"));
        assert!(input.body.contains("observation=42"));
    }

    #[test]
    fn empty_project_maps_to_global() {
        let mut obs = sample("decision");
        obs.project = String::new();
        assert_eq!(to_remember_input(&obs).repo, RepoScope::Global);
    }

    #[test]
    fn summary_falls_back_and_truncates() {
        let mut obs = sample("decision");
        obs.title = None;
        obs.subtitle = None;
        obs.narrative = Some("First line is the headline\nsecond line ignored".to_owned());
        assert_eq!(build_summary(&obs), "First line is the headline");

        obs.narrative = Some("x".repeat(500));
        let s = build_summary(&obs);
        assert_eq!(s.chars().count(), 200);
        assert!(s.ends_with('…'));
    }

    #[test]
    fn summary_reduces_a_multiline_or_control_char_title_to_one_clean_line() {
        // A multi-line or control-char-bearing imported title must not reach
        // ingestion: store::validate_summary rejects it and `run` aborts the
        // whole import on a rejected observation. build_summary must therefore
        // always emit a single, control-character-free headline.
        let mut obs = sample("decision");
        obs.title = Some("Headline line\nburied detail".to_owned());
        assert_eq!(build_summary(&obs), "Headline line");

        obs.title = Some("tabbed\ttitle".to_owned());
        let s = build_summary(&obs);
        assert!(
            !s.chars().any(char::is_control),
            "no control character survives into the summary: {s:?}"
        );
        assert_eq!(s, "tabbedtitle");

        // A Unicode line or paragraph separator is refused by ingestion too,
        // and used to survive this filter and abort the import.
        obs.title = Some("one\u{2028}line\u{2029}title".to_owned());
        assert_eq!(build_summary(&obs), "onelinetitle");

        // An all-control-char winner (control chars are not whitespace, so it
        // survives `first_non_empty`) must NOT strip to a blank summary — that
        // would abort the whole import at `validate_summary`. It falls back to
        // the placeholder instead.
        obs.title = Some("\u{7}\u{7}".to_owned());
        obs.subtitle = None;
        obs.narrative = None;
        let s = build_summary(&obs);
        assert_eq!(s, "(untitled claude-mem observation)");
    }

    #[test]
    fn body_skips_text_equal_to_narrative() {
        let mut obs = sample("decision");
        obs.narrative = Some("same body".to_owned());
        obs.text = Some("same body".to_owned());
        let body = build_body(&obs);
        // "same body" appears once (the narrative), not duplicated by text.
        assert_eq!(body.matches("same body").count(), 1);
    }

    #[test]
    fn json_array_parse_is_best_effort() {
        assert!(parse_json_string_array(None).is_empty());
        assert!(parse_json_string_array(Some("not json")).is_empty());
        let got = parse_json_string_array(Some(r#"["a"," b ",""]"#));
        assert!(got.contains("a"));
        assert!(got.contains("b"));
        assert_eq!(got.len(), 2); // empty entry dropped
    }

    #[test]
    fn type_validation_rejects_typos() {
        assert!(parse_types("decision,bugfix").is_ok());
        assert!(parse_types("bugfixes").is_err());
        assert!(parse_types("").is_err());
    }

    #[test]
    fn since_parses_to_utc_midnight_millis() {
        // 1970-01-01 is epoch 0.
        assert_eq!(parse_since("1970-01-01").expect("valid date"), 0);
        // 1970-01-02 is exactly one day of milliseconds later.
        assert_eq!(parse_since("1970-01-02").expect("valid date"), 86_400_000);
        assert!(parse_since("not-a-date").is_err());
        assert!(parse_since("2026-13-01").is_err());
    }

    #[test]
    fn since_rejects_impossible_calendar_dates_and_absurd_years() {
        // days_from_civil would silently map these into the NEXT month, shifting
        // the operator's filter — they must be rejected instead.
        assert!(parse_since("2026-02-31").is_err(), "Feb 31 is not a date");
        assert!(parse_since("2026-04-31").is_err(), "Apr 31 is not a date");
        assert!(
            parse_since("2023-02-29").is_err(),
            "2023 is not a leap year"
        );
        // Leap-year rules: divisible-by-4 yes, by-100 no, by-400 yes again.
        assert!(parse_since("2024-02-29").is_ok(), "2024 is a leap year");
        assert!(
            parse_since("1900-02-29").is_err(),
            "1900 was not a leap year"
        );
        assert!(parse_since("2000-02-29").is_ok(), "2000 was a leap year");
        // Year bounds: pre-epoch is meaningless for epoch-ms data; a huge year
        // would overflow the era arithmetic (debug panic / release wrap).
        assert!(parse_since("1969-12-31").is_err(), "pre-epoch year");
        assert!(
            parse_since("9223372036854775-01-01").is_err(),
            "an absurd year must be rejected, not overflow"
        );
    }

    proptest! {
        /// Consecutive valid dates are exactly one day of milliseconds apart —
        /// agreement between `parse_since` and the day-length constant across
        /// month and year boundaries (the shape a month-length bug would break).
        #[test]
        fn since_is_dense_over_valid_dates(
            year in 1970_i64..=9998,
            month in 1_i64..=12,
            day in 1_i64..=31,
        ) {
            prop_assume!(day <= days_in_month(year, month));
            let here = parse_since(&format!("{year:04}-{month:02}-{day:02}"))
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            // The day after: roll over month/year when needed.
            let (ny, nm, nd) = if day < days_in_month(year, month) {
                (year, month, day + 1)
            } else if month < 12 {
                (year, month + 1, 1)
            } else {
                (year + 1, 1, 1)
            };
            let next = parse_since(&format!("{ny:04}-{nm:02}-{nd:02}"))
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert_eq!(next - here, 86_400_000);
        }
    }

    #[test]
    fn like_query_matches_percent_and_underscore_literally() {
        // `%`/`_` are LIKE wildcards; unescaped they silently widen the match
        // (`100%` would match any "100…" title).
        let db = seed_db();
        insert(&db, 1, "p", "decision", "rollout is 100% done", 100);
        insert(&db, 2, "p", "decision", "rollout is 1000 done-ish", 200);
        insert(&db, 3, "p", "decision", "uses a_b naming", 300);
        insert(&db, 4, "p", "decision", "uses aXb naming", 400);

        let ids = |query: &str| -> Vec<i64> {
            query_observations(&db, &opts(&["decision"], &[], None, Some(query), None))
                .expect("query")
                .iter()
                .map(|o| o.id)
                .collect()
        };
        assert_eq!(ids("100%"), vec![1], "% must match literally");
        assert_eq!(ids("a_b"), vec![3], "_ must match literally");
    }

    proptest! {
        /// `escape_like` round-trips: stripping the escapes it inserted yields
        /// the original text, and no `%`/`_` in its output is left unescaped.
        #[test]
        fn escape_like_round_trips(q in ".{0,40}") {
            let escaped = escape_like(&q);
            let mut unescaped = String::new();
            let mut pending_escape = false;
            for ch in escaped.chars() {
                if pending_escape {
                    unescaped.push(ch);
                    pending_escape = false;
                } else if ch == '\\' {
                    pending_escape = true;
                } else {
                    prop_assert!(ch != '%' && ch != '_', "unescaped wildcard survived: {escaped}");
                    unescaped.push(ch);
                }
            }
            prop_assert!(!pending_escape, "a trailing bare escape would corrupt the pattern");
            prop_assert_eq!(unescaped, q);
        }
    }

    #[test]
    fn days_from_civil_matches_known_epochs() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 1, 1), 10_957);
        assert_eq!(days_from_civil(1969, 12, 31), -1);
    }

    #[test]
    fn truncate_respects_char_boundaries() {
        assert_eq!(truncate_chars("hello", 10), "hello");
        assert_eq!(truncate_chars("hello", 3), "he…");
        // Multibyte characters are counted, never split.
        let s = truncate_chars("日本語テキスト", 3);
        assert_eq!(s.chars().count(), 3);
    }

    // ---- query_observations: the SQL filter/order/limit construction ----

    #[test]
    fn query_filters_by_type() {
        let db = seed_db();
        insert(&db, 1, "p", "decision", "d", 100);
        insert(&db, 2, "p", "bugfix", "b", 200);
        insert(&db, 3, "p", "discovery", "x", 300);
        let got = query_observations(&db, &opts(&["decision", "bugfix"], &[], None, None, None))
            .expect("query");
        let ids: Vec<i64> = got.iter().map(|o| o.id).collect();
        // The discovery row is excluded; the two durable rows are kept.
        assert_eq!(ids, vec![2, 1]); // also proves DESC-by-epoch ordering
    }

    #[test]
    fn query_filters_by_project() {
        let db = seed_db();
        insert(&db, 1, "keep", "decision", "d", 100);
        insert(&db, 2, "drop", "decision", "d", 200);
        let got =
            query_observations(&db, &opts(&["decision"], &["keep"], None, None, None)).expect("q");
        assert_eq!(got.iter().map(|o| o.id).collect::<Vec<_>>(), vec![1]);
    }

    #[test]
    fn query_filters_by_since_and_leaves_the_limit_to_the_plan() {
        let db = seed_db();
        insert(&db, 1, "p", "decision", "old", 1_000);
        insert(&db, 2, "p", "decision", "mid", 3_000);
        insert(&db, 3, "p", "decision", "new", 5_000);
        // since=2000 drops the epoch-1000 row; `--limit` is not applied by the
        // query, since only the plan knows which rows are new.
        let got = query_observations(&db, &opts(&["decision"], &[], Some(2_000), None, Some(1)))
            .expect("q");
        assert_eq!(got.iter().map(|o| o.id).collect::<Vec<_>>(), vec![3, 2]);
    }

    /// ONB-10: `--limit` used to be a SQL `LIMIT` applied before the dedup,
    /// so once the newest N observations were imported, every later
    /// `--limit N` run selected exactly those N again and imported nothing.
    #[test]
    fn limit_counts_new_observations_after_the_dedup() {
        let db = seed_db();
        insert(&db, 1, "p", "decision", "oldest", 1_000);
        insert(&db, 2, "p", "decision", "middle", 2_000);
        insert(&db, 3, "p", "decision", "newest", 3_000);
        let already = HashSet::from([provenance_tag("sess", 3)]);
        let rows =
            query_observations(&db, &opts(&["decision"], &[], None, None, Some(1))).expect("q");
        let plan = plan_import(rows, &already, Some(1));
        assert_eq!(
            plan.selected.iter().map(|o| o.id).collect::<Vec<_>>(),
            vec![2],
            "the run must make progress past what an earlier run imported"
        );
        assert_eq!(plan.already_imported, 1);
        assert_eq!(plan.held_back, 1);
        let shown = render_plan("acme", &plan);
        assert!(
            shown.contains("1 observation(s) to import, 1 already imported"),
            "{shown}"
        );
        assert!(shown.contains("1 more left for a later run"), "{shown}");
    }

    /// ONB-03: with neither `--project` nor `--all-projects` only the launch
    /// repository is read; the old default read every project on the machine.
    #[test]
    fn the_default_project_is_the_launch_repository() -> anyhow::Result<()> {
        let none = Options::parse(&args(&["--db", "/db"]))?.expect("non-help parse");
        assert_eq!(
            resolve_projects(&none, Some("hippius-mem"))?,
            vec!["hippius-mem".to_owned()]
        );
        let err = resolve_projects(&none, None).expect_err("no repo and no flag must refuse");
        assert!(format!("{err:#}").contains("--all-projects"), "{err:#}");

        let all = Options::parse(&args(&["--db", "/db", "--all-projects"]))?.expect("parse");
        assert!(resolve_projects(&all, Some("hippius-mem"))?.is_empty());
        let named = Options::parse(&args(&["--db", "/db", "--project", "other"]))?.expect("parse");
        assert_eq!(
            resolve_projects(&named, Some("hippius-mem"))?,
            vec!["other".to_owned()]
        );
        assert!(Options::parse(&args(&["--all-projects", "--project", "x"])).is_err());
        assert!(!all.yes);
        assert!(
            Options::parse(&args(&["--db", "/db", "--yes"]))?
                .expect("parse")
                .yes
        );
        Ok(())
    }

    /// ONB-03: an observation that carries a key or credential is never
    /// imported, and the operator sees its id but not its text.
    /// Only the windows of a real phrase length at either end of a run of
    /// wordlist words are checked, so a phrase next to ordinary list words is
    /// found while tag lists and interior windows are not.
    #[test]
    fn a_recovery_phrase_is_found_at_either_end_of_a_run() {
        let phrase = "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
        assert!(super::contains_recovery_phrase(phrase));
        let numbered = phrase
            .split(' ')
            .enumerate()
            .map(|(i, w)| format!("{}. {w}", i + 1))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(super::contains_recovery_phrase(&numbered), "{numbered}");
        assert!(super::contains_recovery_phrase(&format!(
            "phrase: {phrase}; keep it safe"
        )));
        // The same words as a JSON tag list are not bare words.
        let tags = format!(
            "[{}]",
            phrase
                .split(' ')
                .map(|w| format!("\"{w}\""))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(!super::contains_recovery_phrase(&tags), "{tags}");
        // Next to ordinary wordlist words (the review's two examples) it is
        // found at either end of the run.
        assert!(super::contains_recovery_phrase(&format!(
            "old seed phrase {phrase}"
        )));
        assert!(super::contains_recovery_phrase(&format!(
            "use {phrase} for the test account"
        )));
        // A window in the middle of a run is not checked (a documented miss).
        assert!(!super::contains_recovery_phrase(&format!(
            "about {phrase} above"
        )));
        // A run of 12 wordlist words that fails the checksum.
        assert!(!super::contains_recovery_phrase(
            "abandon ability able about above absent absorb abstract absurd abuse access accident"
        ));
        // Quoted and env-assigned BIP-39 phrases are caught.
        assert!(super::contains_recovery_phrase(&format!("\"{phrase}\"")));
        assert!(super::contains_recovery_phrase(&format!(
            "HIPPIUS_MEM_MNEMONIC=\"{phrase}\""
        )));
        // Multi-byte UTF-8 tokens whose byte offset 3 falls inside a scalar
        // must never panic in `secret_reason`.
        for benign in [
            "it’s fine",
            "I’m here",
            "we’re ready",
            "a—b",
            "a→b",
            "naïve",
            "🚀x",
        ] {
            assert_eq!(super::secret_reason(benign), None, "{benign}");
        }
        // Unquoted KEY=value and Header:Bearer assignments are caught.
        assert_eq!(
            super::secret_reason("OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwx"),
            Some("an API key (sk-...)")
        );
        assert_eq!(
            super::secret_reason("SECRET=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
            Some("an S3 secret key")
        );
        assert_eq!(
            super::secret_reason("Authorization:Bearer abcdefghijklmnopqrstuvwxyz0123"),
            Some("a Bearer token")
        );
        assert!(
            super::is_list_number("12)")
                && super::is_list_number("3.")
                && !super::is_list_number("2026")
        );
    }

    #[test]
    fn observations_that_look_like_secrets_are_kept_out_and_named() {
        let phrase = "bottom drive obey lake curtain smoke basket hold race lonely fit walk";
        let samples: Vec<(i64, String, &str)> = vec![
            (1, "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1r".to_owned(), "a PEM block"),
            (2, "key id AKIAQWERTYUIOPASDFGH works".to_owned(), "an AWS access key id"),
            (3, "join with hmem1:eyJidWNrZXQiOiJ4In0".to_owned(), "a hippius-mem invite"),
            (4, format!("my wallet: {}", phrase.to_uppercase()), "a recovery phrase"),
            (5, format!("restore with {phrase}."), "a recovery phrase"),
            (6, "secret wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY here".to_owned(), "an S3 secret key"),
            (7, "OPENAI_API_KEY=x sk-proj-abcdefghijklmnopqrstuvwx".to_owned(), "an API key (sk-...)"),
            (8, "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U".to_owned(), "a JWT"),
            (9, "curl -H 'Authorization: BEARER abcdefghijklmnopqrstuvwxyz0123'".to_owned(), "a Bearer token"),
            (10, "found a Private Key in the repo".to_owned(), "a private key"),
        ];
        let mut observations = Vec::new();
        for (id, text, _) in &samples {
            let mut o = obs(*id);
            o.narrative = Some(text.clone());
            observations.push(o);
        }
        let mut clean = obs(11);
        clean.narrative = Some(
            "the gateway returned 403 for a token minted before the fix; abandon ability able \
             about above absent absorb abstract absurd abuse access accident, then retried \
             with commit 3f4af51e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a"
                .to_owned(),
        );
        observations.push(clean);
        let plan = plan_import(observations, &HashSet::new(), None);
        assert_eq!(
            plan.selected.iter().map(|o| o.id).collect::<Vec<_>>(),
            vec![11]
        );
        let expected: Vec<(i64, &str)> = samples.iter().map(|(id, _, why)| (*id, *why)).collect();
        assert_eq!(plan.screened, expected);
        let shown = render_plan("acme", &plan);
        assert!(
            shown.contains("claude-mem id 4: looks like a recovery phrase"),
            "{shown}"
        );
        for secret in [
            "b3BlbnNzaC1r",
            "AKIAQWERTYUIOPASDFGH",
            "eyJidWNrZXQiOiJ4In0",
            "curtain",
            "wJalrXUtnFEMI",
            "abcdefghijklmnopqrstuvwx",
        ] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }

    /// Project names come from another tool's database: a control character
    /// in one must not reach the terminal raw.
    #[test]
    fn the_plan_counts_per_project_and_escapes_names() {
        let mut a = obs(1);
        a.project = "alpha".to_owned();
        let mut b = obs(2);
        b.project = "alpha".to_owned();
        let mut c = obs(3);
        c.project = "evil\u{1b}[2Jname".to_owned();
        let plan = plan_import(vec![a, b, c], &HashSet::new(), None);
        let shown = render_plan("acme", &plan);
        assert!(shown.contains("  alpha: 2\n"), "{shown}");
        assert!(!shown.contains('\u{1b}'), "{shown:?}");
        assert!(shown.contains("evil\\u{1b}[2Jname: 1"), "{shown}");
    }

    /// A ledger written for another vault identity is never silently
    /// dropped (which would re-import every deleted note and then overwrite
    /// the ledger): the import refuses, and `--ledger-vault-ok` applies it.
    #[test]
    fn a_ledger_for_another_vault_refuses_unless_accepted() -> anyhow::Result<()> {
        let tmp = TempDir::new()?;
        let path = tmp.path().join("acme.json");
        let tags = BTreeSet::from([provenance_tag("sess", 7)]);
        save_ledger(
            &LedgerFile {
                path: path.clone(),
                vault: "local:/old/trial".to_owned(),
                accept_other_vault: false,
            },
            &tags,
        )?;
        let err = load_ledger(&ledger_at(&path)).expect_err("a mismatch must refuse");
        assert!(format!("{err:#}").contains("--ledger-vault-ok"), "{err:#}");
        assert!(format!("{err:#}").contains("local:/old/trial"), "{err:#}");
        // The refusal leaves the ledger as it was.
        assert!(std::fs::read_to_string(&path)?.contains("local:/old/trial"));

        // `ledger_at` is an S3 vault and the ledger a local trial: the
        // refusal names `upgrade` and the safe override, and warns that moving
        // the ledger aside brings deleted notes back.
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("`hippius-mem upgrade`, it is the same vault"),
            "{rendered}"
        );
        assert!(
            rendered.contains("imports the deleted notes again"),
            "{rendered}"
        );

        let mut accepted = ledger_at(&path);
        accepted.accept_other_vault = true;
        assert_eq!(load_ledger(&accepted)?, tags);
        // Applying it re-keys it to this vault, so the next run needs no flag.
        save_ledger(&accepted, &tags)?;
        assert_eq!(load_ledger(&ledger_at(&path))?, tags);
        std::fs::write(
            &path,
            serde_json::to_string(&super::LedgerBody {
                vault: "local:/old/trial".to_owned(),
                tags: tags.iter().cloned().collect(),
            })?,
        )?;

        // A ledger written before ledgers were keyed is still read.
        std::fs::write(&path, r#"["cmem:sess:7"]"#)?;
        assert_eq!(load_ledger(&ledger_at(&path))?, tags);
        Ok(())
    }

    /// The same gateway spelled with a trailing slash, upper-case host or the
    /// default port is the same vault, so its ledger applies and a note the
    /// team deleted after it was imported is not imported again.
    #[test]
    fn a_respelled_gateway_keeps_deleted_notes_from_coming_back() -> anyhow::Result<()> {
        assert_eq!(
            normalize_endpoint(" HTTPS://S3.Hippius.com:443/ "),
            "https://s3.hippius.com"
        );
        assert_eq!(normalize_endpoint("http://gw.test:80"), "http://gw.test");
        assert_eq!(
            normalize_endpoint("http://gw.test:8080/"),
            "http://gw.test:8080"
        );
        assert_eq!(
            normalize_endpoint("https://gw.test/Base/"),
            "https://gw.test/Base"
        );

        let tmp = TempDir::new()?;
        let path = tmp.path().join("acme.json");
        let written_as = format!(
            "s3:{}/bucket",
            normalize_endpoint("https://s3.hippius.com/")
        );
        let read_as = format!("s3:{}/bucket", normalize_endpoint("https://s3.hippius.com"));
        let deleted = provenance_tag("sess", 7);
        let file = |vault: &str| LedgerFile {
            path: path.clone(),
            vault: vault.to_owned(),
            accept_other_vault: false,
        };
        save_ledger(&file(&written_as), &BTreeSet::from([deleted.clone()]))?;

        // The live index no longer has the note (it was deleted): only the
        // ledger knows it was imported.
        let already: HashSet<String> = load_ledger(&file(&read_as))?.into_iter().collect();
        let plan = plan_import(vec![obs(7), obs(8)], &already, None);
        assert_eq!(
            plan.selected.iter().map(|o| o.id).collect::<Vec<_>>(),
            vec![8]
        );
        assert_eq!(plan.already_imported, 1);
        Ok(())
    }

    /// A default project that matches nothing names the projects present.
    #[test]
    fn an_empty_selection_names_the_projects_present() {
        let db = seed_db();
        insert(&db, 1, "hippius_mem", "decision", "d", 100);
        insert(&db, 2, "hippius_mem", "decision", "d", 200);
        insert(&db, 3, "other", "bugfix", "b", 300);
        let present = project_counts(&db).expect("counts");
        assert_eq!(
            present,
            vec![("hippius_mem".to_owned(), 2), ("other".to_owned(), 1)]
        );
        let hint = render_empty_selection_hint(&["hippius-mem".to_owned()], &present);
        assert!(hint.contains("matched project `hippius-mem`"), "{hint}");
        assert!(hint.contains("  hippius_mem: 2"), "{hint}");
        assert!(hint.contains("--all-projects"), "{hint}");
    }

    /// The claude-mem database is another tool's file: a symlink in its last
    /// path component is not followed.
    #[cfg(unix)]
    #[test]
    fn the_database_is_not_opened_through_a_symlink() -> anyhow::Result<()> {
        let tmp = TempDir::new()?;
        let real = tmp.path().join("real.db");
        {
            let conn = Connection::open(&real)?;
            conn.execute_batch(
                "CREATE TABLE observations (id INTEGER PRIMARY KEY, memory_session_id TEXT, \
                 project TEXT, type TEXT, title TEXT, subtitle TEXT, text TEXT, facts TEXT, \
                 narrative TEXT, concepts TEXT, files_modified TEXT, created_at TEXT, \
                 created_at_epoch INTEGER);",
            )?;
        }
        let link = tmp.path().join("link.db");
        std::os::unix::fs::symlink(&real, &link)?;
        let mut through_link = opts(&["decision"], &[], None, None, None);
        through_link.db = link;
        assert!(read_observations(&through_link).is_err());
        let mut direct = opts(&["decision"], &[], None, None, None);
        direct.db = real;
        assert!(read_observations(&direct)?.is_empty());
        Ok(())
    }

    /// A huge text field is cut when read rather than loaded whole.
    #[test]
    fn an_oversized_field_is_cut_when_read() {
        let db = seed_db();
        let long = "x".repeat(usize::try_from(MAX_FIELD_CHARS).expect("fits") + 10);
        insert(&db, 1, "p", "decision", &long, 100);
        let got = query_observations(&db, &opts(&["decision"], &[], None, None, None)).expect("q");
        let title = got
            .first()
            .and_then(|o| o.title.as_deref())
            .expect("one row");
        assert_eq!(title.len(), usize::try_from(MAX_FIELD_CHARS).expect("fits"));
    }

    #[test]
    fn query_filters_by_substring() {
        let db = seed_db();
        insert(&db, 1, "p", "bugfix", "gateway 403 fix", 100);
        insert(&db, 2, "p", "bugfix", "unrelated change", 200);
        let got = query_observations(&db, &opts(&["bugfix"], &[], None, Some("gateway"), None))
            .expect("q");
        assert_eq!(got.iter().map(|o| o.id).collect::<Vec<_>>(), vec![1]);
    }

    #[test]
    fn query_multiple_projects_are_unioned() {
        let db = seed_db();
        insert(&db, 1, "a", "decision", "d", 100);
        insert(&db, 2, "b", "decision", "d", 200);
        insert(&db, 3, "c", "decision", "d", 300);
        let got = query_observations(&db, &opts(&["decision"], &["a", "c"], None, None, None))
            .expect("q");
        assert_eq!(got.iter().map(|o| o.id).collect::<Vec<_>>(), vec![3, 1]);
    }

    // ---- Options::parse: flag handling ----

    #[test]
    fn parse_defaults_to_durable_types() {
        let o = Options::parse(&args(&["--db", "/x"]))
            .expect("parse")
            .expect("non-help parse");
        assert_eq!(o.types, DEFAULT_TYPES);
        assert_eq!(o.db, PathBuf::from("/x"));
        assert!(!o.dry_run);
        assert!(o.projects.is_empty(), "no --project means all repos");
    }

    #[test]
    fn parse_all_selects_every_type() {
        let o = Options::parse(&args(&["--db", "/x", "--all"]))
            .expect("parse")
            .expect("non-help parse");
        assert_eq!(o.types, ALL_TYPES);
    }

    #[test]
    fn parse_type_and_all_last_wins() {
        // --all after --type widens back to everything...
        let widened = Options::parse(&args(&["--db", "/x", "--type", "decision", "--all"]))
            .expect("parse")
            .expect("non-help parse");
        assert_eq!(widened.types, ALL_TYPES);
        // ...and --type after --all narrows back down.
        let narrowed = Options::parse(&args(&["--db", "/x", "--all", "--type", "decision"]))
            .expect("parse")
            .expect("non-help parse");
        assert_eq!(narrowed.types, vec!["decision".to_owned()]);
    }

    #[test]
    fn parse_collects_repeated_projects() {
        let o = Options::parse(&args(&["--db", "/x", "--project", "a", "--project", "b"]))
            .expect("parse")
            .expect("non-help parse");
        assert_eq!(o.projects, vec!["a".to_owned(), "b".to_owned()]);
    }

    #[test]
    fn parse_rejects_bad_input() {
        let bad =
            Options::parse(&args(&["--db", "/x", "--nope=SECRET77"])).expect_err("unknown flag");
        assert!(!bad.to_string().contains("SECRET77"), "{bad}");
        assert!(Options::parse(&args(&["--db"])).is_err(), "missing value");
        assert!(
            Options::parse(&args(&["--db="])).is_err(),
            "empty --db= value must be rejected"
        );
        assert!(
            Options::parse(&args(&["--db", "/x", "--project="])).is_err(),
            "empty --project= value must be rejected"
        );
        assert!(
            Options::parse(&args(&["--db", "/x", "--query="])).is_err(),
            "empty --query= value must be rejected"
        );
        assert!(
            Options::parse(&args(&["--db", "/x", "--query", "--dry-run"])).is_err(),
            "`--query --dry-run` must error instead of swallowing `--dry-run` and running a live import"
        );
        assert!(
            Options::parse(&args(&["--db", "/x", "--limit", "abc"])).is_err(),
            "non-integer limit"
        );
        assert!(
            Options::parse(&args(&["--db", "/x", "--limit=-3"])).is_err(),
            "negative limit is a silent SQLite no-op, so reject it"
        );
        assert!(
            Options::parse(&args(&["--db", "/x", "--limit", "-3"])).is_err(),
            "space-separated dash token is also rejected"
        );
    }

    #[test]
    fn parse_accepts_full_flag_set() {
        let o = Options::parse(&args(&[
            "--db",
            "/db",
            "--project",
            "p",
            "--type",
            "decision",
            "--since",
            "2026-01-01",
            "--query",
            "gateway",
            "--limit",
            "5",
            "--dry-run",
        ]))
        .expect("parse")
        .expect("non-help parse");
        assert_eq!(o.db, PathBuf::from("/db"));
        assert_eq!(o.types, vec!["decision".to_owned()]);
        assert_eq!(o.projects, vec!["p".to_owned()]);
        assert_eq!(o.query.as_deref(), Some("gateway"));
        assert_eq!(o.limit, Some(5));
        assert!(o.since_epoch_ms.is_some());
        assert!(o.dry_run);

        let inline = Options::parse(&args(&[
            "--db=/db2",
            "--project=p2",
            "--type=bugfix",
            "--since=2026-02-01",
            "--query=cache",
            "--limit=9",
        ]))
        .expect("parse")
        .expect("non-help parse");
        assert_eq!(inline.db, PathBuf::from("/db2"));
        assert_eq!(inline.projects, vec!["p2".to_owned()]);
        assert_eq!(inline.types, vec!["bugfix".to_owned()]);
        assert_eq!(inline.query.as_deref(), Some("cache"));
        assert_eq!(inline.limit, Some(9));
        assert!(Options::parse(&args(&["--help"])).expect("help").is_none());
        assert!(Options::parse(&args(&["-h"])).expect("help").is_none());
    }

    #[test]
    fn import_holds_shared_liveness_lock_on_local_vault_blocking_upgrade() -> anyhow::Result<()> {
        let tmp = TempDir::new()?;
        let mut profile = TeamProfile::default();
        profile.name = "trial".to_owned();
        profile.storage = StorageBackend::Local;
        profile.local_root = Some(tmp.path().to_path_buf());

        // Coexists with a live `serve` session's shared liveness lock...
        let serve_lock = profile.try_lock_vault_liveness_shared()?;
        let import_lock = acquire_import_vault_liveness(&profile)?;
        assert!(import_lock.is_some());
        // ...while preventing `upgrade` from taking the exclusive liveness lock!
        assert!(matches!(
            profile.try_lock_vault_liveness_exclusive()?,
            VaultLockAttempt::Held
        ));
        drop(import_lock);
        drop(serve_lock);

        // Conversely, an active `upgrade` blocks `import` from starting.
        let _upgrade = profile.try_lock_vault_liveness_exclusive()?;
        let err = acquire_import_vault_liveness(&profile)
            .expect_err("import must refuse while upgrade holds exclusive liveness");
        assert!(err.to_string().contains("upgrade"), "{err}");
        Ok(())
    }

    // ---- import ledger: dedup survives a tombstoned note ----

    #[test]
    fn ledger_path_honors_xdg_then_home() {
        // Mirrors `config.rs`'s `global_config_path_honors_xdg_then_home`: XDG wins
        // when set and non-empty, else `$HOME/.local/state`, else `None`.
        assert_eq!(
            ledger_path(
                "acme",
                Some(OsStr::new("/xdg")),
                Some(OsStr::new("/home/u"))
            ),
            Some("/xdg/hippius-mem/import-claude-mem/acme.json".into())
        );
        assert_eq!(
            ledger_path("acme", None, Some(OsStr::new("/home/u"))),
            Some("/home/u/.local/state/hippius-mem/import-claude-mem/acme.json".into())
        );
        assert_eq!(
            ledger_path("acme", Some(OsStr::new("")), Some(OsStr::new("/home/u"))),
            Some("/home/u/.local/state/hippius-mem/import-claude-mem/acme.json".into())
        );
        assert_eq!(ledger_path("acme", None, None), None);
    }

    #[test]
    fn a_missing_ledger_is_empty_and_a_malformed_one_refuses() {
        let tmp = TempDir::new().expect("tempdir");
        // Missing file: no error, empty set (first run).
        assert!(
            load_ledger(&ledger_at(&tmp.path().join("absent.json")))
                .expect("a missing ledger is a first run")
                .is_empty()
        );
        // Malformed JSON: refused, not read as empty, or every note deleted
        // since it was imported would be imported again.
        let bad = tmp.path().join("bad.json");
        std::fs::write(&bad, "not json").expect("seed");
        let err = load_ledger(&ledger_at(&bad)).expect_err("a malformed ledger refuses");
        assert!(format!("{err:#}").contains("malformed"), "{err:#}");
    }

    #[test]
    fn save_then_load_ledger_round_trips() {
        let tmp = TempDir::new().expect("tempdir");
        // Nested, not-yet-existing parent directories must be created.
        let path = tmp.path().join("nested").join("dir").join("acme.json");
        let tags: BTreeSet<String> = ["cmem:sess-a:1", "cmem:sess-b:2"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        save_ledger(&ledger_at(&path), &tags).expect("save");
        assert_eq!(load_ledger(&ledger_at(&path)).expect("ledger loads"), tags);
    }

    #[test]
    fn ledger_prevents_resurrecting_a_tombstoned_tag() {
        // The exact bug this fixes: the live-index scan alone (`already`, built
        // from `store.list_records()` in `run`) misses a tag whose note was
        // `forget`-tombstoned, because a tombstone removes the note from the
        // converged index. This test proves the LEDGER half of the union
        // independently: a tag recorded in a prior run's ledger is still
        // considered "already imported" even though the live-index scan (modeled
        // here by an EMPTY `HashSet`, standing in for a fully tombstoned note) no
        // longer carries it.
        let tmp = TempDir::new().expect("tempdir");
        let path = tmp.path().join("acme.json");
        let tag = provenance_tag("sess-abc", 42);
        let mut ledger = BTreeSet::new();
        ledger.insert(tag.clone());
        save_ledger(&ledger_at(&path), &ledger).expect("save");

        // Simulate a fresh run: the live index no longer carries the tag (as if
        // the note had been forgotten), but the ledger does.
        let reloaded = load_ledger(&ledger_at(&path)).expect("ledger loads");
        let mut already: HashSet<String> = HashSet::new();
        already.extend(reloaded.iter().cloned());
        assert!(
            already.contains(&tag),
            "a tombstoned-but-ledgered tag must still read as already-imported"
        );
    }

    proptest! {
        /// `save_ledger` then `load_ledger` is the identity on any set of tags —
        /// the round-trip invariant for this file's one serializer/deserializer
        /// pair.
        #[test]
        fn ledger_round_trip(tags in prop::collection::btree_set("cmem:[a-z0-9]{1,8}:[0-9]{1,6}", 0..8)) {
            let tmp = TempDir::new().expect("tempdir");
            let path = tmp.path().join("roundtrip.json");
            save_ledger(&ledger_at(&path), &tags).expect("save");
            prop_assert_eq!(load_ledger(&ledger_at(&path)).expect("ledger loads"), tags);
        }
    }

    // ---- ingest_and_persist_ledger: the ledger must survive a mid-batch abort ----

    /// A [`BlobStore`] that fails the Nth note-content `put` (1-indexed) —
    /// `MemoryStore::remember`'s Step 1 — and delegates everything else
    /// (op-log appends, best-effort head publishes, ...) to a real in-memory
    /// backend. Failing at Step 1 means the note's op NEVER reaches the
    /// op-log, so a test using this can assert the ledger only ever records
    /// notes whose ops actually landed.
    struct FailNthNotePut {
        inner: MemoryBlobStore,
        note_puts_seen: AtomicUsize,
        fail_at: usize,
    }

    impl FailNthNotePut {
        fn new(fail_at: usize) -> Self {
            Self {
                inner: MemoryBlobStore::default(),
                note_puts_seen: AtomicUsize::new(0),
                fail_at,
            }
        }
    }

    #[async_trait]
    impl BlobStore for FailNthNotePut {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            // A note-content put is `{team}/{repo_segment}/{id}/ver_{version}`;
            // every internal namespace this store also writes through
            // (`_oplog` op append, `_heads` best-effort publish, ...) keys its
            // second path segment with a leading underscore (see objkey.rs).
            // Only the former is counted/failed here, so this fake models a
            // failure at `remember`'s Step 1 — before the op could ever land.
            let is_internal = key
                .split_once('/')
                .is_some_and(|(_, rest)| rest.starts_with('_'));
            if !is_internal {
                let seen = self.note_puts_seen.fetch_add(1, Ordering::SeqCst) + 1;
                if seen == self.fail_at {
                    return Err(MemError::Storage("note put failed (injected)".to_owned()));
                }
            }
            self.inner.put(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            self.inner.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            self.inner.list(prefix).await
        }

        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.inner.delete(key).await
        }
    }

    /// Build a [`MemoryStore`] over `blob`, wired with just enough (one
    /// epoch-0 key, [`NoopAnchor`], a fixed signing seed) to exercise
    /// `store.remember` in the ledger-persistence tests below.
    fn import_test_store(
        blob: Arc<dyn BlobStore>,
    ) -> Result<MemoryStore, Box<dyn std::error::Error>> {
        let signer: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
            &[3_u8; 32],
            NetworkPrefix::HIPPIUS,
        )?);
        let oplog = OpLogStore::new(blob.clone());
        let index = Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default())));
        Ok(MemoryStore::new(
            blob,
            index,
            oplog,
            Arc::new(NoopAnchor),
            signer,
            BTreeMap::from([(0_u64, SecretKey::from_bytes([9_u8; 32]))]),
            0,
            "import-test-team".to_owned(),
            usize::MAX,
        ))
    }

    /// A minimal, valid [`Observation`] with a `sess:<id>` provenance tag, for
    /// the ledger-persistence tests below.
    fn obs(id: i64) -> Observation {
        Observation {
            id,
            session: "sess".to_owned(),
            project: String::new(),
            cmem_type: "decision".to_owned(),
            title: Some(format!("observation {id}")),
            subtitle: None,
            text: None,
            facts: None,
            narrative: None,
            concepts: None,
            files_modified: None,
            created_at: "2026-01-01T00:00:00Z".to_owned(),
        }
    }

    #[tokio::test]
    async fn abort_mid_batch_still_persists_the_ledger_for_notes_that_landed()
    -> Result<(), Box<dyn std::error::Error>> {
        // The bug this proves fixed: a 3-note batch where the 2nd note's store
        // write fails must still leave the 1st note's tag in the SAVED ledger
        // file. Without that, a later `forget` of note 1 followed by a
        // re-import would resurrect it under a new id — exactly the failure
        // the ledger exists to prevent.
        let blob: Arc<dyn BlobStore> = Arc::new(FailNthNotePut::new(2));
        let store = import_test_store(Arc::clone(&blob))?;

        let observations = vec![obs(1), obs(2), obs(3)];
        let tmp = TempDir::new()?;
        let ledger_file = ledger_at(&tmp.path().join("ledger.json"));
        let opts = opts(&["decision"], &[], None, None, None);

        let result = ingest_and_persist_ledger(
            &store,
            &opts,
            &observations,
            &HashSet::new(),
            BTreeSet::new(),
            Some(&ledger_file),
        )
        .await;

        assert!(
            result.is_err(),
            "the 2nd note's failure must abort the batch"
        );

        let saved = load_ledger(&ledger_file).expect("ledger loads");
        assert_eq!(
            saved,
            BTreeSet::from([provenance_tag("sess", 1)]),
            "only the note that durably imported BEFORE the abort must be ledgered \
             (never the note that failed, never one that was never attempted)"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_fully_successful_batch_ledgers_every_note() -> Result<(), Box<dyn std::error::Error>>
    {
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let store = import_test_store(Arc::clone(&blob))?;

        let observations = vec![obs(1), obs(2), obs(3)];
        let tmp = TempDir::new()?;
        let ledger_file = ledger_at(&tmp.path().join("ledger.json"));
        let opts = opts(&["decision"], &[], None, None, None);

        let counts = ingest_and_persist_ledger(
            &store,
            &opts,
            &observations,
            &HashSet::new(),
            BTreeSet::new(),
            Some(&ledger_file),
        )
        .await?;

        assert_eq!(counts.imported, 3);
        assert_eq!(counts.skipped, 0);
        let expected: BTreeSet<String> = (1..=3).map(|id| provenance_tag("sess", id)).collect();
        assert_eq!(load_ledger(&ledger_file).expect("ledger loads"), expected);
        Ok(())
    }

    #[tokio::test]
    async fn dry_run_never_writes_the_ledger_even_on_a_would_be_abort()
    -> Result<(), Box<dyn std::error::Error>> {
        // `--dry-run` writes nothing per its contract — including on a batch
        // that would otherwise abort. `ingest_observations` never calls
        // `store.remember` under dry-run, so the injected failure never fires;
        // this only proves the ledger file stays untouched.
        let blob: Arc<dyn BlobStore> = Arc::new(FailNthNotePut::new(2));
        let store = import_test_store(Arc::clone(&blob))?;

        let observations = vec![obs(1), obs(2), obs(3)];
        let tmp = TempDir::new()?;
        let ledger_file = ledger_at(&tmp.path().join("ledger.json"));
        let mut opts = opts(&["decision"], &[], None, None, None);
        opts.dry_run = true;

        let counts = ingest_and_persist_ledger(
            &store,
            &opts,
            &observations,
            &HashSet::new(),
            BTreeSet::new(),
            Some(&ledger_file),
        )
        .await?;

        assert_eq!(
            counts.imported, 3,
            "dry-run still counts what it would import"
        );
        assert!(
            !ledger_file.path.exists(),
            "dry-run must leave no ledger trace, per its documented contract"
        );
        Ok(())
    }
}
