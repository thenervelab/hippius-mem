//! `admin rekey` and `admin reseal`: move every note off team-key epochs older
//! than a fresh hybrid epoch, then delete those epochs' wraps and blobs. The
//! flow lives in the core (`hippius_mem_core::store::rekey`); this module parses
//! the flags and prints.

use std::io::Write;

use anyhow::{Context, bail};
use hippius_mem_core::{
    MemoryStore, RekeyFinishPlan, RekeyState, RekeyStatus, ResealReport, RosterCodeInput,
};

use crate::admin::{
    bootstrap_epochs_for_profile, bootstrap_epochs_with_identities,
    load_rotation_store_without_bootstrap, parse_roster_code_flag, publish_and_rotate_in_session,
    routed_store,
};
use crate::cli::{is_help_flag, print_help, scrub_flag_value};
use crate::config::Config;

/// Usage of `admin rekey`.
pub(crate) const REKEY_USAGE: &str = "Usage: hippius-mem admin rekey [--roster-code <code|none>]\n\
     \x20      hippius-mem admin rekey --status [--json]\n\
     \x20      hippius-mem admin rekey --finish [--confirm] [--roster-code <code|none>]\n\n\
     Founder only (except --status). Without flags: rotate to a fresh epoch whose wraps are all\n\
     hybrid (X25519 + ML-KEM-768), publish it as the rekey target, and re-seal the founder's notes\n\
     and the notes of authors no longer in the team. While a rekey is unfinished, running it again\n\
     resumes it and never rotates. Every member's process re-seals its own notes on its next start\n\
     (or run `hippius-mem admin reseal`).\n\
     --status   notes still under older epochs, by author, and whether each author is a member.\n\
     --finish   once every note is under the target: verify the new copies open, then delete the\n\
     \x20          older epochs' wraps, key shares, key checks, checkpoints and note blobs.\n\
     \x20          Without --confirm it only prints what it would delete and exits non-zero.";

/// Usage of `admin reseal`.
pub(crate) const RESEAL_USAGE: &str = "Usage: hippius-mem admin reseal\n\n\
     Re-seal this member's own notes that sit under an epoch older than the team's rekey\n\
     target. A member's process also does this on start.";

#[derive(Debug, PartialEq, Eq)]
enum RekeyMode {
    Run,
    Status { json: bool },
    Finish { confirm: bool },
}

#[derive(Debug, PartialEq, Eq)]
struct RekeyOptions {
    mode: RekeyMode,
    roster_code: Option<RosterCodeInput>,
}

fn parse_rekey_options(args: &[String]) -> anyhow::Result<Option<RekeyOptions>> {
    let mut status = false;
    let mut json = false;
    let mut finish = false;
    let mut confirm = false;
    let mut roster_code = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if is_help_flag(arg) {
            return Ok(None);
        }
        if parse_roster_code_flag(arg, &mut iter, &mut roster_code)? {
            continue;
        }
        match arg.as_str() {
            "--status" => status = true,
            "--json" => json = true,
            "--finish" => finish = true,
            "--confirm" => confirm = true,
            other => {
                let flag = scrub_flag_value(other);
                bail!("unknown `admin rekey` argument `{flag}`; {REKEY_USAGE}");
            }
        }
    }
    if status && (finish || confirm) {
        bail!("`--status` takes no other flag but `--json`; {REKEY_USAGE}");
    }
    if json && !status {
        bail!("`--json` only goes with `--status`; {REKEY_USAGE}");
    }
    if confirm && !finish {
        bail!("`--confirm` only goes with `--finish`; {REKEY_USAGE}");
    }
    if status && roster_code.is_some() {
        bail!("`--status` writes nothing and takes no `--roster-code`");
    }
    let mode = if status {
        RekeyMode::Status { json }
    } else if finish {
        RekeyMode::Finish { confirm }
    } else {
        RekeyMode::Run
    };
    Ok(Some(RekeyOptions { mode, roster_code }))
}

/// What `admin rekey` (no flags) does first.
#[derive(Debug, PartialEq, Eq)]
enum RekeyStart {
    /// An unfinished rekey exists: resume it, whatever happened since (a
    /// `remove` or a `rotate` moves the current epoch past the target, which
    /// still counts). Never rotates.
    Resume { target: u64 },
    /// No rekey, or the newest one is finished: rotate and publish a target.
    Rotate,
}

fn rekey_start(state: Option<RekeyState>) -> RekeyStart {
    match state {
        Some(state) if !state.finished => RekeyStart::Resume {
            target: state.target_epoch,
        },
        _ => RekeyStart::Rotate,
    }
}

/// Run `admin rekey [--status | --finish [--confirm]]`.
///
/// # Errors
///
/// A usage error, a configuration or store that cannot be built, a signer that
/// is not the founder (except `--status`), a member without an ML-KEM-768 key
/// (the rotation requires hybrid wraps), `--finish` while notes remain or
/// without `--confirm`, or a failed read or write.
pub(crate) async fn rekey(args: &[String]) -> anyhow::Result<()> {
    let Some(opts) = parse_rekey_options(args)? else {
        return print_help(REKEY_USAGE);
    };
    match opts.mode {
        RekeyMode::Status { json } => status(json).await,
        RekeyMode::Run => run(opts.roster_code).await,
        RekeyMode::Finish { confirm } => finish(opts.roster_code, confirm).await,
    }
}

async fn run(roster_code: Option<RosterCodeInput>) -> anyhow::Result<()> {
    let (cfg, store, founder_identities) =
        load_rotation_store_without_bootstrap("admin rekey").await?;
    let mut out = std::io::stdout();
    // Every wrap of the new epoch must be hybrid; that is the point.
    store.set_require_hybrid_wraps(true);
    {
        let mut session = store.begin_admin_session().await?;
        let _ = session.confirm_for_command(roster_code).await?;
        bootstrap_epochs_with_identities(&store, &founder_identities, cfg.max_epoch).await;

        if let RekeyStart::Resume { target } = rekey_start(store.rekey_state().await?) {
            let current = store.current_epoch();
            if current < target {
                bail!(
                    "team `{}` has an unfinished rekey to epoch {target}, but this machine holds \
                     keys only up to epoch {current}; run `hippius-mem provision` (or check the \
                     founder identities) and run `hippius-mem admin rekey` again",
                    store.team()
                );
            }
            let _ = writeln!(
                out,
                "resuming the unfinished rekey of team `{}` to epoch {target} (current epoch \
                 {current}; nothing is rotated)",
                store.team(),
            );
        } else {
            publish_and_rotate_in_session(
                &cfg,
                &mut session,
                &founder_identities,
                None,
                true,
                &crate::admin::LifecycleChoice::Unset,
                &mut out,
            )
            .await?
            .into_exit("rotated")?;
            let epoch = store.current_epoch();
            store.publish_rekey_target(epoch).await.with_context(|| {
                format!(
                    "rotated to epoch {epoch}, but publishing it as the rekey target failed; \
                         run `hippius-mem admin rekey` again (it rotates once more)"
                )
            })?;
            let _ = writeln!(out, "published epoch {epoch} as the rekey target");
        }
    }

    let own = store.reseal_own_notes().await?;
    print_reseal(&mut out, "your own notes", &own);
    let departed = store.reseal_departed_notes().await?;
    print_reseal(
        &mut out,
        "notes of authors no longer in the team (signed by you as founder)",
        &departed,
    );
    let status = store.rekey_status().await?;
    print_status(&mut out, &status);
    let _ = writeln!(
        out,
        "\nEvery member's process re-seals that member's notes on its next start (or the\n\
         member runs `hippius-mem admin reseal`). When `hippius-mem admin rekey --status`\n\
         shows nothing left, run `hippius-mem admin rekey --finish` to see what would be\n\
         deleted, then `--finish --confirm`. Deleting the old epochs removes their keys for\n\
         every member; copies of the bucket or of a key taken earlier are not affected."
    );
    if own.failed.is_empty() && departed.failed.is_empty() {
        Ok(())
    } else {
        bail!("some notes could not be re-sealed (see above); run `hippius-mem admin rekey` again")
    }
}

async fn status(json: bool) -> anyhow::Result<()> {
    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let (profile, store) = routed_store(&cfg).await?;
    crate::config::require_s3(&profile, "admin rekey --status")?;
    bootstrap_epochs_for_profile(&store, &profile, cfg.max_epoch).await;
    let status = store.rekey_status().await?;
    if json {
        return crate::cli::print_json(&status_json(&status));
    }
    print_status(&mut std::io::stdout(), &status);
    Ok(())
}

async fn finish(roster_code: Option<RosterCodeInput>, confirm: bool) -> anyhow::Result<()> {
    let (cfg, store, founder_identities) =
        load_rotation_store_without_bootstrap("admin rekey --finish").await?;
    let mut out = std::io::stdout();
    {
        let mut session = store.begin_admin_session().await?;
        let _ = session.confirm_for_command(roster_code).await?;
    }
    bootstrap_epochs_with_identities(&store, &founder_identities, cfg.max_epoch).await;

    let plan = store.plan_rekey_finish().await?;
    print_plan(&mut out, &plan);
    if plan.total() == 0 {
        let _ = writeln!(out, "nothing left to delete; the rekey is finished");
        return Ok(());
    }
    if !confirm {
        bail!(
            "nothing was deleted; run `hippius-mem admin rekey --finish --confirm` to delete these \
             {} object(s)",
            plan.total()
        );
    }
    let done = store.finish_rekey().await?;
    let _ = writeln!(out, "deleted {} object(s)", done.deleted);
    if done.failed.is_empty() {
        let _ = writeln!(
            out,
            "the rekey to epoch {} is finished: epochs below it are gone from the bucket",
            plan.target_epoch
        );
        return Ok(());
    }
    for (key, err) in &done.failed {
        let _ = writeln!(out, "  could not delete {key}: {err}");
    }
    bail!(
        "{} object(s) could not be deleted; run `hippius-mem admin rekey --finish --confirm` again",
        done.failed.len()
    )
}

/// Run `admin reseal`: re-seal this member's own notes under the current epoch.
///
/// # Errors
///
/// Stray arguments, a configuration or store that cannot be built, a process
/// with no key at or above the rekey target, or a failed read or write.
pub(crate) async fn reseal(args: &[String]) -> anyhow::Result<()> {
    if let Some(first) = args.first() {
        if is_help_flag(first) {
            return print_help(RESEAL_USAGE);
        }
        let flag = scrub_flag_value(first);
        bail!("`admin reseal` takes no arguments (got `{flag}`)");
    }
    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let (profile, store) = routed_store(&cfg).await?;
    crate::config::require_s3(&profile, "admin reseal")?;
    bootstrap_epochs_for_profile(&store, &profile, cfg.max_epoch).await;
    let report = store.reseal_own_notes().await?;
    let mut out = std::io::stdout();
    if report.target_epoch.is_none() {
        let _ = writeln!(out, "the team has no unfinished rekey; nothing to re-seal");
        return Ok(());
    }
    print_reseal(&mut out, "your own notes", &report);
    if report.failed.is_empty() {
        Ok(())
    } else {
        bail!("some notes could not be re-sealed (see above); run `hippius-mem admin reseal` again")
    }
}

/// Best-effort re-seal of this member's own notes, for a server's warmup.
/// Logs what it did; never fails the caller.
pub(crate) async fn reseal_own_notes_best_effort(store: &MemoryStore) {
    match store.reseal_own_notes().await {
        Ok(report) if report.resealed > 0 || !report.failed.is_empty() => tracing::info!(
            resealed = report.resealed,
            failed = report.failed.len(),
            target_epoch = ?report.target_epoch,
            "re-sealed this member's notes under the team's rekey target"
        ),
        Ok(_) => {}
        Err(err) => tracing::warn!(
            error = %err,
            "could not re-seal this member's notes for the team's rekey; `hippius-mem admin \
             reseal` retries"
        ),
    }
}

fn print_reseal(out: &mut dyn Write, what: &str, report: &ResealReport) {
    let _ = writeln!(out, "re-sealed {} of {what}", report.resealed);
    for (note, err) in &report.failed {
        let _ = writeln!(out, "  could not re-seal {note}: {err}");
    }
}

/// What [`print_status`] prints, as JSON.
fn status_json(status: &RekeyStatus) -> serde_json::Value {
    let pending: Vec<_> = status
        .pending
        .iter()
        .map(|author| {
            serde_json::json!({
                "author": author.author.as_str(),
                "member": author.member,
                "notes": author.notes,
                "forgotten": author.tombstoned,
            })
        })
        .collect();
    serde_json::json!({
        "target_epoch": status.target_epoch,
        "finished": status.finished,
        "notes": status.notes,
        "pending_notes": status.pending_notes(),
        "pending": pending,
    })
}

fn print_status(out: &mut dyn Write, status: &RekeyStatus) {
    let _ = writeln!(
        out,
        "rekey target: epoch {} ({} note(s) with content, {} still under older epochs)",
        status.target_epoch,
        status.notes,
        status.pending_notes()
    );
    if status.finished {
        let _ = writeln!(
            out,
            "the rekey to epoch {} is finished: epochs below it are gone from the bucket",
            status.target_epoch
        );
        return;
    }
    if status.is_done() {
        let _ = writeln!(
            out,
            "every note is under the target; `hippius-mem admin rekey --finish` can run"
        );
        return;
    }
    for author in &status.pending {
        let who = if author.member {
            "member: re-seals on its next start or `admin reseal`"
        } else {
            "not a member: the founder re-seals with `admin rekey`"
        };
        let _ = writeln!(
            out,
            "  {}  {} note(s), {} forgotten  ({who})",
            author.author.as_str(),
            author.notes,
            author.tombstoned
        );
    }
}

fn print_plan(out: &mut dyn Write, plan: &RekeyFinishPlan) {
    let _ = writeln!(
        out,
        "rekey target: epoch {}; {} note(s) verified to open under it",
        plan.target_epoch, plan.verified_notes
    );
    for (what, keys) in [
        ("note blobs", &plan.note_blobs),
        ("checkpoints", &plan.snapshots),
        ("key shares", &plan.key_shares),
        ("key checks", &plan.key_checks),
        ("wraps", &plan.wraps),
    ] {
        let _ = writeln!(out, "{what} to delete: {}", keys.len());
        for key in keys.iter().take(PLAN_KEYS_SHOWN) {
            let _ = writeln!(out, "  {key}");
        }
        if keys.len() > PLAN_KEYS_SHOWN {
            let _ = writeln!(out, "  ... and {} more", keys.len() - PLAN_KEYS_SHOWN);
        }
    }
}

/// How many object keys of each kind the finish plan lists before it only
/// counts the rest.
const PLAN_KEYS_SHOWN: usize = 20;

#[cfg(test)]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
)]
mod tests {
    use super::{RekeyMode, RekeyStart, parse_rekey_options, rekey_start, status_json};
    use hippius_mem_core::{PendingAuthor, RekeyState, RekeyStatus, Ss58};

    #[test]
    fn status_json_counts_the_notes_of_every_author() -> anyhow::Result<()> {
        let author = Ss58::try_from("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY".to_owned())?;
        let status = RekeyStatus {
            target_epoch: 3,
            finished: false,
            notes: 9,
            pending: vec![PendingAuthor {
                author: author.clone(),
                member: true,
                notes: 4,
                tombstoned: 1,
            }],
        };
        assert_eq!(
            status_json(&status),
            serde_json::json!({
                "target_epoch": 3,
                "finished": false,
                "notes": 9,
                "pending_notes": 4,
                "pending": [
                    {"author": author.as_str(), "member": true, "notes": 4, "forgotten": 1}
                ],
            })
        );
        Ok(())
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|arg| (*arg).to_owned()).collect()
    }

    #[test]
    fn rekey_flags_parse() -> anyhow::Result<()> {
        let mode = |list: &[&str]| -> anyhow::Result<Option<RekeyMode>> {
            Ok(parse_rekey_options(&args(list))?.map(|opts| opts.mode))
        };
        assert_eq!(mode(&[])?, Some(RekeyMode::Run));
        assert_eq!(
            mode(&["--status", "--json"])?,
            Some(RekeyMode::Status { json: true })
        );
        assert_eq!(
            mode(&["--status"])?,
            Some(RekeyMode::Status { json: false })
        );
        assert_eq!(
            mode(&["--finish"])?,
            Some(RekeyMode::Finish { confirm: false })
        );
        assert_eq!(
            mode(&["--finish", "--confirm"])?,
            Some(RekeyMode::Finish { confirm: true })
        );
        assert_eq!(mode(&["--help"])?, None);
        Ok(())
    }

    #[test]
    fn an_unfinished_rekey_resumes_and_only_a_finished_one_rotates() {
        assert_eq!(rekey_start(None), RekeyStart::Rotate);
        // A `remove` rotated past the target meanwhile: still a resume.
        let unfinished = RekeyState {
            target_epoch: 3,
            finished: false,
            finished_epoch: Some(1),
        };
        assert_eq!(
            rekey_start(Some(unfinished)),
            RekeyStart::Resume { target: 3 }
        );
        let finished = RekeyState {
            target_epoch: 3,
            finished: true,
            finished_epoch: Some(3),
        };
        assert_eq!(rekey_start(Some(finished)), RekeyStart::Rotate);
    }

    #[test]
    fn rekey_rejects_conflicting_flags() {
        for list in [
            &["--confirm"][..],
            &["--status", "--finish"],
            &["--json"],
            &["--finish", "--json"],
            &["--status", "--roster-code", "none"],
            &["--bogus"],
        ] {
            assert!(
                parse_rekey_options(&args(list)).is_err(),
                "{list:?} must be refused"
            );
        }
    }
}
