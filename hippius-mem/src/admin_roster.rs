//! `hippius-mem admin roster` subcommands: `show`, `confirm`, `restore`, and
//! `reset`.
//!
//! Manages this machine's local `confirmed-roster.json` history and restores
//! already-signed manifests back to their canonical bucket slots when needed.
//! None of these commands ever changes membership or signs a new manifest.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context, bail};
use hippius_mem_core::{
    ConfirmedOutcome, ConfirmedRosterSize, PostRecoveryWrapWarning, RestoreOutcome,
    RestoreSlotAction, RosterCode, RosterCodeInput, RosterInspection, RosterStatus, TeamManifest,
    UnconfirmedPostRecoveryHintStatus,
};

use crate::cli::{is_help_flag, print_help, scrub_flag_value};
use crate::config::Config;

/// Usage text for `admin roster`.
pub(crate) const ROSTER_USAGE: &str = "\
Usage:
  hippius-mem admin roster show [--json]
  hippius-mem admin roster confirm <code|none>
  hippius-mem admin roster restore [--yes]
  hippius-mem admin roster reset --yes

Subcommands:
  show              Inspect the strictly resolved roster, code, and local confirmation status (read-only)
  confirm <code>    Record local confirmation for the current roster (or `none`); writes nothing to the bucket
  restore [--yes]   List (or with --yes, restore) already-signed confirmed/pending manifests to the bucket
  reset --yes       Back up the local confirmed roster file to a unique name so a fresh confirmation can be made";

/// Parsed `admin roster` subcommand.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RosterCommand {
    /// Print help.
    Help,
    /// `admin roster show [--json]`.
    Show {
        /// Print JSON instead of text.
        json: bool,
    },
    /// `admin roster confirm <code|none>`.
    Confirm(RosterCodeInput),
    /// `admin roster restore [--yes]`.
    Restore {
        /// Apply writes when `true`; list-only when `false`.
        yes: bool,
    },
    /// `admin roster reset --yes`.
    Reset,
}

/// Parse `admin roster` arguments strictly before touching configuration or storage.
///
/// # Errors
///
/// Returns an error for missing/unknown subcommands, extra arguments, invalid
/// roster codes, or `reset` without `--yes`.
pub(crate) fn parse_roster_args(args: &[String]) -> anyhow::Result<RosterCommand> {
    let Some((sub, rest)) = args.split_first() else {
        bail!("admin roster requires a subcommand\n\n{ROSTER_USAGE}");
    };
    if is_help_flag(sub) {
        return Ok(RosterCommand::Help);
    }
    match sub.as_str() {
        "show" => parse_show_args(rest),
        "confirm" => parse_confirm_args(rest),
        "restore" => parse_restore_args(rest),
        "reset" => parse_reset_args(rest),
        other => {
            let name = scrub_flag_value(other);
            bail!("unknown admin roster subcommand `{name}`\n\n{ROSTER_USAGE}");
        }
    }
}

fn parse_show_args(args: &[String]) -> anyhow::Result<RosterCommand> {
    match args {
        [] => Ok(RosterCommand::Show { json: false }),
        [flag] if flag == "--json" => Ok(RosterCommand::Show { json: true }),
        [flag] if is_help_flag(flag) => Ok(RosterCommand::Help),
        [other, ..] => {
            let flag = scrub_flag_value(other);
            bail!("`admin roster show` takes only `--json` (got `{flag}`)");
        }
    }
}

fn parse_confirm_args(args: &[String]) -> anyhow::Result<RosterCommand> {
    match args {
        [flag] if is_help_flag(flag) => Ok(RosterCommand::Help),
        [raw] if raw.starts_with('-') => {
            let flag = scrub_flag_value(raw);
            bail!(
                "unknown argument `{flag}` for `admin roster confirm`; usage: \
                 hippius-mem admin roster confirm <code|none>"
            );
        }
        [raw] => {
            let code = RosterCodeInput::parse(raw)?;
            Ok(RosterCommand::Confirm(code))
        }
        [] => bail!(
            "`admin roster confirm` requires a roster code (or `none`); run \
             `hippius-mem admin roster show` first"
        ),
        [_, extra, ..] => {
            let flag = scrub_flag_value(extra);
            bail!("`admin roster confirm` takes exactly one code argument (got extra `{flag}`)");
        }
    }
}

fn parse_restore_args(args: &[String]) -> anyhow::Result<RosterCommand> {
    match args {
        [] => Ok(RosterCommand::Restore { yes: false }),
        [flag] if is_help_flag(flag) => Ok(RosterCommand::Help),
        [flag] if flag == "--yes" => Ok(RosterCommand::Restore { yes: true }),
        [other, ..] => {
            let flag = scrub_flag_value(other);
            bail!(
                "unknown argument `{flag}` for `admin roster restore`; usage: \
                 hippius-mem admin roster restore [--yes]"
            );
        }
    }
}

fn parse_reset_args(args: &[String]) -> anyhow::Result<RosterCommand> {
    match args {
        [flag] if is_help_flag(flag) => Ok(RosterCommand::Help),
        [flag] if flag == "--yes" => Ok(RosterCommand::Reset),
        [] => bail!(
            "`admin roster reset` is for a deliberate new start and requires `--yes`; it backs \
             up the local confirmed roster file without deleting it and changes nothing in the \
             bucket"
        ),
        [other, ..] => {
            let flag = scrub_flag_value(other);
            bail!(
                "unknown argument `{flag}` for `admin roster reset`; usage: \
                 hippius-mem admin roster reset --yes"
            );
        }
    }
}

/// Dispatch `hippius-mem admin roster <subcommand>`.
///
/// # Errors
///
/// Argument, configuration, lock, strict-resolution, or storage errors.
pub(crate) async fn run(args: &[String]) -> anyhow::Result<()> {
    let command = parse_roster_args(args)?;
    if command == RosterCommand::Help {
        return print_help(ROSTER_USAGE);
    }

    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let (profile, _launch_repo) = crate::resolve_profile(&cfg)?;
    crate::config::require_s3(&profile, "admin roster")?;
    let store = profile.build_store(&cfg).await?;

    let output = match command {
        RosterCommand::Help => return Ok(()),
        RosterCommand::Show { json } => {
            let inspection = store.inspect_roster().await?;
            if json {
                return crate::cli::print_json(&show_json(&inspection));
            }
            render_show(&inspection)
        }
        RosterCommand::Confirm(code) => {
            let mut session = store.begin_admin_session().await?;
            let outcome = session.confirm_roster(code).await?;
            render_confirm(&outcome)
        }
        RosterCommand::Restore { yes } => {
            let mut session = store.begin_admin_session().await?;
            let outcome = session.restore_roster(yes).await?;
            render_restore(&outcome)
        }
        RosterCommand::Reset => {
            let mut session = store.begin_admin_session().await?;
            let backup = session.reset_roster()?;
            render_reset(store.team(), backup.as_deref())
        }
    };

    let mut out = std::io::stdout().lock();
    out.write_all(output.as_bytes())
        .and_then(|()| out.flush())
        .context("writing `admin roster` output to stdout failed")
}

/// `admin roster show --json`: what [`render_show`] prints, without its
/// guidance. Like it, never gives a roster code when strict resolution failed.
fn show_json(inspection: &RosterInspection) -> serde_json::Value {
    let (status, confirmed, tip, detail) = match &inspection.status {
        RosterStatus::Confirmed { tip, .. } => ("confirmed", true, Some(tip), None),
        RosterStatus::ConfirmedNoManifest { bucket_tip, .. } => match bucket_tip {
            Some(tip) => ("not_confirmed", false, Some(tip), None),
            None => ("confirmed", true, None, None),
        },
        RosterStatus::NotConfirmed {
            tip,
            first_time_setup,
            ..
        } => {
            let status = if *first_time_setup {
                "nothing_to_confirm"
            } else {
                "not_confirmed"
            };
            (status, false, tip.as_ref(), None)
        }
        RosterStatus::PendingPublish { reason, .. } => {
            ("unfinished_publish", false, None, Some(reason.clone()))
        }
        RosterStatus::MissingEntries {
            missing_versions, ..
        } => {
            let detail = format!("missing version(s) {missing_versions:?} in the bucket");
            ("missing_entries", false, None, Some(detail))
        }
        RosterStatus::AnchorMismatch {
            expected_anchor,
            saved_anchor,
        } => {
            let detail = format!(
                "expected anchor {}, but the local confirmed roster starts at {}",
                expected_anchor.as_str(),
                saved_anchor.as_str()
            );
            ("anchor_mismatch", false, None, Some(detail))
        }
        RosterStatus::Conflict { detail } => ("conflict", false, None, Some(detail.clone())),
        RosterStatus::LocalFileInvalid { detail } => {
            ("local_file_invalid", false, None, Some(detail.clone()))
        }
        RosterStatus::StateDirUnavailable => ("state_dir_unavailable", false, None, None),
        other => ("unknown", false, None, Some(format!("{other:?}"))),
    };
    let manifest = tip.map(|tip| {
        serde_json::json!({
            "version": tip.version,
            "founder": tip.founder.as_str(),
            "members": tip.members.iter().map(hippius_mem_core::Ss58::as_str).collect::<Vec<_>>(),
            "recovery_key": tip
                .trusted_recovery_key()
                .map(|key| hippius_mem_core::hex::encode(key.as_bytes())),
            "roster_code": RosterCode::for_manifest(tip).to_string(),
        })
    });
    let (saved_tip_version, extended) = match &inspection.status {
        RosterStatus::Confirmed {
            saved_tip_version,
            extended,
            ..
        } => (Some(*saved_tip_version), *extended),
        RosterStatus::MissingEntries {
            saved_tip_version, ..
        } => (Some(*saved_tip_version), false),
        _ => (None, false),
    };
    let pending = match &inspection.status {
        RosterStatus::PendingPublish {
            base_tip_version,
            pending,
            ready_to_finish,
            ..
        } => Some(serde_json::json!({
            "version": pending.version,
            "base_version": base_tip_version,
            "ready_to_finish": ready_to_finish,
        })),
        _ => None,
    };
    let mut warnings = String::new();
    write_size_warning(&mut warnings, inspection.file_size);
    write_post_recovery_wrap_warning(&mut warnings, inspection.post_recovery_wraps.as_ref());
    write_unconfirmed_post_recovery_hint(&mut warnings, &inspection.unconfirmed_post_recovery_hint);
    serde_json::json!({
        "team": inspection.team,
        "anchor": inspection.anchor.as_ref().map(hippius_mem_core::Ss58::as_str),
        "status": status,
        "confirmed": confirmed,
        "confirmed_version": saved_tip_version,
        "extended": extended,
        "detail": detail,
        "manifest": manifest,
        "pending": pending,
        "warnings": warnings.lines().filter(|line| !line.trim().is_empty()).collect::<Vec<_>>(),
    })
}

/// Render `admin roster show` output.
///
/// Never prints a confirmable roster code when strict resolution failed
/// (`PendingPublish`, `MissingEntries`, `AnchorMismatch`, `Conflict`,
/// `LocalFileInvalid`, or `StateDirUnavailable`).
pub(crate) fn render_show(inspection: &RosterInspection) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "team: {}", inspection.team);
    write_anchor_line(&mut out, inspection);

    match &inspection.status {
        RosterStatus::Confirmed {
            saved_tip_version,
            tip,
            chain_len,
            extended,
        } => {
            write_manifest_details(&mut out, tip, *chain_len);
            if *extended {
                let _ = writeln!(
                    out,
                    "status: confirmed on this machine (local confirmed version \
                     {saved_tip_version}; bucket extends it cleanly to version {})",
                    tip.version
                );
            } else {
                let _ = writeln!(
                    out,
                    "status: confirmed on this machine (version {saved_tip_version})"
                );
            }
        }
        RosterStatus::ConfirmedNoManifest {
            bucket_tip: None, ..
        } => {
            write_no_manifest_details(&mut out);
            let _ = writeln!(out, "roster code: none");
            let _ = writeln!(out, "status: confirmed on this machine (no manifest)");
        }
        RosterStatus::ConfirmedNoManifest {
            bucket_tip: Some(tip),
            chain_len,
        } => {
            write_manifest_details(&mut out, tip, *chain_len);
            let _ = writeln!(
                out,
                "status: NOT confirmed for this manifest (this machine previously confirmed \
                 `none`, and a manifest is now present)"
            );
            write_unconfirmed_guidance(&mut out, &RosterCode::for_manifest(tip).to_string());
        }
        RosterStatus::NotConfirmed {
            tip: Some(tip),
            chain_len,
            ..
        } => {
            write_manifest_details(&mut out, tip, *chain_len);
            let _ = writeln!(out, "status: NOT confirmed on this machine");
            write_unconfirmed_guidance(&mut out, &RosterCode::for_manifest(tip).to_string());
        }
        RosterStatus::NotConfirmed {
            tip: None,
            first_time_setup,
            ..
        } => {
            write_no_manifest_details(&mut out);
            let _ = writeln!(out, "roster code: none");
            if *first_time_setup {
                let _ = writeln!(
                    out,
                    "status: nothing to confirm (no membership manifests or wrapped team keys \
                     were found for this team; notes were not checked)"
                );
                let _ = writeln!(
                    out,
                    "note: a team can have notes without a manifest, and first-time setup needs \
                     no roster code. If this team has published a manifest or rotated its key \
                     before, do not run founder commands: check the team, bucket, endpoint and \
                     `founder_ss58` first. Before publishing a first manifest, read \
                     \"Publish the first manifest\" in docs/TEAMS.md."
                );
            } else {
                let _ = writeln!(out, "status: NOT confirmed on this machine");
                let _ = writeln!(
                    out,
                    "next step: confirm the no-manifest state with `hippius-mem admin roster \
                     confirm none` (only if you expect this bucket to have no valid manifest)"
                );
            }
        }
        RosterStatus::PendingPublish { .. }
        | RosterStatus::MissingEntries { .. }
        | RosterStatus::AnchorMismatch { .. }
        | RosterStatus::Conflict { .. }
        | RosterStatus::LocalFileInvalid { .. }
        | RosterStatus::StateDirUnavailable => {
            write_failure_status(&mut out, &inspection.status);
        }
        other => {
            let _ = writeln!(out, "status: {other:?}");
        }
    }
    write_size_warning(&mut out, inspection.file_size);
    write_post_recovery_wrap_warning(&mut out, inspection.post_recovery_wraps.as_ref());
    write_unconfirmed_post_recovery_hint(&mut out, &inspection.unconfirmed_post_recovery_hint);
    out
}

fn write_anchor_line(out: &mut String, inspection: &RosterInspection) {
    match (&inspection.anchor, &inspection.pinned_founder) {
        (Some(anchor), Some(_)) => {
            let _ = writeln!(out, "anchor: {} (pinned)", anchor.as_str());
        }
        (Some(anchor), None) => {
            let _ = writeln!(
                out,
                "anchor: {} (bucket genesis, unpinned)",
                anchor.as_str()
            );
        }
        (None, Some(pinned)) => {
            let _ = writeln!(out, "anchor: {} (pinned, no manifest yet)", pinned.as_str());
        }
        (None, None) => {
            let _ = writeln!(out, "anchor: (none)");
        }
    }
}

fn write_size_warning(out: &mut String, file_size: Option<ConfirmedRosterSize>) {
    if let Some(size) = file_size
        && size.is_near_limit()
    {
        let _ = writeln!(
            out,
            "WARNING: local confirmed roster file is at {}% of the {}-byte limit \
             ({} / {} bytes); founder actions will refuse before writing to the bucket \
             once the limit is reached",
            size.percent(),
            size.cap,
            size.bytes,
            size.cap,
        );
    }
}

fn write_post_recovery_wrap_warning(out: &mut String, warning: Option<&PostRecoveryWrapWarning>) {
    let Some(warning) = warning else {
        return;
    };
    if let Some(historical_epoch) = warning.historical_epoch {
        let _ = writeln!(
            out,
            "WARNING: an earlier, no longer accepted provisioner from the confirmed roster \
             history signed a wrap at epoch {historical_epoch} (above the newest currently \
             accepted epoch {}); do not restart member sessions or write new notes until the \
             current founder runs `hippius-mem rotate` (other founder commands stop before \
             writing until `rotate` completes)",
            warning.newest_accepted_epoch
        );
    }
    if let Some(huge_epoch) = warning.ignored_huge_epoch {
        let _ = writeln!(
            out,
            "WARNING: a historical-only wrap at epoch {huge_epoch} exceeds the 1,000,000-epoch \
             window above epoch {} and will be ignored by rotation",
            warning.newest_accepted_epoch
        );
    }
}

fn write_unconfirmed_post_recovery_hint(
    out: &mut String,
    status: &UnconfirmedPostRecoveryHintStatus,
) {
    match status {
        UnconfirmedPostRecoveryHintStatus::None => {}
        UnconfirmedPostRecoveryHintStatus::Hint(hint) => {
            if let Some(hinted_epoch) = hint.hinted_epoch {
                let _ = writeln!(
                    out,
                    "WARNING (unconfirmed): an unconfirmed manifest in the bucket suggests an \
                     earlier founder that signed a wrap at epoch {hinted_epoch} (above the newest \
                     currently accepted epoch {}); this could not be confirmed from local roster \
                     history. If this team ran `recover` with 0.8.1 or earlier after rotating its \
                     key and has not rotated since, nobody should restart sessions or write notes \
                     until the current founder runs `hippius-mem rotate`; otherwise this may be \
                     an unrelated bucket object, and all other commands keep working",
                    hint.newest_accepted_epoch
                );
            }
            if let Some(huge_epoch) = hint.ignored_huge_epoch {
                let _ = writeln!(
                    out,
                    "WARNING (unconfirmed): an unconfirmed predecessor wrap at epoch {huge_epoch} \
                     exceeds the 1,000,000-epoch window above epoch {} and will be ignored by \
                     rotation",
                    hint.newest_accepted_epoch
                );
            }
        }
        UnconfirmedPostRecoveryHintStatus::CheckFailed(detail) => {
            let _ = writeln!(
                out,
                "WARNING: the unconfirmed post-recovery wrap check could not run ({detail})"
            );
        }
    }
}

fn write_failure_status(out: &mut String, status: &RosterStatus) {
    match status {
        RosterStatus::PendingPublish {
            base_tip_version,
            pending,
            ready_to_finish,
            reason,
        } => {
            let _ = writeln!(
                out,
                "status: UNFINISHED PUBLISH (pending version {}, base version {base_tip_version:?})",
                pending.version
            );
            let _ = writeln!(out, "detail: {reason}");
            if *ready_to_finish {
                let _ = writeln!(
                    out,
                    "next step: run `hippius-mem admin roster restore --yes` (or the next founder \
                     command) to finalize the published manifest locally"
                );
            } else {
                let _ = writeln!(
                    out,
                    "next step: run `hippius-mem admin roster restore` to inspect, then \
                     `hippius-mem admin roster restore --yes` to finish publishing"
                );
            }
        }
        RosterStatus::MissingEntries {
            missing_versions,
            saved_tip_version,
        } => {
            let _ = writeln!(
                out,
                "status: MISSING ENTRIES (local confirmed tip version {saved_tip_version}; \
                 missing version(s) {missing_versions:?} in the bucket)"
            );
            let _ = writeln!(
                out,
                "next step: retry in case the bucket listing lags, then run `hippius-mem admin \
                 roster restore --yes`"
            );
        }
        RosterStatus::AnchorMismatch {
            expected_anchor,
            saved_anchor,
        } => {
            let _ = writeln!(out, "status: CONFLICT (different anchor founder)");
            let _ = writeln!(
                out,
                "detail: expected anchor {}, but the local confirmed roster starts at {}",
                expected_anchor.as_str(),
                saved_anchor.as_str()
            );
            let _ = writeln!(
                out,
                "next step: verify `founder_ss58` in your config, or run `hippius-mem admin \
                 roster reset --yes` only for a deliberate new start"
            );
        }
        RosterStatus::Conflict { detail } => {
            let _ = writeln!(out, "status: CONFLICT (authorized conflicting history)");
            let _ = writeln!(out, "detail: {detail}");
            let _ = writeln!(
                out,
                "next step: investigate the bucket manifests; run `hippius-mem admin roster \
                 reset --yes` only for a deliberate new start"
            );
        }
        RosterStatus::LocalFileInvalid { detail } => {
            let _ = writeln!(out, "status: INVALID LOCAL FILE");
            let _ = writeln!(out, "detail: {detail}");
            let _ = writeln!(
                out,
                "next step: inspect the state directory, or run `hippius-mem admin roster reset \
                 --yes` to back up the file and start fresh"
            );
        }
        RosterStatus::StateDirUnavailable => {
            let _ = writeln!(
                out,
                "status: UNAVAILABLE (no local state directory resolved)"
            );
            let _ = writeln!(
                out,
                "next step: set HIPPIUS_MEM_STATE_DIR, XDG_STATE_HOME, XDG_DATA_HOME, or HOME"
            );
        }
        _ => {}
    }
}

fn write_manifest_details(out: &mut String, tip: &TeamManifest, chain_len: usize) {
    let _ = writeln!(out, "live founder: {}", tip.founder.as_str());
    let _ = writeln!(out, "version: {} (chain length: {chain_len})", tip.version);
    let _ = writeln!(out, "members ({}):", tip.members.len());
    for member in &tip.members {
        let _ = writeln!(out, "  {}", member.as_str());
    }
    match tip.trusted_recovery_key() {
        Some(key) => {
            let _ = writeln!(
                out,
                "recovery key: active ({})",
                hippius_mem_core::hex::encode(key.as_bytes())
            );
        }
        None => {
            let _ = writeln!(out, "recovery key: none");
        }
    }
    let _ = writeln!(out, "roster code: {}", RosterCode::for_manifest(tip));
}

fn write_no_manifest_details(out: &mut String) {
    let _ = writeln!(out, "live founder: (none)");
    let _ = writeln!(out, "version: (none — no valid membership manifest found)");
    let _ = writeln!(
        out,
        "members: none listed (without a manifest, notes are not filtered by author)"
    );
    let _ = writeln!(out, "recovery key: none");
}

fn write_unconfirmed_guidance(out: &mut String, code: &str) {
    let _ = writeln!(
        out,
        "\nBefore confirming, check EVERY member, the live founder, and the version listed above \
         (not only the code). When another trusted machine exists, compare BOTH the roster code \
         AND every member with it. On a machine with no other trusted machine, the code shown \
         here does not prove anything on its own — it is only a record of your decision.\n\
         To confirm on this machine:\n  hippius-mem admin roster confirm {code}"
    );
}

/// Render `admin roster confirm` output.
pub(crate) fn render_confirm(outcome: &ConfirmedOutcome) -> String {
    let mut out = String::new();
    match &outcome.tip {
        Some(tip) => {
            let _ = writeln!(
                out,
                "confirmed roster for team `{}` at version {} (chain length: {}, code: {})",
                outcome.team, tip.version, outcome.chain_len, outcome.code
            );
            let _ = writeln!(out, "live founder: {}", tip.founder.as_str());
            let _ = writeln!(out, "members ({}):", tip.members.len());
            for member in &tip.members {
                let _ = writeln!(out, "  {}", member.as_str());
            }
        }
        None => {
            let _ = writeln!(
                out,
                "confirmed no-manifest state (`none`) for team `{}` (no bucket objects were \
                 changed)",
                outcome.team
            );
        }
    }
    write_unconfirmed_post_recovery_hint(&mut out, &outcome.unconfirmed_post_recovery_hint);
    out
}

/// Render `admin roster restore` output (list-only or applied).
pub(crate) fn render_restore(outcome: &RestoreOutcome) -> String {
    let mut out = String::new();
    let verb = if outcome.applied {
        "restored"
    } else {
        "restore plan (dry-run)"
    };
    let _ = writeln!(
        out,
        "{verb} for team `{}` (tip version {}):",
        outcome.team, outcome.tip_version
    );
    for slot in &outcome.slots {
        let action = match slot.action {
            RestoreSlotAction::Keep => "keep (already identical)",
            RestoreSlotAction::Create => {
                if outcome.applied {
                    "created (missing slot)"
                } else {
                    "would create (missing slot, create-only)"
                }
            }
            RestoreSlotAction::Replace => {
                if outcome.applied {
                    "replaced (unauthorized/invalid object)"
                } else {
                    "would replace (unauthorized/invalid object)"
                }
            }
        };
        let suffix = if slot.is_pending { " [pending]" } else { "" };
        let _ = writeln!(
            out,
            "  version {} ({}){suffix}: {action}",
            slot.version, slot.object_key
        );
    }
    if outcome.applied {
        if outcome.pending_finalized {
            let _ = writeln!(
                out,
                "pending manifest finalized as the confirmed tip on this machine."
            );
        }
    } else {
        let _ = writeln!(
            out,
            "\nDRY-RUN: nothing was written. Re-run with `--yes` to apply."
        );
    }
    out
}

/// Render `admin roster reset --yes` output.
pub(crate) fn render_reset(team: &str, backup: Option<&Path>) -> String {
    let mut out = String::new();
    match backup {
        Some(path) => {
            let _ = writeln!(
                out,
                "backed up local confirmed roster for team `{team}` to: {}",
                path.display()
            );
            let _ = writeln!(
                out,
                "nothing in the bucket was changed. Run `hippius-mem admin roster show` and \
                 `hippius-mem admin roster confirm <code>` before the next founder command."
            );
        }
        None => {
            let _ = writeln!(
                out,
                "no local confirmed roster file exists for team `{team}`; nothing to back up \
                 (bucket unchanged). Run `hippius-mem admin roster show` and `hippius-mem admin \
                 roster confirm <code>` when ready."
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup but still assert on outcomes"
    )]

    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use hippius_mem_core::{
        ConfirmedRosterSize, NetworkPrefix, RestoreOutcome, RestoreSlotAction, RestoreSlotPlan,
        RosterCode, RosterCodeInput, RosterInspection, RosterStatus, Signer, Sr25519Signer,
        TeamManifest, UnconfirmedPostRecoveryHintStatus, UnconfirmedPostRecoveryWrapHint,
    };

    use super::*;

    fn sample_manifest() -> anyhow::Result<TeamManifest> {
        let signer = Sr25519Signer::from_seed_with_prefix(&[7_u8; 32], NetworkPrefix::HIPPIUS)?;
        Ok(TeamManifest::create_signed(
            &signer,
            "acme".to_owned(),
            BTreeSet::from([signer.author_ss58()]),
            1,
        ))
    }

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_owned()).collect()
    }

    #[test]
    fn parse_roster_args_covers_all_subcommands_and_rejects_bad_flags() -> anyhow::Result<()> {
        assert_eq!(
            parse_roster_args(&s(&["show"]))?,
            RosterCommand::Show { json: false }
        );
        assert_eq!(
            parse_roster_args(&s(&["show", "--json"]))?,
            RosterCommand::Show { json: true }
        );
        assert_eq!(parse_roster_args(&s(&["--help"]))?, RosterCommand::Help);

        let code = "0123-4567-89ab-cdef-fedc-ba98-7654-3210";
        let expected: RosterCodeInput = code.parse()?;
        assert_eq!(
            parse_roster_args(&s(&["confirm", code]))?,
            RosterCommand::Confirm(expected)
        );
        assert_eq!(
            parse_roster_args(&s(&["confirm", "none"]))?,
            RosterCommand::Confirm(RosterCodeInput::None)
        );
        assert!(parse_roster_args(&s(&["confirm"])).is_err());
        assert!(parse_roster_args(&s(&["confirm", "not-a-code"])).is_err());

        assert_eq!(
            parse_roster_args(&s(&["restore"]))?,
            RosterCommand::Restore { yes: false }
        );
        assert_eq!(
            parse_roster_args(&s(&["restore", "--yes"]))?,
            RosterCommand::Restore { yes: true }
        );
        assert!(parse_roster_args(&s(&["restore", "--bogus"])).is_err());

        assert!(parse_roster_args(&s(&["reset"])).is_err());
        assert_eq!(
            parse_roster_args(&s(&["reset", "--yes"]))?,
            RosterCommand::Reset
        );
        assert!(parse_roster_args(&s(&["unknown"])).is_err());
        Ok(())
    }

    #[test]
    fn show_json_reports_the_saved_history_and_an_unfinished_publish() -> anyhow::Result<()> {
        let tip = sample_manifest()?;
        let code_str = RosterCode::for_manifest(&tip).to_string();
        let founder = tip.founder.clone();
        let not_confirmed = RosterInspection {
            team: "acme".to_owned(),
            pinned_founder: Some(founder.clone()),
            anchor: Some(founder.clone()),
            file_size: None,
            status: RosterStatus::NotConfirmed {
                tip: Some(tip.clone()),
                chain_len: 2,
                first_time_setup: false,
            },
            post_recovery_wraps: None,
            unconfirmed_post_recovery_hint: UnconfirmedPostRecoveryHintStatus::None,
        };
        let json = show_json(&not_confirmed);
        assert_eq!(json["status"], "not_confirmed");
        assert_eq!(json["manifest"]["roster_code"], code_str);

        let extended = show_json(&RosterInspection {
            status: RosterStatus::Confirmed {
                saved_tip_version: 1,
                tip: tip.clone(),
                chain_len: 2,
                extended: true,
            },
            ..not_confirmed.clone()
        });
        assert_eq!(extended["confirmed"], true);
        assert_eq!(extended["extended"], true);
        assert_eq!(extended["confirmed_version"], 1);

        let pending = show_json(&RosterInspection {
            status: RosterStatus::PendingPublish {
                base_tip_version: Some(1),
                pending: tip.clone(),
                ready_to_finish: true,
                reason: "why".to_owned(),
            },
            ..not_confirmed.clone()
        });
        assert_eq!(pending["status"], "unfinished_publish");
        assert_eq!(pending["pending"]["base_version"], 1);
        assert_eq!(pending["pending"]["ready_to_finish"], true);
        assert!(
            !pending.to_string().contains(&code_str),
            "no confirmable code for an unfinished publish: {pending}"
        );
        Ok(())
    }

    #[test]
    fn render_show_prints_code_only_on_confirmable_states_and_never_on_failures()
    -> anyhow::Result<()> {
        let tip = sample_manifest()?;
        let code_str = RosterCode::for_manifest(&tip).to_string();
        let founder = tip.founder.clone();

        let not_confirmed = RosterInspection {
            team: "acme".to_owned(),
            pinned_founder: Some(founder.clone()),
            anchor: Some(founder.clone()),
            file_size: None,
            status: RosterStatus::NotConfirmed {
                tip: Some(tip.clone()),
                chain_len: 2,
                first_time_setup: false,
            },
            post_recovery_wraps: None,
            unconfirmed_post_recovery_hint: UnconfirmedPostRecoveryHintStatus::None,
        };
        let rendered = render_show(&not_confirmed);
        assert!(rendered.contains(&code_str), "{rendered}");
        assert!(rendered.contains("compare"), "{rendered}");

        let not_confirmed_none = RosterInspection {
            team: "acme".to_owned(),
            pinned_founder: None,
            anchor: None,
            file_size: None,
            status: RosterStatus::NotConfirmed {
                tip: None,
                chain_len: 0,
                first_time_setup: false,
            },
            post_recovery_wraps: None,
            unconfirmed_post_recovery_hint: UnconfirmedPostRecoveryHintStatus::None,
        };
        assert!(render_show(&not_confirmed_none).contains("roster code: none"));

        let first_time = RosterInspection {
            status: RosterStatus::NotConfirmed {
                tip: None,
                chain_len: 0,
                first_time_setup: true,
            },
            ..not_confirmed_none
        };
        let rendered = render_show(&first_time);
        for expected in [
            "nothing to confirm",
            "notes were not checked",
            "do not run founder commands",
            "Publish the first manifest",
        ] {
            assert!(
                rendered.contains(expected),
                "missing {expected:?}: {rendered}"
            );
        }
        for misleading in ["fresh bucket", "open team", "confirm none"] {
            assert!(!rendered.contains(misleading), "{rendered}");
        }

        // Every failure status MUST NOT print a confirmable `roster code:`.
        let failure_statuses = [
            RosterStatus::PendingPublish {
                base_tip_version: Some(0),
                pending: tip.clone(),
                ready_to_finish: false,
                reason: "pending missing from bucket".to_owned(),
            },
            RosterStatus::MissingEntries {
                missing_versions: vec![1],
                saved_tip_version: 1,
            },
            RosterStatus::AnchorMismatch {
                expected_anchor: founder.clone(),
                saved_anchor: founder.clone(),
            },
            RosterStatus::Conflict {
                detail: "authorized branch differs".to_owned(),
            },
            RosterStatus::LocalFileInvalid {
                detail: "malformed json".to_owned(),
            },
            RosterStatus::StateDirUnavailable,
        ];
        for status in failure_statuses {
            let inspection = RosterInspection {
                team: "acme".to_owned(),
                pinned_founder: Some(founder.clone()),
                anchor: Some(founder.clone()),
                file_size: None,
                status,
                post_recovery_wraps: None,
                unconfirmed_post_recovery_hint: UnconfirmedPostRecoveryHintStatus::None,
            };
            let out = render_show(&inspection);
            assert!(
                !out.contains("roster code:") && !out.contains(&code_str),
                "failure state must never print a confirmable roster code: {out}"
            );
        }
        Ok(())
    }

    #[test]
    fn render_show_warns_from_75_percent_of_confirmed_roster_size_limit() -> anyhow::Result<()> {
        let tip = sample_manifest()?;
        let founder = tip.founder.clone();
        let make = |file_size| RosterInspection {
            team: "acme".to_owned(),
            pinned_founder: Some(founder.clone()),
            anchor: Some(founder.clone()),
            file_size,
            status: RosterStatus::Confirmed {
                saved_tip_version: 1,
                tip: tip.clone(),
                chain_len: 1,
                extended: false,
            },
            post_recovery_wraps: None,
            unconfirmed_post_recovery_hint: UnconfirmedPostRecoveryHintStatus::None,
        };

        let below = render_show(&make(Some(ConfirmedRosterSize {
            bytes: 74,
            cap: 100,
        })));
        assert!(!below.contains("WARNING:"), "{below}");

        let at_limit = render_show(&make(Some(ConfirmedRosterSize {
            bytes: 75,
            cap: 100,
        })));
        assert!(
            at_limit.contains("WARNING:")
                && at_limit.contains("75%")
                && at_limit.contains("75 / 100 bytes"),
            "{at_limit}"
        );

        let with_historical = RosterInspection {
            post_recovery_wraps: Some(PostRecoveryWrapWarning {
                historical_epoch: Some(4),
                newest_accepted_epoch: 0,
                ignored_huge_epoch: Some(5_000_000),
            }),
            ..make(None)
        };
        let rendered_warn = render_show(&with_historical);
        assert!(
            rendered_warn.contains("WARNING:")
                && rendered_warn.contains("epoch 4")
                && rendered_warn.contains("hippius-mem rotate")
                && rendered_warn.contains("5000000"),
            "{rendered_warn}"
        );
        Ok(())
    }

    #[test]
    fn render_show_and_confirm_format_unconfirmed_hint_and_check_failure() -> anyhow::Result<()> {
        let tip = sample_manifest()?;
        let founder = tip.founder.clone();
        let hint = UnconfirmedPostRecoveryWrapHint {
            hinted_epoch: Some(3),
            newest_accepted_epoch: 0,
            ignored_huge_epoch: Some(6_000_000),
        };
        let with_hint = RosterInspection {
            team: "acme".to_owned(),
            pinned_founder: Some(founder.clone()),
            anchor: Some(founder.clone()),
            file_size: None,
            status: RosterStatus::Confirmed {
                saved_tip_version: 1,
                tip: tip.clone(),
                chain_len: 1,
                extended: false,
            },
            post_recovery_wraps: None,
            unconfirmed_post_recovery_hint: UnconfirmedPostRecoveryHintStatus::Hint(hint.clone()),
        };
        let rendered_hint = render_show(&with_hint);
        assert!(
            rendered_hint.contains("WARNING (unconfirmed):")
                && rendered_hint.contains("could not be confirmed")
                && rendered_hint.contains("0.8.1 or earlier")
                && rendered_hint.contains("hippius-mem rotate")
                && rendered_hint.contains("keep working")
                && rendered_hint.contains("6000000"),
            "{rendered_hint}"
        );

        let confirm_out = render_confirm(&ConfirmedOutcome {
            team: "acme".to_owned(),
            tip: Some(tip),
            code: RosterCodeInput::None,
            chain_len: 1,
            unconfirmed_post_recovery_hint: UnconfirmedPostRecoveryHintStatus::Hint(hint),
        });
        assert!(
            confirm_out.contains("WARNING (unconfirmed):")
                && confirm_out.contains("could not be confirmed"),
            "{confirm_out}"
        );

        let with_check_failed = RosterInspection {
            unconfirmed_post_recovery_hint: UnconfirmedPostRecoveryHintStatus::CheckFailed(
                "gateway timeout".to_owned(),
            ),
            ..with_hint
        };
        let rendered_failed = render_show(&with_check_failed);
        assert!(
            rendered_failed.contains("could not run")
                && rendered_failed.contains("gateway timeout"),
            "{rendered_failed}"
        );
        Ok(())
    }

    #[test]
    fn render_restore_and_reset_format_expected_guidance() {
        let dry = RestoreOutcome {
            team: "acme".to_owned(),
            applied: false,
            slots: vec![
                RestoreSlotPlan {
                    version: 0,
                    object_key: "acme/_manifest/00000000000000000000".to_owned(),
                    is_pending: false,
                    action: RestoreSlotAction::Keep,
                },
                RestoreSlotPlan {
                    version: 1,
                    object_key: "acme/_manifest/00000000000000000001".to_owned(),
                    is_pending: true,
                    action: RestoreSlotAction::Create,
                },
            ],
            pending_finalized: false,
            tip_version: 1,
        };
        let dry_out = render_restore(&dry);
        assert!(dry_out.contains("DRY-RUN") && dry_out.contains("--yes"));
        assert!(dry_out.contains("[pending]"));

        let applied = RestoreOutcome {
            applied: true,
            pending_finalized: true,
            ..dry
        };
        let applied_out = render_restore(&applied);
        assert!(applied_out.contains("pending manifest finalized"));

        let backup = PathBuf::from("/tmp/confirmed-roster.json.bak-1");
        assert!(render_reset("acme", Some(&backup)).contains("backed up"));
        assert!(render_reset("acme", None).contains("no local confirmed roster file"));
    }
}
