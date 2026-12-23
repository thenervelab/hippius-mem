//! Team-admin subcommands: thin wrappers over the core library's membership and
//! epoch-key flows, so the documented "team management" is operable from the
//! binary rather than library-only.
//!
//! Each subcommand builds the same S3-backed [`MemoryStore`] the server uses
//! (from `hippius-mem.toml` / `HIPPIUS_MEM_*`), then calls one core method.
//! Secrets never reach stdout/stderr: only non-secret coordinates are logged.

use std::collections::BTreeSet;
use std::io::IsTerminal as _;

use anyhow::{Context, bail, ensure};
use hippius_mem_core::{
    AdminSession, CreateOnly, DropClass, DroppedOp, FounderRecovery, Identity, Joined,
    KeyCheckPublished, KeyShares, LifecycleCarry, MemError, MemoryStore, NetworkPrefix, NoteId,
    OpKind, PublishKeyCheck, QuarantinedAuthorDetail, RecoverFounderOptions, RecoveryForceNotice,
    RecoveryMigrationIssue, ResolvedRoster, RosterCodeInput, Signer, Sr25519Signer, Ss58,
    TeamManifest, derive_identity,
};
use zeroize::Zeroizing;

use crate::cli::{is_help_flag, print_help, scrub_flag_value, split_flag_value};
use crate::config::{Config, TeamProfile};
use crate::join_bundle::generate_seed_hex;

/// SS58 network prefix for Hippius / generic Substrate identities (Bittensor),
/// matching [`crate::config`]'s author derivation so a bootstrapped identity's
/// address lines up with the member the team-key wraps are addressed to.
/// `pub(crate)` so `join --bundle` derives the same address shape.
pub(crate) const HIPPIUS_SS58_PREFIX: NetworkPrefix = NetworkPrefix::HIPPIUS;

/// Usage line for `publish-membership`.
const PUBLISH_MEMBERSHIP_USAGE: &str = "Usage: hippius-mem publish-membership --members <ss58,ss58,...> [--roster-code <code|none>]\n\
     [--carry-lifecycle [--exclude-note <mem_id>]... | --no-carry]\n\n\
     Founder: publish the signed team membership manifest.\n\n\
     When the change removes a member whose forget or redact is the only thing\n\
     hiding a note, the notes are listed and the change is refused until you\n\
     choose: --carry-lifecycle re-issues those hides under your signature\n\
     (--exclude-note <mem_id> leaves one out); --no-carry carries none, and the\n\
     notes come back for the team. Use --no-carry only when every listed note is\n\
     a forget: a redact usually withdrew a secret, and comes back for every\n\
     member. To undo forgets but keep redactions, use --carry-lifecycle with an\n\
     --exclude-note for each forget. A hide that fails to carry is reported, the\n\
     change is published regardless, and the command exits non-zero.";

/// Usage line for `provision`.
const PROVISION_USAGE: &str = "Usage: hippius-mem provision [--no-recovery | --rotate-recovery [--force]] [--require-hybrid]\n\
     [--accept-rekey <ss58>]... [--retire-v2 | --retire-classical]\n\
     [--roster-code <code|none>]\n\n\
     Founder: wrap every held epoch key to authorized published member keys.\n\
     Names a fresh recovery key on the first run; preserves an existing recovery\n\
     key on re-runs unless --rotate-recovery is passed (--no-recovery skips it).\n\
     Before --rotate-recovery publishes a replacement recovery key, it migrates\n\
     live members' recovery-signed wraps to verified founder-signed wraps; pass\n\
     --force with --rotate-recovery to skip wraps that cannot be migrated safely\n\
     and retire the previous recovery key anyway. --require-hybrid refuses to\n\
     seal X25519-only (not post-quantum) wraps: it fails before any write when\n\
     a member has published no ML-KEM-768 key.\n\n\
     Every run lists members who published new encryption keys (`join\n\
     --replace-key`) with the committed and the new key fingerprints; no team\n\
     key is sealed to the new keys until you compare the fingerprints with the\n\
     member and pass --accept-rekey <ss58> (repeatable). --retire-v2 stops every\n\
     reader from opening key wraps in the format releases up to 0.9.1 wrote:\n\
     after the wrap pass it checks that no member still holds such a wrap and\n\
     that your own wraps open every epoch, and retires nothing (listing what is\n\
     left) when either fails. --retire-classical does that too, and stops every\n\
     reader from accepting a key wrap or rekey record without a post-quantum\n\
     (ML-DSA) signature. Upgrade every member's machine first: older releases\n\
     cannot read the team manifest it publishes.";

/// Usage line for `rotate`.
const ROTATE_USAGE: &str = "Usage: hippius-mem rotate [--members <ss58,ss58,...>] [--require-hybrid] [--roster-code <code|none>]\n\
     [--carry-lifecycle [--exclude-note <mem_id>]... | --no-carry]\n\n\
     Founder: rotate the team key to a new epoch wrapped to authorized members\n\
     (--members publishes a shrunk roster first). --require-hybrid refuses to\n\
     seal X25519-only (not post-quantum) wraps: it fails before any write when\n\
     a member has published no ML-KEM-768 key.\n\n\
     When the change removes a member whose forget or redact is the only thing\n\
     hiding a note, the notes are listed and the change is refused until you\n\
     choose: --carry-lifecycle re-issues those hides under your signature\n\
     (--exclude-note <mem_id> leaves one out); --no-carry carries none, and the\n\
     notes come back for the team. Use --no-carry only when every listed note is\n\
     a forget: a redact usually withdrew a secret, and comes back for every\n\
     member. To undo forgets but keep redactions, use --carry-lifecycle with an\n\
     --exclude-note for each forget. A hide that fails to carry is reported, the\n\
     change is published regardless, and the command exits non-zero.";

/// Usage line for `remove`.
const REMOVE_USAGE: &str = "Usage: hippius-mem remove <ss58> [--roster-code <code|none>]\n\
     [--carry-lifecycle [--exclude-note <mem_id>]... | --no-carry]\n\n\
     Founder: revoke <ss58>'s S3 sub-token in hippius-console FIRST, then run\n\
     this command to publish the roster without <ss58> and rotate the team key\n\
     (prints a reminder to revoke the sub-token if it was not revoked already).\n\n\
     When the change removes a member whose forget or redact is the only thing\n\
     hiding a note, the notes are listed and the change is refused until you\n\
     choose: --carry-lifecycle re-issues those hides under your signature\n\
     (--exclude-note <mem_id> leaves one out); --no-carry carries none, and the\n\
     notes come back for the team. Use --no-carry only when every listed note is\n\
     a forget: a redact usually withdrew a secret, and comes back for every\n\
     member. To undo forgets but keep redactions, use --carry-lifecycle with an\n\
     --exclude-note for each forget. A hide that fails to carry is reported, the\n\
     change is published regardless, and the command exits non-zero.";

/// Usage line for `recover`.
const RECOVER_USAGE: &str = "Usage: hippius-mem recover [--force] [--roster-code <code|none>]\n\n\
     Consume the offline recovery seed (prompted on the terminal or read from\n\
     stdin, never argv) to rotate the team founder and mint a fresh recovery seed.\n\
     On a team that has rotated its key, migrates existing epoch wraps to the new\n\
     founder and mints a new epoch before publishing the manifest; pass --force\n\
     to skip old-epoch wraps that cannot be migrated safely (notes sealed under\n\
     skipped epochs may stay unreadable; --force never skips required new-epoch\n\
     recipients or integrity checks).";

/// Usage line for `members`.
const MEMBERS_USAGE: &str = "Usage: hippius-mem members\n\n\
     Print the founder-signed membership manifest of the routed team.";

/// Run `publish-membership --members <ss58,ss58,...>`.
///
/// Publishes a founder-signed membership manifest for the configured team. Once
/// published, every member's `sync` converges only listed members' ops — this is
/// the command that activates membership enforcement end to end.
///
/// # Errors
///
/// Returns an error if `--members` is missing or holds no valid SS58 address,
/// the configuration cannot be loaded/validated, or
/// [`MemoryStore::publish_membership`] fails (e.g. this signer is not the team
/// founder).
pub(crate) async fn publish_membership(args: &[String]) -> anyhow::Result<()> {
    let Some(opts) = parse_publish_membership_options(args)? else {
        return print_help(PUBLISH_MEMBERSHIP_USAGE);
    };
    let count = opts.members.len();

    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let (profile, store) = routed_store(&cfg).await?;
    let mut session = store.begin_admin_session().await?;
    let _ = session.confirm_for_command(opts.roster_code).await?;
    bootstrap_epochs_for_profile(&store, &profile, cfg.max_epoch).await;
    let report = publish_membership_in_session(
        &mut session,
        opts.members,
        &opts.lifecycle,
        &mut std::io::stdout(),
    )
    .await?;

    tracing::info!(
        members = count,
        team = %store.team(),
        "published team membership manifest"
    );

    report.into_exit("the membership change was published")
}

/// `publish-membership` inside an active [`AdminSession`]: decide what to
/// carry of the departing members' `forget` and `redact` (see
/// [`LifecycleChoice`]), carry it, publish, and report the entries that
/// could not be carried.
pub(crate) async fn publish_membership_in_session(
    session: &mut AdminSession<'_>,
    members: BTreeSet<Ss58>,
    lifecycle: &LifecycleChoice,
    out: &mut (dyn std::io::Write + Send),
) -> anyhow::Result<CarryReport> {
    let decided = decide_departing_carry(session, &members, lifecycle, out).await?;
    let failed = carry_departing(session.store(), &decided, out).await?;
    session.publish_membership(members).await?;
    Ok(CarryReport { failed })
}

/// How `provision` treats the team manifest's recovery key on this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProvisionRecovery {
    /// Default (`provision` with no recovery flag): mint and publish a fresh
    /// recovery key when the live manifest has none yet; preserve an existing
    /// recovery key when one is already active.
    EnsurePresent,
    /// `--rotate-recovery [--force]`: migrate live members' recovery-signed
    /// wraps to verified founder-signed wraps, then mint and publish a
    /// replacement recovery key, retiring the previous seed.
    Rotate {
        /// Skip slots that fail pre-rotation safety checks instead of refusing.
        force: bool,
    },
    /// `--no-recovery`: leave the manifest's recovery key untouched.
    Skip,
}

/// Run `provision [--no-recovery | --rotate-recovery [--force]]`: as the
/// founder, wrap every epoch key this machine holds to every published member
/// key the founder-signed manifest authorizes, and manage the team's recovery
/// key.
///
/// The team-key wrap is the read-side complement of `publish-membership`:
/// membership gates who may WRITE (converge ops); provisioning gates who may
/// READ (decrypt notes). Run it after `publish-membership` and after members
/// have `join`ed. The founder pin from config is threaded through so a bucket
/// writer's planted key is not wrapped the team key.
///
/// On a team whose manifest has no recovery key yet, `provision` mints and
/// prints a fresh recovery seed by default. When a recovery key is ALREADY
/// active on the manifest, re-running `provision` preserves it so routine
/// member onboarding never invalidates the founder's vaulted paper recovery
/// seed; pass `--rotate-recovery` to migrate recovery-signed wraps to
/// founder-signed wraps and mint a replacement recovery key (with `--force` to
/// skip slots that cannot be safely migrated), or `--no-recovery` to skip
/// recovery-key handling altogether.
///
/// # Errors
///
/// Returns an error if the arguments are malformed, the configuration cannot
/// be loaded, the resolved profile is a local trial vault (see
/// [`crate::config::require_s3`] — team mode needs a Hippius bucket; run
/// `hippius-mem upgrade` first), [`MemoryStore::provision_members`] fails
/// (e.g. this store's key-ring lacks the current epoch's key because it is
/// not the founder), or — when recovery-key generation/rotation runs —
/// migration, minting the seed, or publishing fails for a reason OTHER than
/// "no manifest published yet" (see [`generate_and_print_recovery_key`] and
/// [`rotate_and_print_recovery_key`]).
pub(crate) async fn provision(args: &[String]) -> anyhow::Result<()> {
    let Some(opts) = parse_provision_options(args)? else {
        return print_help(PROVISION_USAGE);
    };

    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let (profile, store) = routed_store(&cfg).await?;
    crate::config::require_s3(&profile, "provision")?;
    store.set_require_hybrid_wraps(opts.require_hybrid);

    // Hold the per-team admin lock across the entire command and confirm the
    // roster ONCE before any bucket write (including `_keycheck/`).
    let mut session = store.begin_admin_session().await?;
    let resolved = session.confirm_for_command(opts.roster_code).await?;
    // `--require-hybrid` refuses here, before the recovery-key reconcile and
    // migration below write anything.
    store.preflight_require_hybrid(None).await?;

    // Load this founder's full epoch key-ring BEFORE migrating or wrapping the
    // team key to members. `build_store` starts at epoch 0, and
    // `provision_members` wraps only the epochs the ring holds: without the
    // rotated ones a member provisioned after a rotation receives only the
    // founding-epoch key and would then WRITE under epoch 0, the key a removed
    // member still holds. Uses `author_seed_hex` first, then
    // `HIPPIUS_MEM_MNEMONIC` when set.
    bootstrap_epochs_for_profile(&store, &profile, cfg.max_epoch).await;
    let founder_identities = unwrap_identities_for_profile(&profile)?;
    // Publish the founder's own ML-KEM key when its member key predates it,
    // so the wraps sealed to the founder below are hybrid too.
    let mut stdout = std::io::stdout();
    if store.upgrade_member_key(&founder_identities).await? {
        let _ = std::io::Write::write_all(
            &mut stdout,
            b"republished this machine's member key with its ML-KEM-768 key\n",
        );
    }
    adopt_shared_epoch_keys_in_session(&mut session, &founder_identities, &mut stdout).await?;

    // On `--rotate-recovery`, live members' recovery-signed wraps are migrated
    // to verified founder-signed wraps BEFORE the replacement recovery key is
    // published, so founder and member wraps covered by the checks stay
    // readable if the command stops between steps (subject to the non-atomic
    // storage windows documented in `recovery_migration`) and after the
    // previous recovery key is retired. The ordinary `provision_members` pass
    // that follows still keeps every wrap readers accept and fills any missing
    // slots.
    reconcile_recovery_key_in_session(
        &mut session,
        &resolved,
        store.team(),
        opts.recovery_policy,
        &founder_identities,
        &mut std::io::stdout(),
    )
    .await?;

    // WS-C (CRY-02): a re-key moves a member's commitment only on the
    // founder's explicit acceptance, and before the wrap pass so this run
    // seals the team key to the accepted keys.
    if !opts.accept_rekeys.is_empty() {
        for rekey in session.accept_member_rekeys(&opts.accept_rekeys).await? {
            let _ = std::io::Write::write_fmt(
                &mut stdout,
                format_args!(
                    "accepted the new encryption keys of member {} (committed {} -> {}); the \
                     wrap pass below rewraps the epochs this machine holds to them (run \
                     `hippius-mem rotate` too if the old keys may be in someone else's hands)\n",
                    rekey.member.as_str(),
                    rekey.committed.fingerprint(),
                    rekey.replacement.fingerprint()
                ),
            );
        }
    }

    let provisioned = session.provision_members().await?;
    tracing::info!(
        written = provisioned.written.len(),
        kept = provisioned.kept,
        team = %store.team(),
        "provisioned the team key to authorized published member keys (kept every wrap a \
         reader already accepts)"
    );
    report_provisioned_members(&store, &provisioned, &mut stdout).await;
    report_pending_rekeys(&store, &mut stdout).await;

    // WS-C (CRY-04): a cut-off is the founder's explicit act, checked
    // after the wrap pass above rewrote what it could.
    let mut retirement = Ok(());
    if let Some(retire) = opts.retire {
        let outcome = match retire {
            Retire::LegacyWraps => session.retire_legacy_wraps(&founder_identities).await?,
            Retire::ClassicalSignatures => {
                session
                    .retire_classical_signatures(&founder_identities)
                    .await?
            }
        };
        let retired = outcome == hippius_mem_core::RetireOutcome::Retired;
        retirement = report_retire_outcome(store.team(), retire, outcome, &mut stdout);
        if retired {
            // A wrap hidden from the check is dead now; this pass
            // replaces it at once rather than at the next `provision`.
            let rewrapped = session.provision_members().await?;
            report_provisioned_members(&store, &rewrapped, &mut stdout).await;
        }
    }

    // The founder holds the team's keys by construction, so this is a place a
    // team-key check can be published without trusting anyone's judgment. Best
    // effort, like `rotate`'s: the members are provisioned already. Published
    // after the wrap pass on purpose (WS-C): a check this run publishes is
    // never the evidence that lets this run rewrite a wrap holding a key. Done
    // even when a retirement was refused: the next run may need the check to
    // clear what was in the way.
    publish_founder_key_checks(&store).await;

    retirement
}

/// WS-C: print each re-key the bucket shows and the live manifest has not
/// adopted, with both fingerprints and the flag that accepts it. Best
/// effort: a failed lookup is logged.
async fn report_pending_rekeys(store: &MemoryStore, out: &mut (dyn std::io::Write + Send)) {
    match store.pending_member_rekeys().await {
        Ok(pending) => {
            for rekey in &pending {
                let _ = writeln!(out, "{}", hippius_mem_core::pending_rekey_notice(rekey));
            }
        }
        Err(err) => tracing::warn!(error = %err, "could not list pending member re-keys"),
    }
}

/// WS-C: say what `provision --retire-v2` or `--retire-classical` did; a refused retirement is an
/// error listing every slot in the way.
///
/// # Errors
///
/// When the proof failed and nothing was published.
fn report_retire_outcome(
    team: &str,
    retire: Retire,
    outcome: hippius_mem_core::RetireOutcome,
    out: &mut (dyn std::io::Write + Send),
) -> anyhow::Result<()> {
    let what = retire.what();
    match outcome {
        hippius_mem_core::RetireOutcome::Retired => {
            let _ = writeln!(
                out,
                "team {team}: retired {what}; no reader accepts one from now on"
            );
            Ok(())
        }
        hippius_mem_core::RetireOutcome::AlreadyRetired => {
            let _ = writeln!(out, "team {team}: already retired {what}");
            Ok(())
        }
        hippius_mem_core::RetireOutcome::Blocked(blockers) => {
            let lines: Vec<String> = blockers.iter().map(|b| format!("  {b}")).collect();
            bail!(
                "team {team}: not retiring {what}, because a reader may still depend on one; \
                 nothing was retired. Clear each item and run this again:\n{}",
                lines.join("\n")
            )
        }
    }
}

/// Load the keys of epochs this founder holds no wrap of from the key shares
/// members published (`admin share-epoch-keys`), and say so on stdout, so the
/// `provision_members` that follows wraps them to the founder and to every
/// member. Writes nothing itself.
///
/// # Errors
///
/// An unauthorized caller or a failed share listing.
pub(crate) async fn adopt_shared_epoch_keys_in_session(
    session: &mut AdminSession<'_>,
    identities: &[Identity],
    out: &mut (dyn std::io::Write + Send),
) -> anyhow::Result<()> {
    let mut adopted_epochs = BTreeSet::new();
    for identity in identities {
        // A refused signer is reported as itself: the refusal comes before any
        // share is read, so "reading the shares failed" would misname it.
        let adopted = match session.adopt_shared_epoch_keys(identity).await {
            Ok(adopted) => adopted,
            Err(err @ MemError::Unauthorized(_)) => return Err(err.into()),
            Err(err) => {
                return Err(
                    anyhow::Error::new(err).context("reading the members' key shares failed")
                );
            }
        };
        adopted_epochs.extend(adopted);
    }
    for epoch in adopted_epochs {
        let _ = writeln!(
            out,
            "loaded the key of epoch {epoch} from a member's key share, checked against the \
             founder-signed wrap it opens; this run wraps it to the founder and every member"
        );
    }
    Ok(())
}

/// What `provision` retires (see [`PROVISION_USAGE`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Retire {
    /// `--retire-v2`
    LegacyWraps,
    /// `--retire-classical`, which retires `/v2` wraps too.
    ClassicalSignatures,
}

impl Retire {
    fn what(self) -> &'static str {
        match self {
            Self::LegacyWraps => "the key-wrap format releases up to 0.9.1 wrote",
            Self::ClassicalSignatures => "key wraps and rekey records with no ML-DSA signature",
        }
    }
}

/// Parsed `provision` options.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProvisionOptions {
    recovery_policy: ProvisionRecovery,
    roster_code: Option<RosterCodeInput>,
    require_hybrid: bool,
    /// Members whose pending re-key the founder accepts (`--accept-rekey`).
    accept_rekeys: BTreeSet<Ss58>,
    /// The retire marker to set once it is proven safe.
    retire: Option<Retire>,
}

/// Parse `provision`'s arguments:
/// `[--no-recovery | --rotate-recovery [--force]] [--require-hybrid]
/// [--accept-rekey <ss58>]... [--retire-v2 | --retire-classical] [--roster-code <code|none>] [-h|--help]`.
fn parse_provision_options(args: &[String]) -> anyhow::Result<Option<ProvisionOptions>> {
    let mut no_recovery = false;
    let mut rotate_recovery = false;
    let mut force = false;
    let mut require_hybrid = false;
    let mut accept_rekeys = BTreeSet::new();
    let mut retire = None;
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
            "--no-recovery" => no_recovery = true,
            "--rotate-recovery" => rotate_recovery = true,
            "--force" => force = true,
            "--require-hybrid" => require_hybrid = true,
            // The stronger one wins, in either order.
            "--retire-v2" => retire = retire.or(Some(Retire::LegacyWraps)),
            "--retire-classical" => retire = Some(Retire::ClassicalSignatures),
            "--accept-rekey" => {
                let value = iter
                    .next()
                    .context("--accept-rekey needs the member's SS58 address")?;
                accept_rekeys.insert(
                    Ss58::new(value).context("--accept-rekey is not a valid SS58 address")?,
                );
            }
            other => {
                let flag = scrub_flag_value(other);
                bail!(
                    "unknown provision argument `{flag}`; usage: \
                     provision [--no-recovery | --rotate-recovery [--force]] [--require-hybrid] [--accept-rekey <ss58>]... [--retire-v2 | --retire-classical] [--roster-code <code|none>]"
                );
            }
        }
    }
    if no_recovery && rotate_recovery {
        bail!(
            "cannot combine --no-recovery and --rotate-recovery; usage: \
             provision [--no-recovery | --rotate-recovery [--force]] [--require-hybrid] [--accept-rekey <ss58>]... [--retire-v2 | --retire-classical] [--roster-code <code|none>]"
        );
    }
    if force && !rotate_recovery {
        bail!(
            "--force is only valid together with --rotate-recovery; usage: \
             provision [--no-recovery | --rotate-recovery [--force]] [--require-hybrid] [--accept-rekey <ss58>]... [--retire-v2 | --retire-classical] [--roster-code <code|none>]"
        );
    }
    let recovery_policy = if no_recovery {
        ProvisionRecovery::Skip
    } else if rotate_recovery {
        ProvisionRecovery::Rotate { force }
    } else {
        ProvisionRecovery::EnsurePresent
    };
    Ok(Some(ProvisionOptions {
        recovery_policy,
        roster_code,
        require_hybrid,
        accept_rekeys,
        retire,
    }))
}

#[cfg(test)]
fn parse_provision_args(args: &[String]) -> anyhow::Result<Option<ProvisionRecovery>> {
    Ok(parse_provision_options(args)?.map(|opts| opts.recovery_policy))
}

#[cfg(test)]
async fn reconcile_recovery_key(
    store: &MemoryStore,
    team: &str,
    policy: ProvisionRecovery,
    founder_identities: &[Identity],
    out: &mut dyn std::io::Write,
) -> anyhow::Result<()> {
    let mut session = store.begin_admin_session().await?;
    let resolved = session.confirm_for_command(None).await?;
    reconcile_recovery_key_in_session(
        &mut session,
        &resolved,
        team,
        policy,
        founder_identities,
        out,
    )
    .await
}

/// Apply `policy` to `session`'s recovery key: preserve an existing recovery
/// key on routine re-runs (`EnsurePresent`, using the strictly resolved tip),
/// or migrate wraps and mint a fresh one on `--rotate-recovery`.
async fn reconcile_recovery_key_in_session(
    session: &mut AdminSession<'_>,
    resolved: &ResolvedRoster,
    team: &str,
    policy: ProvisionRecovery,
    founder_identities: &[Identity],
    out: &mut dyn std::io::Write,
) -> anyhow::Result<()> {
    match policy {
        ProvisionRecovery::Skip => Ok(()),
        ProvisionRecovery::Rotate { force } => {
            rotate_and_print_recovery_key(session, team, founder_identities, force, out).await
        }
        ProvisionRecovery::EnsurePresent => {
            if let Some(manifest) = resolved.tip()
                && manifest.recovery_key.is_some()
            {
                let _ = writeln!(
                    out,
                    "existing recovery key for team `{team}` remains active \
                     (pass --rotate-recovery to mint a replacement)"
                );
                tracing::info!(
                    team = %team,
                    "existing recovery key on the team manifest preserved"
                );
                return Ok(());
            }
            generate_and_print_recovery_key(session, team, out).await
        }
    }
}

/// Post-`pending` manifest publish failure classification.
///
/// Only failures returned AFTER `pending` was durably saved to
/// `confirmed-roster.json` map to this enum; failures before `pending` is
/// saved never do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnfinishedPublishKind {
    /// Publish or post-publish verification failed after saving `pending`: the
    /// manifest may or may not have landed in the bucket.
    OutcomeUnknown { version: u64 },
    /// The manifest WAS published and verified in the bucket, but clearing
    /// `pending` locally failed.
    PublishedUnconfirmed { version: u64 },
}

impl UnfinishedPublishKind {
    const fn version(self) -> u64 {
        match self {
            Self::OutcomeUnknown { version } | Self::PublishedUnconfirmed { version } => version,
        }
    }

    const fn status_sentence(self) -> &'static str {
        match self {
            Self::OutcomeUnknown { .. } => "may or may not have been published to the bucket",
            Self::PublishedUnconfirmed { .. } => {
                "WAS published to the bucket, but local confirmation failed"
            }
        }
    }
}

/// Classify `err` when it represents a failure AFTER `pending` was saved
/// locally, or `None` for any failure before `pending` was saved.
const fn unfinished_publish_kind(err: &MemError) -> Option<UnfinishedPublishKind> {
    match err {
        MemError::RosterPublishOutcomeUnknown { version, .. } => {
            Some(UnfinishedPublishKind::OutcomeUnknown { version: *version })
        }
        MemError::RosterPublishedButConfirmationFailed { version, .. } => {
            Some(UnfinishedPublishKind::PublishedUnconfirmed { version: *version })
        }
        _ => None,
    }
}

/// Migrate recovery-signed wraps (when a trusted recovery key is already live),
/// publish a fresh recovery key via [`AdminSession::rotate_recovery_key_with_notice`],
/// and print the new seed to `out` EXACTLY ONCE.
///
/// When `force` is `true` and blocking issues are bypassed, prints a warning
/// listing every skipped slot and founder-wrap warning BEFORE any write occurs.
/// When publishing fails AFTER `pending` is saved locally, prints the new seed
/// once with an unfinished-publish notice and still returns the error.
async fn rotate_and_print_recovery_key(
    session: &mut AdminSession<'_>,
    team: &str,
    founder_identities: &[Identity],
    force: bool,
    out: &mut dyn std::io::Write,
) -> anyhow::Result<()> {
    let seed_hex = generate_seed_hex()?;
    let signer = sr25519_signer_from_hex_seed(&seed_hex)?;
    let recovery_key = hippius_mem_core::RecoveryPublicKey::of_signer(&signer);

    let result = session
        .rotate_recovery_key_with_notice(recovery_key, founder_identities, force, |notice| {
            if !notice.is_empty() {
                print_forced_recovery_migration_warning(out, team, notice).map_err(MemError::Io)?;
            }
            Ok(())
        })
        .await;

    match result {
        Ok(rotation) => {
            if !rotation.migrated.is_empty() {
                tracing::info!(
                    migrated = rotation.migrated.len(),
                    skipped = rotation.skipped.len(),
                    founder_wrap_warnings = rotation.founder_wrap_warnings.len(),
                    team = %team,
                    "migrated recovery-signed wraps to founder-signed wraps before rotating the \
                     recovery key"
                );
            }
            print_recovery_seed(out, &seed_hex, rotation.previous_recovery_key.is_some()).context(
                "a recovery key WAS published to the team manifest, but it could not be \
                 displayed (writing to stdout failed) -- the operator never saw the seed; run \
                 `hippius-mem provision --rotate-recovery` to mint and display a fresh replacement",
            )?;
            tracing::info!(team = %team, "named a fresh recovery key on the team manifest");
            Ok(())
        }
        Err(MemError::ManifestUnavailable { .. }) => {
            tracing::warn!(
                team = %team,
                "no membership manifest published yet; skipped recovery-key generation — run \
                 `publish-membership`, then re-run `provision` to name a recovery key"
            );
            Ok(())
        }
        Err(err @ MemError::Unauthorized(_)) => Err(anyhow::Error::new(err).context(
            "only the founder names a recovery key; the recovery key's holder runs \
             `hippius-mem provision --no-recovery`",
        )),
        Err(err) => Err(handle_unfinished_recovery_seed_error(out, &seed_hex, err)),
    }
}

/// Print the pre-write `--force` warning listing every skipped wrap slot and
/// any founder-wrap warning BEFORE any write occurs.
fn print_forced_recovery_migration_warning(
    out: &mut dyn std::io::Write,
    team: &str,
    notice: &RecoveryForceNotice<'_>,
) -> std::io::Result<()> {
    if !notice.skipped_slots.is_empty() {
        let slot_count = notice
            .skipped_slots
            .iter()
            .map(|issue| (issue.epoch, issue.recipient.as_str()))
            .collect::<BTreeSet<_>>()
            .len();
        writeln!(
            out,
            "\nWARNING: `--force` was passed for team `{team}`: skipping {slot_count} \
             recovery-signed wrap slot(s) that cannot be migrated safely:"
        )?;
        for issue in notice.skipped_slots {
            writeln!(out, "  - {issue}")?;
        }
        writeln!(
            out,
            "Publishing the new recovery key retires the previous one: these skipped wraps will \
             stop being accepted by readers, any epoch whose key is not held elsewhere may become \
             unreadable, and a later `provision` may replace those unaccepted slots.\n"
        )?;
    }
    if !notice.founder_wrap_warnings.is_empty() {
        let epoch_count = notice
            .founder_wrap_warnings
            .iter()
            .map(|issue| issue.epoch)
            .collect::<BTreeSet<_>>()
            .len();
        writeln!(
            out,
            "\nWARNING: `--force` was passed for team `{team}`: migrating verified member wraps \
             for {epoch_count} epoch(s) where the founder holds no usable wrap of its own (those \
             member wraps are still migrated, and the founder's slot is not written by this step):"
        )?;
        for issue in notice.founder_wrap_warnings {
            writeln!(out, "  - {issue}")?;
        }
        writeln!(
            out,
            "Replacing a member's wrap invalidates any existing key share tied to it, so the \
             founder may need a member to share that key again if a new founder process needs to \
             load the epoch.\n"
        )?;
    }
    out.flush()
}

/// Mint a fresh recovery keypair and name it on the live manifest via
/// [`MemoryStore::publish_recovery_key`], then print the seed to `out`
/// EXACTLY ONCE.
///
/// A team with no membership manifest published yet cannot have a recovery
/// key named on it (there is nothing to attach it to), so THAT case is a
/// warning, not a hard failure — the team-key wrap `provision` performs next
/// still runs. Any OTHER failure (storage, an unauthorized signer) IS surfaced:
/// naming a recovery key is a security-relevant act, and a silently swallowed
/// failure here would leave the operator believing the escape hatch exists when
/// it does not.
///
/// # Errors
///
/// Returns an error if minting the seed fails, [`MemoryStore::publish_recovery_key`]
/// fails for any reason other than "no manifest published yet", or the seed
/// could not be displayed after it was already published (see
/// [`print_recovery_seed`]).
async fn generate_and_print_recovery_key(
    session: &mut AdminSession<'_>,
    team: &str,
    out: &mut dyn std::io::Write,
) -> anyhow::Result<()> {
    let seed_hex = generate_seed_hex()?;
    let signer = sr25519_signer_from_hex_seed(&seed_hex)?;
    let recovery_key = hippius_mem_core::RecoveryPublicKey::of_signer(&signer);

    match session.publish_recovery_key(recovery_key).await {
        Ok((_manifest, previous_recovery_key)) => {
            print_recovery_seed(out, &seed_hex, previous_recovery_key.is_some()).context(
                "a recovery key WAS published to the team manifest, but it could not be \
                 displayed (writing to stdout failed) -- the operator never saw the seed; run \
                 `hippius-mem provision --rotate-recovery` to mint and display a fresh replacement",
            )?;
            tracing::info!(team = %team, "named a fresh recovery key on the team manifest");
            Ok(())
        }
        Err(MemError::ManifestUnavailable { .. }) => {
            tracing::warn!(
                team = %team,
                "no membership manifest published yet; skipped recovery-key generation — run \
                 `publish-membership`, then re-run `provision` to name a recovery key"
            );
            Ok(())
        }
        Err(err @ MemError::Unauthorized(_)) => Err(anyhow::Error::new(err).context(
            "only the founder names a recovery key; the recovery key's holder runs \
             `hippius-mem provision --no-recovery`",
        )),
        Err(err) => Err(handle_unfinished_recovery_seed_error(out, &seed_hex, err)),
    }
}

/// If `err` occurred after `pending` was saved locally, print the new recovery
/// seed ONCE with clear unfinished-publish guidance so it can never be lost if
/// a later restore or command finishes publishing it, and still return `err`.
/// For any failure before `pending` was saved, print nothing and return `err`.
fn handle_unfinished_recovery_seed_error(
    out: &mut dyn std::io::Write,
    seed_hex: &str,
    err: MemError,
) -> anyhow::Error {
    let Some(kind) = unfinished_publish_kind(&err) else {
        return err.into();
    };
    if let Err(print_err) = print_unfinished_recovery_seed(out, seed_hex, kind) {
        return anyhow::Error::new(err).context(format!(
            "manifest publish at version {} did not finish ({}) AND displaying the new recovery \
             seed failed (writing to stdout failed: {print_err}) -- keep your existing recovery \
             seed, run `hippius-mem admin roster show` and `hippius-mem admin roster restore \
             --yes` if needed, and then run `hippius-mem provision --rotate-recovery` to mint and \
             display a replacement recovery seed that is certain",
            kind.version(),
            kind.status_sentence(),
        ));
    }
    err.into()
}

/// Print a newly generated recovery seed ONCE when publishing its manifest did
/// not finish after `pending` was saved locally.
fn print_unfinished_recovery_seed(
    out: &mut dyn std::io::Write,
    seed_hex: &str,
    kind: UnfinishedPublishKind,
) -> anyhow::Result<()> {
    let version = kind.version();
    let status = kind.status_sentence();
    writeln!(
        out,
        "\n========= RECOVERY SEED (PUBLISH NOT FINISHED) =============\n\
         Manifest version {version} {status}.\n\
         \n\
         {seed_hex}\n\
         \n\
         Write this down and store it OFFLINE. It is shown exactly once and\n\
         is never written to this machine's config or disk.\n\
         \n\
         IMPORTANT:\n\
         - Keep BOTH your previous recovery seed (if any) AND this new seed.\n\
         - This new seed becomes active ONLY if manifest version {version}\n\
           is finished.\n\
         - Check status with `hippius-mem admin roster show`, then finish\n\
           with `hippius-mem admin roster restore --yes` if needed.\n\
         - Once finished, run `hippius-mem provision --rotate-recovery` to\n\
           get a fresh recovery seed that is certain.\n\
         \n\
         WARNING: this seed is a FULL-POWER credential. Anyone holding it,\n\
         together with write access to this team's bucket, can take over\n\
         the team AT ANY TIME -- not only after a founder-key loss. Protect\n\
         it like the founder key itself (cold storage, separate custody).\n\
         =============================================================",
    )?;
    out.flush()?;
    Ok(())
}

/// Print the freshly generated recovery seed EXACTLY ONCE, with the loud
/// full-power-credential warning every recovery seed printout carries (see
/// [`print_recovery_outcome`] for `recover`'s sibling banner), and — when
/// `replaces_existing` is set — a loud warning FIRST that this overwrites a
/// previously named recovery key. Never written to config or disk — this is
/// the only place this seed reaches an output stream.
///
/// Takes `out: &mut dyn Write` (production callers pass `std::io::stdout()`)
/// rather than opening the stdout handle itself, so tests can capture the
/// rendered banner into a `Vec<u8>` and assert on its exact content.
///
/// # Errors
///
/// Returns an error if the write fails (e.g. a closed pipe/EPIPE on the real
/// stdout handle). This is called AFTER the manifest is already published
/// (see [`generate_and_print_recovery_key`]), so the caller must treat a
/// write failure here as a genuine failure, not swallow it — the key is live
/// either way, but the operator may never have seen the seed.
fn print_recovery_seed(
    out: &mut dyn std::io::Write,
    seed_hex: &str,
    replaces_existing: bool,
) -> anyhow::Result<()> {
    if replaces_existing {
        writeln!(
            out,
            "\nWARNING: this REPLACES the previous recovery seed -- the earlier one no \
             longer works.",
        )?;
    }
    writeln!(
        out,
        "\n===================== RECOVERY SEED =======================\n\
         {seed_hex}\n\
         \n\
         Write this down and store it OFFLINE. It is shown exactly once and\n\
         is never written to this machine's config or disk.\n\
         \n\
         WARNING: this seed is a FULL-POWER credential. Anyone holding it,\n\
         together with write access to this team's bucket, can take over\n\
         the team AT ANY TIME -- not only after a founder-key loss. Protect\n\
         it like the founder key itself (cold storage, separate custody).\n\
         \n\
         If the founder key is ever lost, recover the team with:\n\
         \x20 hippius-mem recover\n\
         =============================================================",
    )?;
    out.flush()?;
    Ok(())
}

/// Core logic of bare `hippius-mem join [--replace-key]`, taking `out` so unit
/// tests can inspect operator-facing messages without touching global stdio.
async fn run_bare_join(
    store: &MemoryStore,
    seed_identity: &Identity,
    unwrap_identities: &[Identity],
    replace_key: bool,
    max_epoch: u64,
    out: &mut dyn std::io::Write,
) -> anyhow::Result<()> {
    if replace_key {
        store.replace_member_key(seed_identity).await?;
        let _ = writeln!(
            out,
            "WARNING: replaced the published member key for team `{}` with this machine's \
             author_seed_hex key. No team key is wrapped to it until the founder accepts it: \
             give them the key fingerprint `hippius-mem doctor` shows and ask them to run \
             `hippius-mem provision --accept-rekey {}`, which also rewraps the epochs they hold \
             to the new key. On a team whose manifest commits to no keys for you yet, epochs \
             already wrapped to the old key stay unreadable without the old mnemonic or seed \
             until the founder runs `hippius-mem rotate`.",
            store.team(),
            store.author().as_str()
        );
        tracing::warn!(
            team = %store.team(),
            "replaced published member key with author_seed_hex; the founder must accept it with \
             `hippius-mem provision --accept-rekey` before any team key is wrapped to it"
        );
    } else {
        match store
            .ensure_member_key(seed_identity, unwrap_identities)
            .await?
        {
            Joined::Now => {
                tracing::info!(
                    team = %store.team(),
                    "published member key; the founder can now `provision` the team key to it"
                );
            }
            Joined::Upgraded => {
                let _ = writeln!(
                    out,
                    "member key for team `{}` republished with this machine's ML-KEM-768 and \
                     ML-DSA-65 keys (the x25519 key is unchanged); the founder's next \
                     `hippius-mem rotate` wraps the new epoch to it with hybrid X25519 + \
                     ML-KEM-768",
                    store.team()
                );
            }
            Joined::Already => {
                let _ = writeln!(
                    out,
                    "member key for team `{}` already matches this machine's identity; keeping \
                     the existing published key unchanged",
                    store.team()
                );
                tracing::info!(
                    team = %store.team(),
                    "published member key already matches this machine's identity; kept unchanged"
                );
            }
        }
    }
    if let Some(fingerprint) = store.author_pq_fingerprint() {
        let _ = writeln!(
            out,
            "this member's ML-DSA-65 fingerprint: {fingerprint} (the founder can check it \
             against `hippius-mem members`)"
        );
    }
    // Pick up any epoch keys the founder already provisioned to this member.
    bootstrap_epochs_with_identities(store, unwrap_identities, max_epoch).await;
    Ok(())
}

/// Run `join`: as a member, ensure this machine's signed member key is
/// published so the founder's `provision` can wrap the team key to it, then
/// load any epoch keys already provisioned to this member.
///
/// With `--bundle [<path|->]` the command instead consumes a founder-emitted
/// invite bundle first — writing this machine's config from it — and then
/// publishes this machine's member key from `author_seed_hex` when none is
/// published yet (see [`crate::join_bundle`]). Bare `join` publishes the
/// `author_seed_hex` key ([`seed_identity_for_profile`]) when no verified
/// member key exists, keeps an existing key that matches any identity from
/// [`unwrap_identities_for_profile`] (seed first, then mnemonic) without
/// rewriting it, and refuses before any write if a different key is already
/// published unless `--replace-key` is explicitly passed.
///
/// # Errors
///
/// Returns an error if the arguments are malformed, the bundle flow fails
/// (see [`crate::join_bundle::run`]), or — on the bare form — the
/// configuration cannot be loaded, the resolved profile is a local trial
/// vault (see [`crate::config::require_s3`]), the identity cannot be derived,
/// a different member key is already published without `--replace-key`
/// ([`MemError::MemberKeyMismatch`]), or publishing fails.
pub(crate) async fn join(args: &[String]) -> anyhow::Result<()> {
    let replace_key = match crate::join_bundle::JoinCommand::parse(args)? {
        crate::join_bundle::JoinCommand::Help => return print_help(crate::join_bundle::USAGE),
        crate::join_bundle::JoinCommand::Bundle(opts) => {
            return crate::join_bundle::run(opts).await;
        }
        crate::join_bundle::JoinCommand::Bare { replace_key } => replace_key,
    };

    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let (profile, _launch_repo) = crate::resolve_profile(&cfg)?;
    crate::config::require_s3(&profile, "join")?;

    let identity = seed_identity_for_profile(&profile)?;
    let unwrap_identities = unwrap_identities_for_profile(&profile)?;
    let store = profile.build_store(&cfg).await?;
    run_bare_join(
        &store,
        &identity,
        &unwrap_identities,
        replace_key,
        cfg.max_epoch,
        &mut std::io::stdout(),
    )
    .await?;
    Ok(())
}

/// Run `rotate [--members <ss58,...>]`: as the founder, rotate the team key to
/// a fresh epoch wrapped to the remaining members only, and advance the write
/// epoch — then tell the operator exactly what every member must change.
///
/// With `--members`, the shrunk membership manifest is published FIRST, so the
/// rotation's wrap gate already excludes the removed members. Without it, the
/// rotation runs against the manifest as published (mirroring `provision`'s
/// authorization exactly, including the open-team fallback when no manifest and
/// no founder pin exist).
///
/// The mnemonic-gated epoch bootstrap runs BEFORE the rotation for two reasons:
/// the new epoch must clear every epoch this founder can see (a stale local
/// ring must not re-mint an existing epoch), and this entry point reads/writes
/// full team memory, so skipping the bootstrap would silently pin it to the
/// founding epoch (the recorded `bootstrap_epochs` gotcha).
///
/// Scope: like every team command, this operates on the profile the current
/// directory's git remote routes to (see [`routed_store`]), so a `[[teams]]`
/// team is rotated from a checkout of one of its repositories.
///
/// Open-team caveat: on a team with no `founder_ss58` pin and no published
/// manifest, whoever runs `rotate --members` first publishes the genesis
/// manifest and thereby CLAIMS founderhood — the pre-existing trust-on-genesis
/// model, not something rotation adds. Pinning `founder_ss58` on every
/// member's config is the mitigation.
///
/// # Errors
///
/// Returns an error if the arguments are malformed, the configuration cannot be
/// loaded, publishing the manifest fails (e.g. this signer is not the founder),
/// or [`MemoryStore::rotate_key`] refuses (not the founder, no trusted manifest
/// under a pin, or nothing to rotate — see the typed `MemError` variants).
pub(crate) async fn rotate(args: &[String]) -> anyhow::Result<()> {
    let RotateOptions::Run {
        members,
        roster_code,
        require_hybrid,
        lifecycle,
    } = parse_rotate_options(args)?
    else {
        return print_help(ROTATE_USAGE);
    };
    let (cfg, store, founder_identities) = load_rotation_store_without_bootstrap("rotate").await?;
    store.set_require_hybrid_wraps(require_hybrid);
    let mut session = store.begin_admin_session().await?;
    let _ = session.confirm_for_command(roster_code).await?;
    bootstrap_epochs_with_identities(&store, &founder_identities, cfg.max_epoch).await;
    // `rotate`'s whole point is rotating: always attempt it. The
    // should-we-bother guard `remove` uses (see `removal_requires_rotation`)
    // is meaningless here — there is no single removal target to check
    // against.
    let mut stdout = std::io::stdout();
    publish_and_rotate_in_session(
        &cfg,
        &mut session,
        &founder_identities,
        members,
        true,
        &lifecycle,
        &mut stdout,
    )
    .await?
    .into_exit("the membership change was published and the key rotated")
}

/// Run `remove <ss58>`: as the founder, fuse the removable parts of the
/// three-step member-removal runbook into one command — publish the roster
/// WITHOUT the target, rotate the team key to a fresh epoch wrapped to the
/// remaining members, and print the one step that stays manual (revoking the
/// removed member's S3 sub-token at the gateway).
///
/// The publish+rotate half IS [`rotate`]'s `--members` path
/// ([`publish_and_rotate_in_session`]), with the member list computed from the published
/// manifest instead of typed by hand.
///
/// # Resumability
///
/// Every step is safe to re-run with the exact same `<ss58>` argument:
///
/// - If the target is still in the live roster, the shrunk membership is
///   published (as on a fresh run). If it is already absent — a prior
///   partial run already published this exact shrink, or the address was
///   never a member; [`plan_removal`] cannot and need not tell those apart —
///   nothing is (re-)published, and a "resuming" line is printed instead.
/// - Rotation runs EXACTLY when THIS invocation's republish actually shrank
///   the roster (see [`removal_requires_rotation`]) — never based on
///   `_keys/` wrap membership, which a member who joined by invite bundle
///   (holding `team_key_hex` directly) never appears in. A completed-removal
///   re-run (or a never-a-member target) does NOT rotate: nothing changed, and
///   rotating again would mint a new epoch for no security benefit. A
///   half-done run (the shrink published, then the rotation failed) also reads
///   as already excluded on a re-run; its error says to finish with
///   `hippius-mem rotate`.
/// - The rotation always has a recipient: the founder, whose member key
///   [`publish_and_rotate_in_session`] publishes first when it has none, so it no longer waits for a
///   remaining member to `join`.
/// - The manual revoke reminder — the one step no CLI reaches — prints on
///   every run, success or not, resumed or not, rotated or not: the
///   membership shrink alone already means the removed member should no
///   longer hold a sub-token.
///
/// # Errors
///
/// Returns an error if the argument is missing/malformed, the configuration
/// cannot be loaded or routes to a local trial vault, the removal is refused
/// (open team, or target is the founder — see [`RemoveRefusal`]), or the
/// publish/rotate path fails (e.g. this signer is not the founder, or a
/// storage failure).
pub(crate) async fn remove(args: &[String]) -> anyhow::Result<()> {
    let Some(opts) = parse_remove_options(args)? else {
        return print_help(REMOVE_USAGE);
    };
    let (cfg, store, founder_identities) = load_rotation_store_without_bootstrap("remove").await?;
    let mut session = store.begin_admin_session().await?;
    let resolved = session.confirm_for_command(opts.roster_code).await?;
    bootstrap_epochs_with_identities(&store, &founder_identities, cfg.max_epoch).await;
    remove_in_session(
        &cfg,
        &mut session,
        &resolved,
        &founder_identities,
        &opts.target,
        &opts.lifecycle,
        &mut std::io::stdout(),
    )
    .await?
    .into_exit("the member was removed")
}

/// Core `remove <target>` flow inside an active [`AdminSession`], writing
/// operator notices to `out`. A removal that went ahead returns `Ok`, with
/// the hides it could not carry in the [`CarryReport`].
pub(crate) async fn remove_in_session(
    cfg: &Config,
    session: &mut AdminSession<'_>,
    resolved: &ResolvedRoster,
    founder_identities: &[Identity],
    target: &Ss58,
    lifecycle: &LifecycleChoice,
    out: &mut (dyn std::io::Write + Send),
) -> anyhow::Result<CarryReport> {
    let step = plan_removal(resolved.tip().cloned(), target)?;

    // Decide whether rotating would accomplish anything for THIS target
    // BEFORE `step` is consumed by the match below — the membership publish
    // that follows always still happens regardless of this decision; only
    // the (potentially unnecessary) rotation is gated on it. See
    // `removal_requires_rotation`'s doc for why "did this invocation shrink
    // the roster" replaced the old `_keys/`-recipients-based proxy.
    let should_rotate = removal_requires_rotation(&step);

    let members_to_publish = match step {
        RemovalStep::Publish(remaining) => Some(remaining),
        RemovalStep::AlreadyExcluded => {
            let _ = writeln!(
                out,
                "membership already excludes {target} (resuming); if they were removed \
                 without carrying their forget and redact, `hippius-mem admin \
                 repair-lifecycle --member {target}` lists the notes that may have come back",
                target = target.as_str()
            );
            None
        }
    };

    if !should_rotate {
        let _ = writeln!(out, "{}", already_excluded_rotation_notice(target));
    }

    // The revoke reminder must survive BOTH arms. On a failure the operator is
    // reading stderr and will finish via plain `rotate` (the half-applied
    // recovery), which never mentions the sub-token — so the reminder rides
    // the error chain itself rather than a stdout banner around an error.
    let published = publish_and_rotate_in_session(
        cfg,
        session,
        founder_identities,
        members_to_publish,
        should_rotate,
        lifecycle,
        out,
    );
    let report = match published.await {
        Ok(report) => report,
        Err(err) => return Err(err.context(pending_revoke_reminder(target))),
    };

    // The one step no CLI can reach: the removed member's S3 sub-token is
    // gateway-side state. Until it is revoked they can still read AND write the
    // bucket directly — the rotation only seals FUTURE notes away from them.
    // Only sub-token MINTING has a documented API (POST
    // /api/objectstore/sub-tokens/); no revoke endpoint is documented, so this
    // deliberately points at the console UI rather than inventing a path.
    let _ = writeln!(out, "{}", manual_step_banner(target, should_rotate));
    if !report.failed.is_empty() {
        let _ = writeln!(
            out,
            "removed {target}, but {} forget/redact op(s) of theirs were not re-issued \
             (see FAILED above)",
            report.failed.len(),
            target = target.as_str()
        );
    }
    Ok(report)
}

/// What the operator chose for the `forget` and `redact` of the members a
/// membership change removes. Removing a member drops every op they signed,
/// so a note only they forgot or redacted comes back unless a member who
/// stays re-issues the hide. Nothing is carried, and nothing is given up,
/// unless the operator says which.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum LifecycleChoice {
    /// No flag: a change that would bring a hidden note back is refused.
    #[default]
    Unset,
    /// `--carry-lifecycle`: re-issue every listed hide but the `exclude`d.
    Carry {
        /// `--exclude-note`: notes left to come back.
        exclude: BTreeSet<NoteId>,
    },
    /// `--no-carry`: re-issue nothing; the removed members' hides stop
    /// applying.
    NoCarry,
}

/// The lifecycle flags as they read in a usage line.
pub(crate) const LIFECYCLE_FLAGS_USAGE: &str =
    "[--carry-lifecycle [--exclude-note <mem_id>]... | --no-carry]";

/// The lifecycle flags seen while parsing a command's arguments.
#[derive(Debug, Default)]
pub(crate) struct LifecycleFlags {
    /// `--carry-lifecycle` was given.
    carry: bool,
    /// `--no-carry` was given.
    no_carry: bool,
    /// Every `--exclude-note`.
    exclude: BTreeSet<NoteId>,
}

impl LifecycleFlags {
    /// Take `arg`, and its value from `iter`, when it is a lifecycle flag.
    pub(crate) fn take<'a>(
        &mut self,
        arg: &'a str,
        iter: &mut impl Iterator<Item = &'a String>,
    ) -> anyhow::Result<bool> {
        match arg {
            "--carry-lifecycle" => self.carry = true,
            "--no-carry" => self.no_carry = true,
            _ => {
                let Some(value) = non_flag_value(arg, iter, "--exclude-note")? else {
                    return Ok(false);
                };
                self.exclude
                    .insert(parse_note_flag("--exclude-note", &value)?);
            }
        }
        Ok(true)
    }

    /// The choice the flags make, refusing contradictory ones.
    pub(crate) fn finish(self) -> anyhow::Result<LifecycleChoice> {
        ensure!(
            !(self.carry && self.no_carry),
            "--carry-lifecycle and --no-carry contradict each other; pass one"
        );
        ensure!(
            self.carry || self.exclude.is_empty(),
            "--exclude-note goes with --carry-lifecycle"
        );
        Ok(if self.no_carry {
            LifecycleChoice::NoCarry
        } else if self.carry {
            LifecycleChoice::Carry {
                exclude: self.exclude,
            }
        } else {
            LifecycleChoice::Unset
        })
    }
}

/// Parse a `mem_...` id given to `flag`.
fn parse_note_flag(flag: &str, value: &str) -> anyhow::Result<NoteId> {
    value
        .parse::<NoteId>()
        .map_err(|err| anyhow::anyhow!("{flag} {value}: {err}"))
}

/// The carry a membership change makes, decided before anything is written.
#[derive(Debug, Default)]
struct DepartingCarry {
    /// The members the change removes.
    departing: BTreeSet<Ss58>,
    /// The notes of the plan shown to the operator.
    shown: BTreeSet<NoteId>,
    /// The notes whose hide is re-issued.
    notes: BTreeSet<NoteId>,
}

/// A membership change refused because departing members' `forget` or
/// `redact` alone hide notes and no lifecycle choice was made. Nothing was
/// changed; the caller lists the notes and asks for the choice.
#[derive(Debug)]
pub(crate) struct LifecycleChoiceRequired {
    /// How many notes the plan lists.
    pub(crate) notes: usize,
}

impl std::fmt::Display for LifecycleChoiceRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "refusing to change the membership until you choose what happens to the {} \
             note(s) listed above; nothing was changed. Re-run with --carry-lifecycle to \
             re-issue those forget and redact ops under your signature (add --exclude-note \
             <mem_id> for each note to leave out), or with --no-carry to carry none of them: \
             the removed members' forget and redact then stop applying and those notes come \
             back for the team. A listed redact usually withdrew a secret or personal data: \
             carry it",
            self.notes
        )
    }
}

impl std::error::Error for LifecycleChoiceRequired {}

/// Before a publish of `members`: run the publish's own authorization,
/// roster and pin checks, list the notes hidden only by the members it drops
/// (on an open team, by the authors the first manifest leaves out), and
/// apply the operator's `choice`. Writes nothing to the bucket.
///
/// # Errors
///
/// When the publish would be refused; when the plan is not empty and no
/// choice was made; when an `--exclude-note` is not in the plan; when the
/// plan cannot be read and the choice is not `--no-carry`.
async fn decide_departing_carry(
    session: &mut AdminSession<'_>,
    members: &BTreeSet<Ss58>,
    choice: &LifecycleChoice,
    out: &mut (dyn std::io::Write + Send),
) -> anyhow::Result<DepartingCarry> {
    let departing = session.departing_on_publish(members).await?;
    let plan = if departing.is_empty() {
        Vec::new()
    } else {
        match session.store().lifecycle_before_removal(&departing).await {
            Ok(plan) => plan,
            Err(err) if *choice == LifecycleChoice::NoCarry => {
                let _ = writeln!(
                    out,
                    "could not list what the departing members' forget and redact hide \
                     ({err}); --no-carry needs no list: publishing without carrying anything, \
                     so every forget and redact of theirs stops applying"
                );
                return Ok(DepartingCarry {
                    departing,
                    ..DepartingCarry::default()
                });
            }
            Err(err) => {
                return Err(anyhow::Error::new(err).context(UNREADABLE_PLAN));
            }
        }
    };
    let planned: BTreeSet<NoteId> = plan.iter().map(|entry| entry.note_id).collect();
    if let LifecycleChoice::Carry { exclude } = choice
        && let Some(unknown) = exclude.difference(&planned).next()
    {
        bail!(
            "--exclude-note {unknown} is not in the plan: no forget or redact of a departing \
             member is the only thing hiding it. Nothing was changed"
        );
    }
    if plan.is_empty() {
        return Ok(DepartingCarry {
            departing,
            ..DepartingCarry::default()
        });
    }
    let _ = writeln!(
        out,
        "{} note(s) are hidden only by the forget or redact of a member this change removes:",
        plan.len()
    );
    for entry in &plan {
        let _ = writeln!(out, "  {}", describe_carry(entry, false));
    }
    let notes: BTreeSet<NoteId> = match choice {
        LifecycleChoice::Unset => {
            return Err(LifecycleChoiceRequired { notes: plan.len() }.into());
        }
        LifecycleChoice::NoCarry => {
            let _ = writeln!(
                out,
                "--no-carry: nothing is re-issued; once the change is published the removed \
                 members' forget and redact stop applying and these {} note(s) come back for \
                 the team. A hide an earlier, interrupted run of this command already \
                 re-issued stays in force",
                plan.len()
            );
            BTreeSet::new()
        }
        LifecycleChoice::Carry { exclude } => {
            if !exclude.is_empty() {
                let _ = writeln!(
                    out,
                    "--exclude-note: {} note(s) are not carried and come back for the team",
                    exclude.len()
                );
            }
            planned.difference(exclude).copied().collect()
        }
    };
    for entry in plan
        .iter()
        .filter(|entry| entry.kind == OpKind::Redact && !notes.contains(&entry.note_id))
    {
        let _ = writeln!(out, "{}", dropped_redaction_warning(entry));
    }
    Ok(DepartingCarry {
        departing,
        shown: planned,
        notes,
    })
}

/// Why a membership change stops when its plan cannot be read, and the way
/// out that needs no plan.
const UNREADABLE_PLAN: &str = "could not list the notes the departing members' forget and \
     redact hide; nothing was carried and nothing was published. Re-run, or pass --no-carry, \
     which needs no readable list: it carries nothing, so every forget and redact of theirs \
     stops applying";

/// The warning for a departing member's `redact` that will stop applying.
fn dropped_redaction_warning(entry: &LifecycleCarry) -> String {
    let reach = if entry.ciphertext_present {
        "its ciphertext is still in the bucket, so it comes back for every member"
    } else {
        "it comes back on every machine that still caches it; elsewhere it shows as a \
         note that cannot be decoded (`status` and `doctor` count it as undecodable)"
    };
    format!(
        "WARNING: {note} is a redaction, usually of a secret or personal data, and it will \
         stop applying: {reach}",
        note = entry.note_id
    )
}

/// A departing member's hide that could not be re-issued during a
/// membership change that went ahead: the note comes back for the team until
/// someone carries it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct FailedCarry {
    /// The note.
    pub(crate) note_id: String,
    /// `forget` or `redact`.
    pub(crate) kind: String,
    /// The departing member who signed the hide.
    pub(crate) member: String,
    /// Why it could not be re-issued.
    pub(crate) reason: String,
}

impl FailedCarry {
    /// The command that carries it after the change.
    pub(crate) fn repair_command(&self) -> String {
        format!(
            "hippius-mem admin repair-lifecycle --member {} --note {}",
            self.member, self.note_id
        )
    }
}

/// What a membership change that went ahead left uncarried. An outcome, not
/// an error: the change is published, and every caller finishes its own
/// remaining steps before [`CarryReport::into_exit`] turns a non-empty
/// report into a non-zero exit.
#[derive(Debug, Default)]
#[must_use]
pub(crate) struct CarryReport {
    /// The hides that could not be re-issued.
    pub(crate) failed: Vec<FailedCarry>,
}

impl CarryReport {
    /// `Ok` when nothing failed; otherwise an error that opens with `done`
    /// (what did happen) and names the repair command for each failed note.
    pub(crate) fn into_exit(self, done: &str) -> anyhow::Result<()> {
        if self.failed.is_empty() {
            return Ok(());
        }
        let lines: Vec<String> = self
            .failed
            .iter()
            .map(|failed| {
                format!(
                    "  {} {}: {}\n    then: {}",
                    failed.kind,
                    failed.note_id,
                    failed.reason,
                    failed.repair_command()
                )
            })
            .collect();
        bail!(
            "{done}, but the forget/redact of {} note(s) could not be re-issued, so they come \
             back for the team until you carry them:\n{}",
            self.failed.len(),
            lines.join("\n")
        )
    }
}

/// Re-issue `decided`'s hides entry by entry and say what happened. An entry
/// that cannot be carried is printed and returned, and the membership change
/// goes ahead.
///
/// # Errors
///
/// When the plan cannot be read again before the first entry: nothing was
/// appended, and the change must not be published.
async fn carry_departing(
    store: &MemoryStore,
    decided: &DepartingCarry,
    out: &mut (dyn std::io::Write + Send),
) -> anyhow::Result<Vec<FailedCarry>> {
    if decided.notes.is_empty() {
        return Ok(Vec::new());
    }
    let outcome = store
        .carry_lifecycle_before_removal(&decided.departing, &decided.notes)
        .await
        .context(UNREADABLE_PLAN)?;
    if !outcome.carried.is_empty() {
        let _ = writeln!(
            out,
            "re-issued {} forget/redact op(s) under your signature, so the removal does not \
             bring those notes back:",
            outcome.carried.len()
        );
        for entry in &outcome.carried {
            let _ = writeln!(out, "  {}", describe_carry(entry, false));
        }
    }
    for note in &outcome.no_longer_planned {
        let _ = writeln!(
            out,
            "  {note}: no longer hidden only by a departing member; nothing to carry"
        );
    }
    for entry in outcome
        .not_named
        .iter()
        .filter(|entry| !decided.shown.contains(&entry.note_id))
    {
        let _ = writeln!(
            out,
            "NEW since the list above, so not carried: {}; after the change, `hippius-mem \
             admin repair-lifecycle --member {} --note {}` carries it",
            describe_carry(entry, false),
            entry.origin_author.as_str(),
            entry.note_id
        );
    }
    let failed: Vec<FailedCarry> = outcome
        .failed
        .into_iter()
        .map(|(entry, err)| FailedCarry {
            note_id: entry.note_id.to_string(),
            kind: carry_kind(&entry).to_owned(),
            member: entry.origin_author.as_str().to_owned(),
            reason: err.to_string(),
        })
        .collect();
    if !failed.is_empty() {
        let _ = writeln!(
            out,
            "FAILED to re-issue {} forget/redact op(s); the membership change goes ahead, and \
             these notes come back for the team until carried:",
            failed.len()
        );
        for entry in &failed {
            let _ = writeln!(
                out,
                "  FAILED {} {}: {}; then: {}",
                entry.kind,
                entry.note_id,
                entry.reason,
                entry.repair_command()
            );
        }
    }
    Ok(failed)
}

/// `forget` or `redact`.
fn carry_kind(entry: &LifecycleCarry) -> &'static str {
    if entry.kind == OpKind::Redact {
        "redact"
    } else {
        "forget"
    }
}

/// The longest summary [`describe_carry`] prints.
const CARRY_SUMMARY_CHARS: usize = 80;

/// One line naming a carried (or carryable) op, the departing member who
/// signed it, and what it hides, so the operator can decide and match it in
/// `history`. `repair` says a carried `redact` deletes leftover ciphertext.
fn describe_carry(entry: &LifecycleCarry, repair: bool) -> String {
    let what = if entry.kind == OpKind::Redact {
        let mut what = "(redacted; its text is not shown)".to_owned();
        if entry.ciphertext_present {
            what.push_str(if repair {
                "; its ciphertext is still in the bucket, and carrying it deletes that for good"
            } else {
                "; its ciphertext is still in the bucket (`redact` on the note scrubs it)"
            });
        }
        what
    } else {
        match &entry.summary {
            Some(summary) => {
                let mut shown: String = summary.chars().take(CARRY_SUMMARY_CHARS).collect();
                if summary.chars().count() > CARRY_SUMMARY_CHARS {
                    shown.push('…');
                }
                format!("{shown:?}")
            }
            None => "(summary not readable on this machine)".to_owned(),
        }
    };
    let kind = carry_kind(entry);
    format!(
        "{kind} {note} by {author}: {what} [op {op}, lamport {lamport}]",
        note = entry.note_id,
        author = entry.origin_author.as_str(),
        op = entry.origin_op.to_hex(),
        lamport = entry.origin_lamport,
    )
}

/// Usage for `admin repair-lifecycle`.
const REPAIR_LIFECYCLE_USAGE: &str = "Usage: hippius-mem admin repair-lifecycle --member <ss58> \
     [--note <mem_id>]...\n\n\
     For a member removed without carrying their forget and redact. Without --note,\n\
     a dry run: list the notes their forget or redact would hide again. The list can\n\
     include ops they appended after their removal, since they chose each op's\n\
     Lamport time and order and nothing in the log tells those apart, so check each\n\
     note. --note <mem_id>, once per note, re-issues that note's forget or redact\n\
     under your signature; a named redact whose ciphertext is still in the bucket\n\
     also deletes it for good. Nothing is ever carried without being named.";

/// Parsed `admin repair-lifecycle` options.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RepairLifecycleArgs {
    /// The removed member whose ops are considered.
    member: Ss58,
    /// The notes to carry; none for a dry run.
    notes: BTreeSet<NoteId>,
}

/// Parse `admin repair-lifecycle`'s arguments, refusing anything malformed
/// before any store operation runs. `None` for `--help`.
fn parse_repair_lifecycle_args(args: &[String]) -> anyhow::Result<Option<RepairLifecycleArgs>> {
    let mut member = None;
    let mut notes = BTreeSet::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if is_help_flag(arg) {
            return Ok(None);
        }
        if let Some(value) = non_flag_value(arg, &mut iter, "--member")? {
            ensure!(
                member.is_none(),
                "--member given twice; {REPAIR_LIFECYCLE_USAGE}"
            );
            member = Some(Ss58::new(&value).context("--member is not a valid SS58 address")?);
            continue;
        }
        if let Some(value) = non_flag_value(arg, &mut iter, "--note")? {
            notes.insert(parse_note_flag("--note", &value)?);
            continue;
        }
        let flag = scrub_flag_value(arg);
        bail!("unknown repair-lifecycle argument `{flag}`; {REPAIR_LIFECYCLE_USAGE}");
    }
    let member = member.context(format!("--member is required; {REPAIR_LIFECYCLE_USAGE}"))?;
    Ok(Some(RepairLifecycleArgs { member, notes }))
}

/// Run `admin repair-lifecycle`: list what a removed member's `forget` and
/// `redact` would hide again, or carry the named notes (see
/// [`MemoryStore::lifecycle_repair_plan`]).
async fn repair_lifecycle(args: &[String]) -> anyhow::Result<()> {
    let Some(parsed) = parse_repair_lifecycle_args(args)? else {
        return print_help(REPAIR_LIFECYCLE_USAGE);
    };
    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let (profile, store) = routed_store(&cfg).await?;
    bootstrap_epochs_for_profile(&store, &profile, cfg.max_epoch).await;
    repair_lifecycle_with(&store, &parsed, &mut std::io::stdout()).await
}

/// [`repair_lifecycle`] against `store`, writing to `out`.
async fn repair_lifecycle_with(
    store: &MemoryStore,
    parsed: &RepairLifecycleArgs,
    out: &mut (dyn std::io::Write + Send),
) -> anyhow::Result<()> {
    let member = parsed.member.as_str();
    if parsed.notes.is_empty() {
        let plan = store.lifecycle_repair_plan(&parsed.member).await?;
        if plan.is_empty() {
            writeln!(
                out,
                "nothing to repair: no note is hidden only by {member}'s forget or redact"
            )?;
            return Ok(());
        }
        writeln!(
            out,
            "dry run, nothing was changed: {} note(s) {member}'s forget or redact would hide \
             again. This list can include ops {member} appended after their removal: they \
             chose each op's Lamport time and order, and nothing here tells those apart, so \
             check each note before carrying it.",
            plan.len()
        )?;
        for entry in &plan {
            writeln!(out, "  {}", describe_carry(entry, true))?;
        }
        writeln!(
            out,
            "to carry a note, re-run with --note <mem_id> (once per note)"
        )?;
        return Ok(());
    }
    let outcome = store
        .carry_lifecycle_repair(&parsed.member, &parsed.notes)
        .await?;
    let scrub_failed_ids: std::collections::HashSet<hippius_mem_core::NoteId> = outcome
        .scrub_failed
        .iter()
        .map(|(entry, _)| entry.note_id)
        .collect();
    writeln!(out, "re-issued {} op(s):", outcome.carried.len())?;
    for entry in &outcome.carried {
        let scrubbed_ok = !scrub_failed_ids.contains(&entry.note_id);
        writeln!(out, "  {}", describe_carry(entry, scrubbed_ok))?;
    }
    for (entry, err) in &outcome.scrub_failed {
        writeln!(
            out,
            "  SCRUB FAILED {}: the redact op was recorded, but deleting remaining ciphertext \
             failed ({err}); run `hippius-mem redact {}` to retry scrubbing it",
            entry.note_id, entry.note_id
        )?;
    }
    if outcome.failed.is_empty() && outcome.scrub_failed.is_empty() {
        return Ok(());
    }
    for (entry, err) in &outcome.failed {
        writeln!(out, "  FAILED {}: {err}", entry.note_id)?;
    }
    if !outcome.failed.is_empty() && !outcome.scrub_failed.is_empty() {
        bail!(
            "{} note(s) could not be carried and {} carried redaction(s) could not be scrubbed; \
             see the FAILED / SCRUB FAILED lines above",
            outcome.failed.len(),
            outcome.scrub_failed.len()
        )
    }
    if !outcome.scrub_failed.is_empty() {
        bail!(
            "{} carried redaction(s) could not be scrubbed from the bucket; see the SCRUB FAILED \
             lines above",
            outcome.scrub_failed.len()
        )
    }
    bail!(
        "{} of the named note(s) could not be carried; see the FAILED lines above",
        outcome.failed.len()
    )
}

/// Notice printed when `remove` sees that `target` is already absent from the
/// live roster and therefore skips rotation.
fn already_excluded_rotation_notice(target: &Ss58) -> String {
    format!(
        "{target} is already off the roster; skipping rotation in `remove`. If an earlier \
         removal did not finish rotating the team key, run `hippius-mem rotate` now so the \
         removed member cannot decrypt new notes.",
        target = target.as_str()
    )
}

/// The banner `remove` ends with: the sub-token revoke no CLI can do, and what
/// the removed member can still do until then. `rotated` says whether this run
/// rotated the key; a run that did not (the target was already off the roster)
/// must not claim a rotation, and names the command that rotates.
fn manual_step_banner(target: &Ss58, rotated: bool) -> String {
    let exposure = if rotated {
        "read, write and delete objects in the team bucket DIRECTLY, and\n\
         revoking it later does not undo changes already made —\n\
         the rotation above does not replace revoking it."
    } else {
        "read, write and delete objects in the team bucket DIRECTLY, and\n\
         revoking it later does not undo changes already made.\n\
         This run did not rotate the key: if no rotation followed\n\
         their removal, they also still decrypt every new note; run\n\
         `hippius-mem rotate`."
    };
    format!(
        "\n================= SUB-TOKEN REVOCATION ===================\n\
         If you have not already revoked the removed member's S3 sub-token,\n\
         revoke it NOW in the hippius-console (S3 -> Sub Tokens) — normally\n\
         do this BEFORE running `remove`:\n\
         \n\
           {target}\n\
         \n\
         Until that sub-token is revoked, the removed member can still\n\
         {exposure}\n\
         \n\
         If you onboarded them with `hippius-mem invite --name <label>`,\n\
         their sub-token carries that label in the console's list\n\
         (tokens minted without --name are labeled `hippius-mem-invite`).\n\
         ==========================================================",
        target = target.as_str()
    )
}

/// Whether removing a member should rotate the team key: exactly when THIS
/// invocation's [`plan_removal`] actually shrank the roster, i.e. `step` is
/// [`RemovalStep::Publish`].
///
/// # Why "did this invocation shrink the roster", not "does `_keys/` still
/// hold a wrap for them"
///
/// An earlier version of this gate asked whether `target` still held a wrap
/// of the CURRENT epoch's key (`_keys/` recipients at the highest published
/// epoch) — reasoning that a member who holds no such wrap has nothing left
/// to revoke by rotating. That proxy has a hole: `join --bundle` hands a
/// member `team_key_hex` DIRECTLY (see `crate::join_bundle`), so a
/// bundle-provisioned member never appears in ANY `_keys/` wrap, at any
/// epoch, ever. Removing them under the old gate read "absent from
/// `_keys/`" as "already excluded" and skipped rotation entirely — leaving
/// their epoch-0 key able to decrypt every future note forever, exactly the
/// exposure `remove` exists to close.
///
/// "Did the republish in THIS invocation actually remove someone from the
/// roster" has no such hole: it does not care how (or whether) the target
/// ever received a key, only whether they were just now removed from who
/// is authorized to hold one. A genuine removal (`RemovalStep::Publish`)
/// always rotates. An already-excluded target
/// (`RemovalStep::AlreadyExcluded` — a completed-removal re-run, or a
/// never-a-member typo; [`plan_removal`] cannot and need not tell those
/// apart) does not rotate: nothing changed in this invocation, so rotating
/// again would mint a gratuitous new epoch and force every remaining
/// member to restart, for no security benefit.
///
/// One residual: a HALF-DONE resume — a prior run published the shrunk roster
/// but the rotation then failed — also presents as `AlreadyExcluded` and is
/// NOT retried by re-running `remove` with the same target. That run's error
/// names `hippius-mem rotate`, which finishes it.
fn removal_requires_rotation(step: &RemovalStep) -> bool {
    matches!(step, RemovalStep::Publish(_))
}

/// The reminder `remove` attaches to its failure path: even when the
/// publish+rotate half stops short (the documented recoverable half-applied
/// state), the security-critical manual step has NOT gone away. Without this,
/// the operator finishes via plain `rotate` — which never mentions sub-tokens —
/// and the revoke is silently lost.
fn pending_revoke_reminder(target: &Ss58) -> String {
    format!(
        "member removal did not complete; if you have not already revoked {target}'s S3 \
         sub-token in the hippius-console (S3 -> Sub Tokens), revoke it now — until revoked, \
         they can still read, write and delete objects in the team bucket directly, and \
         revoking it later does not undo changes already made",
        target = target.as_str()
    )
}

/// Why `remove <ss58>` refused before touching any bucket state.
///
/// A typed enum (the [`crate::config::ConfigError`] shape: `thiserror`,
/// `#[non_exhaustive]`, one actionable message per variant) so each refusal is
/// a testable state whose message names the operator's next command, not a
/// formatted string assembled at the call site.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum RemoveRefusal {
    /// No membership manifest exists — an open team has no roster to remove from.
    #[error(
        "the team is open (no membership manifest published), so there is no roster to \
         remove from; publish one first: hippius-mem publish-membership --members <ss58,...>"
    )]
    OpenTeam,

    /// The target is the manifest's founder.
    #[error(
        "{founder} is the team founder — the founder cannot remove themselves; that is \
         team dissolution (retire the team / bucket), not member removal"
    )]
    TargetIsFounder {
        /// The founder address the operator asked to remove.
        founder: String,
    },
}

/// What `remove <target>`'s manifest step must do.
///
/// There used to be a third, refusal outcome here — "the target is not in
/// the published roster" — but it is INDISTINGUISHABLE, from the manifest
/// alone, from "a prior partial `remove` already published this exact
/// shrink and this run is resuming it": both look like "target absent from
/// the live roster". `remove` must be safe to re-run with the exact same
/// argument (the recovery path for the recorded `rotate --members`
/// non-atomicity gotcha), so both now resolve to [`RemovalStep::AlreadyExcluded`]
/// rather than a refusal — the cost is that a genuine operator typo of a
/// never-a-member address is no longer distinguished from a resume, and
/// simply becomes a fully harmless no-op: no publish, and — since
/// [`removal_requires_rotation`] gates on this exact step — no rotation
/// either.
#[derive(Debug, PartialEq, Eq)]
enum RemovalStep {
    /// Publish this member set (the live roster minus the target).
    Publish(BTreeSet<Ss58>),
    /// The target is already absent from the live roster; nothing to
    /// publish, and — since this invocation changed nothing — no rotation
    /// either (see [`removal_requires_rotation`]).
    AlreadyExcluded,
}

/// Decide what `remove <target>` may do: a [`RemovalStep`], or a typed
/// refusal.
///
/// Pure by design — all bucket I/O happens before (manifest load) and after
/// (publish+rotate) — so every refusal path is unit-testable without S3. The
/// founder check runs FIRST: the founder is by construction always in the
/// roster, and "you cannot remove the founder" is the more precise refusal.
fn plan_removal(
    manifest: Option<TeamManifest>,
    target: &Ss58,
) -> Result<RemovalStep, RemoveRefusal> {
    let Some(manifest) = manifest else {
        return Err(RemoveRefusal::OpenTeam);
    };

    if manifest.founder == *target {
        return Err(RemoveRefusal::TargetIsFounder {
            founder: target.as_str().to_owned(),
        });
    }

    let mut members = manifest.members;
    if !members.remove(target) {
        return Ok(RemovalStep::AlreadyExcluded);
    }

    Ok(RemovalStep::Publish(members))
}

/// The team profile the current directory's git remote routes to, and its
/// store. Every team command picks its team this way, as `doctor` and the MCP
/// server do, so on a config with `[[teams]]` profiles an operator runs it from
/// a checkout of that team's repository.
///
/// # Errors
///
/// When the repository routes to no profile (memory is disabled here), or the
/// store cannot be built.
pub(crate) async fn routed_store(cfg: &Config) -> anyhow::Result<(TeamProfile, MemoryStore)> {
    let (profile, _launch_repo) = crate::resolve_profile(cfg)?;
    let store = profile.build_store(cfg).await?;
    Ok((profile, store))
}

/// Shared preamble of the rotation-driving commands (`rotate`, `remove`): load
/// the config, build the routed profile's store, refuse a local trial vault
/// (`command` names the refused command), derive the founder's candidate
/// identities (`author_seed_hex` first, `HIPPIUS_MEM_MNEMONIC` second when
/// set), and run the additive epoch bootstrap with them. Writes nothing.
///
/// Founder authorization is enforced cryptographically by `store`'s signer
/// matching the manifest founder / `founder_ss58` pin. A founder that has no
/// member key gets one from `author_seed_hex`, so headless `hippius-mem serve`
/// unwraps rotated epochs without `HIPPIUS_MEM_MNEMONIC`; one that joined with
/// a mnemonic keeps rotating with it (see [`ensure_founder_member_key`]).
///
/// The bootstrap runs BEFORE any rotation for two reasons: the new epoch must
/// clear every epoch this founder can see (a stale local ring must not re-mint
/// an existing epoch), and these entry points read/write full team memory, so
/// skipping it would silently pin them to the founding epoch (the recorded
/// `bootstrap_epochs` gotcha). The founder's member key is published later, by
/// [`publish_and_rotate_in_session`], only once the command is going to rotate.
pub(crate) async fn load_rotation_store_without_bootstrap(
    command: &str,
) -> anyhow::Result<(Config, MemoryStore, Vec<Identity>)> {
    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let (profile, store) = routed_store(&cfg).await?;
    crate::config::require_s3(&profile, command)?;

    let founder_identities = unwrap_identities_for_profile(&profile)?;
    Ok((cfg, store, founder_identities))
}

/// Make sure the rotating founder has a member key one of `identities` opens,
/// trying them in order ([`unwrap_identities_for_profile`]: `author_seed_hex`,
/// then `HIPPIUS_MEM_MNEMONIC`).
///
/// A founder with no member key publishes the first identity's. A founder that
/// joined with a mnemonic keeps its published key, matched by the second.
///
/// # Errors
///
/// [`MemError::MemberKeyMismatch`] when no identity matches the published
/// member key, or whatever else
/// [`AdminSession::publish_rotating_founder_key`] reports. Nothing is written
/// when this errs.
async fn ensure_founder_member_key(
    session: &mut AdminSession<'_>,
    identities: &[Identity],
) -> anyhow::Result<Joined> {
    let mut mismatch = None;
    for identity in identities {
        match session.publish_rotating_founder_key(identity).await {
            Ok(joined) => return Ok(joined),
            Err(err @ MemError::MemberKeyMismatch { .. }) => mismatch = Some(err),
            Err(err) => return Err(err.into()),
        }
    }
    Err(mismatch.map_or_else(
        || anyhow::anyhow!("no identity to publish the founder's member key with"),
        Into::into,
    ))
}

/// Urgent context attached whenever `publish_membership` fails AFTER `pending`
/// was saved locally during `remove` or `rotate --members`, so the operator
/// checks and finishes the manifest and then runs `hippius-mem rotate` (never
/// relying on a second `remove`).
fn unfinished_rotation_publish_context(kind: UnfinishedPublishKind) -> String {
    let version = kind.version();
    let status = kind.status_sentence();
    format!(
        "URGENT: publishing the updated membership manifest (version {version}) did not finish \
         ({status}), and the team key has NOT been rotated yet -- any removed member still \
         decrypts new notes until the key rotates. Run `hippius-mem admin roster show`, then \
         `hippius-mem admin roster restore --yes` if needed, and then run `hippius-mem rotate` \
         (without --members; do NOT re-run `remove`, because once the manifest finishes, \
         `remove` sees the member as already removed and will not rotate)"
    )
}

/// Context attached whenever a step after `publish_membership` in
/// [`publish_and_rotate_in_session`] fails before any epoch is claimed, so the
/// operator knows the new roster already landed and how to finish rotating.
const HALF_APPLIED_ROTATION_CONTEXT: &str = "the new membership WAS already published (removed members' ops are filtered), \
     but the key is NOT yet rotated; fix the cause below, then run `hippius-mem \
     rotate` (without --members) to finish (a `remove` re-run does not retry it)";

/// Attach membership-publish context to a `rotate_key` error according to the
/// typed rotation outcome:
/// - not claimed: membership landed, key is not yet rotated;
/// - unknown claim outcome: membership landed, claim may or may not have
///   landed, run `provision`, then `doctor`, then `rotate` if not created;
/// - claimed but unfinished: membership landed and key is rotated; the error
///   itself gives the next steps, which depend on what could be checked;
/// - conflict: membership landed and epoch hit a conflict, run `doctor` on this
///   machine, then `rotate` to move to a new epoch (not `provision` or
///   `remove`).
fn wrap_rotate_key_error(err: MemError, published_members: bool) -> anyhow::Error {
    if !published_members {
        return err.into();
    }
    match &err {
        MemError::RotationClaimUnknown { epoch, .. } => {
            let epoch = *epoch;
            anyhow::Error::new(err).context(format!(
                "the new membership WAS already published (removed members' ops are filtered), \
                 and whether epoch {epoch} was claimed is UNKNOWN (no member wraps were written); \
                 run `hippius-mem provision`, then `hippius-mem doctor` — if epoch {epoch} was \
                 not created, run `hippius-mem rotate` (without --members; do not re-run `remove`)"
            ))
        }
        MemError::RotationPartlyDistributed { epoch, .. } => {
            let epoch = *epoch;
            anyhow::Error::new(err).context(format!(
                "the new membership WAS already published (removed members' ops are filtered), \
                 and the team key IS rotated to epoch {epoch} (active for the founder), but \
                 the rotation did not finish; follow the steps below, in order (do NOT re-run \
                 `remove`)"
            ))
        }
        MemError::RotationConflict { epoch, .. } => {
            let epoch = *epoch;
            anyhow::Error::new(err).context(format!(
                "the new membership WAS already published (removed members' ops are filtered), \
                 and epoch {epoch} hit a rotation conflict (another change reached this epoch; \
                 members may hold different keys); first run `hippius-mem doctor` on this \
                 machine, then run `hippius-mem rotate` (without --members) to move to a new \
                 epoch — do NOT run `hippius-mem provision` for epoch {epoch} and do NOT re-run \
                 `remove`"
            ))
        }
        _ => anyhow::Error::new(err).context(HALF_APPLIED_ROTATION_CONTEXT),
    }
}

/// Announce that `publish_and_rotate` published the founder's member key so
/// the rotated epoch is wrapped to this machine too.
fn announce_founder_member_key_published(joined: Joined, out: &mut (dyn std::io::Write + Send)) {
    if joined == Joined::Now {
        let _ = writeln!(
            out,
            "published this machine's member key (what `hippius-mem join` does), so the new \
             epoch is wrapped to it too"
        );
    }
}

/// Print the post-rotation summary, key-check warnings, and restart action
/// block to `out`.
fn print_rotation_outcome(
    team: &str,
    outcome: &hippius_mem_core::RotationOutcome,
    out: &mut (dyn std::io::Write + Send),
) {
    // Operator-facing output goes to `out` directly (the workspace denies the
    // `print!` family); write failures are ignored like `members`'.
    // The ACTION REQUIRED block is the point of the command: until a member's
    // server restarts with its mnemonic, it refuses writes and shows none of the
    // post-rotation notes.
    let _ = writeln!(out, "rotated team `{team}` to epoch {}", outcome.new_epoch);
    let _ = writeln!(
        out,
        "wrapped the new epoch key to {} member(s):",
        outcome.wrapped.len()
    );
    for member in &outcome.wrapped {
        let _ = writeln!(out, "  {}", member.as_str());
    }
    match &outcome.key_check {
        Ok(KeyCheckPublished::Published { .. } | KeyCheckPublished::AlreadyPublished) => {}
        Ok(KeyCheckPublished::Refused) => tracing::warn!(
            "a key check for the new epoch already exists and is not this key's; run \
             `hippius-mem admin keycheck publish --replace` from this machine"
        ),
        Ok(KeyCheckPublished::KeyFailsOnNotes) => tracing::warn!(
            "no team-key check was published for the new epoch: this machine's new key \
             opens fewer than half of that epoch's oldest notes it tried; run \
             `hippius-mem doctor`, or `hippius-mem admin keycheck publish` from a machine \
             whose key opens those notes"
        ),
        Err(err) => tracing::warn!(
            error = %err,
            "could not publish the new epoch's team-key check; run `hippius-mem admin \
             keycheck publish` from this machine"
        ),
    }
    let _ = writeln!(
        out,
        "\n==================== ACTION REQUIRED ====================\n\
         Every member must now restart the MCP server (`hippius-mem` or\n\
         `hippius-mem serve`) and any running `dashboard` (it caches stores per\n\
         vault) so each process loads the epoch {epoch} key (unwrapped from\n\
         `author_seed_hex`, or `HIPPIUS_MEM_MNEMONIC` for mnemonic-joined\n\
         members). Until restarted, a running process refuses writes and does\n\
         not show notes sealed under epoch {epoch}.\n\
         ==========================================================",
        epoch = outcome.new_epoch
    );
}

/// Publish `members` (when given) and rotate the team key — the shared tail of
/// `rotate` and `remove`, moved verbatim out of `rotate` so both commands drive
/// one code path.
///
/// The manifest is published FIRST so the rotation's wrap gate already excludes
/// anyone removed. The two halves are NOT atomic; when the manifest landed but
/// the rotation then failed, the error names that half-applied state and the
/// way out, so the operator does not read the failure as "nothing happened".
///
/// `should_rotate = false` publishes `members` (if any) exactly as above, but
/// returns `Ok(())` immediately afterward WITHOUT calling `rotate_key` at
/// all — the membership shrink is never conditional, only the (possibly
/// pointless) rotation is. `rotate` (the direct command) always passes
/// `true`; `remove` computes it via [`removal_requires_rotation`] and prints
/// its own explanation before calling this function, so no message is
/// printed here for that case.
#[cfg(test)]
async fn publish_and_rotate(
    cfg: &Config,
    store: &MemoryStore,
    founder_identities: &[Identity],
    members: Option<BTreeSet<Ss58>>,
    should_rotate: bool,
) -> anyhow::Result<()> {
    let mut session = store.begin_admin_session().await?;
    let mut out = Vec::new();
    publish_and_rotate_in_session(
        cfg,
        &mut session,
        founder_identities,
        members,
        should_rotate,
        &LifecycleChoice::Unset,
        &mut out,
    )
    .await?
    .into_exit("the membership change was published")
}

pub(crate) async fn publish_and_rotate_in_session(
    cfg: &Config,
    session: &mut AdminSession<'_>,
    founder_identities: &[Identity],
    members: Option<BTreeSet<Ss58>>,
    should_rotate: bool,
    lifecycle: &LifecycleChoice,
    out: &mut (dyn std::io::Write + Send),
) -> anyhow::Result<CarryReport> {
    // Before anything is written: the publish's own checks, and what the
    // operator chose to carry of the departing members' forget and redact.
    let decided = match &members {
        Some(members) => decide_departing_carry(session, members, lifecycle, out).await?,
        None => DepartingCarry::default(),
    };
    let mut defer_founder_key_publish = false;
    if should_rotate {
        if founder_identities.is_empty() {
            bail!("no identity to publish the founder's member key with");
        }
        // `--require-hybrid` refuses against the roster about to be published,
        // before the founder key or membership publish below writes anything.
        session
            .store()
            .preflight_require_hybrid(members.as_ref())
            .await?;
        // When `--members` is given under a founder pin with no manifest yet,
        // check signer authz and member-key mismatch without writing, publish
        // membership first, then publish the founder's member key if missing.
        // Plain `rotate` (no `--members`) still goes straight through
        // `ensure_founder_member_key` -> `require_rotator` and refuses with
        // `ManifestUnavailable`.
        if members.is_some() {
            defer_founder_key_publish = session
                .preflight_initial_manifest_rotation(founder_identities)
                .await?;
        }
        // Before the membership publish, so a refusal here (not the founder, or a
        // member key made with another mnemonic) leaves nothing half-applied.
        if !defer_founder_key_publish {
            let joined = ensure_founder_member_key(session, founder_identities).await?;
            announce_founder_member_key_published(joined, out);
        }
    }

    let published_members = members.is_some();
    let mut failed_carries = Vec::new();
    if let Some(members) = members {
        let count = members.len();
        failed_carries = carry_departing(session.store(), &decided, out).await?;
        if let Err(err) = session.publish_membership(members).await {
            if should_rotate && let Some(kind) = unfinished_publish_kind(&err) {
                return Err(
                    anyhow::Error::new(err).context(unfinished_rotation_publish_context(kind))
                );
            }
            return Err(err.into());
        }
        tracing::info!(
            members = count,
            team = %session.store().team(),
            "published team membership manifest before rotating"
        );
    }

    if !should_rotate {
        return Ok(CarryReport {
            failed: failed_carries,
        });
    }

    if defer_founder_key_publish {
        let joined = ensure_founder_member_key(session, founder_identities)
            .await
            .context(HALF_APPLIED_ROTATION_CONTEXT)?;
        announce_founder_member_key_published(joined, out);
    }

    let outcome = session
        .rotate_key(cfg.max_epoch)
        .await
        .map_err(|err| wrap_rotate_key_error(err, published_members))?;

    print_rotation_outcome(session.store().team(), &outcome, out);
    Ok(CarryReport {
        failed: failed_carries,
    })
}

/// Run `recover`: consume the team's recovery seed to become the new founder
/// when the original founder key is lost.
///
/// The seed is read from the terminal or stdin only — NEVER argv (see
/// [`parse_recover_options`]). It is checked against the live manifest's
/// published recovery key (an [`hippius_mem_core::MemError::Unauthorized`]
/// error names a mismatch), then a fresh manifest is published — signed by
/// the recovery identity, who becomes the new founder — at the next version,
/// carrying membership forward and naming a fresh recovery key so the escape
/// hatch never closes after one use. The fresh seed is printed exactly once,
/// alongside a loud instruction to re-pin `founder_ss58` on every machine.
///
/// # Errors
///
/// Returns an error if arguments were given, the configuration cannot be
/// loaded, the resolved profile is a local trial vault (see
/// [`crate::config::require_s3`]), the seed cannot be read or is malformed,
/// minting the fresh seed fails, or [`MemoryStore::recover_founder`] fails
/// (no manifest published yet, or the seed does not match the published
/// recovery key).
pub(crate) async fn recover(args: &[String]) -> anyhow::Result<()> {
    let Some(opts) = parse_recover_options(args)? else {
        return print_help(RECOVER_USAGE);
    };

    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let (profile, store) = routed_store(&cfg).await?;
    crate::config::require_s3(&profile, "recover")?;

    let mut session = store.begin_admin_session().await?;
    let _ = session.confirm_for_command(opts.roster_code).await?;

    // Load this author's epochs and identities AFTER confirming the roster and
    // BEFORE reading the recovery seed or writing anything.
    bootstrap_epochs_for_profile(&store, &profile, cfg.max_epoch).await;
    let author_identities = unwrap_identities_for_profile(&profile)?;

    let seed_hex = read_recovery_seed()?;
    let (recovery_signer, recovery_identity) = recovery_credentials_from_hex_seed(&seed_hex)?;
    drop(seed_hex);

    let recovery = recover_in_session(
        &mut session,
        &recovery_signer,
        RecoverFounderOptions {
            recovery_identity: &recovery_identity,
            author_identities: &author_identities,
            known_max_epoch: cfg.max_epoch,
            force: opts.force,
        },
        &mut std::io::stdout(),
    )
    .await?;
    tracing::info!(
        team = %store.team(),
        new_founder = %recovery.manifest.founder.as_str(),
        new_epoch = recovery.rotation.as_ref().map(|rot| rot.new_epoch),
        "recovered the team founder through the recovery key"
    );
    Ok(())
}

/// Core `recover` step inside an active [`AdminSession`], minting a fresh
/// recovery seed, printing any `--force` pre-write warning before any write,
/// and printing the outcome (or post-pending failure banner with the new seed
/// shown once) to `out`.
async fn recover_in_session(
    session: &mut AdminSession<'_>,
    recovery_signer: &Sr25519Signer,
    options: RecoverFounderOptions<'_>,
    out: &mut dyn std::io::Write,
) -> anyhow::Result<FounderRecovery> {
    let team = session.store().team().to_owned();
    let new_founder = recovery_signer.author_ss58();
    let fresh_seed_hex = generate_seed_hex()?;
    let fresh_signer = sr25519_signer_from_hex_seed(&fresh_seed_hex)?;
    let fresh_recovery_key = hippius_mem_core::RecoveryPublicKey::of_signer(&fresh_signer);

    let result = session
        .recover_founder_with_notice(recovery_signer, fresh_recovery_key, options, |issues| {
            if !issues.is_empty() {
                print_forced_founder_recovery_warning(out, &team, issues).map_err(MemError::Io)?;
            }
            Ok(())
        })
        .await;

    match result {
        Ok(recovery) => {
            print_recovery_outcome(out, &recovery, &fresh_seed_hex).with_context(|| {
                format!(
                    "the team WAS recovered (a fresh manifest naming the new founder is already \
                     published), but the outcome could not be displayed (writing to stdout \
                     failed) -- nobody has seen the new founder address or the fresh recovery \
                     seed. The seed you just entered is now the FOUNDER's signing key: set it as \
                     author_seed_hex (or HIPPIUS_MEM_AUTHOR_SEED_HEX) on the administering \
                     machine ONLY, and never share it. Set founder_ss58 on every machine to the \
                     new founder's public address, {}, and restart every member session before \
                     writing. Follow the recovery steps in docs/TEAMS.md, then run `hippius-mem \
                     provision --rotate-recovery` on the administering machine to mint and \
                     display a replacement recovery key -- re-running `recover` will NOT work: \
                     the seed you just consumed is no longer the trusted recovery key",
                    new_founder.as_str(),
                )
            })?;
            Ok(recovery)
        }
        Err(err @ MemError::FounderRecoveryPostPublishEpochCheckFailed { .. }) => Err(
            handle_post_publish_recover_check_error(out, &new_founder, &fresh_seed_hex, err),
        ),
        Err(err @ (MemError::Unauthorized(_) | MemError::ManifestUnavailable { .. })) => {
            Err(anyhow::Error::new(err).context(
                "team recovery was NOT published -- the seed you entered may not match this \
                 team's published recovery key, or no membership manifest has been published; it \
                 is safe to run `hippius-mem recover` again",
            ))
        }
        Err(
            err @ (MemError::FounderRecoveryMigrationBlocked { .. }
            | MemError::FounderRecoveryRequiredRecipientsUnusable { .. }
            | MemError::MemberKeyMismatch { .. }
            | MemError::Malformed(_)),
        ) => Err(anyhow::Error::new(err).context(
            "team recovery was NOT published (nothing was written); resolve the error above and \
             run `hippius-mem recover` again",
        )),
        Err(err) => Err(handle_unfinished_recover_error(
            out,
            &new_founder,
            &fresh_seed_hex,
            err,
        )),
    }
}

/// Print the pre-write `--force` warning for `recover` listing every skipped
/// old-epoch issue BEFORE any bucket write occurs.
fn print_forced_founder_recovery_warning(
    out: &mut dyn std::io::Write,
    team: &str,
    issues: &[RecoveryMigrationIssue],
) -> std::io::Result<()> {
    let slot_count = issues
        .iter()
        .map(|issue| (issue.epoch, issue.recipient.as_str()))
        .collect::<BTreeSet<_>>()
        .len();
    writeln!(
        out,
        "\nWARNING: `--force` was passed for team `{team}`: skipping {slot_count} old-epoch wrap \
         slot(s) that cannot be migrated safely:"
    )?;
    for issue in issues {
        writeln!(out, "  - {issue}")?;
    }
    writeln!(
        out,
        "Publishing the recovery manifest retires the previous founder's wraps: notes sealed \
         under these skipped epochs may stay unreadable. A new epoch will still be minted to \
         protect future writes.\n"
    )?;
    out.flush()
}

/// Handle [`MemError::FounderRecoveryPostPublishEpochCheckFailed`]: the
/// recovery manifest IS already published, so display the new recovery seed
/// EXACTLY ONCE alongside the urgent `rotate` instruction, and still return
/// the error.
fn handle_post_publish_recover_check_error(
    out: &mut dyn std::io::Write,
    new_founder: &Ss58,
    fresh_seed_hex: &str,
    err: MemError,
) -> anyhow::Error {
    let MemError::FounderRecoveryPostPublishEpochCheckFailed {
        version,
        expected_epoch,
        ref detail,
        ..
    } = err
    else {
        return err.into();
    };
    if let Err(print_err) = print_post_publish_check_failed_recover_outcome(
        out,
        new_founder,
        fresh_seed_hex,
        version,
        expected_epoch,
        detail,
    ) {
        return anyhow::Error::new(err).context(format!(
            "founder recovery manifest version {version} IS published (new founder {}), \
             post-publish epoch verification did not confirm epoch {expected_epoch}, AND \
             displaying the new recovery seed failed (writing to stdout failed: {print_err}) -- \
             nobody should restart or write until the new founder configures `author_seed_hex` \
             and `founder_ss58` and runs `hippius-mem rotate`, then `hippius-mem provision \
             --rotate-recovery`",
            new_founder.as_str(),
        ));
    }
    err.into()
}

/// Print the post-publish epoch-check failure banner ONCE with the new recovery
/// seed and next steps.
fn print_post_publish_check_failed_recover_outcome(
    out: &mut dyn std::io::Write,
    new_founder: &Ss58,
    fresh_seed_hex: &str,
    version: u64,
    expected_epoch: u64,
    detail: &str,
) -> anyhow::Result<()> {
    writeln!(
        out,
        "\n====== TEAM RECOVERY PUBLISHED -- ACTION REQUIRED NOW =======\n\
         Manifest version {version} IS published (new founder: {founder}),\n\
         but post-publish verification did not confirm epoch {expected_epoch}\n\
         as the newest accepted epoch ({detail}).\n\
         \n\
         NEW RECOVERY SEED (write this down, store it OFFLINE, it is shown\n\
         exactly once and is never written to this machine's config or disk):\n\
         \n\
         {seed}\n\
         \n\
         WARNING: this seed is a FULL-POWER credential. Protect it like the\n\
         founder key itself (cold storage, separate custody).\n\
         \n\
         IMPORTANT -- DO NOT RESTART OR WRITE YET:\n\
         Nobody should restart member sessions or write new notes until the\n\
         new founder completes these steps:\n\
         1. Set the RECOVERY SEED YOU JUST ENTERED as author_seed_hex (or\n\
            HIPPIUS_MEM_AUTHOR_SEED_HEX) on the administering machine ONLY.\n\
         2. Update founder_ss58 to {founder} on the administering machine.\n\
         3. Run `hippius-mem rotate` as the new founder so every active member\n\
            moves to a verified new epoch.\n\
         4. Then update founder_ss58 to {founder} on every teammate's machine\n\
            and restart member sessions.\n\
         ==============================================================",
        founder = new_founder.as_str(),
        seed = fresh_seed_hex,
    )?;
    out.flush()?;
    Ok(())
}

/// If `recover_founder` failed after `pending` was saved locally, display the
/// new founder details (marked as not finished) and the new recovery seed ONCE,
/// then return the error. For failures before `pending` was saved, print
/// nothing and note that the recovery was not published and re-running is safe.
fn handle_unfinished_recover_error(
    out: &mut dyn std::io::Write,
    new_founder: &Ss58,
    fresh_seed_hex: &str,
    err: MemError,
) -> anyhow::Error {
    let Some(kind) = unfinished_publish_kind(&err) else {
        return anyhow::Error::new(err).context(
            "team recovery was NOT published; it is safe to run `hippius-mem recover` again \
             after resolving the error (some wraps or a new epoch may already have been written)",
        );
    };
    if let Err(print_err) = print_unfinished_recover_outcome(out, new_founder, fresh_seed_hex, kind)
    {
        return anyhow::Error::new(err).context(format!(
            "team recovery publish at version {} did not finish ({}) AND displaying the new \
             founder address ({}) and new recovery seed failed (writing to stdout failed: \
             {print_err}) -- keep the recovery seed you just entered, run `hippius-mem admin \
             roster show` and `hippius-mem admin roster restore --yes` if needed, then set \
             `author_seed_hex` and `founder_ss58` and run `hippius-mem provision \
             --rotate-recovery` to mint a fresh recovery seed that is certain",
            kind.version(),
            kind.status_sentence(),
            new_founder.as_str(),
        ));
    }
    err.into()
}

/// Print `recover`'s unfinished-publish banner ONCE: new founder details
/// marked as not finished, the new recovery seed, and finish/rotate steps.
fn print_unfinished_recover_outcome(
    out: &mut dyn std::io::Write,
    new_founder: &Ss58,
    fresh_seed_hex: &str,
    kind: UnfinishedPublishKind,
) -> anyhow::Result<()> {
    let version = kind.version();
    let status = kind.status_sentence();
    writeln!(
        out,
        "\n============= TEAM RECOVERY NOT FINISHED ====================\n\
         Manifest version {version} {status}.\n\
         New founder (NOT finished yet): {founder}\n\
         \n\
         NEW RECOVERY SEED (write this down, store it OFFLINE, it is shown\n\
         exactly once and is never written to this machine's config or disk):\n\
         \n\
         {seed}\n\
         \n\
         IMPORTANT:\n\
         - Keep BOTH the recovery seed you just entered (the old recovery\n\
           seed, which also becomes the new founder signing key if this\n\
           publish finishes) AND this new recovery seed.\n\
         - This new recovery seed becomes active ONLY if manifest version\n\
           {version} is finished.\n\
         - Check status with `hippius-mem admin roster show`, then finish\n\
           with `hippius-mem admin roster restore --yes` if needed (if\n\
           `recover --force` skipped old-epoch wraps and `restore` refuses,\n\
           follow the steps it prints or see docs/TEAMS.md).\n\
         \n\
         WARNING: this seed is a FULL-POWER credential. Anyone holding it,\n\
         together with write access to this team's bucket, can take over\n\
         the team AT ANY TIME -- not only after a founder-key loss. Protect\n\
         it like the founder key itself (cold storage, separate custody).\n\
         \n\
         =========== ACTION REQUIRED ONCE PUBLISH FINISHES ===========\n\
         1. Keep the RECOVERY SEED YOU JUST ENTERED for this recovery --\n\
            once the publish finishes, it is the FOUNDER's signing key.\n\
            Set it as author_seed_hex (or HIPPIUS_MEM_AUTHOR_SEED_HEX) on\n\
            the machine that administers this team.\n\
         2. Update founder_ss58 to {founder} (and HIPPIUS_MEM_FOUNDER_SS58,\n\
            wherever it is set) on EVERY teammate's machine, including\n\
            this one.\n\
         3. Then run `hippius-mem provision --rotate-recovery` to mint a\n\
            fresh recovery seed that is certain.\n\
         ==============================================================",
        founder = new_founder.as_str(),
        seed = fresh_seed_hex,
    )?;
    out.flush()?;
    Ok(())
}

/// Parsed `recover` options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RecoverOptions {
    force: bool,
    roster_code: Option<RosterCodeInput>,
}

/// Parse `recover` arguments: optional `--force`, `--roster-code <code|none>`,
/// or `-h`/`--help`.
///
/// Refuses every other argument, with a pointed message when the argument looks
/// like an attempt to pass the recovery seed on argv (`--seed`,
/// `--recovery-seed`, or either with a `=value` suffix) and never echoes
/// anything past `=`.
fn parse_recover_options(args: &[String]) -> anyhow::Result<Option<RecoverOptions>> {
    let mut force = false;
    let mut roster_code = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if is_help_flag(arg) {
            return Ok(None);
        }
        if parse_roster_code_flag(arg, &mut iter, &mut roster_code)? {
            continue;
        }
        if arg == "--force" {
            if force {
                bail!("`recover` received `--force` more than once");
            }
            force = true;
            continue;
        }
        let flag_name = scrub_flag_value(arg);
        if flag_name == "--seed" || flag_name == "--recovery-seed" {
            bail!(
                "the recovery seed must never be passed via {flag_name}: it would be visible in \
                 argv (`ps`) to every user on this machine; `recover` prompts for it on the \
                 terminal, or reads one line from stdin when piped"
            );
        }
        bail!(
            "`recover` does not accept `{flag_name}` (only `--force` and `--roster-code \
             <code|none>`); the recovery seed is read from the terminal or stdin, never argv"
        );
    }
    Ok(Some(RecoverOptions { force, roster_code }))
}

#[cfg(test)]
fn reject_recover_args(args: &[String]) -> anyhow::Result<()> {
    parse_recover_options(args).map(|_| ())
}

/// Read the recovery seed: prompted with input hidden on a real terminal, or
/// one line from stdin when piped — NEVER from argv (see
/// [`parse_recover_options`]). Mirrors `upgrade::read_secret`'s tty/stdin
/// discipline: a recovery seed is exactly as sensitive as an S3 secret — in
/// fact more so, since it is a full-power team-takeover credential.
///
/// # Errors
///
/// Returns an error if the terminal/stdin read fails, or the input is empty.
fn read_recovery_seed() -> anyhow::Result<Zeroizing<String>> {
    let seed = if std::io::stdin().is_terminal() {
        Zeroizing::new(
            rpassword::prompt_password("Recovery seed: ")
                .context("reading the recovery seed from the terminal failed")?,
        )
    } else {
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .context("reading the recovery seed from stdin failed")?;
        Zeroizing::new(line.trim_end_matches(['\n', '\r']).to_owned())
    };

    ensure!(
        !seed.is_empty(),
        "no recovery seed was provided (empty terminal/stdin input)"
    );
    Ok(seed)
}

/// Decode `seed_hex` (64 lowercase hex chars, [`generate_seed_hex`]'s format)
/// into an [`Sr25519Signer`] under the Hippius SS58 prefix.
///
/// Shared by `provision` (the fresh recovery keypair it mints) and `recover`
/// (both the operator-typed CONSUMED seed and the fresh one it mints), so the
/// two commands can never disagree on how a recovery seed maps to a keypair.
/// The hex source is never echoed in an error: a malformed seed is refused
/// with a fixed detail, mirroring `upgrade`'s secret-handling discipline of
/// never leaking secret material into an error chain.
///
/// # Errors
///
/// Returns an error if `seed_hex` is not valid hex, does not decode to
/// exactly 32 bytes, or schnorrkel rejects the seed.
fn sr25519_signer_from_hex_seed(seed_hex: &str) -> anyhow::Result<Sr25519Signer> {
    let seed = decode_recovery_seed_bytes(seed_hex)?;
    Sr25519Signer::from_seed_with_prefix(&seed, HIPPIUS_SS58_PREFIX)
        .map_err(|err| anyhow::anyhow!("the recovery seed was rejected: {err}"))
}

/// Decode a 32-byte hex recovery seed into [`Zeroizing`] bytes without ever
/// echoing secret material in errors.
fn decode_recovery_seed_bytes(seed_hex: &str) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let bytes = Zeroizing::new(
        hippius_mem_core::hex::decode(seed_hex.trim())
            .map_err(|_| anyhow::anyhow!("the recovery seed is not valid hex"))?,
    );
    let seed = Zeroizing::new(
        <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| anyhow::anyhow!("the recovery seed must decode to exactly 32 bytes"))?,
    );
    Ok(seed)
}

/// Derive both the [`Sr25519Signer`] and [`Identity`] for the recovery key from
/// `seed_hex`, keeping every secret copy in [`Zeroizing`].
fn recovery_credentials_from_hex_seed(seed_hex: &str) -> anyhow::Result<(Sr25519Signer, Identity)> {
    let seed = decode_recovery_seed_bytes(seed_hex)?;
    let signer = Sr25519Signer::from_seed_with_prefix(&seed, HIPPIUS_SS58_PREFIX)
        .map_err(|err| anyhow::anyhow!("the recovery seed was rejected: {err}"))?;
    let identity = Identity::from_seed(seed, HIPPIUS_SS58_PREFIX)
        .map_err(|err| anyhow::anyhow!("the recovery seed identity was rejected: {err}"))?;
    Ok((signer, identity))
}

/// Print `recover`'s outcome: the new founder address, the fresh recovery
/// seed (once), the full-power-credential warning, and — LOUDLY — the two
/// steps that actually unfreeze membership administration.
///
/// Setting `founder_ss58` alone does NOT unfreeze administration:
/// [`MemoryStore::publish_membership`] requires `self.author == manifest.founder`
/// (`store/mod.rs`), and the new founder IS the recovery keypair the operator
/// just consumed — nothing on disk derives that identity until the operator
/// sets it as `author_seed_hex` somewhere. Until BOTH steps are done —
/// re-pinning `founder_ss58` AND setting `author_seed_hex` to the just-entered
/// seed on the administering machine — `publish-membership`/`rotate`/`remove`
/// stay FROZEN for both the old founder (their key no longer signs the live
/// manifest) and the new one (a stale pin refuses even the correct signer
/// outright, before the manifest is even loaded). Both are fail-closed by
/// design, not a bug, but easy to miss right after a recovery — hence the
/// banner spells out the working end state, not just the symptom.
///
/// Takes `out: &mut dyn Write` for the same reason [`print_recovery_seed`]
/// does: production callers pass `std::io::stdout()`, and tests capture the
/// rendered banner into a `Vec<u8>` to assert on its exact content.
///
/// # Errors
///
/// Returns an error if the write fails — see [`print_recovery_seed`]'s doc
/// for why this must be surfaced, never swallowed: by the time this runs,
/// the recovery manifest is ALREADY published.
fn print_recovery_outcome(
    out: &mut dyn std::io::Write,
    recovery: &FounderRecovery,
    fresh_seed_hex: &str,
) -> anyhow::Result<()> {
    let manifest = &recovery.manifest;
    writeln!(
        out,
        "\n===================== TEAM RECOVERED =======================\n\
         New founder: {founder}\n\
         \n\
         NEW RECOVERY SEED (write this down, store it OFFLINE, it is shown\n\
         exactly once and is never written to this machine's config or disk):\n\
         \n\
         {seed}\n\
         \n\
         WARNING: this seed is a FULL-POWER credential. Anyone holding it,\n\
         together with write access to this team's bucket, can take over\n\
         the team AT ANY TIME -- not only after a founder-key loss. Protect\n\
         it like the founder key itself (cold storage, separate custody).",
        founder = manifest.founder.as_str(),
        seed = fresh_seed_hex,
    )?;

    if let Some(rot) = &recovery.rotation {
        writeln!(out, "\nNew key epoch: {}", rot.new_epoch)?;
        writeln!(out, "Old-epoch wraps migrated: {}", rot.migrated.len())?;
        writeln!(
            out,
            "Members holding epoch {} ({}):",
            rot.new_epoch,
            rot.wrapped.len()
        )?;
        for member in &rot.wrapped {
            writeln!(out, "  {}", member.as_str())?;
        }
        if rot.unwrapped_members.is_empty() {
            writeln!(out, "Members without epoch {}: none", rot.new_epoch)?;
        } else {
            writeln!(
                out,
                "Members without epoch {} (need `join` and `provision`):",
                rot.new_epoch
            )?;
            for member in &rot.unwrapped_members {
                writeln!(out, "  {}", member.as_str())?;
            }
        }
        if rot.skipped.is_empty() {
            writeln!(out, "Skipped old-epoch wraps: none")?;
        } else {
            writeln!(
                out,
                "Skipped old-epoch wraps (notes sealed under these epochs may stay unreadable):"
            )?;
            for issue in &rot.skipped {
                writeln!(out, "  - {issue}")?;
            }
        }
    }

    writeln!(
        out,
        "\n==================== ACTION REQUIRED ========================\n\
         1. Keep the RECOVERY SEED YOU JUST ENTERED for this recovery --\n\
            it is now the FOUNDER's signing key, not a spent credential.\n\
            Set it as author_seed_hex (or HIPPIUS_MEM_AUTHOR_SEED_HEX) on\n\
            whichever machine will administer this team going forward.\n\
         2. Update founder_ss58 to {founder} (and HIPPIUS_MEM_FOUNDER_SS58,\n\
            wherever it is set) on EVERY teammate's machine, including\n\
            this one, and restart every member session before writing.\n\
         3. The previous founder is STILL on the roster until you remove\n\
            it with `hippius-mem remove <old_founder_ss58>` (revoke its\n\
            S3 sub-token first if the previous founder key may be exposed).\n\
         \n\
         Until steps 1 and 2 are done, publish-membership / rotate / remove\n\
         stay FROZEN, fail-closed by design: they require this machine's own\n\
         signing identity to match the manifest's founder, AND a\n\
         founder_ss58 pin that already agrees.\n\
         ==============================================================",
        founder = manifest.founder.as_str(),
    )?;
    out.flush()?;
    Ok(())
}

/// Run `members`: print the founder-signed membership of the configured team to
/// stdout, one SS58 address per line followed by the ML-DSA-65 fingerprint the
/// manifest commits to for that member, when it has one (or a note that the
/// team is open).
///
/// # Errors
///
/// Returns an error if the configuration cannot be loaded or
/// [`MemoryStore::members`] fails.
pub(crate) async fn members(args: &[String]) -> anyhow::Result<()> {
    use std::io::Write;

    if matches!(args, [arg] if is_help_flag(arg)) {
        return print_help(MEMBERS_USAGE);
    }
    reject_args("members", args)?;
    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let (_profile, store) = routed_store(&cfg).await?;
    let members = store.members().await?;
    // Write to the stdout handle directly: this is operator-facing output, but the
    // workspace denies the `print!` family; `writeln!` on the handle is allowed.
    let mut out = std::io::stdout();
    if members.is_empty() {
        let _ = writeln!(out, "(no membership manifest published — the team is open)");
    } else {
        // Each member's ML-DSA-65 fingerprint as the manifest commits to it,
        // for comparing with what that member's `join` printed.
        let manifest = store.membership_manifest().await?;
        for member in &members {
            match manifest
                .as_ref()
                .and_then(|manifest| manifest.member_pq_fingerprint(member))
            {
                Some(fingerprint) => {
                    let _ = writeln!(out, "{}  ml-dsa-65 {fingerprint}", member.as_str());
                }
                None => {
                    let _ = writeln!(out, "{}", member.as_str());
                }
            }
        }
    }
    Ok(())
}

/// Derive this machine's X25519 [`Identity`] directly from
/// `profile.author_seed_hex`.
///
/// Every command that publishes `_memberkeys/{ss58}` (`join`, `join --bundle`,
/// `upgrade`, `rotate`, `remove`) uses this identity so headless processes
/// (`hippius-mem serve`) can always unwrap rotated epochs from disk without
/// `HIPPIUS_MEM_MNEMONIC`.
///
/// # Errors
///
/// Returns an error if `profile.author_seed_hex` fails hex or sr25519
/// derivation.
pub(crate) fn seed_identity_for_profile(profile: &TeamProfile) -> anyhow::Result<Identity> {
    let seed = profile
        .author_seed()
        .context("decoding author_seed_hex failed")?;
    Identity::from_seed(seed, HIPPIUS_SS58_PREFIX)
        .context("deriving identity from author_seed_hex failed")
}

/// Resolve the ordered candidate [`Identity`] list used to unwrap rotated epoch
/// keys or share/adopt epoch keys for `profile`.
///
/// Always tries [`seed_identity_for_profile`] (`profile.author_seed_hex`) FIRST
/// so wraps addressed to this machine's `author_seed_hex` keep opening even
/// when an unrelated `HIPPIUS_MEM_MNEMONIC` is exported in the shell; when
/// `HIPPIUS_MEM_MNEMONIC` is set and non-empty, appends the BIP-39-derived
/// identity SECOND so legacy mnemonic-wrapped epochs still open too.
///
/// # Errors
///
/// Returns an error if `profile.author_seed_hex` fails derivation, or if
/// `HIPPIUS_MEM_MNEMONIC` is set (non-empty) and fails BIP-39 derivation.
pub(crate) fn unwrap_identities_for_profile(
    profile: &TeamProfile,
) -> anyhow::Result<Vec<Identity>> {
    let seed_identity = seed_identity_for_profile(profile)?;
    let mut identities = vec![seed_identity];
    if let Ok(raw) = std::env::var("HIPPIUS_MEM_MNEMONIC") {
        let mnemonic = Zeroizing::new(raw);
        if !mnemonic.trim().is_empty() {
            let legacy = derive_identity(&mnemonic, HIPPIUS_SS58_PREFIX)
                .context("deriving identity from HIPPIUS_MEM_MNEMONIC failed")?;
            if identities[0].x25519_public() != legacy.x25519_public() {
                identities.push(legacy);
            }
        }
    }
    Ok(identities)
}

/// WS-C: marker file (in the team's state directory) recording that the
/// session-start restore of this member's committed record already warned
/// about a failure, so later sessions log it at debug level.
const RESTORE_FAILED_MARKER: &str = "member-key-restore-failed";

/// WS-C: whether a failed session-start restore is the first since the last
/// success, recording it at `marker` when it is. With no state directory
/// every failure counts as the first (it warns, as before).
fn first_restore_failure(marker: Option<&std::path::Path>) -> bool {
    let Some(marker) = marker else {
        return true;
    };
    if marker.exists() {
        return false;
    }
    if let Some(dir) = marker.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(marker, b"");
    true
}

/// Best-effort: republish the member key the team manifest commits this
/// member to when an older record replaced it (see
/// [`MemoryStore::restore_committed_member_key`]), and add the ML-KEM-768 key
/// to this member's published member key
/// when a release before hybrid wraps published it without one (see
/// [`MemoryStore::upgrade_member_key`]). Logs and returns on any failure: a
/// member whose record stays classical still reads and writes; only the wraps
/// it receives stay X25519-only.
pub(crate) async fn upgrade_member_key_for_profile(store: &MemoryStore, profile: &TeamProfile) {
    let identities = match unwrap_identities_for_profile(profile) {
        Ok(identities) => identities,
        Err(err) => {
            tracing::debug!(
                error = %format!("{err:#}"),
                "could not derive this member's identities; not upgrading its member key"
            );
            return;
        }
    };
    // WS-C: first put back the record the manifest commits this member to,
    // when an older one replaced it in the bucket. A machine without write
    // access fails here at every session start, so only the first failure
    // since the last success warns (a marker in this team's state directory);
    // later ones log at debug. Never fails the session.
    let marker =
        crate::config::state_dir_for(&profile.name).map(|dir| dir.join(RESTORE_FAILED_MARKER));
    match store.restore_committed_member_key(&identities).await {
        Ok(_) => {
            if let Some(marker) = &marker {
                let _ = std::fs::remove_file(marker);
            }
        }
        Err(err) if first_restore_failure(marker.as_deref()) => {
            tracing::warn!(
                error = %err,
                team = %store.team(),
                "could not republish the member key the team manifest commits this member to; \
                 later failures are logged at debug level until it succeeds"
            );
        }
        Err(err) => {
            tracing::debug!(
                error = %err,
                team = %store.team(),
                "could not republish the member key the team manifest commits this member to \
                 (already reported)"
            );
        }
    }
    if let Err(err) = store.upgrade_member_key(&identities).await {
        tracing::warn!(
            error = %err,
            team = %store.team(),
            "could not publish this member's ML-KEM-768 key; run `hippius-mem join` to retry"
        );
    }
}

/// Best-effort (WS-C, CRY-02): warn when the live team manifest commits this
/// member to encryption keys this machine does not hold. The founder cannot
/// tell a genuine re-key from one planted in this member's name; this machine
/// can, because the committed keys are not its own. Silent on any lookup
/// failure: session start must not fail on it.
pub(crate) async fn warn_if_member_keys_not_committed(store: &MemoryStore, profile: &TeamProfile) {
    let Ok(identities) = unwrap_identities_for_profile(profile) else {
        return;
    };
    if let Ok(Some(mismatch)) = store.member_key_commitment_mismatch(&identities).await {
        tracing::warn!(team = %store.team(), "{mismatch}");
    }
}

/// Best-effort: load every team-key epoch `profile` can unwrap (via
/// [`unwrap_identities_for_profile`]) into `store`'s key-ring and advance its
/// write epoch to the newest key held.
pub(crate) async fn bootstrap_epochs_for_profile(
    store: &MemoryStore,
    profile: &TeamProfile,
    max_epoch: u64,
) {
    match unwrap_identities_for_profile(profile) {
        Ok(identities) => bootstrap_epochs_with_identities(store, &identities, max_epoch).await,
        // An unusable HIPPIUS_MEM_MNEMONIC must not cost the epochs
        // `author_seed_hex` opens on its own.
        Err(err) => match seed_identity_for_profile(profile) {
            Ok(seed) => {
                tracing::warn!(
                    error = %format!("{err:#}"),
                    "ignoring HIPPIUS_MEM_MNEMONIC; loading epoch keys with author_seed_hex only"
                );
                bootstrap_epochs_with_identities(store, &[seed], max_epoch).await;
            }
            Err(err) => tracing::warn!(
                error = %format!("{err:#}"),
                "could not derive unwrap identity for profile; skipping epoch-key bootstrap"
            ),
        },
    }
}

/// Best-effort: load every team-key epoch `mnemonic` can unwrap into `store`'s
/// key-ring and advance the write epoch to the newest key held.
///
/// Retained for callers that already hold an explicit `mnemonic` string;
/// profile-bound callers should prefer [`bootstrap_epochs_for_profile`].
#[cfg(test)]
pub(crate) async fn bootstrap_epochs(store: &MemoryStore, mnemonic: &str, max_epoch: u64) {
    let identity: Identity = match derive_identity(mnemonic, HIPPIUS_SS58_PREFIX) {
        Ok(identity) => identity,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "could not derive identity from HIPPIUS_MEM_MNEMONIC; skipping epoch-key bootstrap"
            );
            return;
        }
    };
    bootstrap_epochs_with_identities(store, std::slice::from_ref(&identity), max_epoch).await;
}

/// Best-effort: load every team-key epoch any candidate in `identities` can
/// unwrap into `store`'s key-ring (trying `identities` in order and skipping
/// epochs an earlier candidate already unlocked), then advance the write epoch
/// to the newest key the ring holds.
///
/// Non-fatal by contract: a fresh bucket or an un-provisioned epoch is logged
/// and skipped — the server still serves with its configured key-ring.
pub(crate) async fn bootstrap_epochs_with_identities(
    store: &MemoryStore,
    identities: &[Identity],
    max_epoch: u64,
) {
    if identities.is_empty() {
        return;
    }
    // Every epoch with a wrap addressed to this member, so a rotation reaches
    // this machine without anyone raising `max_epoch` first. Listed, not
    // walked as a range: rotations step over epochs another object holds, and
    // a planted wrap at a huge epoch then costs one GET instead of a walk.
    // `max_epoch` is the range tried when the listing fails.
    let epochs = match store.wrapped_epochs().await {
        Ok(epochs) => epochs,
        Err(err) => {
            tracing::warn!(
                error = %err,
                "could not list this member's wrapped keys; trying epochs up to max_epoch"
            );
            (0..=max_epoch).collect()
        }
    };
    let mut total_added = 0_usize;
    for (idx, identity) in identities.iter().enumerate() {
        let to_try: Vec<u64> = if idx == 0 {
            epochs.clone()
        } else {
            let held = store.held_epochs();
            epochs
                .iter()
                .copied()
                .filter(|epoch| !held.contains(epoch))
                .collect()
        };
        if to_try.is_empty() {
            break;
        }
        match store.bootstrap_epoch_keys(identity, &to_try).await {
            Ok(added) => total_added += added,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "epoch-key bootstrap failed for one identity; continuing with the others"
                );
                // Not a return or a break: a transient fault must not cost the
                // epochs only a later identity opens, and keys already loaded
                // still have to advance the write epoch below.
            }
        }
    }
    // Seal future writes under the newest epoch this member holds. Only
    // ever advances (never rolls back). A member who could not unwrap
    // the newest epoch has its writes refused (`EpochSuperseded`).
    if let Some(top) = store.highest_epoch()
        && top > store.current_epoch()
    {
        store.set_current_epoch(top);
        tracing::info!(
            epoch = top,
            "advanced the write epoch to the newest ring key"
        );
    }
    tracing::info!(
        added = total_added,
        tried = epochs.len(),
        "bootstrapped accessible epoch keys from the bucket"
    );
}

/// Name every member `provision` wrapped a key to (on an open team that is
/// every published member key, which anyone holding an invite's sub-token can
/// publish), and warn about published member keys that still hold no wrap of
/// the current epoch: the team's member list does not name them, or the team
/// is pinned with no member list, which wraps to nobody. Best effort.
pub(crate) async fn report_provisioned_members(
    store: &MemoryStore,
    provisioned: &hippius_mem_core::Provisioned,
    out: &mut (dyn std::io::Write + Send),
) {
    use std::io::Write as _;
    let newly: BTreeSet<&Ss58> = provisioned.written.iter().map(|(_, ss58)| ss58).collect();
    for member in newly {
        let _ = writeln!(out, "wrapped the team key to {}", member.as_str());
    }
    match store.members_without_wrap(store.current_epoch()).await {
        Ok(missing) if !missing.is_empty() => {
            let names: Vec<&str> = missing.iter().map(Ss58::as_str).collect();
            let _ = writeln!(
                std::io::stderr(),
                "warning: {} published member key(s) hold no team key yet ({}): the team's \
                 member list does not name them, or the founder is pinned and the team has no \
                 member list. To provision one, run `hippius-mem team add-member <ss58>` \
                 (see docs/TEAMS.md, \"Add a teammate\")",
                names.len(),
                names.join(", ")
            );
        }
        Ok(_) => {}
        Err(err) => tracing::warn!(
            error = %err,
            "could not check which member keys hold no team key"
        ),
    }
}

/// Best-effort: warn when the team's founder provisioned an epoch newer than
/// the one `store` seals under, so this process neither reads the notes
/// sealed under it nor writes (its writes are refused with
/// [`MemError::EpochSuperseded`]).
///
/// Needs no identity, only the `_keys/` listing (and a wrap GET when it names a
/// newer epoch). A lookup failure is silent: the write path reports its own.
pub(crate) async fn warn_if_epoch_superseded(store: &MemoryStore) {
    let sealing = store.current_epoch();
    if let Ok(Some(newest)) = store.newest_provisioned_epoch(sealing).await {
        let team = store.team();
        tracing::warn!(
            sealing,
            newest,
            "team {team} rotated its key to epoch {newest}, and this process holds keys only up \
             to epoch {sealing}: notes sealed under the newer key stay unreadable here and writes \
             are refused; restart this process (with HIPPIUS_MEM_MNEMONIC set if this machine's \
             member key was published with one), or run `hippius-mem doctor` to check why epoch \
             {newest} did not load — if this machine has never joined and holds no wrap for epoch \
             {newest}, run `hippius-mem join` and ask the founder to run `hippius-mem provision` \
             (if a mnemonic was lost, re-key with `hippius-mem join --replace-key`, give the \
             founder the new key fingerprint `hippius-mem doctor` shows, and ask them to run \
             `hippius-mem provision --accept-rekey <your address>`, which wraps the epochs \
             they hold to the new keys; they run `hippius-mem rotate` too if the old keys may \
             be in someone else's hands)"
        );
    }
}

/// Usage line shared by every `admin quarantine` refusal and `--help`.
const QUARANTINE_USAGE: &str =
    "Usage: hippius-mem admin quarantine [--json | --remove <object-key> [--yes]]";

/// Usage line for `admin resign-anchors`.
const RESIGN_ANCHORS_USAGE: &str = "Usage: hippius-mem admin resign-anchors\n\n\
     Re-sign this author's legacy unsigned anchor records in place.";

/// Usage line for `admin keycheck`.
const KEYCHECK_USAGE: &str = "Usage: hippius-mem admin keycheck publish [--replace]";

/// Usage line for `admin share-epoch-keys`.
const SHARE_EPOCH_KEYS_USAGE: &str = "Usage: hippius-mem admin share-epoch-keys [--roster-code <code|none>]\n\n\
     Share epoch keys this machine holds that the founder holds no wrap of.";

/// Usage line for the `admin` namespace router, naming every subcommand.
const ADMIN_USAGE: &str = "Usage: hippius-mem admin quarantine [--json | --remove <object-key> [--yes]] | admin \
     resign-anchors | admin keycheck publish [--replace] | admin share-epoch-keys [--roster-code \
     <code|none>] | admin roster show [--json] | confirm <code|none> | restore [--yes] | reset --yes | \
     admin rekey [--status [--json] | --finish [--confirm]] [--roster-code <code|none>] | admin reseal | \
     admin repair-lifecycle --member <ss58> [--note <mem_id>]...";

/// Run `admin <subcommand>`: the operator-maintenance namespace — `quarantine`
/// (persistent op-log quarantine inspection and safety-railed remediation),
/// `resign-anchors` (re-sign this author's own legacy unsigned anchor records
/// so the strict-mode readiness gauge can reach 0), `keycheck` (publish
/// per-epoch team-key checks), `share-epoch-keys` (share epoch keys the
/// founder lacks), and `roster` (inspect, confirm, restore, or reset this
/// machine's local confirmed roster history).
///
/// # Errors
///
/// Returns an error if no subcommand or an unknown subcommand is given, or if
/// the dispatched maintenance subcommand fails.
pub(crate) async fn admin(args: &[String]) -> anyhow::Result<()> {
    match args.split_first() {
        Some((sub, rest)) => match sub.as_str() {
            sub if is_help_flag(sub) => print_help(ADMIN_USAGE),
            "quarantine" => quarantine(rest).await,
            "resign-anchors" => resign_anchors(rest).await,
            "keycheck" => keycheck(rest).await,
            "share-epoch-keys" => share_epoch_keys(rest).await,
            "repair-lifecycle" => repair_lifecycle(rest).await,
            "rekey" => crate::rekey_cmd::rekey(rest).await,
            "reseal" => crate::rekey_cmd::reseal(rest).await,
            "roster" => crate::admin_roster::run(rest).await,
            other => {
                let name = crate::cli::scrub_flag_value(other);
                bail!("unknown admin subcommand `{name}`; {ADMIN_USAGE}")
            }
        },
        None => bail!("admin requires a subcommand; {ADMIN_USAGE}"),
    }
}

/// Parsed `admin share-epoch-keys` options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ShareEpochKeysOptions {
    roster_code: Option<RosterCodeInput>,
}

fn parse_share_epoch_keys_options(
    args: &[String],
) -> anyhow::Result<Option<ShareEpochKeysOptions>> {
    let mut roster_code = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if is_help_flag(arg) {
            return Ok(None);
        }
        if parse_roster_code_flag(arg, &mut iter, &mut roster_code)? {
            continue;
        }
        let flag = scrub_flag_value(arg);
        bail!(
            "unknown `admin share-epoch-keys` argument `{flag}`; usage: admin share-epoch-keys \
             [--roster-code <code|none>]"
        );
    }
    Ok(Some(ShareEpochKeysOptions { roster_code }))
}

/// Run `admin share-epoch-keys`: as a member, give the founder what it needs
/// to load every epoch key it holds no wrap of (see
/// [`MemoryStore::share_epoch_keys`]), then tell the operator the founder's next
/// step.
///
/// The repair for an epoch minted by a founder that had no member key yet.
/// The founder opens its own founder-signed wrap with what this sends, so it
/// trusts no member for the key itself. Uses [`unwrap_identities_for_profile`]
/// (`author_seed_hex` first, plus `HIPPIUS_MEM_MNEMONIC` when set).
///
/// # Errors
///
/// Stray arguments, a local trial vault, an identity that cannot be derived, a
/// store that cannot be built, a team without a manifest, a founder without a
/// member key, an epoch the founder lacks whose wrap here could not be shared,
/// or a failed read or write.
async fn share_epoch_keys(args: &[String]) -> anyhow::Result<()> {
    use std::io::Write;

    let Some(opts) = parse_share_epoch_keys_options(args)? else {
        return print_help(SHARE_EPOCH_KEYS_USAGE);
    };
    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let (profile, store) = routed_store(&cfg).await?;
    crate::config::require_s3(&profile, "admin share-epoch-keys")?;
    let identities = unwrap_identities_for_profile(&profile)?;

    let mut session = store.begin_admin_session().await?;
    let _ = session.confirm_for_command(opts.roster_code).await?;

    let first = session.share_epoch_keys(&identities[0]).await?;
    let mut shared_set: BTreeSet<u64> = first.shared.into_iter().collect();
    let mut skipped_set: BTreeSet<u64> = first.skipped.into_iter().collect();
    // Held until the epochs already shared are reported: those shares are
    // written, and the founder's `provision` can use them.
    let mut extra_error = None;
    for extra in &identities[1..] {
        if skipped_set.is_empty() {
            break;
        }
        match session.share_epoch_keys(extra).await {
            Ok(KeyShares { shared, .. }) => {
                for epoch in shared {
                    skipped_set.remove(&epoch);
                    shared_set.insert(epoch);
                }
            }
            Err(err) => {
                extra_error = Some(err);
                break;
            }
        }
    }
    let shared: Vec<u64> = shared_set.into_iter().collect();
    let skipped: Vec<u64> = skipped_set.into_iter().collect();
    let list = |epochs: &[u64]| {
        epochs
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    if !shared.is_empty() {
        let _ = writeln!(
            std::io::stdout(),
            "shared the key of epoch {} with the founder; the founder now runs \
             `hippius-mem provision`, which loads and wraps it",
            list(&shared)
        );
    }
    if let Some(err) = extra_error {
        return Err(anyhow::Error::new(err).context(format!(
            "sharing epoch {} with HIPPIUS_MEM_MNEMONIC failed",
            list(&skipped)
        )));
    }
    if !skipped.is_empty() {
        bail!(
            "could not share epoch {}: this machine's wrap of it is not one the founder or the \
             recovery key signed, does not open with this machine's identity, or does not match \
             this machine's currently published member key (the warnings above say which). When \
             every member's wrap of an epoch was replaced by one no reader accepts (a member's \
             `provision` before 0.8.1 did that), no member can share it and the epoch cannot be \
             recovered; see docs/TEAMS.md, \"Repair an epoch the founder cannot read\"",
            list(&skipped)
        );
    }
    if shared.is_empty() {
        let _ = writeln!(
            std::io::stdout(),
            "the founder already holds a wrap of every epoch this machine holds; nothing to share"
        );
    }
    Ok(())
}

/// Run `admin keycheck publish [--replace]`: publish this machine's team-key
/// check for every epoch it holds a key for (the configured key, plus any
/// rotated epochs unwrapped via [`bootstrap_epochs_for_profile`]).
///
/// For a team that predates the check, run once from the founder's machine:
/// on an epoch with no notes the probe below cannot tell a wrong key, so a
/// member with a mistyped key would publish a check that refuses the rest of
/// the team. Without
/// `--replace` an existing check is never overwritten, so a wrong one is
/// reported and the command fails. `--replace` overwrites it: the recovery
/// for a wrong or unusable check, and a decision that this machine's key IS
/// the team's, since every client with another key is refused afterwards.
/// Either way, an epoch whose oldest notes this machine's key mostly fails to
/// open is not published, and the command fails; an epoch with no notes is
/// published.
///
/// # Errors
///
/// A usage error, a store that cannot be built, a failed read or write, an
/// epoch whose published check is another key's (without `--replace`), or an
/// epoch whose notes this machine's key does not open.
async fn keycheck(args: &[String]) -> anyhow::Result<()> {
    let Some(mode) = parse_keycheck_args(args)? else {
        return print_help(KEYCHECK_USAGE);
    };

    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let (profile, store) = routed_store(&cfg).await?;
    bootstrap_epochs_for_profile(&store, &profile, cfg.max_epoch).await;

    let unpublished = publish_key_checks(&store, mode).await?;
    let problems = keycheck_problems(&unpublished);
    if !problems.is_empty() {
        bail!("{}", problems.join("; "));
    }
    Ok(())
}

/// Parse `admin keycheck`'s arguments: `publish`, optionally `--replace`, or
/// `-h` / `--help` (`Ok(None)`).
///
/// # Errors
///
/// A usage error for anything else, before any configuration is read.
fn parse_keycheck_args(args: &[String]) -> anyhow::Result<Option<PublishKeyCheck>> {
    match args {
        [flag] if is_help_flag(flag) => Ok(None),
        [verb, flag] if verb == "publish" && is_help_flag(flag) => Ok(None),
        [verb] if verb == "publish" => Ok(Some(PublishKeyCheck::IfAbsent)),
        [verb, flag] if verb == "publish" && flag == "--replace" => {
            Ok(Some(PublishKeyCheck::Replace))
        }
        _ => bail!("{KEYCHECK_USAGE}"),
    }
}

/// The epochs [`publish_key_checks`] published nothing for, by reason.
#[derive(Debug, Default)]
pub(crate) struct Unpublished {
    /// The team's check is another key's, or cannot be read.
    pub(crate) other_check: Vec<u64>,
    /// This machine's key fails to open most of the epoch's oldest notes.
    pub(crate) key_fails_on_notes: Vec<u64>,
}

/// Publish this store's key check for every epoch it holds a key for, logging
/// each outcome, and return the epochs it published nothing for.
///
/// # Errors
///
/// Whatever [`MemoryStore::publish_team_key_check`] reports.
pub(crate) async fn publish_key_checks(
    store: &MemoryStore,
    mode: PublishKeyCheck,
) -> anyhow::Result<Unpublished> {
    let mut unpublished = Unpublished::default();
    for epoch in store.held_epochs() {
        match store
            .publish_team_key_check(epoch, mode)
            .await
            .with_context(|| format!("publishing the team-key check for epoch {epoch} failed"))?
        {
            KeyCheckPublished::Published {
                create_only: Some(CreateOnly::Enforced),
            } => tracing::info!(epoch, "published the team-key check"),
            KeyCheckPublished::Published { create_only: None } => {
                tracing::info!(epoch, "replaced the team-key check with this key's");
            }
            KeyCheckPublished::Published {
                create_only: Some(CreateOnly::NotEnforced),
            } => tracing::warn!(
                epoch,
                "published the team-key check, but the storage gateway does not enforce \
                 create-only writes, so a publisher with another key at the same moment could \
                 have overwritten it or been overwritten; run `hippius-mem doctor` from both \
                 machines to confirm"
            ),
            KeyCheckPublished::AlreadyPublished => {
                tracing::info!(epoch, "the team-key check is already this key's");
            }
            KeyCheckPublished::Refused => unpublished.other_check.push(epoch),
            KeyCheckPublished::KeyFailsOnNotes => unpublished.key_fails_on_notes.push(epoch),
        }
    }
    Ok(unpublished)
}

/// Best-effort: publish this machine's `MemberKey` derived from
/// `profile.author_seed_hex` (the upgrader of a solo trial vault, who becomes
/// the S3 team's founder) when no verified member key is published yet, so an
/// upgraded vault carries the founder's machine `MemberKey` on S3 before any
/// member onboarding or key rotation. Never replaces a different published
/// member key (`MemoryStore::join_as_member` refuses with `MemberKeyMismatch`).
pub(crate) async fn publish_founder_member_key(store: &MemoryStore, profile: &TeamProfile) {
    let identity = match seed_identity_for_profile(profile) {
        Ok(identity) => identity,
        Err(err) => {
            tracing::warn!(
                error = %format!("{err:#}"),
                "could not derive founder member key from author_seed_hex; run `hippius-mem join`"
            );
            return;
        }
    };
    if let Err(err) = store.join_as_member(&identity).await {
        tracing::warn!(
            error = %err,
            "could not publish the founder's member key during upgrade; run `hippius-mem join`"
        );
    }
}

/// Publish the team-key check of every epoch `store` holds a key for where
/// none exists, from a machine that holds the team's keys by construction (the
/// founder's `provision`, or `upgrade` of the vault's only user). A check that
/// disagrees is reported, never replaced. Best effort: every failure is a
/// warning naming `admin keycheck publish`.
pub(crate) async fn publish_founder_key_checks(store: &MemoryStore) {
    match publish_key_checks(store, PublishKeyCheck::IfAbsent).await {
        Ok(unpublished) => {
            for (epochs, message) in provision_unpublished_warnings(&unpublished) {
                tracing::warn!(epochs = ?epochs, "{message}");
            }
        }
        Err(err) => tracing::warn!(
            error = %format!("{err:#}"),
            "could not publish the team-key check; run `hippius-mem admin keycheck publish`"
        ),
    }
}

/// Warning lines `provision` emits for epochs it published no check for.
/// Extracted so a unit test can pin the empty/non-empty conditions without
/// loading a configured store.
fn provision_unpublished_warnings(unpublished: &Unpublished) -> Vec<(Vec<u64>, String)> {
    let mut warnings = Vec::new();
    if !unpublished.other_check.is_empty() {
        warnings.push((
            unpublished.other_check.clone(),
            String::from(
                "the team's published key check for these epochs is not this founder's key; \
                 if this machine's key is the team's, run `hippius-mem admin keycheck \
                 publish --replace`",
            ),
        ));
    }
    if !unpublished.key_fails_on_notes.is_empty() {
        warnings.push((
            unpublished.key_fails_on_notes.clone(),
            String::from(
                "no team-key check was published for these epochs: this founder's key opens \
                 fewer than half of their oldest notes it tried; run `hippius-mem doctor`",
            ),
        ));
    }
    warnings
}

/// Error messages `admin keycheck publish` returns for epochs it published
/// nothing for. Extracted so a unit test can pin the empty/non-empty conditions
/// without loading a configured store.
fn keycheck_problems(unpublished: &Unpublished) -> Vec<String> {
    let mut problems = Vec::new();
    if !unpublished.key_fails_on_notes.is_empty() {
        problems.push(format!(
            "this machine's team key opens fewer than half of the oldest notes of epoch(s) {:?} \
             it tried, so it is probably not the team's key, and publishing it would refuse the \
             clients whose key those notes were sealed under; nothing was published for them. \
             Fix team_key_hex (or HIPPIUS_MEM_TEAM_KEY_HEX, which overrides it when set) and run \
             `hippius-mem doctor`, or publish from a machine whose key opens the team's notes. \
             If this machine's key is the team's and those notes were sealed under another key, \
             the founder's `hippius-mem rotate` moves the team to a new epoch, whose check is \
             published",
            unpublished.key_fails_on_notes
        ));
    }
    if !unpublished.other_check.is_empty() {
        problems.push(format!(
            "the team's published key check for epoch(s) {:?} is another key's (or cannot be \
             read), so it was left alone; if this machine's key is the team's, rerun with \
             --replace, and otherwise fix team_key_hex",
            unpublished.other_check
        ));
    }
    problems
}

/// Run `admin resign-anchors`: re-sign THIS author's own legacy (unsigned)
/// anchor records in place, so `reconcile`'s `unsigned_anchor_records`
/// readiness gauge can actually reach 0 and `require_signed_anchors` becomes
/// safely enableable for a team with pre-signing history.
///
/// Thin wrapper over [`MemoryStore::resign_anchor_records`], which holds the
/// whole semantics: only this author's records are touched (each member runs
/// this themselves — only they hold the attesting signer), a record is
/// rewritten at its SAME key as a byte-superset (the legacy layout plus the
/// `sig` field), tampered records are skipped-and-warned rather than
/// laundered, and every resigned record is verified to read back validly
/// signed before the run reports success.
///
/// Output is counts only, via `tracing` like the rest of this module —
/// nothing secret crosses stdout/stderr. Like `quarantine`, this deliberately
/// skips [`bootstrap_epochs`]: nothing here decrypts a note, so no mnemonic
/// or epoch key is needed.
async fn resign_anchors(args: &[String]) -> anyhow::Result<()> {
    if matches!(args, [arg] if is_help_flag(arg)) {
        return print_help(RESIGN_ANCHORS_USAGE);
    }
    reject_args("admin resign-anchors", args)?;

    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let (_profile, store) = routed_store(&cfg).await?;
    let report = store.resign_anchor_records().await?;

    tracing::info!(
        resigned = report.resigned,
        already_signed = report.already_signed,
        invalid_skipped = report.invalid_skipped,
        other_author = report.other_author,
        team = %store.team(),
        "re-signed this author's legacy anchor records (every resigned record verified \
         to read back validly signed)"
    );
    if report.invalid_skipped > 0 {
        tracing::warn!(
            invalid_skipped = report.invalid_skipped,
            "some of this author's records carry signatures that do NOT verify — that is \
             tamper, and re-signing would launder it, so they were left untouched; \
             investigate the bucket before enabling require_signed_anchors"
        );
    }
    if report.other_author > 0 {
        tracing::info!(
            other_author = report.other_author,
            "records by other authors were skipped: each member runs `admin resign-anchors` \
             themselves (only they hold their signer); watch `reconcile`'s \
             unsigned_anchor_records reach 0 before enabling require_signed_anchors"
        );
    }
    Ok(())
}

/// Parsed `admin quarantine` arguments.
#[derive(Debug)]
struct QuarantineArgs {
    /// The op object key to delete, or `None` for a bare inspection.
    remove: Option<String>,
    /// Whether the delete is confirmed; without it `--remove` is a dry-run.
    yes: bool,
    /// Print the inspection as JSON on stdout.
    json: bool,
}

/// Parse `admin quarantine`'s arguments: an optional `--remove <object-key>`
/// plus an optional `--yes` confirming it.
///
/// `--yes` without `--remove` is refused — it confirms nothing, and silently
/// accepting it would train operators to type `--yes` reflexively. Every
/// refusal fires BEFORE any store/S3 operation runs, the same loud-failure
/// rule the other parsers in this module follow.
fn parse_quarantine_args(args: &[String]) -> anyhow::Result<Option<QuarantineArgs>> {
    let mut remove = None;
    let mut yes = false;
    let mut json = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if is_help_flag(arg) {
            return Ok(None);
        }
        if let Some(val) = non_flag_value(arg, &mut iter, "--remove")? {
            remove = Some(val);
            continue;
        }
        match arg.as_str() {
            "--yes" => yes = true,
            "--json" => json = true,
            other => {
                let flag = scrub_flag_value(other);
                bail!("unknown quarantine argument `{flag}`; {QUARANTINE_USAGE}");
            }
        }
    }
    if yes && remove.is_none() {
        bail!("--yes only confirms --remove <object-key>; {QUARANTINE_USAGE}");
    }
    if json && remove.is_some() {
        bail!("--json is for the inspection, not --remove; {QUARANTINE_USAGE}");
    }
    Ok(Some(QuarantineArgs { remove, yes, json }))
}

/// Run `admin quarantine`: inspect a persistent op-log quarantine, or —
/// with `--remove <object-key> --yes` — delete exactly one fork-losing op
/// object behind the core's safety rails.
///
/// Everything printed is SIGNED PLAINTEXT op metadata (authors, object keys,
/// lamports, op ids, hashes) — ops never carry note content, so the report
/// crosses no privacy boundary; output goes through `tracing` like the rest
/// of this module. Like `gc`, this deliberately skips
/// [`bootstrap_epochs`]: nothing here decrypts a note, so no mnemonic or
/// epoch key is needed for a complete view.
async fn quarantine(args: &[String]) -> anyhow::Result<()> {
    let Some(parsed) = parse_quarantine_args(args)? else {
        return print_help(QUARANTINE_USAGE);
    };

    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let (_profile, store) = routed_store(&cfg).await?;

    match parsed.remove {
        None if parsed.json => print_quarantine_json(&store).await,
        None => inspect_and_report(&store).await,
        Some(object_key) => remove_with_plan(&store, &object_key, parsed.yes).await,
    }
}

/// `admin quarantine --json`: the inspection as one JSON object, whose
/// `authors` is empty when every author's chain is whole.
async fn print_quarantine_json(store: &MemoryStore) -> anyhow::Result<()> {
    let authors: Vec<_> = store
        .inspect_quarantine()
        .await?
        .iter()
        .map(author_json)
        .collect();
    crate::cli::print_json(&serde_json::json!({ "authors": authors }))
}

/// What [`report_author`] prints, as JSON.
fn author_json(detail: &QuarantinedAuthorDetail) -> serde_json::Value {
    let dropped: Vec<_> = detail
        .dropped
        .iter()
        .map(|dropped| {
            serde_json::json!({
                "object_key": dropped.object_key,
                "lamport": dropped.lamport,
                "op_id": dropped.op_id.to_string(),
                "op_hash": dropped.op_hash.to_hex(),
                "prev_op_hash": dropped.prev_op_hash.to_hex(),
                "class": dropped.class.to_string(),
                "removable": removable(dropped),
            })
        })
        .collect();
    serde_json::json!({
        "author": detail.author.as_str(),
        "classification": detail.classification.to_string(),
        "surviving_ops": detail.surviving_ops,
        "surviving_tip": detail.surviving_tip.as_ref().map(|tip| {
            serde_json::json!({
                "object_key": tip.object_key,
                "lamport": tip.lamport,
                "op_id": tip.op_id.to_string(),
                "op_hash": tip.op_hash.to_hex(),
            })
        }),
        "dropped": dropped,
    })
}

/// Whether the core would let `--remove` delete `dropped`.
fn removable(dropped: &DroppedOp) -> bool {
    dropped.class == DropClass::ForkLoser && !dropped.has_listed_children
}

/// The bare `admin quarantine` inspection: print the classified report, or
/// "no quarantine" when every author's chain is whole.
async fn inspect_and_report(store: &MemoryStore) -> anyhow::Result<()> {
    let details = store.inspect_quarantine().await?;
    if details.is_empty() {
        tracing::info!("no quarantine: every author's op-log chain is whole");
        return Ok(());
    }
    for detail in &details {
        report_author(detail);
    }
    tracing::info!(
        "next step: `admin quarantine --remove <object-key> --yes` deletes ONE removable \
         (fork-losing, leaf) object; gap-classified drops are honest writes whose \
         predecessor is missing and are never removable — restore the missing object, \
         or wait if the listing is merely lagging. A fork loser can be another \
         same-identity machine's un-synced honest writes; the removal plan warns \
         about that (and about permanence) before --yes"
    );
    Ok(())
}

/// Print one quarantined author's classified report: what survives, then
/// every dropped op with enough coordinates to name exactly one bucket
/// object.
fn report_author(detail: &QuarantinedAuthorDetail) {
    if let Some(tip) = &detail.surviving_tip {
        tracing::info!(
            author = %detail.author.as_str(),
            classification = %detail.classification,
            surviving_ops = detail.surviving_ops,
            tip_object_key = %tip.object_key,
            tip_lamport = tip.lamport,
            tip_op_id = %tip.op_id,
            tip_op_hash = %tip.op_hash.to_hex(),
            "quarantined author — the surviving chain keeps this tip"
        );
    } else {
        tracing::warn!(
            author = %detail.author.as_str(),
            classification = %detail.classification,
            "quarantined author with NO surviving genesis-rooted ops (the chain root \
             itself is absent from the listing)"
        );
    }
    for dropped in &detail.dropped {
        tracing::info!(
            author = %detail.author.as_str(),
            object_key = %dropped.object_key,
            lamport = dropped.lamport,
            op_id = %dropped.op_id,
            op_hash = %dropped.op_hash.to_hex(),
            prev_op_hash = %dropped.prev_op_hash.to_hex(),
            class = %dropped.class,
            removable = removable(dropped),
            "dropped op"
        );
    }
}

/// Plan-output warning for a gap-classified drop: the core rails WILL refuse
/// its removal, and the plan says so instead of reading as an endorsement.
const GAP_DROP_WARNING: &str = "this drop is gap-classified: removal WILL refuse — it is an honest signed \
     write whose predecessor object is missing, and deleting it destroys real \
     data without healing the gap";

/// Plan-output warning for a fork loser that still has listed successors: the
/// leaf-first rail WILL refuse it until the branch below it is removed.
const NON_LEAF_WARNING: &str = "this fork loser still has listed successors: removal WILL refuse — delete \
     the branch leaf-first (the dropped ops marked removable)";

/// Plan-output warning printed for EVERY fork loser, before `--yes` is acted
/// on. Honesty the classification cannot provide mechanically: "fork loser"
/// only proves the branch lost convergence over THIS listing — it cannot say
/// who wrote it. Two machines writing under one identity is routine
/// (MCP registration is user-global), and an un-synced machine's genuine
/// writes lose the branch selection exactly like a planted fork.
const FORK_LOSER_PERMANENCE_WARNING: &str = "before --yes: a fork-losing branch can be UN-SYNCED HONEST WRITES from \
     another machine writing under this same identity — no read of the bucket \
     can tell that apart from a planted fork. Confirm every machine using this \
     identity has synced (or the lost writes were re-issued) before deleting; \
     deletion is permanent (the op object now, and eventually the note \
     ciphertext it names, once gc finds that blob unreferenced)";

/// The honesty warnings the removal plan prints for one dropped op — pure, so
/// a unit test pins the plan's warning selection without a store or a tracing
/// capture.
///
/// Every fork loser carries [`FORK_LOSER_PERMANENCE_WARNING`], leaf or not:
/// a non-leaf is refused THIS run, but the operator dismantling the branch
/// leaf-first is on their way to deleting it, so the permanence warning must
/// not wait for the final step.
fn plan_warnings(class: DropClass, has_listed_children: bool) -> Vec<&'static str> {
    match class {
        DropClass::GapOrphan => vec![GAP_DROP_WARNING],
        DropClass::ForkLoser if has_listed_children => {
            vec![NON_LEAF_WARNING, FORK_LOSER_PERMANENCE_WARNING]
        }
        DropClass::ForkLoser => vec![FORK_LOSER_PERMANENCE_WARNING],
    }
}

/// The `--remove` flow: print exactly what would be removed and what
/// survives, then — only with `--yes` — delete it through the core rails and
/// report whether the author's chain is whole again.
///
/// Without `--yes` this is a clearly-labeled dry-run: the plan prints and
/// nothing is touched. The plan lookup here is presentation only; the
/// authoritative decision is [`MemoryStore::remove_quarantined_op`]'s own
/// double-read (so even a stale plan can never cause a wrong delete — the
/// core path re-fetches and re-verifies the candidate on each of its own
/// reads regardless of what this plan read cached).
async fn remove_with_plan(store: &MemoryStore, object_key: &str, yes: bool) -> anyhow::Result<()> {
    let details = store.inspect_quarantine().await?;
    let planned = details.iter().find_map(|detail| {
        detail
            .dropped
            .iter()
            .find(|dropped| dropped.object_key == object_key)
            .map(|dropped| (detail, dropped))
    });
    let Some((detail, dropped)) = planned else {
        bail!(
            "{object_key} is not among the dropped ops of the current verified read — \
             nothing was deleted. Run `admin quarantine` (no flags) to list the \
             removable objects"
        );
    };

    tracing::info!(
        author = %detail.author.as_str(),
        object_key = %dropped.object_key,
        lamport = dropped.lamport,
        op_id = %dropped.op_id,
        op_hash = %dropped.op_hash.to_hex(),
        prev_op_hash = %dropped.prev_op_hash.to_hex(),
        class = %dropped.class,
        "removal plan: this op object would be deleted"
    );
    report_author(detail);
    // An honest plan warns when the core rails are going to refuse, and warns
    // about permanence/provenance before a delete the rails will allow —
    // instead of letting the dry-run read as an endorsement. The selection
    // lives in `plan_warnings` so a test pins it.
    for warning in plan_warnings(dropped.class, dropped.has_listed_children) {
        tracing::warn!("{warning}");
    }

    if !yes {
        tracing::info!(
            "DRY-RUN: nothing was deleted; re-run with --yes to remove the object above"
        );
        return Ok(());
    }

    let removal = store.remove_quarantined_op(object_key).await?;
    if removal.author_chain_whole {
        tracing::info!(
            author = %removal.author.as_str(),
            object_key = %removal.removed.object_key,
            "removed the op object; the author's chain now reads WHOLE"
        );
    } else {
        tracing::warn!(
            author = %removal.author.as_str(),
            object_key = %removal.removed.object_key,
            remaining_dropped_ops = removal.remaining_dropped_ops,
            "removed the op object, but the author is still quarantined — run \
             `admin quarantine` again and remove the next leaf"
        );
    }
    Ok(())
}

/// Refuse stray arguments on a no-argument subcommand.
///
/// A typo or a flag meant for another command (`provision --members ...`,
/// `members --help`) must fail loudly BEFORE the real store/S3 operation runs,
/// not be silently discarded — the same loud-failure rule
/// [`parse_publish_membership_options`] and the dashboard's `parse_args` follow.
fn reject_args(subcommand: &str, args: &[String]) -> anyhow::Result<()> {
    if let Some(first) = args.first() {
        let flag = scrub_flag_value(first);
        bail!("`{subcommand}` takes no arguments (got `{flag}`)");
    }
    Ok(())
}

/// Match `--roster-code <code|none>` or `--roster-code=<code|none>`, parsing
/// strictly and refusing duplicates.
pub(crate) fn parse_roster_code_flag<'a>(
    arg: &'a str,
    iter: &mut impl Iterator<Item = &'a String>,
    slot: &mut Option<RosterCodeInput>,
) -> anyhow::Result<bool> {
    let Some(raw) = non_flag_value(arg, iter, "--roster-code")? else {
        return Ok(false);
    };
    if slot.is_some() {
        bail!("--roster-code may only be passed once");
    }
    *slot = Some(RosterCodeInput::parse(&raw)?);
    Ok(true)
}

/// Parsed `publish-membership` options.
#[derive(Debug, PartialEq, Eq)]
struct PublishMembershipOptions {
    members: BTreeSet<Ss58>,
    roster_code: Option<RosterCodeInput>,
    lifecycle: LifecycleChoice,
}

/// Parse `publish-membership`'s arguments into the validated member set and
/// optional roster code, or `Ok(None)` when `-h` / `--help` was requested.
fn parse_publish_membership_options(
    args: &[String],
) -> anyhow::Result<Option<PublishMembershipOptions>> {
    let mut members_csv = None;
    let mut roster_code = None;
    let mut lifecycle = LifecycleFlags::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if is_help_flag(arg) {
            return Ok(None);
        }
        if let Some(val) = non_flag_value(arg, &mut iter, "--members")? {
            members_csv = Some(val);
            continue;
        }
        if parse_roster_code_flag(arg, &mut iter, &mut roster_code)? {
            continue;
        }
        if lifecycle.take(arg, &mut iter)? {
            continue;
        }
        let flag = scrub_flag_value(arg);
        bail!(
            "unknown publish-membership argument `{flag}`; usage: \
             publish-membership --members <ss58,ss58,...> [--roster-code <code|none>] \
             {LIFECYCLE_FLAGS_USAGE}"
        );
    }
    let csv = members_csv.context("publish-membership requires --members <ss58,ss58,...>")?;
    Ok(Some(PublishMembershipOptions {
        members: parse_members(&csv)?,
        roster_code,
        lifecycle: lifecycle.finish()?,
    }))
}

#[cfg(test)]
fn parse_publish_membership_args(args: &[String]) -> anyhow::Result<Option<BTreeSet<Ss58>>> {
    Ok(parse_publish_membership_options(args)?.map(|opts| opts.members))
}

/// Parsed `rotate` command arguments.
#[derive(Debug, PartialEq, Eq)]
enum RotateOptions {
    /// Print usage (`-h` / `--help`).
    Help,
    /// Run rotation, optionally publishing a shrunk membership roster first.
    Run {
        members: Option<BTreeSet<Ss58>>,
        roster_code: Option<RosterCodeInput>,
        require_hybrid: bool,
        lifecycle: LifecycleChoice,
    },
}

fn parse_rotate_options(args: &[String]) -> anyhow::Result<RotateOptions> {
    let mut members_csv = None;
    let mut roster_code = None;
    let mut require_hybrid = false;
    let mut lifecycle = LifecycleFlags::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if is_help_flag(arg) {
            return Ok(RotateOptions::Help);
        }
        if arg == "--require-hybrid" {
            require_hybrid = true;
            continue;
        }
        if let Some(val) = non_flag_value(arg, &mut iter, "--members")? {
            members_csv = Some(val);
            continue;
        }
        if parse_roster_code_flag(arg, &mut iter, &mut roster_code)? {
            continue;
        }
        if lifecycle.take(arg, &mut iter)? {
            continue;
        }
        let flag = scrub_flag_value(arg);
        bail!(
            "unknown rotate argument `{flag}`; usage: rotate [--members <ss58,ss58,...>] \
             [--require-hybrid] [--roster-code <code|none>] {LIFECYCLE_FLAGS_USAGE}"
        );
    }
    let lifecycle = lifecycle.finish()?;
    ensure!(
        members_csv.is_some() || lifecycle == LifecycleChoice::Unset,
        "--carry-lifecycle, --no-carry and --exclude-note go with --members"
    );
    Ok(RotateOptions::Run {
        members: members_csv.map(|csv| parse_members(&csv)).transpose()?,
        roster_code,
        require_hybrid,
        lifecycle,
    })
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
enum RotateArgs {
    Help,
    Run(Option<BTreeSet<Ss58>>),
}

#[cfg(test)]
fn parse_rotate_args(args: &[String]) -> anyhow::Result<RotateArgs> {
    Ok(match parse_rotate_options(args)? {
        RotateOptions::Help => RotateArgs::Help,
        RotateOptions::Run { members, .. } => RotateArgs::Run(members),
    })
}

/// Parsed `remove` command options.
#[derive(Debug, PartialEq, Eq)]
struct RemoveOptions {
    target: Ss58,
    roster_code: Option<RosterCodeInput>,
    lifecycle: LifecycleChoice,
}

/// Parse `remove`'s arguments: `Ok(None)` for `-h` / `--help`, else exactly
/// one positional SS58 address and an optional `--roster-code <code|none>`.
fn parse_remove_options(args: &[String]) -> anyhow::Result<Option<RemoveOptions>> {
    let mut target: Option<Ss58> = None;
    let mut roster_code = None;
    let mut lifecycle = LifecycleFlags::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if is_help_flag(arg) {
            return Ok(None);
        }
        if parse_roster_code_flag(arg, &mut iter, &mut roster_code)? {
            continue;
        }
        if lifecycle.take(arg, &mut iter)? {
            continue;
        }
        if arg.starts_with('-') {
            let flag = scrub_flag_value(arg);
            bail!(
                "unknown remove argument `{flag}`; usage: remove <ss58> [--roster-code \
                 <code|none>] {LIFECYCLE_FLAGS_USAGE}"
            );
        }
        if target.is_some() {
            let extra = scrub_flag_value(arg);
            bail!(
                "remove takes exactly one SS58 address (got extra `{extra}`); usage: remove \
                 <ss58> [--roster-code <code|none>] — to set an explicit member list, use rotate \
                 --members <ss58,...>"
            );
        }
        let parsed =
            Ss58::new(arg).with_context(|| format!("invalid SS58 member address {arg:?}"))?;
        target = Some(parsed);
    }
    let Some(target) = target else {
        bail!(
            "remove requires the member's SS58 address; usage: remove <ss58> [--roster-code \
             <code|none>]"
        );
    };
    Ok(Some(RemoveOptions {
        target,
        roster_code,
        lifecycle: lifecycle.finish()?,
    }))
}

#[cfg(test)]
fn parse_remove_args(args: &[String]) -> anyhow::Result<Option<Ss58>> {
    Ok(parse_remove_options(args)?.map(|opts| opts.target))
}

/// Parse a comma-separated list of SS58 addresses into a validated, deduplicated
/// member set (empty entries are skipped; at least one address is required).
fn parse_members(csv: &str) -> anyhow::Result<BTreeSet<Ss58>> {
    let mut members = BTreeSet::new();
    for raw in csv.split(',') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let member = Ss58::new(trimmed)
            .with_context(|| format!("invalid SS58 member address {trimmed:?}"))?;
        members.insert(member);
    }
    if members.is_empty() {
        bail!("--members needs at least one SS58 member address");
    }
    Ok(members)
}

/// Match `arg` against `flag` (`--flag <val>` or `--flag=<val>`), refusing a
/// `--`-prefixed token in space-separated value position so `admin quarantine
/// --remove --yes` or `rotate --members --yes` never silently swallows the next
/// flag as its value.
fn non_flag_value<'a>(
    arg: &'a str,
    iter: &mut impl Iterator<Item = &'a String>,
    flag: &str,
) -> anyhow::Result<Option<String>> {
    let is_space_form = arg == flag;
    let Some(value) = split_flag_value(arg, iter, flag)? else {
        return Ok(None);
    };
    if is_space_form && value.starts_with("--") {
        let scrubbed = scrub_flag_value(value);
        bail!("{flag} requires a value, but found the flag `{scrubbed}` instead");
    }
    if value.trim().is_empty() {
        bail!("{flag} requires a non-empty value");
    }
    Ok(Some(value.to_owned()))
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup but still assert on outcomes"
    )]
    #![expect(
        clippy::expect_used,
        reason = "tests assert success/failure of Result-returning outcomes directly"
    )]

    use std::collections::BTreeSet;
    use std::sync::Arc;

    use anyhow::Context as _;
    use hippius_mem_core::{
        BlobStore, DropClass, FounderRecovery, HashEmbedder, Identity, InMemoryIndex, MemError,
        MemberKey, MemoryBlobStore, MemoryStore, NoopAnchor, NoteId, OpLogStore, PublishKeyCheck,
        RecoverFounderOptions, RosterCodeInput, SecretKey, Signer, Sr25519Signer, Ss58,
        TeamManifest, derive_identity, provision_team_key, publish_member_key,
        signer_from_mnemonic, wrap_team_key, wrapped_key_key,
    };
    use zeroize::Zeroizing;

    use super::{
        CarryReport, FailedCarry, HIPPIUS_SS58_PREFIX, LifecycleChoice, LifecycleFlags,
        PROVISION_USAGE, ProvisionRecovery, REMOVE_USAGE, RemovalStep, RemoveRefusal,
        RepairLifecycleArgs, RotateArgs, RotateOptions, Unpublished, admin,
        already_excluded_rotation_notice, bootstrap_epochs, bootstrap_epochs_with_identities,
        carry_departing, decide_departing_carry, generate_and_print_recovery_key,
        keycheck_problems, manual_step_banner, parse_keycheck_args, parse_members,
        parse_provision_args, parse_provision_options, parse_publish_membership_args,
        parse_publish_membership_options, parse_quarantine_args, parse_recover_options,
        parse_remove_args, parse_remove_options, parse_repair_lifecycle_args, parse_rotate_args,
        parse_rotate_options, parse_share_epoch_keys_options, pending_revoke_reminder,
        plan_removal, plan_warnings, print_recovery_outcome, print_recovery_seed,
        provision_unpublished_warnings, publish_and_rotate, publish_and_rotate_in_session,
        publish_founder_member_key, publish_key_checks, publish_membership_in_session,
        reconcile_recovery_key, recover_in_session, reject_args, reject_recover_args,
        removal_requires_rotation, remove_in_session, repair_lifecycle_with,
        rotate_and_print_recovery_key, run_bare_join, seed_identity_for_profile,
        sr25519_signer_from_hex_seed, unwrap_identities_for_profile,
    };
    use crate::config::{Config, TeamProfile};

    // Two real, structurally-valid SS58 addresses (the canonical //Alice and the
    // dev-phrase account) so `Ss58::new`'s length/base58 gate accepts them.
    const ALICE: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";
    const DEV: &str = "5DfhGyQdFobKM8NsWvEeAKk5EQQgYe9AydgJ7rMB6E1EqRzV";

    #[test]
    fn parses_a_member_csv() -> anyhow::Result<()> {
        let members = parse_members(&format!("{ALICE},{DEV}"))?;
        assert_eq!(members.len(), 2);
        assert!(members.iter().any(|m| m.as_str() == ALICE));
        assert!(members.iter().any(|m| m.as_str() == DEV));
        Ok(())
    }

    #[test]
    fn skips_blanks_and_dedups() -> anyhow::Result<()> {
        // Trailing comma, whitespace, and a duplicate all collapse away.
        let members = parse_members(&format!(" {ALICE} , {ALICE} ,"))?;
        assert_eq!(members.len(), 1, "duplicates and blanks are dropped");
        Ok(())
    }

    #[test]
    fn rejects_empty_member_list() {
        assert!(parse_members("").is_err(), "no members is an error");
        assert!(parse_members(" , ").is_err(), "only blanks is an error");
    }

    #[test]
    fn rejects_a_non_ss58_member() {
        assert!(
            parse_members("not-an-ss58-address").is_err(),
            "a malformed address must be rejected"
        );
    }

    #[test]
    fn dispatch_parses_members_flag() -> anyhow::Result<()> {
        let args = vec!["--members".to_owned(), format!("{ALICE},{DEV}")];
        let members = parse_publish_membership_args(&args)?.expect("not help");
        assert_eq!(members.len(), 2);
        let eq_args = vec![format!("--members={ALICE},{DEV}")];
        assert_eq!(
            parse_publish_membership_args(&eq_args)?
                .expect("not help")
                .len(),
            2
        );
        assert!(parse_publish_membership_args(&["--help".to_owned()])?.is_none());
        Ok(())
    }

    #[test]
    fn dispatch_requires_members_flag() {
        assert!(
            parse_publish_membership_args(&[]).is_err(),
            "missing --members is an error"
        );
    }

    #[test]
    fn dispatch_rejects_unknown_flag() {
        let args = vec!["--bogus".to_owned(), "x".to_owned()];
        assert!(
            parse_publish_membership_args(&args).is_err(),
            "an unknown flag is rejected"
        );
    }

    #[test]
    fn rotate_args_default_to_the_published_manifest() -> anyhow::Result<()> {
        // No `--members` is the common case: rotate for the manifest as-is.
        assert_eq!(parse_rotate_args(&[])?, RotateArgs::Run(None));
        assert_eq!(parse_rotate_args(&["--help".to_owned()])?, RotateArgs::Help);
        Ok(())
    }

    #[test]
    fn rotate_args_parse_an_explicit_member_list() -> anyhow::Result<()> {
        let args = vec!["--members".to_owned(), format!("{ALICE},{DEV}")];
        let RotateArgs::Run(Some(members)) = parse_rotate_args(&args)? else {
            anyhow::bail!("--members must yield a member set");
        };
        assert_eq!(members.len(), 2);
        Ok(())
    }

    /// `--require-hybrid` is off unless passed, on `rotate` and `provision`
    /// alike, and combines with the other flags.
    #[test]
    fn require_hybrid_is_opt_in_on_rotate_and_provision() -> anyhow::Result<()> {
        let rotate = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
            match parse_rotate_options(&args)? {
                RotateOptions::Run { require_hybrid, .. } => Ok(require_hybrid),
                RotateOptions::Help => anyhow::bail!("expected a run"),
            }
        };
        assert!(!rotate(&[])?);
        assert!(rotate(&["--require-hybrid"])?);
        assert!(rotate(&[
            "--members",
            &format!("{ALICE},{DEV}"),
            "--require-hybrid"
        ])?);

        let provision = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
            parse_provision_options(&args)?
                .map(|opts| opts.require_hybrid)
                .ok_or_else(|| anyhow::anyhow!("expected a run"))
        };
        assert!(!provision(&[])?);
        assert!(provision(&["--require-hybrid"])?);
        assert!(provision(&[
            "--rotate-recovery",
            "--force",
            "--require-hybrid"
        ])?);
        Ok(())
    }

    /// WS-C: `--accept-rekey` is repeatable and needs a valid address;
    /// nothing is retired unless asked, and `--retire-classical` includes
    /// `--retire-v2`.
    #[test]
    fn provision_parses_accept_rekey_and_retire_v2() -> anyhow::Result<()> {
        let parse = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
            parse_provision_options(&args)?.ok_or_else(|| anyhow::anyhow!("expected a run"))
        };
        let plain = parse(&[])?;
        assert!(plain.accept_rekeys.is_empty());
        assert_eq!(plain.retire, None);

        let opts = parse(&[
            "--accept-rekey",
            ALICE,
            "--retire-v2",
            "--accept-rekey",
            DEV,
        ])?;
        assert_eq!(opts.retire, Some(super::Retire::LegacyWraps));
        for args in [
            &["--retire-classical"][..],
            &["--retire-classical", "--retire-v2"],
            &["--retire-v2", "--retire-classical"],
        ] {
            assert_eq!(
                parse(args)?.retire,
                Some(super::Retire::ClassicalSignatures)
            );
        }
        assert_eq!(
            opts.accept_rekeys,
            BTreeSet::from([Ss58::new(ALICE)?, Ss58::new(DEV)?])
        );

        assert!(parse(&["--accept-rekey"]).is_err());
        assert!(parse(&["--accept-rekey", "not-an-address"]).is_err());
        Ok(())
    }

    #[test]
    fn rotate_args_reject_junk() {
        // A bare value for --members is required, an unknown flag refused, and
        // an empty list refused (it would silently shrink membership to just
        // the founder) — each BEFORE any store/S3 operation runs.
        assert!(parse_rotate_args(&["--members".to_owned()]).is_err());
        assert!(parse_rotate_args(&["--bogus".to_owned()]).is_err());
        assert!(parse_rotate_args(&["--members".to_owned(), " , ".to_owned()]).is_err());
    }

    // ---- `admin quarantine` arg parsing / routing ----

    #[test]
    fn quarantine_args_default_to_inspection() -> anyhow::Result<()> {
        let parsed = parse_quarantine_args(&[])?.expect("not help");
        assert!(parsed.remove.is_none(), "bare = inspect, nothing to remove");
        assert!(!parsed.yes);
        assert!(parse_quarantine_args(&["--help".to_owned()])?.is_none());
        Ok(())
    }

    #[test]
    fn quarantine_args_parse_remove_with_yes() -> anyhow::Result<()> {
        let args = vec![
            "--remove".to_owned(),
            "team/_oplog/some-op-object".to_owned(),
            "--yes".to_owned(),
        ];
        let parsed = parse_quarantine_args(&args)?.expect("not help");
        assert_eq!(parsed.remove.as_deref(), Some("team/_oplog/some-op-object"));
        assert!(parsed.yes);
        Ok(())
    }

    #[test]
    fn quarantine_args_without_yes_stay_a_dry_run() -> anyhow::Result<()> {
        let args = vec!["--remove=team/_oplog/some-op-object".to_owned()];
        let parsed = parse_quarantine_args(&args)?.expect("not help");
        assert_eq!(parsed.remove.as_deref(), Some("team/_oplog/some-op-object"));
        assert!(
            !parsed.yes,
            "--remove without --yes must parse as a dry-run"
        );
        Ok(())
    }

    #[test]
    fn quarantine_args_reject_junk() {
        // Each refusal fires BEFORE any store/S3 operation runs (the same
        // loud-failure rule every parser here follows): --yes without
        // --remove confirms nothing, --remove needs a value, and an unknown
        // flag is most likely a typo of a destructive command.
        assert!(parse_quarantine_args(&["--yes".to_owned()]).is_err());
        assert!(parse_quarantine_args(&["--remove".to_owned()]).is_err());
        assert!(parse_quarantine_args(&["--bogus".to_owned()]).is_err());
    }

    #[test]
    fn quarantine_remove_does_not_swallow_a_flag_as_its_value() {
        // `admin quarantine --remove --yes` once parsed as a DRY-RUN against
        // the literal object key "--yes": the confirmation flag silently
        // became the key and the confirmation itself vanished. A value
        // starting with `--` can never be a real op-log object key (those
        // start with the team prefix), so it must refuse, naming the flag
        // that is missing its value.
        let err = parse_quarantine_args(&["--remove".to_owned(), "--yes".to_owned()])
            .expect_err("--remove must not swallow --yes as its object key");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("--remove"),
            "the refusal must name the flag missing its value: {msg}"
        );
    }

    #[test]
    fn members_flags_do_not_swallow_a_flag_as_their_value() {
        // The same trap at every other `next_value` call site: a
        // `--`-prefixed token in value position is a flag, never data.
        let err = parse_rotate_args(&["--members".to_owned(), "--yes".to_owned()])
            .expect_err("rotate --members must not swallow a flag as its value");
        assert!(
            format!("{err:#}").contains("--members"),
            "the refusal must name the flag missing its value: {err:#}"
        );
        let err = parse_publish_membership_args(&["--members".to_owned(), "--members".to_owned()])
            .expect_err("publish-membership --members must not swallow a flag as its value");
        assert!(
            format!("{err:#}").contains("--members"),
            "the refusal must name the flag missing its value: {err:#}"
        );
    }

    #[test]
    fn removal_plan_warns_a_fork_loser_may_be_an_unsynced_machines_writes() {
        // The plan output's honesty floor (printed before --yes is acted on):
        // a "fork loser" is only provably excluded from convergence over THIS
        // listing — it may be un-synced honest writes from another machine
        // under the same identity, the double-read cannot tell the two apart,
        // and deletion is permanent. The operator must see that BEFORE
        // confirming.
        let warnings = plan_warnings(DropClass::ForkLoser, false).join("\n");
        assert!(
            warnings.contains("another machine"),
            "the plan must warn the branch may be another machine's writes: {warnings}"
        );
        assert!(
            warnings.contains("synced"),
            "the plan must tell the operator to confirm the other machine synced: {warnings}"
        );
        assert!(
            warnings.contains("permanent"),
            "the plan must state that deletion is permanent: {warnings}"
        );
    }

    #[test]
    fn removal_plan_still_warns_refused_classes_and_keeps_permanence_on_non_leaves() {
        let gap = plan_warnings(DropClass::GapOrphan, false).join("\n");
        assert!(
            gap.contains("gap-classified"),
            "a gap drop's plan must predict the refusal: {gap}"
        );
        let non_leaf = plan_warnings(DropClass::ForkLoser, true).join("\n");
        assert!(
            non_leaf.contains("leaf-first"),
            "a non-leaf fork loser's plan must predict the leaf-first refusal: {non_leaf}"
        );
        assert!(
            non_leaf.contains("permanent"),
            "the permanence warning covers every fork loser — the operator dismantling \
             the branch leaf-first will reach this one: {non_leaf}"
        );
    }

    #[tokio::test]
    async fn admin_rejects_unknown_and_missing_subcommands() {
        // Both refusals fire before any config/store work, so they are safe to
        // exercise directly.
        let err = admin(&[])
            .await
            .expect_err("admin without a subcommand must refuse");
        assert!(
            err.to_string().contains("quarantine") && err.to_string().contains("resign-anchors"),
            "the refusal names every available subcommand: {err}"
        );
        let err = admin(&["bogus".to_owned()])
            .await
            .expect_err("an unknown admin subcommand must refuse");
        assert!(
            err.to_string().contains("bogus"),
            "the refusal names the offender: {err}"
        );
    }

    #[tokio::test]
    async fn keycheck_accepts_only_publish_with_an_optional_replace() {
        for args in [&[][..], &["publish", "--force"][..], &["show"][..]] {
            let mut argv = vec!["keycheck".to_owned()];
            argv.extend(args.iter().map(|arg| (*arg).to_owned()));
            let err = admin(&argv)
                .await
                .expect_err("a malformed keycheck invocation must refuse");
            assert!(
                err.to_string()
                    .contains("admin keycheck publish [--replace]"),
                "the refusal shows the usage: {err}"
            );
        }
    }

    #[tokio::test]
    async fn resign_anchors_rejects_stray_arguments() {
        // `admin resign-anchors` takes no arguments; a typo or a flag meant
        // for another command must fail loudly BEFORE any store/S3 operation
        // runs — the same rule every parser in this module follows.
        let err = admin(&["resign-anchors".to_owned(), "--bogus".to_owned()])
            .await
            .expect_err("a stray resign-anchors argument must refuse");
        assert!(
            err.to_string().contains("--bogus"),
            "the refusal names the offender: {err}"
        );
    }

    // A standard BIP-39 English test vector (Trezor); its seed is public, so it
    // is safe to pin as an interoperability fixture.
    const MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
                            abandon abandon abandon about";
    /// Team namespace for the bootstrap tests below.
    const TEAM: &str = "rotation-test";

    #[test]
    fn repair_lifecycle_args_parse_and_refuse_before_any_store_work() -> anyhow::Result<()> {
        let args = |list: &[&str]| list.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        let note = NoteId::new();
        let parsed =
            parse_repair_lifecycle_args(&args(&["--member", DEV, "--note", &note.to_string()]))?;
        assert_eq!(
            parsed,
            Some(RepairLifecycleArgs {
                member: Ss58::new(DEV)?,
                notes: BTreeSet::from([note]),
            })
        );
        let dry = parse_repair_lifecycle_args(&args(&["--member", DEV]))?.expect("not help");
        assert!(dry.notes.is_empty(), "a dry run by default");
        assert!(parse_repair_lifecycle_args(&args(&["--help"]))?.is_none());
        let hash = "ab".repeat(32);
        for bad in [
            &[][..],
            &["--member", "not-an-address"][..],
            &["--member", DEV, "--note", "mem_bad"][..],
            &["--member", DEV, "--all"][..],
            &["--member", DEV, "--through", &hash][..],
            &["--member", DEV, "--yes"][..],
            &["--member", DEV, "--member", ALICE][..],
        ] {
            assert!(
                parse_repair_lifecycle_args(&args(bad)).is_err(),
                "{bad:?} must be refused"
            );
        }
        Ok(())
    }

    #[test]
    fn lifecycle_flags_parse_and_refuse_contradictions() -> anyhow::Result<()> {
        let args = |list: &[&str]| list.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        let note = NoteId::new();
        let id = note.to_string();
        let remove = |list: &[&str]| -> anyhow::Result<LifecycleChoice> {
            Ok(parse_remove_options(&args(list))?
                .context("not help")?
                .lifecycle)
        };
        assert_eq!(remove(&[DEV])?, LifecycleChoice::Unset);
        assert_eq!(remove(&[DEV, "--no-carry"])?, LifecycleChoice::NoCarry);
        assert_eq!(
            remove(&[DEV, "--carry-lifecycle", "--exclude-note", &id])?,
            LifecycleChoice::Carry {
                exclude: BTreeSet::from([note]),
            }
        );
        for bad in [
            &[DEV, "--carry-lifecycle", "--no-carry"][..],
            &[DEV, "--exclude-note", &id][..],
            &[DEV, "--no-carry", "--exclude-note", &id][..],
            &[DEV, "--carry-lifecycle", "--exclude-note", "mem_bad"][..],
        ] {
            assert!(remove(bad).is_err(), "{bad:?} must be refused");
        }
        let published =
            parse_publish_membership_options(&args(&["--members", DEV, "--carry-lifecycle"]))?
                .context("not help")?;
        assert_eq!(
            published.lifecycle,
            LifecycleChoice::Carry {
                exclude: BTreeSet::new(),
            }
        );
        assert!(
            parse_rotate_options(&args(&["--no-carry"])).is_err(),
            "the lifecycle flags need --members on rotate"
        );
        assert!(matches!(
            parse_rotate_options(&args(&["--members", DEV, "--no-carry"]))?,
            RotateOptions::Run {
                lifecycle: LifecycleChoice::NoCarry,
                ..
            }
        ));
        let mut flags = LifecycleFlags::default();
        let rest = args(&["x"]);
        assert!(!flags.take("--other", &mut rest.iter())?);
        Ok(())
    }

    /// A store over `bucket` signing with the seed `[seed; 32]`, holding
    /// `keys` by epoch and sealing new notes under `epoch`.
    fn seeded_store(
        bucket: &Arc<MemoryBlobStore>,
        seed: u8,
        keys: &[u64],
        epoch: u64,
    ) -> anyhow::Result<MemoryStore> {
        let blob: Arc<dyn BlobStore> = bucket.clone();
        Ok(MemoryStore::new(
            blob.clone(),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(blob),
            Arc::new(NoopAnchor),
            Arc::new(Sr25519Signer::from_seed_with_prefix(
                &[seed; 32],
                hippius_mem_core::NetworkPrefix::HIPPIUS,
            )?),
            keys.iter()
                .map(|epoch| {
                    let byte = u8::try_from(*epoch).unwrap_or(u8::MAX).wrapping_add(1);
                    (*epoch, SecretKey::from_bytes([byte; 32]))
                })
                .collect(),
            epoch,
            TEAM.to_owned(),
            16,
        ))
    }

    /// A note with `summary`.
    fn note_input(summary: &str) -> hippius_mem_core::RememberInput {
        hippius_mem_core::RememberInput {
            note_type: hippius_mem_core::NoteType::Decision,
            repo: hippius_mem_core::RepoScope::Global,
            tags: BTreeSet::new(),
            summary: summary.to_owned(),
            body: "body".to_owned(),
            force: true,
        }
    }

    /// The founder and one member on a published manifest; the member
    /// forgets two of the founder's notes.
    async fn member_forgets_two_founder_notes(
        bucket: &Arc<MemoryBlobStore>,
    ) -> anyhow::Result<(MemoryStore, MemoryStore, NoteId, NoteId)> {
        let founder = epoch0_store(bucket)?;
        let member = seeded_store(bucket, 6, &[0], 0)?;
        founder
            .publish_membership(BTreeSet::from([member.author().clone()]))
            .await?;
        let first = founder
            .remember(note_input("first note the member forgot"))
            .await?;
        let second = founder
            .remember(note_input("second note the member forgot"))
            .await?;
        member.sync().await?;
        member.forget(first).await?;
        member.forget(second).await?;
        founder.sync().await?;
        Ok((founder, member, first, second))
    }

    /// Every verified op in `bucket`'s op log.
    async fn op_count(bucket: &Arc<MemoryBlobStore>) -> anyhow::Result<usize> {
        let blob: Arc<dyn BlobStore> = bucket.clone();
        Ok(OpLogStore::new(blob).read_all(TEAM).await?.len())
    }

    /// Remove `member` the way `remove` does, with `choice`, printing to the
    /// returned buffer.
    async fn remove_with(
        founder: &MemoryStore,
        member: &MemoryStore,
        choice: &LifecycleChoice,
    ) -> (anyhow::Result<CarryReport>, String) {
        let run = async {
            let manifest = founder.membership_manifest().await?;
            let RemovalStep::Publish(remaining) = plan_removal(manifest, member.author())
                .map_err(|refusal| anyhow::anyhow!("unexpected refusal: {refusal}"))?
            else {
                anyhow::bail!("expected a Publish step");
            };
            let mut session = founder.begin_admin_session().await?;
            let mut out = Vec::new();
            let result = publish_and_rotate_in_session(
                &rotation_test_config(),
                &mut session,
                &[],
                Some(remaining),
                false,
                choice,
                &mut out,
            )
            .await;
            Ok((result, String::from_utf8(out)?))
        };
        match run.await {
            Ok(pair) => pair,
            Err(err) => (Err(err), String::new()),
        }
    }

    /// Whether `member` is listed by the team's current manifest.
    async fn listed(founder: &MemoryStore, member: &MemoryStore) -> anyhow::Result<bool> {
        Ok(founder
            .membership_manifest()
            .await?
            .is_some_and(|manifest| manifest.members.contains(member.author())))
    }

    #[tokio::test]
    async fn a_removal_with_hides_and_no_choice_is_refused_and_changes_nothing()
    -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let (founder, member, first, second) = member_forgets_two_founder_notes(&bucket).await?;
        let ops = op_count(&bucket).await?;

        let (result, printed) = remove_with(&founder, &member, &LifecycleChoice::Unset).await;
        let err = result.expect_err("no choice, so refused");
        let message = format!("{err:#}");
        assert!(
            message.contains("--carry-lifecycle")
                && message.contains("--no-carry")
                && message.contains("nothing was changed"),
            "{message}"
        );
        assert!(
            printed.contains(&first.to_string())
                && printed.contains(&second.to_string())
                && printed.contains(member.author().as_str())
                && printed.contains("first note the member forgot"),
            "the plan names each note, its summary and the departing member: {printed}"
        );
        assert_eq!(op_count(&bucket).await?, ops, "nothing was carried");
        assert!(listed(&founder, &member).await?, "nothing was published");
        Ok(())
    }

    #[tokio::test]
    async fn a_removal_carries_the_chosen_hides_and_leaves_out_the_excluded() -> anyhow::Result<()>
    {
        let bucket = Arc::new(MemoryBlobStore::default());
        let (founder, member, first, second) = member_forgets_two_founder_notes(&bucket).await?;

        let (result, printed) = remove_with(
            &founder,
            &member,
            &LifecycleChoice::Carry {
                exclude: BTreeSet::from([second]),
            },
        )
        .await;
        assert!(result?.failed.is_empty());
        assert!(printed.contains("re-issued 1 forget/redact"), "{printed}");
        assert!(!listed(&founder, &member).await?);
        founder.sync().await?;
        assert!(
            matches!(founder.get(first).await, Err(MemError::NotFound { .. })),
            "the carried forget stays in force"
        );
        assert!(
            founder.get(second).await.is_ok(),
            "the excluded note comes back"
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_excluded_note_outside_the_plan_is_refused() -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let (founder, member, _, _) = member_forgets_two_founder_notes(&bucket).await?;
        let ops = op_count(&bucket).await?;
        let (result, _) = remove_with(
            &founder,
            &member,
            &LifecycleChoice::Carry {
                exclude: BTreeSet::from([NoteId::new()]),
            },
        )
        .await;
        assert!(format!("{:#}", result.expect_err("refused")).contains("not in the plan"));
        assert_eq!(op_count(&bucket).await?, ops);
        assert!(listed(&founder, &member).await?);
        Ok(())
    }

    #[tokio::test]
    async fn no_carry_restores_the_removed_members_forgotten_notes() -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let (founder, member, first, second) = member_forgets_two_founder_notes(&bucket).await?;
        let ops = op_count(&bucket).await?;

        let (result, printed) = remove_with(&founder, &member, &LifecycleChoice::NoCarry).await;
        assert!(result?.failed.is_empty());
        assert!(
            printed.contains("--no-carry: nothing is re-issued")
                && printed.contains("already re-issued stays in force"),
            "{printed}"
        );
        assert!(!listed(&founder, &member).await?);
        assert_eq!(op_count(&bucket).await?, ops, "no carried op");
        founder.sync().await?;
        assert!(founder.get(first).await.is_ok() && founder.get(second).await.is_ok());
        Ok(())
    }

    #[tokio::test]
    async fn a_removal_with_a_failing_carry_entry_still_publishes() -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let founder = epoch0_store(&bucket)?;
        // A member who stays writes under an epoch the founder's machine does
        // not hold, so a carry naming that version cannot be appended there.
        let staying = seeded_store(&bucket, 8, &[0, 7], 7)?;
        let departing = seeded_store(&bucket, 6, &[0, 7], 0)?;
        founder
            .publish_membership(BTreeSet::from([
                staying.author().clone(),
                departing.author().clone(),
            ]))
            .await?;
        let carried = founder.remember(note_input("a founder note")).await?;
        let stuck = staying.remember(note_input("a note under epoch 7")).await?;
        departing.sync().await?;
        departing.forget(carried).await?;
        departing.forget(stuck).await?;
        founder.sync().await?;

        let (result, printed) = remove_with(
            &founder,
            &departing,
            &LifecycleChoice::Carry {
                exclude: BTreeSet::new(),
            },
        )
        .await;
        // A failed entry is an outcome of a change that went ahead, not an
        // error: the caller finishes its remaining steps with it in hand.
        let report = result?;
        assert_eq!(
            report.failed,
            vec![FailedCarry {
                note_id: stuck.to_string(),
                kind: "forget".to_owned(),
                member: departing.author().as_str().to_owned(),
                reason: report
                    .failed
                    .first()
                    .map(|failed| failed.reason.clone())
                    .unwrap_or_default(),
            }],
            "the failed entry names its note and the real departing member"
        );
        assert!(
            printed.contains(&format!("FAILED forget {stuck}")),
            "{printed}"
        );
        let message = format!(
            "{:#}",
            report
                .into_exit("the member was removed")
                .expect_err("exits non-zero")
        );
        assert!(
            message.contains("the member was removed")
                && message.contains(&format!(
                    "repair-lifecycle --member {} --note {stuck}",
                    departing.author().as_str()
                ))
                && !message.contains("<removed member>"),
            "{message}"
        );
        assert!(
            !listed(&founder, &departing).await?,
            "the removal is published regardless"
        );
        founder.sync().await?;
        assert!(
            matches!(founder.get(carried).await, Err(MemError::NotFound { .. })),
            "the entry that could be carried was"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_member_list_omitting_the_founder_publishes() -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let founder = epoch0_store(&bucket)?;
        let member = seeded_store(&bucket, 6, &[0], 0)?;
        founder
            .publish_membership(BTreeSet::from([member.author().clone()]))
            .await?;
        let before = founder
            .membership_manifest()
            .await?
            .context("published")?
            .version;
        let only_member = BTreeSet::from([member.author().clone()]);

        let mut session = founder.begin_admin_session().await?;
        let mut out = Vec::new();
        publish_and_rotate_in_session(
            &rotation_test_config(),
            &mut session,
            &[],
            Some(only_member.clone()),
            false,
            &LifecycleChoice::Unset,
            &mut out,
        )
        .await?
        .into_exit("published")?;
        publish_membership_in_session(&mut session, only_member, &LifecycleChoice::Unset, &mut out)
            .await?
            .into_exit("published")?;
        drop(session);
        let manifest = founder.membership_manifest().await?.context("published")?;
        assert_eq!(manifest.version, before + 2, "both publishes went through");
        assert!(
            manifest.members.contains(founder.author())
                && manifest.members.contains(member.author())
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_publish_leaves_no_carried_ops() -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let founder = epoch0_store(&bucket)?;
        let departing = seeded_store(&bucket, 6, &[0], 0)?;
        let other = seeded_store(&bucket, 9, &[0], 0)?;
        founder
            .publish_membership(BTreeSet::from([
                departing.author().clone(),
                other.author().clone(),
            ]))
            .await?;
        let id = founder.remember(note_input("a founder note")).await?;
        departing.sync().await?;
        departing.forget(id).await?;
        other.sync().await?;
        let ops = op_count(&bucket).await?;

        // A member who is not the founder tries to drop the departing member.
        let mut session = other.begin_admin_session().await?;
        let mut out = Vec::new();
        let refused = publish_membership_in_session(
            &mut session,
            BTreeSet::from([founder.author().clone(), other.author().clone()]),
            &LifecycleChoice::Carry {
                exclude: BTreeSet::new(),
            },
            &mut out,
        )
        .await;
        assert!(refused.is_err(), "only the founder may change membership");
        assert_eq!(
            op_count(&bucket).await?,
            ops,
            "the refused publish carried nothing"
        );
        assert!(listed(&founder, &departing).await?);
        Ok(())
    }

    #[tokio::test]
    async fn repair_lifecycle_lists_without_carrying_and_carries_only_named_notes()
    -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let (founder, member, first, second) = member_forgets_two_founder_notes(&bucket).await?;
        let (result, _) = remove_with(&founder, &member, &LifecycleChoice::NoCarry).await;
        result?.into_exit("removed")?;
        let ops = op_count(&bucket).await?;

        let mut out = Vec::new();
        let dry = RepairLifecycleArgs {
            member: member.author().clone(),
            notes: BTreeSet::new(),
        };
        repair_lifecycle_with(&founder, &dry, &mut out).await?;
        let printed = String::from_utf8(out)?;
        assert!(
            printed.contains("dry run")
                && printed.contains("appended after their removal")
                && printed.contains(&first.to_string())
                && printed.contains(&second.to_string()),
            "{printed}"
        );
        assert_eq!(op_count(&bucket).await?, ops, "a dry run carries nothing");

        let named = RepairLifecycleArgs {
            member: member.author().clone(),
            notes: BTreeSet::from([first]),
        };
        repair_lifecycle_with(&founder, &named, &mut Vec::new()).await?;
        founder.sync().await?;
        assert!(matches!(
            founder.get(first).await,
            Err(MemError::NotFound { .. })
        ));
        assert!(
            founder.get(second).await.is_ok(),
            "an unnamed note is not carried"
        );

        let outside = RepairLifecycleArgs {
            member: member.author().clone(),
            notes: BTreeSet::from([NoteId::new()]),
        };
        assert!(
            repair_lifecycle_with(&founder, &outside, &mut Vec::new())
                .await
                .is_err(),
            "a note outside the plan is refused"
        );
        Ok(())
    }

    /// A bucket that refuses op-log writes while `refuse` is set.
    struct RefusesOpWrites {
        inner: Arc<MemoryBlobStore>,
        refuse: Arc<std::sync::atomic::AtomicBool>,
    }

    impl RefusesOpWrites {
        fn refused(&self, key: &str) -> Result<(), MemError> {
            if key.contains("/_oplog/") && self.refuse.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(MemError::Storage("op writes are refused here".to_owned()));
            }
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl BlobStore for RefusesOpWrites {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.refused(key)?;
            self.inner.put(key, bytes).await
        }

        async fn put_if_absent(
            &self,
            key: &str,
            bytes: Vec<u8>,
        ) -> Result<hippius_mem_core::CreateOutcome, MemError> {
            self.refused(key)?;
            self.inner.put_if_absent(key, bytes).await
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

    /// `remove` whose carry entry fails still finishes: it rotates, prints
    /// the sub-token banner, and returns the failure as its outcome.
    #[tokio::test]
    async fn a_removal_with_a_failed_carry_still_rotates_and_prints_the_banner()
    -> anyhow::Result<()> {
        let inner = Arc::new(MemoryBlobStore::default());
        let refuse = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let blob: Arc<dyn BlobStore> = Arc::new(RefusesOpWrites {
            inner: inner.clone(),
            refuse: refuse.clone(),
        });
        let store = |signer: Arc<dyn Signer>| {
            MemoryStore::new(
                blob.clone(),
                Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
                OpLogStore::new(blob.clone()),
                Arc::new(NoopAnchor),
                signer,
                std::collections::BTreeMap::from([(0_u64, SecretKey::from_bytes([1u8; 32]))]),
                0,
                TEAM.to_owned(),
                16,
            )
        };
        let founder_id = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let founder = store(Arc::new(signer_from_mnemonic(
            MNEMONIC,
            HIPPIUS_SS58_PREFIX,
        )?));
        let departing = store(Arc::new(Sr25519Signer::from_seed_with_prefix(
            &[6; 32],
            hippius_mem_core::NetworkPrefix::HIPPIUS,
        )?));
        let departing_id = Identity::from_seed(Zeroizing::new([6; 32]), HIPPIUS_SS58_PREFIX)?;
        publish_test_member_keys(&inner, &[([6; 32], &departing_id)]).await?;
        founder
            .publish_membership(BTreeSet::from([departing.author().clone()]))
            .await?;
        let id = founder.remember(note_input("a note they forgot")).await?;
        departing.sync().await?;
        departing.forget(id).await?;
        founder.sync().await?;

        refuse.store(true, std::sync::atomic::Ordering::SeqCst);
        let mut session = founder.begin_admin_session().await?;
        let resolved = session.confirm_for_command(None).await?;
        let mut out = Vec::new();
        let report = remove_in_session(
            &rotation_test_config(),
            &mut session,
            &resolved,
            std::slice::from_ref(&founder_id),
            departing.author(),
            &LifecycleChoice::Carry {
                exclude: BTreeSet::new(),
            },
            &mut out,
        )
        .await?;
        drop(session);
        refuse.store(false, std::sync::atomic::Ordering::SeqCst);
        let printed = String::from_utf8(out)?;

        assert_eq!(report.failed.len(), 1, "{printed}");
        assert!(
            printed.contains(&format!("FAILED forget {id}"))
                && printed.contains("SUB-TOKEN REVOCATION")
                && printed.contains("(see FAILED above)"),
            "{printed}"
        );
        assert!(!listed(&founder, &departing).await?, "removed");
        assert!(
            founder.open_epoch_key(&founder_id, 1).await.is_ok(),
            "and rotated"
        );
        Ok(())
    }

    /// A bucket whose op-log LISTs succeed `budget` more times, then fail.
    struct FailsOpListsAfter {
        inner: Arc<MemoryBlobStore>,
        budget: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl BlobStore for FailsOpListsAfter {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.inner.put(key, bytes).await
        }

        async fn put_if_absent(
            &self,
            key: &str,
            bytes: Vec<u8>,
        ) -> Result<hippius_mem_core::CreateOutcome, MemError> {
            self.inner.put_if_absent(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            self.inner.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            use std::sync::atomic::Ordering;
            if prefix.ends_with("/_oplog/")
                && self
                    .budget
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                        left.checked_sub(1)
                    })
                    .is_err()
            {
                return Err(MemError::Storage("op-log listing refused here".to_owned()));
            }
            self.inner.list(prefix).await
        }

        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.inner.delete(key).await
        }
    }

    /// What a removal run under [`FailsOpListsAfter`] did.
    struct ListFailureRun {
        result: anyhow::Result<CarryReport>,
        printed: String,
        published: bool,
        ops_appended: bool,
        notes_hidden: bool,
    }

    /// Remove a member who forgot two founder notes with `choice`, while the
    /// op log can be listed only `budget` more times.
    async fn remove_with_op_lists_failing_after(
        budget: usize,
        choice: &LifecycleChoice,
    ) -> anyhow::Result<ListFailureRun> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let inner = Arc::new(MemoryBlobStore::default());
        let left = Arc::new(AtomicUsize::new(usize::MAX));
        let blob: Arc<dyn BlobStore> = Arc::new(FailsOpListsAfter {
            inner: inner.clone(),
            budget: left.clone(),
        });
        let store = |signer: Arc<dyn Signer>| {
            MemoryStore::new(
                blob.clone(),
                Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
                OpLogStore::new(blob.clone()),
                Arc::new(NoopAnchor),
                signer,
                std::collections::BTreeMap::from([(0_u64, SecretKey::from_bytes([1u8; 32]))]),
                0,
                TEAM.to_owned(),
                16,
            )
        };
        let founder = store(Arc::new(signer_from_mnemonic(
            MNEMONIC,
            HIPPIUS_SS58_PREFIX,
        )?));
        let member = store(Arc::new(Sr25519Signer::from_seed_with_prefix(
            &[6; 32],
            hippius_mem_core::NetworkPrefix::HIPPIUS,
        )?));
        founder
            .publish_membership(BTreeSet::from([member.author().clone()]))
            .await?;
        let first = founder.remember(note_input("first hidden note")).await?;
        let second = founder.remember(note_input("second hidden note")).await?;
        member.sync().await?;
        member.forget(first).await?;
        member.forget(second).await?;
        founder.sync().await?;
        let ops = op_count(&inner).await?;

        left.store(budget, Ordering::SeqCst);
        let (result, printed) = remove_with(&founder, &member, choice).await;
        left.store(usize::MAX, Ordering::SeqCst);

        let published = !listed(&founder, &member).await?;
        let ops_appended = op_count(&inner).await? != ops;
        founder.sync().await?;
        let notes_hidden = matches!(founder.get(first).await, Err(MemError::NotFound { .. }))
            && matches!(founder.get(second).await, Err(MemError::NotFound { .. }));
        Ok(ListFailureRun {
            result,
            printed,
            published,
            ops_appended,
            notes_hidden,
        })
    }

    /// The plan cannot be read again when the carry runs: nothing is carried
    /// and the change is not published, rather than published with every
    /// hide dropped.
    #[tokio::test]
    async fn a_plan_unreadable_at_carry_time_publishes_nothing() -> anyhow::Result<()> {
        let carry = LifecycleChoice::Carry {
            exclude: BTreeSet::new(),
        };
        let mut refused_at_carry_time = false;
        for budget in 0..16 {
            let run = remove_with_op_lists_failing_after(budget, &carry).await?;
            match run.result {
                Ok(report) => {
                    assert!(report.failed.is_empty(), "budget {budget}");
                    assert!(run.published && run.notes_hidden, "budget {budget}");
                }
                Err(err) => {
                    let message = format!("{err:#}");
                    assert!(
                        !run.published,
                        "budget {budget}: a failed carry must not publish: {message}\n{}",
                        run.printed
                    );
                    assert!(!message.contains("<removed member>"), "{message}");
                    if run.printed.contains("hidden only by the forget") {
                        refused_at_carry_time = true;
                        assert!(
                            message.contains("nothing was carried and nothing was published")
                                && message.contains("--no-carry"),
                            "{message}"
                        );
                        assert!(!run.ops_appended, "budget {budget}");
                    }
                }
            }
        }
        assert!(
            refused_at_carry_time,
            "some budget lets the plan be read and fails the carry's re-read"
        );
        Ok(())
    }

    /// The plan cannot be read when deciding: refused (naming `--no-carry`
    /// as the way through) without a choice or with `--carry-lifecycle`;
    /// `--no-carry` goes ahead, since it carries nothing.
    #[tokio::test]
    async fn a_plan_unreadable_when_deciding_is_refused_unless_no_carry() -> anyhow::Result<()> {
        let mut refused = false;
        for choice in [
            LifecycleChoice::Unset,
            LifecycleChoice::Carry {
                exclude: BTreeSet::new(),
            },
        ] {
            for budget in 0..16 {
                let run = remove_with_op_lists_failing_after(budget, &choice).await?;
                if let Err(err) = run.result {
                    assert!(!run.published && !run.ops_appended, "budget {budget}");
                    let message = format!("{err:#}");
                    if !run.printed.contains("hidden only by the forget") {
                        refused =
                            refused || message.contains("--no-carry, which needs no readable list");
                    }
                }
            }
        }
        assert!(
            refused,
            "some budget fails the plan before anything is printed"
        );

        let mut went_ahead = false;
        for budget in 0..16 {
            let run = remove_with_op_lists_failing_after(budget, &LifecycleChoice::NoCarry).await?;
            if run.printed.contains("--no-carry needs no list") {
                assert!(run.result?.failed.is_empty(), "budget {budget}");
                assert!(run.published && !run.ops_appended, "budget {budget}");
                went_ahead = true;
            }
        }
        assert!(went_ahead, "--no-carry publishes without a readable plan");
        Ok(())
    }

    /// An open team: the founder, and a teammate who forgot one of the
    /// founder's notes.
    async fn open_team_with_a_hiding_teammate(
        bucket: &Arc<MemoryBlobStore>,
    ) -> anyhow::Result<(MemoryStore, MemoryStore, NoteId)> {
        let founder = epoch0_store(bucket)?;
        let teammate = seeded_store(bucket, 6, &[0], 0)?;
        let id = founder
            .remember(note_input("a note the teammate forgot"))
            .await?;
        teammate.sync().await?;
        teammate.forget(id).await?;
        founder.sync().await?;
        assert!(founder.get(id).await.is_err(), "hidden on the open team");
        Ok((founder, teammate, id))
    }

    /// Closing an open team with a first manifest that leaves an author out
    /// drops that author's hides like a removal: refused without a choice,
    /// honoured with one.
    #[tokio::test]
    async fn a_first_manifest_dropping_an_unlisted_authors_hide_needs_a_choice()
    -> anyhow::Result<()> {
        let only_founder = BTreeSet::new();
        let bucket = Arc::new(MemoryBlobStore::default());
        let (founder, teammate, id) = open_team_with_a_hiding_teammate(&bucket).await?;
        let ops = op_count(&bucket).await?;

        let mut session = founder.begin_admin_session().await?;
        let mut out = Vec::new();
        let refused = publish_membership_in_session(
            &mut session,
            only_founder.clone(),
            &LifecycleChoice::Unset,
            &mut out,
        )
        .await;
        let message = format!("{:#}", refused.expect_err("no choice, so refused"));
        assert!(message.contains("--carry-lifecycle"), "{message}");
        let printed = String::from_utf8(out)?;
        assert!(
            printed.contains(&id.to_string()) && printed.contains(teammate.author().as_str()),
            "{printed}"
        );
        assert!(
            founder.membership_manifest().await?.is_none(),
            "not published"
        );
        assert_eq!(op_count(&bucket).await?, ops);

        publish_membership_in_session(
            &mut session,
            only_founder,
            &LifecycleChoice::Carry {
                exclude: BTreeSet::new(),
            },
            &mut Vec::new(),
        )
        .await?
        .into_exit("published")?;
        drop(session);
        assert!(founder.membership_manifest().await?.is_some());
        founder.sync().await?;
        assert!(
            matches!(founder.get(id).await, Err(MemError::NotFound { .. })),
            "the carried hide stays in force"
        );

        let bucket = Arc::new(MemoryBlobStore::default());
        let (founder, _, id) = open_team_with_a_hiding_teammate(&bucket).await?;
        let mut session = founder.begin_admin_session().await?;
        publish_membership_in_session(
            &mut session,
            BTreeSet::new(),
            &LifecycleChoice::NoCarry,
            &mut Vec::new(),
        )
        .await?
        .into_exit("published")?;
        drop(session);
        founder.sync().await?;
        assert!(founder.get(id).await.is_ok(), "--no-carry brings it back");
        Ok(())
    }

    /// Each redaction left out of the carry is warned about by note id, and
    /// no redacted note's summary is printed.
    #[tokio::test]
    async fn a_redaction_left_out_is_warned_about_by_id_without_its_text() -> anyhow::Result<()> {
        for choice in ["no-carry", "exclude"] {
            let bucket = Arc::new(MemoryBlobStore::default());
            let founder = epoch0_store(&bucket)?;
            let member = seeded_store(&bucket, 6, &[0], 0)?;
            founder
                .publish_membership(BTreeSet::from([member.author().clone()]))
                .await?;
            let secret = founder
                .remember(note_input("the leaked secret text"))
                .await?;
            let forgotten = founder.remember(note_input("plainly forgotten")).await?;
            member.sync().await?;
            member.redact(secret).await?;
            member.forget(forgotten).await?;
            founder.sync().await?;

            let lifecycle = if choice == "no-carry" {
                LifecycleChoice::NoCarry
            } else {
                LifecycleChoice::Carry {
                    exclude: BTreeSet::from([secret]),
                }
            };
            let (result, printed) = remove_with(&founder, &member, &lifecycle).await;
            result?.into_exit("removed")?;
            assert_eq!(
                printed.matches("WARNING: ").count(),
                1,
                "{choice}: one warning, for the one redaction: {printed}"
            );
            assert!(
                printed.contains(&format!("WARNING: {secret} is a redaction")),
                "{choice}: {printed}"
            );
            assert!(
                !printed.contains("the leaked secret text"),
                "{choice}: never print a redacted note's text: {printed}"
            );
        }
        Ok(())
    }

    /// A hide appended after the plan was shown is not carried, and is
    /// reported as new with the command that carries it.
    #[tokio::test]
    async fn a_hide_appended_after_the_plan_is_reported_as_new() -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let (founder, member, first, second) = member_forgets_two_founder_notes(&bucket).await?;
        let mut session = founder.begin_admin_session().await?;
        let decided = decide_departing_carry(
            &mut session,
            &BTreeSet::new(),
            &LifecycleChoice::Carry {
                exclude: BTreeSet::new(),
            },
            &mut Vec::new(),
        )
        .await?;
        drop(session);

        let late = founder
            .remember(note_input("forgotten after the plan"))
            .await?;
        member.sync().await?;
        member.forget(late).await?;

        let mut out = Vec::new();
        let failed = carry_departing(&founder, &decided, &mut out).await?;
        assert!(failed.is_empty());
        let printed = String::from_utf8(out)?;
        assert!(
            printed.contains("NEW since the list above")
                && printed.contains(&late.to_string())
                && printed.contains(&format!(
                    "repair-lifecycle --member {} --note {late}",
                    member.author().as_str()
                )),
            "{printed}"
        );
        assert!(
            !printed.contains(&format!(
                "NEW since the list above, so not carried: forget {first}"
            )) && !printed.contains(&format!(
                "NEW since the list above, so not carried: forget {second}"
            )),
            "{printed}"
        );
        Ok(())
    }

    /// One machine's store over `bucket`, holding ONLY the epoch-0 key — the
    /// exact shape `Config::build_store` produces before any bootstrap.
    fn epoch0_store(bucket: &Arc<MemoryBlobStore>) -> anyhow::Result<MemoryStore> {
        let blob: Arc<dyn BlobStore> = bucket.clone();
        let signer: Arc<dyn Signer> =
            Arc::new(signer_from_mnemonic(MNEMONIC, HIPPIUS_SS58_PREFIX)?);
        Ok(MemoryStore::new(
            blob.clone(),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(blob),
            Arc::new(NoopAnchor),
            signer,
            std::collections::BTreeMap::from([(0_u64, SecretKey::from_bytes([1u8; 32]))]),
            0,
            TEAM.to_owned(),
            16,
        ))
    }

    #[test]
    fn keycheck_parses_publish_and_replace() -> anyhow::Result<()> {
        let args = |list: &[&str]| list.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            parse_keycheck_args(&args(&["publish"]))?,
            Some(hippius_mem_core::PublishKeyCheck::IfAbsent)
        );
        assert_eq!(
            parse_keycheck_args(&args(&["publish", "--replace"]))?,
            Some(hippius_mem_core::PublishKeyCheck::Replace)
        );
        assert_eq!(parse_keycheck_args(&args(&["--help"]))?, None);
        assert_eq!(parse_keycheck_args(&args(&["publish", "-h"]))?, None);
        assert!(parse_keycheck_args(&args(&["replace", "--publish"])).is_err());
        Ok(())
    }

    #[test]
    fn keycheck_problems_follow_each_unpublished_reason() {
        let none = Unpublished {
            other_check: vec![],
            key_fails_on_notes: vec![],
        };
        assert!(keycheck_problems(&none).is_empty());
        assert!(provision_unpublished_warnings(&none).is_empty());

        let failed = Unpublished {
            other_check: vec![],
            key_fails_on_notes: vec![0],
        };
        let problems = keycheck_problems(&failed);
        assert_eq!(problems.len(), 1);
        assert!(
            problems[0].contains("opens fewer than half"),
            "{problems:?}"
        );
        let warnings = provision_unpublished_warnings(&failed);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].0, [0]);
        assert!(warnings[0].1.contains("opens fewer than half"));

        let other = Unpublished {
            other_check: vec![1],
            key_fails_on_notes: vec![],
        };
        let problems = keycheck_problems(&other);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].contains("is another key's"), "{problems:?}");
        let warnings = provision_unpublished_warnings(&other);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].0, [1]);
        assert!(warnings[0].1.contains("not this founder's key"));

        let both = Unpublished {
            other_check: vec![2],
            key_fails_on_notes: vec![0],
        };
        assert_eq!(keycheck_problems(&both).len(), 2);
        assert_eq!(provision_unpublished_warnings(&both).len(), 2);
    }

    /// `publish_key_checks` sorts each epoch it published nothing for by
    /// reason: another key's check (without `--replace`), or a key that does
    /// not open the epoch's notes (with it, too).
    #[tokio::test]
    async fn publish_key_checks_reports_the_epochs_it_left_unpublished() -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let first = epoch0_store(&bucket)?;
        let published = publish_key_checks(&first, PublishKeyCheck::IfAbsent).await?;
        assert!(published.other_check.is_empty() && published.key_fails_on_notes.is_empty());
        first
            .remember(hippius_mem_core::RememberInput {
                note_type: hippius_mem_core::NoteType::Decision,
                repo: hippius_mem_core::RepoScope::Global,
                tags: BTreeSet::new(),
                summary: "a note the first key opens".to_owned(),
                body: "body".to_owned(),
                force: true,
            })
            .await?;

        let blob: Arc<dyn BlobStore> = bucket.clone();
        let other_key = MemoryStore::new(
            blob.clone(),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(blob),
            Arc::new(NoopAnchor),
            Arc::new(signer_from_mnemonic(MNEMONIC, HIPPIUS_SS58_PREFIX)?),
            std::collections::BTreeMap::from([(0_u64, SecretKey::from_bytes([2u8; 32]))]),
            0,
            TEAM.to_owned(),
            16,
        );
        let if_absent = publish_key_checks(&other_key, PublishKeyCheck::IfAbsent).await?;
        assert_eq!(if_absent.other_check, [0]);
        assert!(if_absent.key_fails_on_notes.is_empty());

        let replace = publish_key_checks(&other_key, PublishKeyCheck::Replace).await?;
        assert!(replace.other_check.is_empty());
        assert_eq!(replace.key_fails_on_notes, [0]);
        Ok(())
    }

    #[tokio::test]
    async fn bootstrap_advances_the_write_epoch_to_the_newest_unwrapped_key() -> anyhow::Result<()>
    {
        // A member provisioned through a rotation (epochs 0 and 1 wrapped to
        // them) must come out of the bootstrap WRITING under epoch 1, not just
        // reading it — otherwise post-rotation notes stay sealed under the old
        // key a removed member still holds.
        let bucket = Arc::new(MemoryBlobStore::default());
        let identity = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let signer = signer_from_mnemonic(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let member_key = MemberKey::create_signed(&signer, &identity);
        publish_member_key(bucket.as_ref(), TEAM, &member_key).await?;
        provision_team_key(
            bucket.as_ref(),
            TEAM,
            &SecretKey::from_bytes([1u8; 32]),
            0,
            std::slice::from_ref(&member_key),
            None,
            &signer,
        )
        .await?;
        provision_team_key(
            bucket.as_ref(),
            TEAM,
            &SecretKey::from_bytes([2u8; 32]),
            1,
            std::slice::from_ref(&member_key),
            None,
            &signer,
        )
        .await?;

        let store = epoch0_store(&bucket)?;
        // `max_epoch` 0: the fallback range stops at epoch 0, so epoch 1 comes
        // only from the listing of this member's wraps.
        bootstrap_epochs(&store, MNEMONIC, 0).await;
        assert_eq!(
            store.current_epoch(),
            1,
            "the write epoch follows the newest bootstrapped key"
        );
        Ok(())
    }

    #[tokio::test]
    async fn bootstrap_keeps_the_write_epoch_when_nothing_newer_unwraps() -> anyhow::Result<()> {
        // A fresh bucket (no wraps at all) must leave the configured founding
        // epoch alone — the advancement is strictly monotonic and evidence-based.
        let bucket = Arc::new(MemoryBlobStore::default());
        let store = epoch0_store(&bucket)?;
        bootstrap_epochs(&store, MNEMONIC, 3).await;
        assert_eq!(
            store.current_epoch(),
            0,
            "no unwrappable newer epoch means no advancement"
        );
        Ok(())
    }

    #[test]
    fn remove_args_accept_exactly_one_ss58() -> anyhow::Result<()> {
        let target = parse_remove_args(&[ALICE.to_owned()])?.expect("not help");
        assert_eq!(target.as_str(), ALICE);
        assert!(parse_remove_args(&["--help".to_owned()])?.is_none());
        Ok(())
    }

    #[test]
    fn remove_args_reject_missing_extra_and_malformed() -> anyhow::Result<()> {
        // Each refusal fires BEFORE any store/S3 operation runs, and the
        // extra-argument message redirects to `rotate --members` (the command
        // an operator passing a list most likely wanted).
        assert!(parse_remove_args(&[]).is_err(), "no address is an error");
        let Err(err) = parse_remove_args(&[ALICE.to_owned(), DEV.to_owned()]) else {
            anyhow::bail!("two addresses must be rejected");
        };
        assert!(
            err.to_string().contains("rotate --members"),
            "the extra-argument refusal points at rotate --members: {err}"
        );
        assert!(
            parse_remove_args(&["not-an-ss58".to_owned()]).is_err(),
            "a malformed address must be rejected"
        );
        Ok(())
    }

    /// Publish `extra_members` (the founder is inserted automatically by the
    /// manifest signing) through the PUBLIC ingestion path and hand back the
    /// manifest exactly as `remove` loads it.
    async fn published_manifest(
        extra_members: &[&str],
    ) -> anyhow::Result<Option<hippius_mem_core::TeamManifest>> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let store = epoch0_store(&bucket)?;
        let members = extra_members
            .iter()
            .map(|raw| Ss58::new(*raw).map_err(anyhow::Error::from))
            .collect::<anyhow::Result<BTreeSet<Ss58>>>()?;
        store.publish_membership(members).await?;
        Ok(store.membership_manifest().await?)
    }

    #[tokio::test]
    async fn remove_plan_refuses_an_open_team() -> anyhow::Result<()> {
        // No manifest ever published: nothing to remove from, and the refusal
        // must point at publish-membership, not fail obscurely downstream.
        let bucket = Arc::new(MemoryBlobStore::default());
        let store = epoch0_store(&bucket)?;
        let manifest = store.membership_manifest().await?;
        let Err(err) = plan_removal(manifest, &Ss58::new(ALICE)?) else {
            anyhow::bail!("an open team must refuse removal");
        };
        assert!(matches!(err, RemoveRefusal::OpenTeam));
        assert!(
            err.to_string().contains("publish-membership"),
            "the refusal names the command that creates a roster: {err}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn remove_skips_republish_when_member_already_gone() -> anyhow::Result<()> {
        // Roster is {founder, DEV}; ALICE is absent from it. This is exactly
        // the shape a re-run-after-partial-failure leaves behind (a prior
        // `remove ALICE` already published the shrink but never finished
        // rotating), and `plan_removal` cannot tell that apart from "ALICE
        // was never a member" -- so BOTH resolve to the same idempotent
        // Skip, never a refusal, so `remove` stays safe to re-run.
        let manifest = published_manifest(&[DEV]).await?;
        let step = plan_removal(manifest, &Ss58::new(ALICE)?).map_err(|refusal| {
            anyhow::anyhow!("an absent target must not be refused: {refusal}")
        })?;
        assert_eq!(
            step,
            RemovalStep::AlreadyExcluded,
            "an already-absent target must produce a Skip, not a republish"
        );
        Ok(())
    }

    #[tokio::test]
    async fn remove_plan_refuses_founder_self_removal() -> anyhow::Result<()> {
        let manifest = published_manifest(&[ALICE]).await?;
        let founder = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?.ss58;
        let Err(err) = plan_removal(manifest, &founder) else {
            anyhow::bail!("the founder must not be removable");
        };
        assert!(matches!(err, RemoveRefusal::TargetIsFounder { .. }));
        assert!(
            err.to_string().contains("dissolution"),
            "the refusal explains why self-removal is out of scope: {err}"
        );
        Ok(())
    }

    #[test]
    fn remove_failure_context_keeps_the_revoke_reminder() -> anyhow::Result<()> {
        // The half-applied path (manifest published, rotation refused) exits
        // through an error chain; the revoke reminder must lead that chain —
        // the operator finishing via plain `rotate` would otherwise never
        // hear about the sub-token again — while the underlying cause stays
        // visible below it.
        let target = Ss58::new(ALICE)?;
        let err = anyhow::anyhow!("nothing to rotate").context(pending_revoke_reminder(&target));
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains(ALICE) && rendered.contains("Sub Tokens"),
            "the reminder names the target and where to revoke: {rendered}"
        );
        assert!(
            rendered.contains("nothing to rotate"),
            "the underlying rotation failure stays in the chain: {rendered}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn remove_plan_shrinks_the_roster_to_exactly_the_rest() -> anyhow::Result<()> {
        // The set handed to the publish+rotate path is EXACTLY roster minus the
        // target — nothing dropped, nothing invented, founder retained.
        let manifest = published_manifest(&[ALICE, DEV]).await?;
        let founder = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?.ss58;
        let step = plan_removal(manifest, &Ss58::new(DEV)?)
            .map_err(|refusal| anyhow::anyhow!("unexpected refusal: {refusal}"))?;
        assert_eq!(
            step,
            RemovalStep::Publish(BTreeSet::from([founder, Ss58::new(ALICE)?]))
        );
        Ok(())
    }

    /// A minimal [`Config`] fixture naming this test module's `TEAM`/`MNEMONIC`
    /// fixtures, for tests that call `publish_and_rotate` directly (it needs
    /// `cfg.team` for logging and `cfg.max_epoch` as the rotation floor).
    fn rotation_test_config() -> Config {
        let mut cfg = Config::default();
        cfg.team = TEAM.to_owned();
        cfg
    }

    /// A bucket that refuses every wrap write, so a rotation fails after the
    /// membership publish.
    struct RefusesWraps(MemoryBlobStore);

    #[async_trait::async_trait]
    impl BlobStore for RefusesWraps {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.0.put(key, bytes).await
        }

        async fn put_if_absent(
            &self,
            key: &str,
            bytes: Vec<u8>,
        ) -> Result<hippius_mem_core::CreateOutcome, MemError> {
            if key.starts_with(&format!("{TEAM}/_keys/")) {
                return Err(MemError::Storage("wrap writes are refused here".to_owned()));
            }
            self.0.put_if_absent(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            self.0.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            self.0.list(prefix).await
        }

        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.0.delete(key).await
        }
    }

    /// A rotation that fails after the membership publish says the membership
    /// landed and how to finish, and keeps the cause in the chain.
    #[tokio::test]
    async fn a_rotation_failing_after_the_publish_names_the_half_applied_state()
    -> anyhow::Result<()> {
        let blob: Arc<dyn BlobStore> = Arc::new(RefusesWraps(MemoryBlobStore::default()));
        let store = MemoryStore::new(
            Arc::clone(&blob),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(Arc::clone(&blob)),
            Arc::new(NoopAnchor),
            Arc::new(signer_from_mnemonic(MNEMONIC, HIPPIUS_SS58_PREFIX)?),
            std::collections::BTreeMap::from([(0_u64, SecretKey::from_bytes([1u8; 32]))]),
            0,
            TEAM.to_owned(),
            16,
        );
        let cfg = rotation_test_config();
        store
            .publish_membership(BTreeSet::from([Ss58::new(DEV)?]))
            .await?;
        let founder = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let roster = Some(BTreeSet::from([founder.ss58.clone()]));

        let err = publish_and_rotate(&cfg, &store, &[founder], roster, true)
            .await
            .expect_err("the wrap writes are refused");
        assert!(
            format!("{err:#}").contains("membership WAS already published"),
            "{err:#}"
        );
        assert!(
            err.chain().any(|cause| matches!(
                cause.downcast_ref::<MemError>(),
                Some(MemError::RotationClaimUnknown { source, .. })
                    if matches!(**source, MemError::Storage(_))
            )),
            "{err:#}"
        );
        assert!(
            blob.list(&format!("{TEAM}/_keys/")).await?.is_empty(),
            "no wrap is written"
        );
        Ok(())
    }

    /// A plain rotation that fails published no membership, so its error does
    /// not claim a half-applied state; it would send the operator after a
    /// roster change that never happened.
    #[tokio::test]
    async fn a_plain_rotation_failing_claims_no_membership_publish() -> anyhow::Result<()> {
        let blob: Arc<dyn BlobStore> = Arc::new(RefusesWraps(MemoryBlobStore::default()));
        let store = MemoryStore::new(
            Arc::clone(&blob),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(Arc::clone(&blob)),
            Arc::new(NoopAnchor),
            Arc::new(signer_from_mnemonic(MNEMONIC, HIPPIUS_SS58_PREFIX)?),
            std::collections::BTreeMap::from([(0_u64, SecretKey::from_bytes([1u8; 32]))]),
            0,
            TEAM.to_owned(),
            16,
        );
        let founder = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        store
            .publish_membership(BTreeSet::from([founder.ss58.clone()]))
            .await?;

        let err = publish_and_rotate(&rotation_test_config(), &store, &[founder], None, true)
            .await
            .expect_err("the wrap writes are refused");
        assert!(
            !format!("{err:#}").contains("membership WAS already published"),
            "{err:#}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn publish_and_rotate_skips_rotation_when_should_rotate_is_false() -> anyhow::Result<()> {
        // A completed-removal re-run (or a bogus never-a-member target) must
        // not mint a gratuitous new epoch just because `remove` was invoked
        // again -- `should_rotate = false` must publish (when asked) but never
        // call `rotate_key`, so the write epoch is untouched.
        let bucket = Arc::new(MemoryBlobStore::default());
        let store = epoch0_store(&bucket)?;
        let cfg = rotation_test_config();
        let founder = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let roster = Some(BTreeSet::from([founder.ss58.clone()]));

        publish_and_rotate(&cfg, &store, &[founder], roster, false).await?;

        assert_eq!(
            store.current_epoch(),
            0,
            "should_rotate = false must never advance the write epoch"
        );
        Ok(())
    }

    #[test]
    fn removal_requires_rotation_is_true_for_a_real_removal() {
        let step = RemovalStep::Publish(BTreeSet::new());
        assert!(
            removal_requires_rotation(&step),
            "a real removal (the roster shrank in this invocation) must always rotate"
        );
    }

    #[test]
    fn removal_requires_rotation_is_false_when_already_excluded() {
        assert!(
            !removal_requires_rotation(&RemovalStep::AlreadyExcluded),
            "nothing changed in this invocation, so no rotation is needed"
        );
    }

    #[tokio::test]
    async fn remove_rotates_a_bundle_provisioned_target_never_wrapped_in_keys() -> anyhow::Result<()>
    {
        // `join --bundle` hands a member `team_key_hex` directly (see
        // `join_bundle`), so a bundle-provisioned member NEVER appears in any
        // `_keys/` wrap. `removal_requires_rotation` asks whether THIS
        // invocation's republish actually shrank the roster -- which it did
        // here -- independent of `_keys/`.
        let bucket = Arc::new(MemoryBlobStore::default());
        let store = epoch0_store(&bucket)?;
        let cfg = rotation_test_config();

        // The founder publishes a MemberKey so `rotate_key` has someone to
        // wrap the new epoch to; the target never does -- a
        // bundle-provisioned member already holds the team key and need
        // not `join`.
        let founder_signer = signer_from_mnemonic(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let founder_identity = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let founder_key = MemberKey::create_signed(&founder_signer, &founder_identity);
        publish_member_key(bucket.as_ref(), TEAM, &founder_key).await?;

        let target = Ss58::new(DEV)?;
        store
            .publish_membership(BTreeSet::from([target.clone()]))
            .await?;
        let manifest = store.membership_manifest().await?;

        let step = plan_removal(manifest, &target)
            .map_err(|refusal| anyhow::anyhow!("unexpected refusal: {refusal}"))?;
        assert!(
            matches!(step, RemovalStep::Publish(_)),
            "the target was in the roster; expected a Publish step"
        );
        let should_rotate = removal_requires_rotation(&step);
        assert!(
            should_rotate,
            "a real removal must always rotate, independent of _keys/ membership"
        );

        let RemovalStep::Publish(remaining) = step else {
            anyhow::bail!("expected a Publish step");
        };
        publish_and_rotate(
            &cfg,
            &store,
            &[founder_identity],
            Some(remaining),
            should_rotate,
        )
        .await?;

        assert_eq!(
            store.current_epoch(),
            1,
            "removing a bundle-provisioned member (never in _keys/) must still rotate the epoch"
        );
        Ok(())
    }

    #[tokio::test]
    async fn remove_does_not_rotate_when_the_target_is_already_off_the_roster() -> anyhow::Result<()>
    {
        // Re-running `remove <ss58>` after a prior run already published the
        // shrink AND rotated (or when the address was never a member) must not
        // mint a gratuitous new epoch just because the operator ran the command
        // again.
        let bucket = Arc::new(MemoryBlobStore::default());
        let store = epoch0_store(&bucket)?;
        let cfg = rotation_test_config();

        let target = Ss58::new(DEV)?;
        // The roster already excludes the target -- exactly the shape a
        // completed prior removal leaves behind.
        store.publish_membership(BTreeSet::new()).await?;
        let manifest = store.membership_manifest().await?;

        let step = plan_removal(manifest, &target)
            .map_err(|refusal| anyhow::anyhow!("unexpected refusal: {refusal}"))?;
        assert_eq!(step, RemovalStep::AlreadyExcluded);
        let should_rotate = removal_requires_rotation(&step);
        assert!(!should_rotate, "an already-excluded target must not rotate");

        let founder = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        publish_and_rotate(&cfg, &store, &[founder], None, should_rotate).await?;

        assert_eq!(
            store.current_epoch(),
            0,
            "re-running remove after full completion must not rotate the epoch"
        );
        Ok(())
    }

    #[test]
    fn no_arg_subcommands_reject_stray_arguments() -> anyhow::Result<()> {
        // `provision --members X` (confused with publish-membership) or
        // `members --help` must fail loudly BEFORE the store/S3 operation runs.
        let stray = vec!["--members".to_owned(), "x".to_owned()];
        let Err(err) = reject_args("provision", &stray) else {
            anyhow::bail!("stray arguments must be rejected");
        };
        assert!(
            err.to_string().contains("provision") && err.to_string().contains("--members"),
            "the error names the subcommand and the stray argument: {err}"
        );
        assert!(reject_args("members", &[]).is_ok(), "no args is fine");
        Ok(())
    }

    #[test]
    fn provision_args_default_to_ensuring_a_recovery_key() -> anyhow::Result<()> {
        assert_eq!(
            parse_provision_args(&[])?,
            Some(ProvisionRecovery::EnsurePresent),
            "bare `provision` ensures a recovery key is present by default"
        );
        assert_eq!(
            parse_provision_args(&["--rotate-recovery".to_owned()])?,
            Some(ProvisionRecovery::Rotate { force: false }),
        );
        assert_eq!(parse_provision_args(&["--help".to_owned()])?, None);
        assert_eq!(parse_provision_args(&["-h".to_owned()])?, None);
        Ok(())
    }

    #[test]
    fn provision_args_no_recovery_opts_out() -> anyhow::Result<()> {
        let args = vec!["--no-recovery".to_owned()];
        assert_eq!(
            parse_provision_args(&args)?,
            Some(ProvisionRecovery::Skip),
            "--no-recovery must opt out of recovery-key generation"
        );
        Ok(())
    }

    #[test]
    fn provision_args_reject_unknown_or_conflicting_flags() -> anyhow::Result<()> {
        let args = vec!["--bogus".to_owned()];
        let Err(err) = parse_provision_args(&args) else {
            anyhow::bail!("an unknown flag must be rejected");
        };
        assert!(
            err.to_string().contains("--bogus"),
            "the refusal names the offending flag: {err}"
        );
        assert!(
            parse_provision_args(&["--no-recovery".to_owned(), "--rotate-recovery".to_owned()])
                .is_err(),
            "combining --no-recovery and --rotate-recovery must be rejected"
        );
        Ok(())
    }

    #[tokio::test]
    async fn re_running_provision_preserves_existing_recovery_key_until_rotate_recovery()
    -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let store = epoch0_store(&bucket)?;
        store
            .publish_membership(BTreeSet::from([Ss58::new(DEV)?]))
            .await?;

        // First `provision` (`EnsurePresent`): manifest has `recovery_key == None`,
        // so a fresh recovery key is minted and printed.
        let mut first_out = Vec::new();
        reconcile_recovery_key(
            &store,
            TEAM,
            ProvisionRecovery::EnsurePresent,
            &[],
            &mut first_out,
        )
        .await?;
        let first_text = String::from_utf8(first_out)?;
        assert!(first_text.contains("RECOVERY SEED"), "{first_text}");
        let first_manifest = store
            .membership_manifest()
            .await?
            .expect("manifest published");
        let first_key = first_manifest
            .recovery_key
            .expect("first provision mints a recovery key");

        // Second `provision` (`EnsurePresent`): manifest already carries
        // `recovery_key`, so it is preserved untouched and NO new seed is minted.
        let mut second_out = Vec::new();
        reconcile_recovery_key(
            &store,
            TEAM,
            ProvisionRecovery::EnsurePresent,
            &[],
            &mut second_out,
        )
        .await?;
        let second_text = String::from_utf8(second_out)?;
        assert!(
            second_text.contains("existing recovery key")
                && second_text.contains("--rotate-recovery")
                && !second_text.contains("RECOVERY SEED"),
            "re-running bare provision must preserve the recovery key: {second_text}"
        );
        let second_manifest = store
            .membership_manifest()
            .await?
            .expect("manifest published");
        assert_eq!(second_manifest.recovery_key, Some(first_key));
        assert_eq!(second_manifest.version, first_manifest.version);

        // `provision --rotate-recovery` (`Rotate`): replaces the existing
        // recovery key and prints the REPLACES warning.
        let mut rotated_out = Vec::new();
        reconcile_recovery_key(
            &store,
            TEAM,
            ProvisionRecovery::Rotate { force: false },
            &[],
            &mut rotated_out,
        )
        .await?;
        let rotated_text = String::from_utf8(rotated_out)?;
        assert!(
            rotated_text.contains("REPLACES") && rotated_text.contains("RECOVERY SEED"),
            "{rotated_text}"
        );
        let rotated_manifest = store
            .membership_manifest()
            .await?
            .expect("manifest published");
        assert_ne!(rotated_manifest.recovery_key, Some(first_key));
        assert!(rotated_manifest.recovery_key.is_some());
        Ok(())
    }

    #[test]
    fn unwrap_identities_always_leads_with_author_seed_hex() -> anyhow::Result<()> {
        let mut profile = TeamProfile::default();
        profile.author_seed_hex = "42".repeat(32);
        let signer = profile.signer()?;
        let seed_id = seed_identity_for_profile(&profile)?;
        assert_eq!(seed_id.ss58, signer.author_ss58());
        if std::env::var("HIPPIUS_MEM_MNEMONIC")
            .ok()
            .is_none_or(|m| m.trim().is_empty())
        {
            let identities = unwrap_identities_for_profile(&profile)?;
            assert_eq!(identities.len(), 1);
            assert_eq!(identities[0].ss58, signer.author_ss58());
        }
        Ok(())
    }

    #[tokio::test]
    async fn bootstrap_with_multiple_identities_unwraps_both_seed_and_mnemonic_epochs()
    -> anyhow::Result<()> {
        // Epoch 1 was wrapped to `author_seed_hex` (`seed_id`) while an
        // unrelated valid mnemonic (`MNEMONIC`) is ALSO in the candidate list,
        // and epoch 2 was wrapped to `MNEMONIC`: additive bootstrap must unlock
        // BOTH epochs and advance the write epoch to 2.
        let bucket = Arc::new(MemoryBlobStore::default());
        let founder_signer = signer_from_mnemonic(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let mnemonic_identity = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let seed_identity = hippius_mem_core::Identity::from_seed(
            zeroize::Zeroizing::new([0x42; 32]),
            HIPPIUS_SS58_PREFIX,
        )?;
        let store = epoch0_store(&bucket)?;

        let member_seed_key = MemberKey::create_signed(&founder_signer, &seed_identity);
        let member_mnemonic_key = MemberKey::create_signed(&founder_signer, &mnemonic_identity);
        provision_team_key(
            bucket.as_ref(),
            TEAM,
            &SecretKey::from_bytes([2u8; 32]),
            1,
            &[member_seed_key],
            None,
            &founder_signer,
        )
        .await?;
        provision_team_key(
            bucket.as_ref(),
            TEAM,
            &SecretKey::from_bytes([3u8; 32]),
            2,
            &[member_mnemonic_key],
            None,
            &founder_signer,
        )
        .await?;

        bootstrap_epochs_with_identities(&store, &[seed_identity, mnemonic_identity], 0).await;
        assert_eq!(store.held_epochs(), vec![0, 1, 2]);
        assert_eq!(store.current_epoch(), 2);
        Ok(())
    }

    /// A bucket whose first manifest listing fails, as a brief storage fault.
    struct FailsFirstManifestList {
        inner: Arc<MemoryBlobStore>,
        failed: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl BlobStore for FailsFirstManifestList {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.inner.put(key, bytes).await
        }

        async fn put_if_absent(
            &self,
            key: &str,
            bytes: Vec<u8>,
        ) -> Result<hippius_mem_core::CreateOutcome, MemError> {
            self.inner.put_if_absent(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            self.inner.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            if prefix.starts_with(&format!("{TEAM}/_manifest/"))
                && !self.failed.swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(MemError::Storage("brief storage fault".to_owned()));
            }
            self.inner.list(prefix).await
        }

        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.inner.delete(key).await
        }
    }

    /// A brief fault while trying `author_seed_hex` must not cost the epochs
    /// only the mnemonic opens.
    #[tokio::test]
    async fn bootstrap_tries_the_mnemonic_after_the_seed_identity_fails() -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let signer = signer_from_mnemonic(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let mnemonic = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let seed = hippius_mem_core::Identity::from_seed(
            zeroize::Zeroizing::new([0x42; 32]),
            HIPPIUS_SS58_PREFIX,
        )?;
        provision_team_key(
            bucket.as_ref(),
            TEAM,
            &SecretKey::from_bytes([2u8; 32]),
            1,
            &[MemberKey::create_signed(&signer, &mnemonic)],
            None,
            &signer,
        )
        .await?;

        let faulty = Arc::new(FailsFirstManifestList {
            inner: bucket,
            failed: std::sync::atomic::AtomicBool::new(false),
        });
        let blob: Arc<dyn BlobStore> = faulty.clone();
        let store = MemoryStore::new(
            Arc::clone(&blob),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(blob),
            Arc::new(NoopAnchor),
            Arc::new(signer),
            std::collections::BTreeMap::from([(0_u64, SecretKey::from_bytes([1u8; 32]))]),
            0,
            TEAM.to_owned(),
            16,
        );

        bootstrap_epochs_with_identities(&store, &[seed, mnemonic], 0).await;
        assert!(
            faulty.failed.load(std::sync::atomic::Ordering::SeqCst),
            "the fault must have fired"
        );
        assert_eq!(store.held_epochs(), vec![0, 1]);
        assert_eq!(store.current_epoch(), 1);
        Ok(())
    }

    /// A founder that joined with a mnemonic (the only way before
    /// `author_seed_hex` keys) must still be able to rotate with it, and must
    /// be refused without it, keeping the member key it published.
    #[tokio::test]
    async fn a_founder_who_joined_with_a_mnemonic_rotates_with_it() -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let store = epoch0_store(&bucket)?;
        let seed = || {
            hippius_mem_core::Identity::from_seed(
                zeroize::Zeroizing::new([0x42; 32]),
                HIPPIUS_SS58_PREFIX,
            )
        };
        let mnemonic = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        store.publish_membership(BTreeSet::new()).await?;
        store.join_as_member(&mnemonic).await?;
        let cfg = rotation_test_config();

        let err = publish_and_rotate(&cfg, &store, &[seed()?], None, true)
            .await
            .expect_err("author_seed_hex alone does not match the published key");
        assert!(matches!(
            err.downcast_ref::<MemError>(),
            Some(MemError::MemberKeyMismatch { .. })
        ));
        assert_eq!(store.current_epoch(), 0, "a refusal rotates nothing");

        publish_and_rotate(&cfg, &store, &[seed()?, mnemonic], None, true).await?;
        assert_eq!(store.current_epoch(), 1);
        let reader = epoch0_store(&bucket)?;
        bootstrap_epochs(&reader, MNEMONIC, 0).await;
        assert_eq!(
            reader.held_epochs(),
            vec![0, 1],
            "the new epoch is wrapped to the key the founder published"
        );
        Ok(())
    }

    #[test]
    fn recover_rejects_any_argument() -> anyhow::Result<()> {
        // A bare stray argument is refused generically...
        let stray = vec!["--bogus".to_owned()];
        let Err(err) = reject_recover_args(&stray) else {
            anyhow::bail!("a stray argument must be rejected");
        };
        assert!(
            err.to_string().to_lowercase().contains("argv"),
            "the generic refusal still explains the seed is never on argv: {err}"
        );

        // ...and a seed-shaped flag gets the POINTED refusal, mirroring
        // `upgrade`'s `--secret` rejection.
        for flag in ["--seed", "--recovery-seed"] {
            let args = vec![flag.to_owned(), "deadbeef".to_owned()];
            let Err(err) = reject_recover_args(&args) else {
                anyhow::bail!("a seed-shaped flag must be rejected with a pointed error");
            };
            let rendered = err.to_string();
            assert!(
                rendered.to_lowercase().contains("argv") && rendered.contains(flag),
                "the pointed refusal names the flag and argv: {rendered}"
            );
        }

        assert!(
            reject_recover_args(&[]).is_ok(),
            "no arguments is the only accepted form"
        );
        Ok(())
    }

    #[test]
    fn recover_rejects_the_seed_equals_form_without_echoing_the_value() -> anyhow::Result<()> {
        // `--seed=<value>` (as opposed to the exact `--seed` form) must hit the
        // same pointed refusal as bare `--seed`, and the seed value itself must
        // never appear in the rendered error.
        let seed_value = "deadbeef".repeat(8); // 64 hex chars, a plausible seed shape
        for flag in ["--seed", "--recovery-seed"] {
            let args = vec![format!("{flag}={seed_value}")];
            let Err(err) = reject_recover_args(&args) else {
                anyhow::bail!("{flag}=<value> must be rejected");
            };
            let rendered = err.to_string();
            assert!(
                rendered.to_lowercase().contains("argv") && rendered.contains(flag),
                "the pointed refusal still names the flag and argv: {rendered}"
            );
            assert!(
                !rendered.contains(&seed_value),
                "the seed value must never be echoed into the error text: {rendered}"
            );
        }
        Ok(())
    }

    #[test]
    fn recover_generic_refusal_strips_the_value_from_an_equals_form() -> anyhow::Result<()> {
        // A non-seed-shaped `--flag=value` still must not echo the value:
        // the generic refusal path must name only the flag, never anything
        // after `=`.
        let args = vec!["--bogus=super-secret-looking-value".to_owned()];
        let Err(err) = reject_recover_args(&args) else {
            anyhow::bail!("an unknown flag must be rejected");
        };
        let rendered = err.to_string();
        assert!(rendered.contains("--bogus"), "names the flag: {rendered}");
        assert!(
            !rendered.contains("super-secret-looking-value"),
            "the value after `=` must not be echoed: {rendered}"
        );
        Ok(())
    }

    #[test]
    fn hex_seed_round_trips_to_the_same_signer() -> anyhow::Result<()> {
        let seed_hex = "11".repeat(32);
        let a = sr25519_signer_from_hex_seed(&seed_hex)?;
        let b = sr25519_signer_from_hex_seed(&seed_hex)?;
        assert_eq!(
            a.author_ss58(),
            b.author_ss58(),
            "the same hex seed must always derive the same identity"
        );
        Ok(())
    }

    #[test]
    fn hex_seed_rejects_malformed_input() {
        assert!(
            sr25519_signer_from_hex_seed("not-hex").is_err(),
            "non-hex input must be rejected"
        );
        assert!(
            sr25519_signer_from_hex_seed("ab").is_err(),
            "a seed shorter than 32 bytes must be rejected"
        );
        assert!(
            sr25519_signer_from_hex_seed(&"ab".repeat(33)).is_err(),
            "a seed longer than 32 bytes must be rejected"
        );
    }

    #[test]
    fn recovery_seed_banner_warns_when_it_replaces_an_existing_key() -> anyhow::Result<()> {
        // When `--rotate-recovery` replaces an existing recovery key, the
        // operator must be told the seed stored offline just stopped working.
        let mut buf = Vec::new();
        print_recovery_seed(&mut buf, "deadbeef", true)?;
        let rendered = String::from_utf8(buf)?;
        assert!(
            rendered.contains("REPLACES") && rendered.contains("no longer works"),
            "a re-run must warn that it replaces the previous seed: {rendered}"
        );
        Ok(())
    }

    #[test]
    fn recovery_seed_banner_first_run_has_no_replaces_warning() -> anyhow::Result<()> {
        let mut buf = Vec::new();
        print_recovery_seed(&mut buf, "deadbeef", false)?;
        let rendered = String::from_utf8(buf)?;
        assert!(
            !rendered.contains("REPLACES"),
            "naming a FIRST recovery key must not claim to replace one: {rendered}"
        );
        Ok(())
    }

    #[test]
    fn recovery_seed_banner_never_omits_the_full_power_warning() -> anyhow::Result<()> {
        // Carry-forward mandate #2: every printout of a recovery seed states
        // the full-power-credential warning, regardless of `replaces_existing`.
        for replaces in [false, true] {
            let mut buf = Vec::new();
            print_recovery_seed(&mut buf, "deadbeef", replaces)?;
            let rendered = String::from_utf8(buf)?;
            assert!(
                rendered.contains("FULL-POWER") && rendered.contains("AT ANY TIME"),
                "replaces={replaces}: the full-power warning must always print: {rendered}"
            );
        }
        Ok(())
    }

    /// A throwaway, structurally-valid [`TeamManifest`] fixture for banner
    /// content tests — its signature/members are irrelevant, only the
    /// `founder` field the banner interpolates matters.
    fn fixture_manifest() -> anyhow::Result<TeamManifest> {
        let signer = Sr25519Signer::from_seed_with_prefix(&[1_u8; 32], HIPPIUS_SS58_PREFIX)?;
        Ok(TeamManifest::create_signed(
            &signer,
            "team".to_owned(),
            BTreeSet::from([signer.author_ss58()]),
            3,
        ))
    }

    #[test]
    fn recovery_outcome_banner_instructs_setting_author_seed_hex() -> anyhow::Result<()> {
        // Re-pinning founder_ss58 alone does not unfreeze administration — the
        // banner must also tell the operator to set the just-entered seed as
        // author_seed_hex (the actual founder signing identity) somewhere.
        let manifest = fixture_manifest()?;
        let recovery = FounderRecovery {
            manifest: manifest.clone(),
            rotation: None,
        };
        let mut buf = Vec::new();
        print_recovery_outcome(&mut buf, &recovery, "deadbeef")?;
        let rendered = String::from_utf8(buf)?;
        assert!(
            rendered.contains("author_seed_hex")
                && rendered.contains("HIPPIUS_MEM_AUTHOR_SEED_HEX"),
            "the banner must instruct setting author_seed_hex: {rendered}"
        );
        assert!(
            rendered.contains("founder_ss58") && rendered.contains("HIPPIUS_MEM_FOUNDER_SS58"),
            "the banner must still instruct the founder_ss58 re-pin: {rendered}"
        );
        assert!(
            rendered.contains(manifest.founder.as_str()),
            "the banner must name the new founder address: {rendered}"
        );
        assert!(
            rendered.contains("deadbeef"),
            "the banner must show the fresh recovery seed: {rendered}"
        );
        Ok(())
    }

    /// Bare `join`: publishes when absent, and keeps an existing key matching
    /// `author_seed_hex` or `HIPPIUS_MEM_MNEMONIC` without rewriting it.
    #[tokio::test]
    async fn bare_join_publishes_a_missing_key_and_keeps_a_matching_one() -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let store = epoch0_store(&bucket)?;
        let author = signer_from_mnemonic(MNEMONIC, HIPPIUS_SS58_PREFIX)?.author_ss58();
        let key_path = format!("{TEAM}/_memberkeys/{}", author.as_str());
        let make_seed = || {
            hippius_mem_core::Identity::from_seed(
                zeroize::Zeroizing::new([0x42; 32]),
                HIPPIUS_SS58_PREFIX,
            )
        };
        let seed_id = make_seed()?;
        let mnemonic_id = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?;

        // 1. No key -> publishes author_seed_hex key.
        let mut out = Vec::new();
        run_bare_join(
            &store,
            &seed_id,
            std::slice::from_ref(&seed_id),
            false,
            0,
            &mut out,
        )
        .await?;
        let seed_bytes = bucket.get(&key_path).await?;
        let keys = hippius_mem_core::load_member_keys(bucket.as_ref(), TEAM).await?;
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].x25519_public, seed_id.x25519_public());

        // 2. Seed match -> keeps without rewriting and says so.
        let mut out = Vec::new();
        run_bare_join(
            &store,
            &seed_id,
            std::slice::from_ref(&seed_id),
            false,
            0,
            &mut out,
        )
        .await?;
        assert_eq!(
            bucket.get(&key_path).await?,
            seed_bytes,
            "matching seed key must not be rewritten"
        );
        let kept_msg = String::from_utf8(out)?;
        assert!(
            kept_msg.contains("keeping the existing published key"),
            "{kept_msg}"
        );

        // 3. Mnemonic match -> keeps the mnemonic key without rewriting and says so.
        store.replace_member_key(&mnemonic_id).await?;
        let mnemonic_bytes = bucket.get(&key_path).await?;
        let mut out = Vec::new();
        let both = [
            make_seed()?,
            derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?,
        ];
        run_bare_join(&store, &seed_id, &both, false, 0, &mut out).await?;
        assert_eq!(
            bucket.get(&key_path).await?,
            mnemonic_bytes,
            "matching mnemonic key must not be rewritten"
        );
        let kept_mnemonic = String::from_utf8(out)?;
        assert!(
            kept_mnemonic.contains("keeping the existing published key"),
            "{kept_mnemonic}"
        );

        Ok(())
    }

    /// Bare `join` refuses a mismatch before any write, and replaces the key
    /// only with `--replace-key`, warning about old wraps and `rotate`.
    #[tokio::test]
    async fn bare_join_refuses_a_mismatch_and_replaces_only_on_request() -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let store = epoch0_store(&bucket)?;
        let author = signer_from_mnemonic(MNEMONIC, HIPPIUS_SS58_PREFIX)?.author_ss58();
        let key_path = format!("{TEAM}/_memberkeys/{}", author.as_str());
        let seed_id = hippius_mem_core::Identity::from_seed(
            zeroize::Zeroizing::new([0x42; 32]),
            HIPPIUS_SS58_PREFIX,
        )?;
        store
            .replace_member_key(&derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?)
            .await?;
        let mnemonic_bytes = bucket.get(&key_path).await?;

        // Mismatch (only seed_id provided while the mnemonic key is published)
        // -> refused before any write.
        let mut out = Vec::new();
        let err = run_bare_join(
            &store,
            &seed_id,
            std::slice::from_ref(&seed_id),
            false,
            0,
            &mut out,
        )
        .await
        .expect_err("mismatch without --replace-key must refuse");
        assert!(
            matches!(
                err.downcast_ref::<MemError>(),
                Some(MemError::MemberKeyMismatch { .. })
            ),
            "{err:#}"
        );
        assert_eq!(
            bucket.get(&key_path).await?,
            mnemonic_bytes,
            "refusal must not modify the published key"
        );

        // --replace-key -> overwrites with author_seed_hex and warns about
        // old wrapped keys and founder `rotate`.
        let mut out = Vec::new();
        run_bare_join(
            &store,
            &seed_id,
            std::slice::from_ref(&seed_id),
            true,
            0,
            &mut out,
        )
        .await?;
        let keys = hippius_mem_core::load_member_keys(bucket.as_ref(), TEAM).await?;
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].x25519_public, seed_id.x25519_public());
        let warn_msg = String::from_utf8(out)?;
        assert!(
            warn_msg.contains("unreadable") && warn_msg.contains("rotate"),
            "replace-key warning must explain old wraps stay unreadable and name rotate: {warn_msg}"
        );
        Ok(())
    }

    /// The `upgrade` automatic publisher (`publish_founder_member_key`) keeps
    /// its best-effort behavior and never replaces a different published key.
    #[tokio::test]
    async fn publish_founder_member_key_never_replaces_a_different_key() -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let store = epoch0_store(&bucket)?;
        let prior = derive_identity(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            HIPPIUS_SS58_PREFIX,
        )?;
        store.join_as_member(&prior).await?;

        let mut cfg = Config::default();
        cfg.team = TEAM.to_owned();
        cfg.author_seed_hex = "42".repeat(32);
        let profile = cfg.primary_profile();

        publish_founder_member_key(&store, &profile).await;

        let keys = hippius_mem_core::load_member_keys(bucket.as_ref(), TEAM).await?;
        assert_eq!(keys.len(), 1);
        assert_eq!(
            keys[0].x25519_public,
            prior.x25519_public(),
            "upgrade's automatic publisher must never replace a different published key"
        );
        Ok(())
    }

    /// A pinned founder with NO manifest yet can bootstrap membership and
    /// rotate in one `rotate --members` call: membership v0 is published,
    /// the founder's member key is published, and epoch 1 is wrapped to the
    /// founder and authorized members.
    #[tokio::test]
    async fn rotate_members_bootstraps_first_manifest_for_pinned_founder() -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let founder_signer = signer_from_mnemonic(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let founder_ss58 = founder_signer.author_ss58();
        let founder_id = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let store = epoch0_store(&bucket)?.with_pinned_founder(Some(founder_ss58.clone()));
        let cfg = rotation_test_config();

        // Also publish a second member's key so we prove both founder and
        // listed member receive epoch 1 wraps.
        let member_signer = Sr25519Signer::from_seed_with_prefix(&[0x33; 32], HIPPIUS_SS58_PREFIX)?;
        let member_id = hippius_mem_core::Identity::from_seed(
            zeroize::Zeroizing::new([0x33; 32]),
            HIPPIUS_SS58_PREFIX,
        )?;
        let member_key = MemberKey::create_signed(&member_signer, &member_id);
        publish_member_key(bucket.as_ref(), TEAM, &member_key).await?;

        let roster = Some(BTreeSet::from([
            founder_ss58.clone(),
            member_key.ss58.clone(),
        ]));
        publish_and_rotate(&cfg, &store, &[founder_id], roster, true).await?;

        let manifest = store
            .membership_manifest()
            .await?
            .ok_or_else(|| anyhow::anyhow!("first manifest must be published"))?;
        // v0 is the first manifest; the rotation published v1 with the same
        // members, recording epoch 1 there.
        assert_eq!(manifest.version, 1);
        assert_eq!(
            manifest.epoch_introduced_version(1),
            hippius_mem_core::EpochIntroduced::At(1)
        );
        assert_eq!(manifest.founder, founder_ss58);
        assert!(manifest.members.contains(&member_key.ss58));
        assert_eq!(store.current_epoch(), 1);
        let recipients = hippius_mem_core::wrapped_key_recipients(bucket.as_ref(), TEAM, 1).await?;
        assert_eq!(
            recipients,
            BTreeSet::from([founder_ss58, member_key.ss58]),
            "epoch 1 must be wrapped to the founder and listed member"
        );
        Ok(())
    }

    /// Under a founder pin with no manifest yet, a non-founder running
    /// `rotate --members` is refused with `Unauthorized` before ANY write, and
    /// plain `rotate` by the pinned founder is still refused with
    /// `ManifestUnavailable` before ANY write.
    #[tokio::test]
    async fn rotate_members_refuses_wrong_signer_and_plain_rotate_still_refuses_without_manifest()
    -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let founder_signer = signer_from_mnemonic(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let founder_ss58 = founder_signer.author_ss58();
        let cfg = rotation_test_config();

        // Wrong signer with --members under a pin writes nothing at all.
        let outsider_signer =
            Sr25519Signer::from_seed_with_prefix(&[0x55; 32], HIPPIUS_SS58_PREFIX)?;
        let outsider_id = hippius_mem_core::Identity::from_seed(
            zeroize::Zeroizing::new([0x55; 32]),
            HIPPIUS_SS58_PREFIX,
        )?;
        let blob: Arc<dyn BlobStore> = bucket.clone();
        let outsider_store = MemoryStore::new(
            Arc::clone(&blob),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(Arc::clone(&blob)),
            Arc::new(NoopAnchor),
            Arc::new(outsider_signer),
            std::collections::BTreeMap::from([(0_u64, SecretKey::from_bytes([1u8; 32]))]),
            0,
            TEAM.to_owned(),
            16,
        )
        .with_pinned_founder(Some(founder_ss58.clone()));

        let err = publish_and_rotate(
            &cfg,
            &outsider_store,
            &[outsider_id],
            Some(BTreeSet::from([founder_ss58.clone()])),
            true,
        )
        .await
        .expect_err("wrong signer must be refused");
        assert!(
            matches!(
                err.downcast_ref::<MemError>(),
                Some(MemError::Unauthorized(_))
            ),
            "{err:#}"
        );
        assert!(bucket.list(&format!("{TEAM}/")).await?.is_empty());

        // Plain `rotate` (no --members) by the pinned founder still refuses
        // with ManifestUnavailable, both via publish_and_rotate and rotate_key.
        let founder_store = epoch0_store(&bucket)?.with_pinned_founder(Some(founder_ss58));
        let founder_id = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let err = publish_and_rotate(&cfg, &founder_store, &[founder_id], None, true)
            .await
            .expect_err("plain rotate without manifest must still be refused");
        assert!(
            matches!(
                err.downcast_ref::<MemError>(),
                Some(MemError::ManifestUnavailable { .. })
            ),
            "{err:#}"
        );
        assert!(
            matches!(
                founder_store.rotate_key(0).await,
                Err(MemError::ManifestUnavailable { .. })
            ),
            "require_rotator for rotate_key must stay fail-closed"
        );
        assert!(bucket.list(&format!("{TEAM}/")).await?.is_empty());
        Ok(())
    }

    /// Under a founder pin with no manifest yet, if the founder already has a
    /// published member key that matches none of `founder_identities`,
    /// `rotate --members` refuses with `MemberKeyMismatch` BEFORE publishing
    /// membership or writing anything.
    #[tokio::test]
    async fn rotate_members_refuses_member_key_mismatch_before_publishing_manifest()
    -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let founder_signer = signer_from_mnemonic(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let founder_ss58 = founder_signer.author_ss58();
        let founder_store = epoch0_store(&bucket)?.with_pinned_founder(Some(founder_ss58.clone()));

        let published_id = derive_identity(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
            HIPPIUS_SS58_PREFIX,
        )?;
        founder_store.join_as_member(&published_id).await?;
        let key_path = format!("{TEAM}/_memberkeys/{}", founder_ss58.as_str());
        let before_key = bucket.get(&key_path).await?;

        let mismatched_id = hippius_mem_core::Identity::from_seed(
            zeroize::Zeroizing::new([0x42; 32]),
            HIPPIUS_SS58_PREFIX,
        )?;
        let err = publish_and_rotate(
            &rotation_test_config(),
            &founder_store,
            &[mismatched_id],
            Some(BTreeSet::from([founder_ss58])),
            true,
        )
        .await
        .expect_err("member key mismatch must refuse before publishing membership");
        assert!(
            matches!(
                err.downcast_ref::<MemError>(),
                Some(MemError::MemberKeyMismatch { .. })
            ),
            "{err:#}"
        );
        assert!(
            bucket.list(&format!("{TEAM}/_manifest/")).await?.is_empty(),
            "no manifest may be published on mismatch"
        );
        assert!(
            bucket.list(&format!("{TEAM}/_keys/")).await?.is_empty(),
            "no wrap may be written on mismatch"
        );
        assert_eq!(bucket.get(&key_path).await?, before_key);
        Ok(())
    }

    /// A bucket that refuses `_memberkeys/` PUTs so the deferred founder
    /// member-key publish fails right after the initial membership manifest
    /// lands.
    struct RefusesMemberKeys(MemoryBlobStore);

    #[async_trait::async_trait]
    impl BlobStore for RefusesMemberKeys {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            if key.starts_with(&format!("{TEAM}/_memberkeys/")) {
                return Err(MemError::Storage(
                    "member key writes are refused here".to_owned(),
                ));
            }
            self.0.put(key, bytes).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            self.0.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            self.0.list(prefix).await
        }

        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.0.delete(key).await
        }
    }

    /// Under a founder pin with no manifest yet, if a step fails AFTER
    /// membership was published (either the deferred founder member-key
    /// publish or the wrap write), the error carries the half-applied guidance
    /// and preserves the underlying `MemError` cause in its chain.
    #[tokio::test]
    async fn rotate_members_bootstrap_failure_after_publish_keeps_half_applied_guidance()
    -> anyhow::Result<()> {
        let founder_signer = signer_from_mnemonic(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let founder_ss58 = founder_signer.author_ss58();
        let cfg = rotation_test_config();

        // Case 1: deferred founder member-key publish fails after manifest v0 lands.
        let mk_blob: Arc<dyn BlobStore> = Arc::new(RefusesMemberKeys(MemoryBlobStore::default()));
        let mk_store = MemoryStore::new(
            Arc::clone(&mk_blob),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(Arc::clone(&mk_blob)),
            Arc::new(NoopAnchor),
            Arc::new(signer_from_mnemonic(MNEMONIC, HIPPIUS_SS58_PREFIX)?),
            std::collections::BTreeMap::from([(0_u64, SecretKey::from_bytes([1u8; 32]))]),
            0,
            TEAM.to_owned(),
            16,
        )
        .with_pinned_founder(Some(founder_ss58.clone()));
        let founder_id = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let err = publish_and_rotate(
            &cfg,
            &mk_store,
            &[founder_id],
            Some(BTreeSet::from([founder_ss58.clone()])),
            true,
        )
        .await
        .expect_err("member key write is refused");
        assert!(
            format!("{err:#}").contains("membership WAS already published"),
            "{err:#}"
        );
        assert!(
            err.chain().any(|cause| matches!(
                cause.downcast_ref::<MemError>(),
                Some(MemError::Storage(_))
            )),
            "underlying cause must stay in chain: {err:#}"
        );
        assert!(
            mk_store.membership_manifest().await?.is_some(),
            "membership manifest v0 landed before the failure"
        );

        // Case 2: wrap write fails after manifest v0 and founder member key land.
        let wrap_blob: Arc<dyn BlobStore> = Arc::new(RefusesWraps(MemoryBlobStore::default()));
        let wrap_store = MemoryStore::new(
            Arc::clone(&wrap_blob),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(Arc::clone(&wrap_blob)),
            Arc::new(NoopAnchor),
            Arc::new(signer_from_mnemonic(MNEMONIC, HIPPIUS_SS58_PREFIX)?),
            std::collections::BTreeMap::from([(0_u64, SecretKey::from_bytes([1u8; 32]))]),
            0,
            TEAM.to_owned(),
            16,
        )
        .with_pinned_founder(Some(founder_ss58.clone()));
        let founder_id = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let err = publish_and_rotate(
            &cfg,
            &wrap_store,
            &[founder_id],
            Some(BTreeSet::from([founder_ss58])),
            true,
        )
        .await
        .expect_err("wrap writes are refused");
        assert!(
            format!("{err:#}").contains("membership WAS already published"),
            "{err:#}"
        );
        assert!(
            err.chain().any(|cause| matches!(
                cause.downcast_ref::<MemError>(),
                Some(MemError::RotationClaimUnknown { source, .. })
                    if matches!(**source, MemError::Storage(_))
            )),
            "underlying cause must stay in chain: {err:#}"
        );
        assert!(wrap_store.membership_manifest().await?.is_some());
        Ok(())
    }

    #[test]
    fn remove_help_and_banners_instruct_revoking_sub_token_first() -> anyhow::Result<()> {
        assert!(
            REMOVE_USAGE.contains("FIRST") && REMOVE_USAGE.contains("not revoked already"),
            "{REMOVE_USAGE}"
        );
        let target = Ss58::new(ALICE)?;
        let rotated = manual_step_banner(&target, true);
        assert!(
            rotated.contains(ALICE)
                && rotated.contains("Sub Tokens")
                && rotated.contains("not already revoked")
                && rotated.contains("delete objects")
                && rotated.contains("does not undo changes")
                && rotated.contains("the rotation above"),
            "{rotated}"
        );
        let not_rotated = manual_step_banner(&target, false);
        assert!(
            not_rotated.contains("This run did not rotate")
                && !not_rotated.contains("the rotation above")
                && not_rotated.contains("delete objects"),
            "{not_rotated}"
        );
        let reminder = pending_revoke_reminder(&target);
        assert!(
            reminder.contains("not already revoked")
                && reminder.contains("delete objects")
                && reminder.contains("does not undo changes"),
            "{reminder}"
        );
        Ok(())
    }

    #[test]
    fn provision_args_parse_force_strictly() -> anyhow::Result<()> {
        assert_eq!(
            parse_provision_args(&["--rotate-recovery".to_owned(), "--force".to_owned()])?,
            Some(ProvisionRecovery::Rotate { force: true })
        );
        assert_eq!(
            parse_provision_args(&["--force".to_owned(), "--rotate-recovery".to_owned()])?,
            Some(ProvisionRecovery::Rotate { force: true })
        );

        let alone = parse_provision_args(&["--force".to_owned()])
            .expect_err("--force without --rotate-recovery must be rejected");
        assert!(
            alone.to_string().contains("--force")
                && alone.to_string().contains("--rotate-recovery"),
            "{alone}"
        );

        assert!(
            parse_provision_args(&["--no-recovery".to_owned(), "--force".to_owned()]).is_err(),
            "--no-recovery --force must be rejected"
        );
        assert!(
            parse_provision_args(&[
                "--no-recovery".to_owned(),
                "--rotate-recovery".to_owned(),
                "--force".to_owned(),
            ])
            .is_err(),
            "--no-recovery --rotate-recovery --force must be rejected"
        );

        let eq_form = parse_provision_args(&["--force=secret-value".to_owned()])
            .expect_err("--force=<value> must be rejected");
        assert!(
            eq_form.to_string().contains("--force")
                && !eq_form.to_string().contains("secret-value"),
            "unknown --force= form must not echo value: {eq_form}"
        );

        assert!(
            PROVISION_USAGE.contains("--rotate-recovery") && PROVISION_USAGE.contains("--force"),
            "{PROVISION_USAGE}"
        );
        Ok(())
    }

    /// A [`BlobStore`] that fails the first wrap `put` under `/_keys/` so a
    /// test can prove the `--force` warning was already printed before any
    /// write ran.
    struct FailFirstKeyPut {
        inner: Arc<MemoryBlobStore>,
        arm: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl BlobStore for FailFirstKeyPut {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            if key.contains("/_keys/") && self.arm.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(MemError::Storage("stop at first wrap write".to_owned()));
            }
            self.inner.put(key, bytes).await
        }

        async fn put_if_absent(
            &self,
            key: &str,
            bytes: Vec<u8>,
        ) -> Result<hippius_mem_core::CreateOutcome, MemError> {
            self.inner.put_if_absent(key, bytes).await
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

    fn store_over_blob(blob: Arc<dyn BlobStore>, signer: Arc<dyn Signer>) -> MemoryStore {
        MemoryStore::new(
            Arc::clone(&blob),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(blob),
            Arc::new(NoopAnchor),
            signer,
            std::collections::BTreeMap::from([(0_u64, SecretKey::from_bytes([1u8; 32]))]),
            0,
            TEAM.to_owned(),
            16,
        )
    }

    #[tokio::test]
    async fn reconcile_recovery_key_force_prints_warning_before_any_write() -> anyhow::Result<()> {
        let raw = Arc::new(MemoryBlobStore::default());
        let gated = Arc::new(FailFirstKeyPut {
            inner: Arc::clone(&raw),
            arm: std::sync::atomic::AtomicBool::new(false),
        });
        let founder_signer = signer_from_mnemonic(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let founder_id = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let recovery_signer =
            Sr25519Signer::from_seed_with_prefix(&[77_u8; 32], HIPPIUS_SS58_PREFIX)?;
        let store = store_over_blob(gated.clone(), Arc::new(founder_signer));
        store.join_as_member(&founder_id).await?;
        store
            .publish_membership(BTreeSet::from([founder_id.ss58.clone()]))
            .await?;
        store
            .publish_recovery_key(recovery_signer.verifying_key())
            .await?;

        // Epoch 0 is safe (founder holds key matching founder's wrap); epoch 2
        // is unsafe (founder does not hold key).
        let safe_wrap = wrap_team_key(
            TEAM,
            &SecretKey::from_bytes([1u8; 32]),
            &founder_id.ss58,
            &founder_id.x25519_public(),
            None,
            0,
            &recovery_signer,
        )?;
        let missing_wrap = wrap_team_key(
            TEAM,
            &SecretKey::from_bytes([2u8; 32]),
            &founder_id.ss58,
            &founder_id.x25519_public(),
            None,
            2,
            &recovery_signer,
        )?;
        let missing_slot = wrapped_key_key(TEAM, 2, founder_id.ss58.as_str());
        let missing_bytes = serde_json::to_vec(&missing_wrap)?;
        raw.put(
            &wrapped_key_key(TEAM, 0, founder_id.ss58.as_str()),
            serde_json::to_vec(&safe_wrap)?,
        )
        .await?;
        raw.put(&missing_slot, missing_bytes.clone()).await?;

        // Arm failure on the very first wrap write: the `--force` warning must
        // ALREADY have been printed to `out` before that write was attempted.
        gated.arm.store(true, std::sync::atomic::Ordering::SeqCst);
        let mut pre_write_out = Vec::new();
        let err = reconcile_recovery_key(
            &store,
            TEAM,
            ProvisionRecovery::Rotate { force: true },
            std::slice::from_ref(&founder_id),
            &mut pre_write_out,
        )
        .await
        .expect_err("first wrap write is armed to fail");
        assert!(matches!(
            err.downcast_ref::<MemError>(),
            Some(MemError::Storage(_))
        ));
        let warning = String::from_utf8(pre_write_out)?;
        assert!(
            warning.contains("WARNING")
                && warning.contains("epoch 2")
                && warning.contains(founder_id.ss58.as_str())
                && warning.contains("stop being accepted")
                && warning.contains("provision")
                && !warning.contains("RECOVERY SEED"),
            "warning must print before the first write and name what may be lost: {warning}"
        );

        // Disarm and complete with `--force`: warning appears before the new
        // seed, epoch 0 is migrated, epoch 2 is left untouched, and R2 lands.
        gated.arm.store(false, std::sync::atomic::Ordering::SeqCst);
        let mut full_out = Vec::new();
        reconcile_recovery_key(
            &store,
            TEAM,
            ProvisionRecovery::Rotate { force: true },
            std::slice::from_ref(&founder_id),
            &mut full_out,
        )
        .await?;
        let rendered = String::from_utf8(full_out)?;
        assert!(
            rendered.find("WARNING").expect("warning")
                < rendered.find("RECOVERY SEED").expect("seed"),
            "{rendered}"
        );
        assert_eq!(raw.get(&missing_slot).await?, missing_bytes);
        let manifest = store.membership_manifest().await?.expect("manifest");
        assert_ne!(
            manifest.trusted_recovery_key(),
            Some(&recovery_signer.verifying_key())
        );
        Ok(())
    }

    #[tokio::test]
    async fn reconcile_recovery_key_keeps_plain_no_recovery_first_key_and_authz()
    -> anyhow::Result<()> {
        let bucket = Arc::new(MemoryBlobStore::default());
        let founder = epoch0_store(&bucket)?;
        let founder_id = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let member_signer =
            Sr25519Signer::from_seed_with_prefix(&[88_u8; 32], HIPPIUS_SS58_PREFIX)?;
        let member_ss58 = member_signer.author_ss58();
        let member_store = store_over_blob(bucket.clone(), Arc::new(member_signer));
        founder
            .publish_membership(BTreeSet::from([founder_id.ss58.clone(), member_ss58]))
            .await?;

        // First recovery key via `--rotate-recovery` with no existing recovery
        // key publishes directly without migration.
        let mut first_out = Vec::new();
        reconcile_recovery_key(
            &founder,
            TEAM,
            ProvisionRecovery::Rotate { force: false },
            &[],
            &mut first_out,
        )
        .await?;
        let first_manifest = founder.membership_manifest().await?.expect("manifest");
        let first_recovery = first_manifest
            .trusted_recovery_key()
            .copied()
            .expect("first recovery key named");

        // Plain `provision` (`EnsurePresent`) and `--no-recovery` (`Skip`)
        // leave the active recovery key untouched.
        let mut plain_out = Vec::new();
        reconcile_recovery_key(
            &founder,
            TEAM,
            ProvisionRecovery::EnsurePresent,
            &[],
            &mut plain_out,
        )
        .await?;
        assert!(String::from_utf8(plain_out)?.contains("existing recovery key"));

        let mut skip_out = Vec::new();
        reconcile_recovery_key(&founder, TEAM, ProvisionRecovery::Skip, &[], &mut skip_out).await?;
        assert!(skip_out.is_empty());
        assert_eq!(
            founder
                .membership_manifest()
                .await?
                .expect("manifest")
                .version,
            first_manifest.version
        );

        // Wrong signer is refused for both `force: false` and `force: true`.
        for force in [false, true] {
            let mut denied_out = Vec::new();
            let err = reconcile_recovery_key(
                &member_store,
                TEAM,
                ProvisionRecovery::Rotate { force },
                &[],
                &mut denied_out,
            )
            .await
            .expect_err("non-founder must be refused");
            assert!(
                err.chain().any(|cause| matches!(
                    cause.downcast_ref::<MemError>(),
                    Some(MemError::Unauthorized(_))
                )),
                "force={force}: {err:#}"
            );
            assert!(denied_out.is_empty());
        }
        let after = founder.membership_manifest().await?.expect("manifest");
        assert_eq!(after.version, first_manifest.version);
        assert_eq!(after.trusted_recovery_key(), Some(&first_recovery));
        Ok(())
    }

    #[tokio::test]
    async fn reconcile_recovery_key_force_warns_accurately_for_share_only_founder_epoch()
    -> anyhow::Result<()> {
        let raw = Arc::new(MemoryBlobStore::default());
        let founder_signer = signer_from_mnemonic(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let founder_id = derive_identity(MNEMONIC, HIPPIUS_SS58_PREFIX)?;
        let member_seed = [89_u8; 32];
        let member_signer =
            Sr25519Signer::from_seed_with_prefix(&member_seed, HIPPIUS_SS58_PREFIX)?;
        let member_id = hippius_mem_core::Identity::from_seed(
            zeroize::Zeroizing::new(member_seed),
            HIPPIUS_SS58_PREFIX,
        )?;
        let recovery_signer =
            Sr25519Signer::from_seed_with_prefix(&[78_u8; 32], HIPPIUS_SS58_PREFIX)?;
        let founder = store_over_blob(raw.clone(), Arc::new(founder_signer));
        let member = store_over_blob(raw.clone(), Arc::new(member_signer));
        founder.join_as_member(&founder_id).await?;
        member.join_as_member(&member_id).await?;
        founder
            .publish_membership(BTreeSet::from([
                founder_id.ss58.clone(),
                member_id.ss58.clone(),
            ]))
            .await?;
        founder
            .publish_recovery_key(recovery_signer.verifying_key())
            .await?;

        let epoch_key = SecretKey::from_bytes([19_u8; 32]);
        let member_wrap = wrap_team_key(
            TEAM,
            &epoch_key,
            &member_id.ss58,
            &member_id.x25519_public(),
            None,
            1,
            &recovery_signer,
        )?;
        raw.put(
            &wrapped_key_key(TEAM, 1, member_id.ss58.as_str()),
            serde_json::to_vec(&member_wrap)?,
        )
        .await?;
        assert_eq!(member.share_epoch_keys(&member_id).await?.shared, [1]);
        assert_eq!(founder.adopt_shared_epoch_keys(&founder_id).await?, [1]);
        founder
            .publish_team_key_check(1, PublishKeyCheck::IfAbsent)
            .await?;

        let mut output = Vec::new();
        reconcile_recovery_key(
            &founder,
            TEAM,
            ProvisionRecovery::Rotate { force: true },
            std::slice::from_ref(&founder_id),
            &mut output,
        )
        .await?;
        let rendered = String::from_utf8(output)?;
        assert!(
            rendered.find("WARNING").expect("warning")
                < rendered.find("RECOVERY SEED").expect("seed"),
            "{rendered}"
        );
        assert!(
            rendered.contains("epoch 1")
                && rendered.contains(founder_id.ss58.as_str())
                && rendered.contains("still migrated")
                && rendered.contains("share that key again")
                && !rendered.contains("skipping")
                && !rendered.contains("skipped"),
            "warning must not call migrated member slots skipped: {rendered}"
        );
        // A new member process still loads the same key: it matches the check
        // the founder published before the migration.
        let restarted = store_over_blob(
            raw.clone(),
            Arc::new(Sr25519Signer::from_seed_with_prefix(
                &member_seed,
                HIPPIUS_SS58_PREFIX,
            )?),
        );
        assert_eq!(restarted.bootstrap_epoch_keys(&member_id, &[1]).await?, 1);
        assert!(matches!(
            restarted
                .publish_team_key_check(1, PublishKeyCheck::IfAbsent)
                .await?,
            hippius_mem_core::KeyCheckPublished::AlreadyPublished
        ));
        Ok(())
    }

    #[test]
    fn roster_code_flag_parses_strictly_across_all_six_commands() -> anyhow::Result<()> {
        let code_str = "0123-4567-89ab-cdef-fedc-ba98-7654-3210";
        let expected: RosterCodeInput = code_str.parse()?;
        let alice =
            Sr25519Signer::from_seed_with_prefix(&[11_u8; 32], HIPPIUS_SS58_PREFIX)?.author_ss58();
        let sv =
            |items: &[&str]| -> Vec<String> { items.iter().map(|v| (*v).to_owned()).collect() };

        // 1. publish-membership
        let pm = parse_publish_membership_options(&sv(&[
            "--members",
            alice.as_str(),
            "--roster-code",
            code_str,
        ]))?
        .ok_or_else(|| anyhow::anyhow!("expected options"))?;
        assert_eq!(pm.roster_code, Some(expected));
        assert!(
            parse_publish_membership_options(&sv(&[
                "--members",
                alice.as_str(),
                "--roster-code=none",
                "--roster-code=none",
            ]))
            .is_err(),
            "duplicate --roster-code must be rejected"
        );

        // 2. provision
        let prov = parse_provision_options(&sv(&["--no-recovery", "--roster-code=none"]))?
            .ok_or_else(|| anyhow::anyhow!("expected options"))?;
        assert_eq!(prov.roster_code, Some(RosterCodeInput::None));
        assert!(parse_provision_options(&sv(&["--roster-code", "bad"])).is_err());

        // 3. rotate
        let RotateOptions::Run { roster_code, .. } =
            parse_rotate_options(&sv(&["--roster-code", code_str]))?
        else {
            anyhow::bail!("expected RotateOptions::Run");
        };
        assert_eq!(roster_code, Some(expected));
        assert!(parse_rotate_options(&sv(&["--roster-code"])).is_err());

        // 4. remove
        let rem = parse_remove_options(&sv(&[alice.as_str(), "--roster-code", code_str]))?
            .ok_or_else(|| anyhow::anyhow!("expected options"))?;
        assert_eq!(rem.roster_code, Some(expected));
        assert!(parse_remove_options(&sv(&[alice.as_str(), "--roster-code=bad"])).is_err());

        // 5. recover
        let rec = parse_recover_options(&sv(&[&format!("--roster-code={code_str}")]))?
            .ok_or_else(|| anyhow::anyhow!("expected options"))?;
        assert_eq!(rec.roster_code, Some(expected));
        assert!(parse_recover_options(&sv(&["--roster-code", "bad"])).is_err());

        // 6. admin share-epoch-keys
        let share = parse_share_epoch_keys_options(&sv(&["--roster-code", "none"]))?
            .ok_or_else(|| anyhow::anyhow!("expected options"))?;
        assert_eq!(share.roster_code, Some(RosterCodeInput::None));
        assert!(parse_share_epoch_keys_options(&sv(&["--roster-code", "bad"])).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn publish_and_rotate_in_session_stops_with_no_rotation_when_unconfirmed()
    -> anyhow::Result<()> {
        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let founder_signer =
            Sr25519Signer::from_seed_with_prefix(&[31_u8; 32], HIPPIUS_SS58_PREFIX)?;
        let member_signer =
            Sr25519Signer::from_seed_with_prefix(&[32_u8; 32], HIPPIUS_SS58_PREFIX)?;
        let founder_id = Identity::from_seed(Zeroizing::new([31_u8; 32]), HIPPIUS_SS58_PREFIX)?;
        let founder_ss58 = founder_signer.author_ss58();
        let member_ss58 = member_signer.author_ss58();

        // Publish an existing v0 manifest so first-time setup does not apply.
        let v0 = TeamManifest::create_signed(
            &founder_signer,
            TEAM.to_owned(),
            BTreeSet::from([founder_ss58.clone(), member_ss58.clone()]),
            0,
        );
        hippius_mem_core::publish_manifest(blob.as_ref(), &v0).await?;

        let state_dir = tempfile::tempdir()?;
        let store = store_over_blob(Arc::clone(&blob), Arc::new(founder_signer))
            .with_pinned_founder(Some(founder_ss58.clone()))
            .with_confirmed_roster(hippius_mem_core::ConfirmedRosterConfig::in_state_dir(
                state_dir.path().to_path_buf(),
            ));

        let cfg = rotation_test_config();
        let mut session = store.begin_admin_session().await?;
        let mut out = Vec::new();
        let err = publish_and_rotate_in_session(
            &cfg,
            &mut session,
            std::slice::from_ref(&founder_id),
            Some(BTreeSet::from([founder_ss58])),
            true,
            &LifecycleChoice::Unset,
            &mut out,
        )
        .await;
        assert!(
            err.is_err(),
            "unconfirmed machine must refuse before publish or rotate"
        );
        assert!(
            blob.list(&format!("{TEAM}/_keys/")).await?.is_empty(),
            "no key wraps may be written when confirmation fails"
        );
        Ok(())
    }

    #[derive(Default)]
    struct AdminFaultState {
        fail_list_prefix: Option<String>,
        non_empty_slot_key: Option<String>,
        fail_put_key: Option<String>,
        vanish_after_put_key: Option<String>,
        corrupt_readback_key: Option<String>,
        break_local_finish_on_put: Option<(String, std::path::PathBuf)>,
        saved_pending_bytes: Option<Vec<u8>>,
    }

    struct AdminFaultBlob {
        inner: MemoryBlobStore,
        state: std::sync::Mutex<AdminFaultState>,
    }

    impl AdminFaultBlob {
        fn new() -> Self {
            Self {
                inner: MemoryBlobStore::default(),
                state: std::sync::Mutex::new(AdminFaultState::default()),
            }
        }

        fn configure(&self, f: impl FnOnce(&mut AdminFaultState)) {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            f(&mut guard);
        }

        fn clear_faults(&self) {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let saved = guard.saved_pending_bytes.take();
            *guard = AdminFaultState {
                saved_pending_bytes: saved,
                ..AdminFaultState::default()
            };
        }

        fn restore_pending_file(&self, path: &std::path::Path) -> anyhow::Result<()> {
            let bytes = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .saved_pending_bytes
                .take()
                .ok_or_else(|| anyhow::anyhow!("expected saved pending bytes"))?;
            std::fs::remove_dir(path)?;
            std::fs::write(path, bytes)?;
            Ok(())
        }
    }

    impl AdminFaultBlob {
        /// Apply the configured write faults to one write of `key`, plain or
        /// create-only (a guarded manifest publish is create-only on a store
        /// that enforces it, as this one does).
        async fn faulted_write(
            &self,
            key: &str,
            bytes: Vec<u8>,
            create_only: bool,
        ) -> Result<hippius_mem_core::CreateOutcome, MemError> {
            let (fail_put, vanish, corrupt, break_finish) = {
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let break_target = guard
                    .break_local_finish_on_put
                    .as_ref()
                    .filter(|(target, _)| target == key)
                    .map(|(_, path)| path.clone());
                if break_target.is_some() {
                    guard.break_local_finish_on_put = None;
                }
                (
                    guard.fail_put_key.as_deref() == Some(key),
                    guard.vanish_after_put_key.as_deref() == Some(key),
                    guard.corrupt_readback_key.as_deref() == Some(key),
                    break_target,
                )
            };
            if fail_put {
                return Err(MemError::Storage(format!("injected put fault on {key}")));
            }
            if vanish {
                return Ok(hippius_mem_core::CreateOutcome::Created);
            }
            let payload = if corrupt {
                b"corrupted-manifest-readback".to_vec()
            } else {
                bytes
            };
            let outcome = if create_only {
                self.inner.put_if_absent(key, payload).await?
            } else {
                self.inner.put(key, payload).await?;
                hippius_mem_core::CreateOutcome::Created
            };
            if let Some(roster_path) = break_finish {
                let pending = std::fs::read(&roster_path).map_err(MemError::Io)?;
                std::fs::remove_file(&roster_path).map_err(MemError::Io)?;
                std::fs::create_dir(&roster_path).map_err(MemError::Io)?;
                self.state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .saved_pending_bytes = Some(pending);
            }
            Ok(outcome)
        }
    }

    #[async_trait::async_trait]
    impl BlobStore for AdminFaultBlob {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.faulted_write(key, bytes, false).await.map(|_| ())
        }

        async fn put_if_absent(
            &self,
            key: &str,
            bytes: Vec<u8>,
        ) -> Result<hippius_mem_core::CreateOutcome, MemError> {
            self.faulted_write(key, bytes, true).await
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            let non_empty = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .non_empty_slot_key
                .as_deref()
                == Some(key);
            if non_empty {
                return Ok(b"preexisting-slot-bytes".to_vec());
            }
            self.inner.get(key).await
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            let fail = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .fail_list_prefix
                .as_deref()
                .is_some_and(|p| prefix.starts_with(p));
            if fail {
                return Err(MemError::Storage(format!(
                    "injected list fault on {prefix}"
                )));
            }
            self.inner.list(prefix).await
        }

        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.inner.delete(key).await
        }
    }

    struct FailingWriter;

    impl std::io::Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "injected stdout write failure",
            ))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "injected stdout flush failure",
            ))
        }
    }

    fn manifest_slot_key(version: u64) -> String {
        format!("{TEAM}/_manifest/{version:020}")
    }

    fn guarded_admin_store(
        blob: &Arc<AdminFaultBlob>,
        seed: [u8; 32],
        state_dir: &std::path::Path,
        pin: Option<Ss58>,
    ) -> anyhow::Result<MemoryStore> {
        let signer = Sr25519Signer::from_seed_with_prefix(&seed, HIPPIUS_SS58_PREFIX)?;
        let as_dyn: Arc<dyn BlobStore> = Arc::clone(blob) as Arc<dyn BlobStore>;
        Ok(store_over_blob(as_dyn, Arc::new(signer))
            .with_pinned_founder(pin)
            .with_confirmed_roster(hippius_mem_core::ConfirmedRosterConfig::in_state_dir(
                state_dir.to_path_buf(),
            )))
    }

    fn assert_unfinished_seed_output(
        rendered: &str,
        err: &anyhow::Error,
        expect_published: bool,
    ) -> String {
        let seed_lines: Vec<&str> = rendered
            .lines()
            .map(str::trim)
            .filter(|line| line.len() == 64 && line.bytes().all(|b| b.is_ascii_hexdigit()))
            .collect();
        assert_eq!(
            seed_lines.len(),
            1,
            "new seed must be printed exactly once: {rendered}"
        );
        let printed_seed = seed_lines[0].to_owned();
        let err_chain = format!("{err:#}");
        assert!(
            !err_chain.contains(&printed_seed),
            "seed must never appear in error chain: {err_chain}"
        );
        assert!(
            rendered.contains("Keep BOTH")
                && rendered.contains("ONLY if")
                && rendered.contains("hippius-mem admin roster show")
                && rendered.contains("hippius-mem admin roster restore --yes")
                && rendered.contains("hippius-mem provision --rotate-recovery"),
            "missing required unfinished-seed guidance: {rendered}"
        );
        if expect_published {
            assert!(
                rendered.contains("WAS published to the bucket"),
                "{rendered}"
            );
        } else {
            assert!(
                rendered.contains("may or may not have been published"),
                "{rendered}"
            );
        }
        printed_seed
    }

    fn assert_urgent_rotation_error(err: &anyhow::Error, target: Option<&Ss58>) {
        let chain = format!("{err:#}");
        assert!(
            chain.contains("URGENT")
                && chain.contains("NOT been rotated")
                && chain.contains("hippius-mem admin roster show")
                && chain.contains("hippius-mem admin roster restore --yes")
                && chain.contains("hippius-mem rotate")
                && chain.contains("do NOT re-run `remove`"),
            "missing urgent rotation guidance: {chain}"
        );
        if let Some(member) = target {
            assert!(
                chain.contains("Sub Tokens") && chain.contains(member.as_str()),
                "remove error must keep sub-token reminder: {chain}"
            );
        }
    }

    async fn setup_recovery_team(
        founder_seed: [u8; 32],
        rec_signer: &Sr25519Signer,
    ) -> anyhow::Result<(Arc<AdminFaultBlob>, tempfile::TempDir, MemoryStore)> {
        let blob = Arc::new(AdminFaultBlob::new());
        let dir = tempfile::tempdir()?;
        let founder_ss58 =
            Sr25519Signer::from_seed_with_prefix(&founder_seed, HIPPIUS_SS58_PREFIX)?.author_ss58();
        let store =
            guarded_admin_store(&blob, founder_seed, dir.path(), Some(founder_ss58.clone()))?;
        store
            .publish_membership(BTreeSet::from([founder_ss58]))
            .await?;
        store
            .publish_recovery_key(rec_signer.verifying_key())
            .await?;
        Ok((blob, dir, store))
    }

    async fn finalize_pending_in_store(store: &MemoryStore) -> anyhow::Result<()> {
        let mut session = store.begin_admin_session().await?;
        assert!(session.restore_roster(true).await?.pending_finalized);
        Ok(())
    }

    #[tokio::test]
    async fn provision_recovery_seed_prints_once_only_after_pending_and_handles_print_error()
    -> anyhow::Result<()> {
        let blob = Arc::new(AdminFaultBlob::new());
        let state_dir = tempfile::tempdir()?;
        let founder_seed = [41_u8; 32];
        let founder_ss58 =
            Sr25519Signer::from_seed_with_prefix(&founder_seed, HIPPIUS_SS58_PREFIX)?.author_ss58();
        let store = guarded_admin_store(
            &blob,
            founder_seed,
            state_dir.path(),
            Some(founder_ss58.clone()),
        )?;
        store
            .publish_membership(BTreeSet::from([founder_ss58]))
            .await?;

        // Before `pending` is saved (list failure) -> never prints a seed.
        blob.configure(|s| s.fail_list_prefix = Some(format!("{TEAM}/_manifest/")));
        let mut pre_out = Vec::new();
        {
            let mut session = store.begin_admin_session().await?;
            let err = generate_and_print_recovery_key(&mut session, TEAM, &mut pre_out)
                .await
                .expect_err("list fault fails before pending");
            assert!(err.downcast_ref::<MemError>().is_some());
        }
        assert!(
            pre_out.is_empty(),
            "pre-pending failure must not print a seed"
        );
        blob.clear_faults();

        // Step C.3 failure (PUT fails after pending saved) -> prints seed once + returns Err.
        blob.configure(|s| s.fail_put_key = Some(manifest_slot_key(1)));
        let mut put_out = Vec::new();
        let put_err = {
            let mut session = store.begin_admin_session().await?;
            generate_and_print_recovery_key(&mut session, TEAM, &mut put_out)
                .await
                .expect_err("put fault must fail")
        };
        let _ = assert_unfinished_seed_output(&String::from_utf8(put_out)?, &put_err, false);
        blob.clear_faults();
        finalize_pending_in_store(&store).await?;

        // Step C.4 failure (published to bucket, local finish fails) -> prints seed once.
        let roster_path = state_dir
            .path()
            .join(hippius_mem_core::CONFIRMED_ROSTER_FILE_NAME);
        blob.configure(|s| {
            s.break_local_finish_on_put = Some((manifest_slot_key(2), roster_path.clone()));
        });
        let mut finish_out = Vec::new();
        let finish_err = {
            let mut session = store.begin_admin_session().await?;
            generate_and_print_recovery_key(&mut session, TEAM, &mut finish_out)
                .await
                .expect_err("step 4 fault must fail")
        };
        let _ = assert_unfinished_seed_output(&String::from_utf8(finish_out)?, &finish_err, true);
        blob.restore_pending_file(&roster_path)?;
        finalize_pending_in_store(&store).await?;

        // Failed print after `pending` saved -> mentions print failure AND preserves original MemError.
        blob.configure(|s| s.fail_put_key = Some(manifest_slot_key(3)));
        let print_err = {
            let mut session = store.begin_admin_session().await?;
            generate_and_print_recovery_key(&mut session, TEAM, &mut FailingWriter)
                .await
                .expect_err("failed print must return error")
        };
        let rendered_err = format!("{print_err:#}");
        assert!(
            rendered_err.contains("writing to stdout failed"),
            "{rendered_err}"
        );
        assert!(
            print_err.chain().any(|c| matches!(
                c.downcast_ref::<MemError>(),
                Some(MemError::RosterPublishOutcomeUnknown { version: 3, .. })
            )),
            "original MemError must be preserved: {rendered_err}"
        );
        Ok(())
    }

    fn arm_manifest_fault(
        blob: &AdminFaultBlob,
        mode: &str,
        version: u64,
        roster_path: &std::path::Path,
    ) {
        let key = manifest_slot_key(version);
        let path = roster_path.to_path_buf();
        blob.configure(|s| match mode {
            "non_empty_slot" => s.non_empty_slot_key = Some(key),
            "fail_put" => s.fail_put_key = Some(key),
            "vanish_readback" => s.vanish_after_put_key = Some(key),
            "corrupt_readback" => s.corrupt_readback_key = Some(key),
            "step4_finish" => s.break_local_finish_on_put = Some((key, path)),
            _ => {}
        });
    }

    async fn run_rotate_recovery_expect_err(
        store: &MemoryStore,
        founder_id: &Identity,
        out: &mut (dyn std::io::Write + Send),
    ) -> anyhow::Result<anyhow::Error> {
        let mut session = store.begin_admin_session().await?;
        Ok(rotate_and_print_recovery_key(
            &mut session,
            TEAM,
            std::slice::from_ref(founder_id),
            false,
            out,
        )
        .await
        .expect_err("expected rotate_and_print_recovery_key to fail"))
    }

    #[tokio::test]
    async fn rotate_recovery_key_prints_seed_once_only_after_pending_and_handles_print_error()
    -> anyhow::Result<()> {
        let founder_seed = [42_u8; 32];
        let rec_signer = Sr25519Signer::from_seed_with_prefix(&[43_u8; 32], HIPPIUS_SS58_PREFIX)?;
        let founder_id = Identity::from_seed(Zeroizing::new(founder_seed), HIPPIUS_SS58_PREFIX)?;
        let (blob, state_dir, store) = setup_recovery_team(founder_seed, &rec_signer).await?;

        // Pre-pending failure (list fault) prints nothing.
        blob.configure(|s| s.fail_list_prefix = Some(format!("{TEAM}/_manifest/")));
        let mut pre_out = Vec::new();
        let _ = run_rotate_recovery_expect_err(&store, &founder_id, &mut pre_out).await?;
        assert!(pre_out.is_empty());
        blob.clear_faults();

        // Step C.3 failure (PUT fails) prints seed once + returns Err.
        blob.configure(|s| s.fail_put_key = Some(manifest_slot_key(2)));
        let mut put_out = Vec::new();
        let put_err = run_rotate_recovery_expect_err(&store, &founder_id, &mut put_out).await?;
        let _ = assert_unfinished_seed_output(&String::from_utf8(put_out)?, &put_err, false);
        blob.clear_faults();
        finalize_pending_in_store(&store).await?;

        // Step C.4 failure prints seed once with `WAS published`.
        let roster_path = state_dir
            .path()
            .join(hippius_mem_core::CONFIRMED_ROSTER_FILE_NAME);
        arm_manifest_fault(&blob, "step4_finish", 3, &roster_path);
        let mut finish_out = Vec::new();
        let finish_err =
            run_rotate_recovery_expect_err(&store, &founder_id, &mut finish_out).await?;
        let _ = assert_unfinished_seed_output(&String::from_utf8(finish_out)?, &finish_err, true);
        blob.restore_pending_file(&roster_path)?;
        finalize_pending_in_store(&store).await?;

        // Failed print preserves original error and reports stdout failure.
        blob.configure(|s| s.fail_put_key = Some(manifest_slot_key(4)));
        let print_err =
            run_rotate_recovery_expect_err(&store, &founder_id, &mut FailingWriter).await?;
        let rendered = format!("{print_err:#}");
        assert!(rendered.contains("writing to stdout failed"), "{rendered}");
        assert!(print_err.chain().any(|c| matches!(
            c.downcast_ref::<MemError>(),
            Some(MemError::RosterPublishOutcomeUnknown { version: 4, .. })
        )));
        Ok(())
    }

    fn plain_recover_options(recovery_identity: &Identity) -> RecoverFounderOptions<'_> {
        RecoverFounderOptions {
            recovery_identity,
            author_identities: &[],
            known_max_epoch: 0,
            force: false,
        }
    }

    #[tokio::test]
    async fn recover_prints_seed_and_founder_once_only_after_pending_and_handles_print_error()
    -> anyhow::Result<()> {
        let founder_seed = [42_u8; 32];
        let rec_seed = [43_u8; 32];
        let wrong_seed = [44_u8; 32];
        let rec_signer = Sr25519Signer::from_seed_with_prefix(&rec_seed, HIPPIUS_SS58_PREFIX)?;
        let rec_id = Identity::from_seed(Zeroizing::new(rec_seed), HIPPIUS_SS58_PREFIX)?;
        let wrong_signer = Sr25519Signer::from_seed_with_prefix(&wrong_seed, HIPPIUS_SS58_PREFIX)?;
        let wrong_id = Identity::from_seed(Zeroizing::new(wrong_seed), HIPPIUS_SS58_PREFIX)?;
        let (blob, _state_dir, store) = setup_recovery_team(founder_seed, &rec_signer).await?;

        // Pre-pending wrong recovery seed prints nothing.
        let mut wrong_out = Vec::new();
        {
            let mut session = store.begin_admin_session().await?;
            let _ = recover_in_session(
                &mut session,
                &wrong_signer,
                plain_recover_options(&wrong_id),
                &mut wrong_out,
            )
            .await
            .expect_err("wrong seed must fail before pending");
        }
        assert!(wrong_out.is_empty());

        // Step C.3 failure (PUT fails) prints seed + founder marked not finished.
        blob.configure(|s| s.fail_put_key = Some(manifest_slot_key(2)));
        let mut put_out = Vec::new();
        let put_err = {
            let mut session = store.begin_admin_session().await?;
            recover_in_session(
                &mut session,
                &rec_signer,
                plain_recover_options(&rec_id),
                &mut put_out,
            )
            .await
            .expect_err("put fault must fail")
        };
        let put_text = String::from_utf8(put_out)?;
        let _ = assert_unfinished_seed_output(&put_text, &put_err, false);
        assert!(
            put_text.contains("NOT FINISHED")
                && put_text.contains(rec_signer.author_ss58().as_str())
                && put_text.contains("author_seed_hex")
                && put_text.contains("founder_ss58"),
            "{put_text}"
        );

        // Step C.4 failure on a fresh team prints seed + founder with `WAS published`.
        let (finish_blob, finish_dir, finish_store) =
            setup_recovery_team(founder_seed, &rec_signer).await?;
        let finish_path = finish_dir
            .path()
            .join(hippius_mem_core::CONFIRMED_ROSTER_FILE_NAME);
        arm_manifest_fault(&finish_blob, "step4_finish", 2, &finish_path);
        let mut finish_out = Vec::new();
        let finish_err = {
            let mut session = finish_store.begin_admin_session().await?;
            recover_in_session(
                &mut session,
                &rec_signer,
                plain_recover_options(&rec_id),
                &mut finish_out,
            )
            .await
            .expect_err("step 4 fault must fail")
        };
        let _ = assert_unfinished_seed_output(&String::from_utf8(finish_out)?, &finish_err, true);

        // Failed print preserves original error and reports stdout failure.
        let (print_blob, _print_dir, print_store) =
            setup_recovery_team(founder_seed, &rec_signer).await?;
        print_blob.configure(|s| s.fail_put_key = Some(manifest_slot_key(2)));
        let print_err = {
            let mut session = print_store.begin_admin_session().await?;
            recover_in_session(
                &mut session,
                &rec_signer,
                plain_recover_options(&rec_id),
                &mut FailingWriter,
            )
            .await
            .expect_err("failed print must return error")
        };
        let rendered = format!("{print_err:#}");
        assert!(rendered.contains("writing to stdout failed"), "{rendered}");
        assert!(print_err.chain().any(|c| matches!(
            c.downcast_ref::<MemError>(),
            Some(MemError::RosterPublishOutcomeUnknown { version: 2, .. })
        )));
        Ok(())
    }

    #[tokio::test]
    async fn remove_and_rotate_members_warn_urgently_on_post_pending_failures() -> anyhow::Result<()>
    {
        let founder_seed = [45_u8; 32];
        let founder_id = Identity::from_seed(Zeroizing::new(founder_seed), HIPPIUS_SS58_PREFIX)?;
        let member_ss58 =
            Sr25519Signer::from_seed_with_prefix(&[46_u8; 32], HIPPIUS_SS58_PREFIX)?.author_ss58();
        let removed_ss58 =
            Sr25519Signer::from_seed_with_prefix(&[47_u8; 32], HIPPIUS_SS58_PREFIX)?.author_ss58();
        let initial = BTreeSet::from([
            founder_id.ss58.clone(),
            member_ss58.clone(),
            removed_ss58.clone(),
        ]);
        let cfg = rotation_test_config();

        let skip_msg = already_excluded_rotation_notice(&removed_ss58);
        assert!(
            skip_msg.contains("hippius-mem rotate") && skip_msg.contains("did not finish"),
            "{skip_msg}"
        );

        for mode in [
            "non_empty_slot",
            "fail_put",
            "vanish_readback",
            "corrupt_readback",
            "step4_finish",
        ] {
            let blob = Arc::new(AdminFaultBlob::new());
            let dir = tempfile::tempdir()?;
            let store = guarded_admin_store(
                &blob,
                founder_seed,
                dir.path(),
                Some(founder_id.ss58.clone()),
            )?;
            store.publish_membership(initial.clone()).await?;
            let path = dir
                .path()
                .join(hippius_mem_core::CONFIRMED_ROSTER_FILE_NAME);
            arm_manifest_fault(&blob, mode, 1, &path);

            let mut out = Vec::new();
            let err = {
                let mut session = store.begin_admin_session().await?;
                let resolved = session.confirm_for_command(None).await?;
                remove_in_session(
                    &cfg,
                    &mut session,
                    &resolved,
                    std::slice::from_ref(&founder_id),
                    &removed_ss58,
                    &LifecycleChoice::Unset,
                    &mut out,
                )
                .await
                .expect_err("post-pending fault must fail remove")
            };
            assert_urgent_rotation_error(&err, Some(&removed_ss58));

            let rot_blob = Arc::new(AdminFaultBlob::new());
            let rot_dir = tempfile::tempdir()?;
            let rot_store = guarded_admin_store(
                &rot_blob,
                founder_seed,
                rot_dir.path(),
                Some(founder_id.ss58.clone()),
            )?;
            rot_store.publish_membership(initial.clone()).await?;
            let rot_path = rot_dir
                .path()
                .join(hippius_mem_core::CONFIRMED_ROSTER_FILE_NAME);
            arm_manifest_fault(&rot_blob, mode, 1, &rot_path);
            let rot_err = {
                let mut session = rot_store.begin_admin_session().await?;
                let mut out = Vec::new();
                publish_and_rotate_in_session(
                    &cfg,
                    &mut session,
                    std::slice::from_ref(&founder_id),
                    Some(BTreeSet::from([
                        founder_id.ss58.clone(),
                        member_ss58.clone(),
                    ])),
                    true,
                    &LifecycleChoice::Unset,
                    &mut out,
                )
                .await
                .expect_err("post-pending fault must fail rotate --members")
            };
            assert_urgent_rotation_error(&rot_err, None);
        }
        Ok(())
    }

    async fn run_remove_for_test(
        cfg: &Config,
        store: &MemoryStore,
        founder_id: &Identity,
        target: &Ss58,
        out: &mut (dyn std::io::Write + Send),
    ) -> anyhow::Result<()> {
        let mut session = store.begin_admin_session().await?;
        let resolved = session.confirm_for_command(None).await?;
        remove_in_session(
            cfg,
            &mut session,
            &resolved,
            std::slice::from_ref(founder_id),
            target,
            &LifecycleChoice::Unset,
            out,
        )
        .await?
        .into_exit("removed")
    }

    async fn publish_test_member_keys(
        blob: &MemoryBlobStore,
        members: &[([u8; 32], &Identity)],
    ) -> anyhow::Result<()> {
        for (seed, id) in members {
            let signer = Sr25519Signer::from_seed_with_prefix(seed, HIPPIUS_SS58_PREFIX)?;
            let mk = MemberKey::create_signed(&signer, id);
            publish_member_key(blob, TEAM, &mk).await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_remove_followed_to_end_rotates_key_excluding_removed_member()
    -> anyhow::Result<()> {
        let blob = Arc::new(AdminFaultBlob::new());
        let state_dir = tempfile::tempdir()?;
        let (founder_seed, member_seed, removed_seed) = ([48_u8; 32], [49_u8; 32], [50_u8; 32]);
        let founder_id = Identity::from_seed(Zeroizing::new(founder_seed), HIPPIUS_SS58_PREFIX)?;
        let member_id = Identity::from_seed(Zeroizing::new(member_seed), HIPPIUS_SS58_PREFIX)?;
        let removed_id = Identity::from_seed(Zeroizing::new(removed_seed), HIPPIUS_SS58_PREFIX)?;
        publish_test_member_keys(
            &blob.inner,
            &[
                (founder_seed, &founder_id),
                (member_seed, &member_id),
                (removed_seed, &removed_id),
            ],
        )
        .await?;

        let founder_store = guarded_admin_store(
            &blob,
            founder_seed,
            state_dir.path(),
            Some(founder_id.ss58.clone()),
        )?;
        founder_store
            .publish_membership(BTreeSet::from([
                founder_id.ss58.clone(),
                member_id.ss58.clone(),
                removed_id.ss58.clone(),
            ]))
            .await?;
        let cfg = rotation_test_config();

        // 1. `remove` fails after saving `pending` (v1 PUT fails).
        blob.configure(|s| s.fail_put_key = Some(manifest_slot_key(1)));
        let mut out = Vec::new();
        let err = run_remove_for_test(
            &cfg,
            &founder_store,
            &founder_id,
            &removed_id.ss58,
            &mut out,
        )
        .await
        .expect_err("remove must fail when v1 PUT fails");
        assert_urgent_rotation_error(&err, Some(&removed_id.ss58));
        assert!(blob.list(&format!("{TEAM}/_keys/")).await?.is_empty());
        blob.clear_faults();

        // 2-3. Operator follows instructions: `admin roster show`, then `restore --yes`.
        assert!(matches!(
            founder_store.inspect_roster().await?.status,
            hippius_mem_core::RosterStatus::PendingPublish {
                ready_to_finish: false,
                ..
            }
        ));
        finalize_pending_in_store(&founder_store).await?;

        // 4. Even if re-run, `remove` sees the member off the roster and points to `rotate`.
        let mut second_remove_out = Vec::new();
        run_remove_for_test(
            &cfg,
            &founder_store,
            &founder_id,
            &removed_id.ss58,
            &mut second_remove_out,
        )
        .await?;
        let second_text = String::from_utf8(second_remove_out)?;
        assert!(second_text.contains("hippius-mem rotate"), "{second_text}");

        // 5. Operator runs `hippius-mem rotate` -> mints epoch 1 for remaining members only.
        {
            let mut session = founder_store.begin_admin_session().await?;
            let _ = session.confirm_for_command(None).await?;
            let mut out = Vec::new();
            publish_and_rotate_in_session(
                &cfg,
                &mut session,
                std::slice::from_ref(&founder_id),
                None,
                true,
                &LifecycleChoice::Unset,
                &mut out,
            )
            .await?
            .into_exit("rotated")?;
        }

        // 6. Remaining members open epoch 1; removed member receives no key.
        assert!(founder_store.open_epoch_key(&founder_id, 1).await.is_ok());
        assert_member_holds_epoch_one_and_removed_does_not(
            &blob,
            &founder_id.ss58,
            (member_seed, &member_id),
            (removed_seed, &removed_id),
        )
        .await
    }

    /// The member opens epoch 1, and the removed member has no wrap of it.
    async fn assert_member_holds_epoch_one_and_removed_does_not(
        blob: &Arc<AdminFaultBlob>,
        founder: &Ss58,
        (member_seed, member_id): ([u8; 32], &Identity),
        (removed_seed, removed_id): ([u8; 32], &Identity),
    ) -> anyhow::Result<()> {
        let as_dyn: Arc<dyn BlobStore> = Arc::clone(blob) as Arc<dyn BlobStore>;
        let member_store = store_over_blob(
            Arc::clone(&as_dyn),
            Arc::new(Sr25519Signer::from_seed_with_prefix(
                &member_seed,
                HIPPIUS_SS58_PREFIX,
            )?),
        )
        .with_pinned_founder(Some(founder.clone()));
        let removed_store = store_over_blob(
            as_dyn,
            Arc::new(Sr25519Signer::from_seed_with_prefix(
                &removed_seed,
                HIPPIUS_SS58_PREFIX,
            )?),
        )
        .with_pinned_founder(Some(founder.clone()));

        assert!(member_store.open_epoch_key(member_id, 1).await.is_ok());
        assert!(matches!(
            removed_store.open_epoch_key(removed_id, 1).await,
            Err(MemError::NotFound { .. })
        ));
        assert_eq!(
            removed_store.bootstrap_epoch_keys(removed_id, &[1]).await?,
            0
        );
        Ok(())
    }

    #[derive(Debug, Clone, Copy)]
    enum RotateOutcomeFault {
        NotClaimed,
        UnknownNotStored,
        UnknownStored,
        PartlyDistributed,
        Conflict,
    }

    struct RotateFaultState {
        fault: Option<RotateOutcomeFault>,
        claim_key: String,
        member_key: String,
        claim_written: bool,
        claim_gets_after_write: usize,
    }

    struct RotateFaultBlob {
        inner: MemoryBlobStore,
        state: std::sync::Mutex<RotateFaultState>,
        /// What `NotClaimed` leaves in the claim slot, and what `Conflict`
        /// reads back after distribution: another founder machine's claim of
        /// epoch 1, a wrap readers accept as the founder's (WS-C: an object no
        /// reader accepts is replaced or repaired, never a claim).
        other_claim: Vec<u8>,
    }

    impl RotateFaultBlob {
        fn new(
            fault: RotateOutcomeFault,
            claim_key: String,
            member_key: String,
            (founder_seed, founder): ([u8; 32], &Identity),
        ) -> anyhow::Result<Self> {
            let signer = Sr25519Signer::from_seed_with_prefix(&founder_seed, HIPPIUS_SS58_PREFIX)?;
            let other_claim = serde_json::to_vec(&hippius_mem_core::wrap_team_key(
                TEAM,
                &SecretKey::from_bytes([0x6c; 32]),
                &founder.ss58,
                &founder.x25519_public(),
                Some(&founder.mlkem768_public()),
                1,
                &signer,
            )?)?;
            Ok(Self {
                inner: MemoryBlobStore::default(),
                state: std::sync::Mutex::new(RotateFaultState {
                    fault: Some(fault),
                    claim_key,
                    member_key,
                    claim_written: false,
                    claim_gets_after_write: 0,
                }),
                other_claim,
            })
        }

        fn clear_fault(&self) {
            self.state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .fault = None;
        }
    }

    #[async_trait::async_trait]
    impl BlobStore for RotateFaultBlob {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.inner.put(key, bytes).await
        }

        async fn put_if_absent(
            &self,
            key: &str,
            bytes: Vec<u8>,
        ) -> Result<hippius_mem_core::CreateOutcome, MemError> {
            let action = {
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let fault = guard.fault;
                if key == guard.claim_key {
                    guard.claim_written = true;
                    fault.map(|f| (true, f))
                } else if key == guard.member_key {
                    fault.map(|f| (false, f))
                } else {
                    None
                }
            };
            match action {
                Some((true, RotateOutcomeFault::NotClaimed)) => {
                    self.inner.put(key, self.other_claim.clone()).await?;
                    Ok(hippius_mem_core::CreateOutcome::AlreadyExists)
                }
                Some((true, RotateOutcomeFault::UnknownNotStored)) => {
                    Err(MemError::Storage("claim write timed out".to_owned()))
                }
                Some((false, RotateOutcomeFault::PartlyDistributed)) => Err(MemError::Storage(
                    "member wrap distribution failed".to_owned(),
                )),
                _ => self.inner.put_if_absent(key, bytes).await,
            }
        }

        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            let action = {
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if key == guard.claim_key && guard.claim_written {
                    guard.claim_gets_after_write += 1;
                    Some((guard.fault, guard.claim_gets_after_write))
                } else {
                    None
                }
            };
            match action {
                Some((Some(RotateOutcomeFault::UnknownStored), 1)) => {
                    Err(MemError::Storage("claim read-back timed out".to_owned()))
                }
                // Another founder machine's wrap of the epoch (junk is
                // repaired by the rotation itself, WS-C).
                Some((Some(RotateOutcomeFault::Conflict), 2)) => Ok(self.other_claim.clone()),
                _ => self.inner.get(key).await,
            }
        }

        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            self.inner.list(prefix).await
        }

        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.inner.delete(key).await
        }
    }

    fn guarded_store_over_dyn(
        blob: Arc<dyn BlobStore>,
        seed: [u8; 32],
        state_dir: &std::path::Path,
        pin: Option<Ss58>,
    ) -> anyhow::Result<MemoryStore> {
        let signer = Sr25519Signer::from_seed_with_prefix(&seed, HIPPIUS_SS58_PREFIX)?;
        Ok(store_over_blob(blob, Arc::new(signer))
            .with_pinned_founder(pin)
            .with_confirmed_roster(hippius_mem_core::ConfirmedRosterConfig::in_state_dir(
                state_dir.to_path_buf(),
            )))
    }

    fn assert_never_advises_running_remove(rendered: &str) {
        assert!(
            !rendered.contains("run `hippius-mem remove`")
                && !rendered.contains("run `remove` again")
                && !rendered.contains("re-run `hippius-mem remove`"),
            "must never advise running `remove` again: {rendered}"
        );
    }

    fn assert_outcome_message(
        rendered: &str,
        fault: RotateOutcomeFault,
        published_members: bool,
        is_remove: bool,
        founder: &Ss58,
        member: &Ss58,
    ) {
        assert_never_advises_running_remove(rendered);
        if is_remove {
            assert!(
                rendered.contains("S3 sub-token") && rendered.contains("hippius-console"),
                "remove error must keep sub-token reminder: {rendered}"
            );
        }
        if published_members {
            assert!(
                rendered.contains("membership WAS already published"),
                "published command must note membership landed: {rendered}"
            );
        } else {
            assert!(
                !rendered.contains("membership WAS already published"),
                "plain rotate must not claim membership landed: {rendered}"
            );
        }
        match fault {
            RotateOutcomeFault::NotClaimed => {
                if published_members {
                    assert!(
                        rendered.contains("key is NOT yet rotated")
                            && rendered.contains("hippius-mem rotate"),
                        "not-claimed must keep current text: {rendered}"
                    );
                }
            }
            RotateOutcomeFault::UnknownNotStored | RotateOutcomeFault::UnknownStored => {
                assert!(
                    !rendered.contains("key is NOT yet rotated")
                        && rendered.contains("epoch 1")
                        && rendered.contains("hippius-mem provision")
                        && rendered.contains("hippius-mem doctor")
                        && rendered.contains("hippius-mem rotate"),
                    "unknown message mismatch: {rendered}"
                );
            }
            RotateOutcomeFault::PartlyDistributed => {
                assert!(
                    !rendered.contains("key is NOT yet rotated")
                        && rendered.contains("epoch 1")
                        && rendered.contains("IS active for the founder")
                        && rendered.contains("hippius-mem provision")
                        && rendered.contains("do NOT run `rotate` or `remove`")
                        && rendered.contains(founder.as_str())
                        && rendered.contains(member.as_str()),
                    "partly-distributed message mismatch: {rendered}"
                );
            }
            RotateOutcomeFault::Conflict => {
                assert!(
                    !rendered.contains("key is NOT yet rotated")
                        && rendered.contains("epoch 1")
                        && rendered.contains("conflict")
                        && rendered.contains("different keys")
                        && rendered.contains("hippius-mem doctor")
                        && rendered.contains("hippius-mem rotate")
                        && rendered.contains("do NOT run `hippius-mem provision`")
                        && rendered.contains(founder.as_str())
                        && rendered.contains(member.as_str()),
                    "conflict message mismatch: {rendered}"
                );
            }
        }
    }

    #[tokio::test]
    async fn rotate_rotate_members_and_remove_messages_cover_all_four_outcomes()
    -> anyhow::Result<()> {
        let (f_seed, m_seed, r_seed) = ([61_u8; 32], [62_u8; 32], [63_u8; 32]);
        let f_id = Identity::from_seed(Zeroizing::new(f_seed), HIPPIUS_SS58_PREFIX)?;
        let m_id = Identity::from_seed(Zeroizing::new(m_seed), HIPPIUS_SS58_PREFIX)?;
        let r_id = Identity::from_seed(Zeroizing::new(r_seed), HIPPIUS_SS58_PREFIX)?;
        let initial = BTreeSet::from([f_id.ss58.clone(), m_id.ss58.clone(), r_id.ss58.clone()]);
        let remaining = BTreeSet::from([f_id.ss58.clone(), m_id.ss58.clone()]);
        let claim_key = wrapped_key_key(TEAM, 1, f_id.ss58.as_str());
        let member_key = wrapped_key_key(TEAM, 1, m_id.ss58.as_str());
        let cfg = rotation_test_config();

        for fault in [
            RotateOutcomeFault::NotClaimed,
            RotateOutcomeFault::UnknownNotStored,
            RotateOutcomeFault::PartlyDistributed,
            RotateOutcomeFault::Conflict,
        ] {
            for mode in ["rotate", "rotate_members", "remove"] {
                let dir = tempfile::tempdir()?;
                let blob = Arc::new(RotateFaultBlob::new(
                    fault,
                    claim_key.clone(),
                    member_key.clone(),
                    (f_seed, &f_id),
                )?);
                publish_test_member_keys(
                    &blob.inner,
                    &[(f_seed, &f_id), (m_seed, &m_id), (r_seed, &r_id)],
                )
                .await?;
                let as_dyn: Arc<dyn BlobStore> = Arc::clone(&blob) as Arc<dyn BlobStore>;
                let store =
                    guarded_store_over_dyn(as_dyn, f_seed, dir.path(), Some(f_id.ss58.clone()))?;
                store
                    .publish_membership(if mode == "rotate" {
                        remaining.clone()
                    } else {
                        initial.clone()
                    })
                    .await?;

                let err = match mode {
                    "rotate" => {
                        let mut session = store.begin_admin_session().await?;
                        let _ = session.confirm_for_command(None).await?;
                        let mut out = Vec::new();
                        publish_and_rotate_in_session(
                            &cfg,
                            &mut session,
                            std::slice::from_ref(&f_id),
                            None,
                            true,
                            &LifecycleChoice::Unset,
                            &mut out,
                        )
                        .await
                        .expect_err("rotate must fail")
                    }
                    "rotate_members" => {
                        let mut session = store.begin_admin_session().await?;
                        let _ = session.confirm_for_command(None).await?;
                        let mut out = Vec::new();
                        publish_and_rotate_in_session(
                            &cfg,
                            &mut session,
                            std::slice::from_ref(&f_id),
                            Some(remaining.clone()),
                            true,
                            &LifecycleChoice::Unset,
                            &mut out,
                        )
                        .await
                        .expect_err("rotate --members must fail")
                    }
                    _ => {
                        let mut out = Vec::new();
                        run_remove_for_test(&cfg, &store, &f_id, &r_id.ss58, &mut out)
                            .await
                            .expect_err("remove must fail")
                    }
                };
                assert_outcome_message(
                    &format!("{err:#}"),
                    fault,
                    mode != "rotate",
                    mode == "remove",
                    &f_id.ss58,
                    &m_id.ss58,
                );
            }
        }
        Ok(())
    }

    async fn verify_new_process_provision_after_remove_fault(
        fault: RotateOutcomeFault,
    ) -> anyhow::Result<()> {
        let (f_seed, m_seed, r_seed) = ([64_u8; 32], [65_u8; 32], [66_u8; 32]);
        let f_id = Identity::from_seed(Zeroizing::new(f_seed), HIPPIUS_SS58_PREFIX)?;
        let m_id = Identity::from_seed(Zeroizing::new(m_seed), HIPPIUS_SS58_PREFIX)?;
        let r_id = Identity::from_seed(Zeroizing::new(r_seed), HIPPIUS_SS58_PREFIX)?;
        let claim_key = wrapped_key_key(TEAM, 1, f_id.ss58.as_str());
        let member_key = wrapped_key_key(TEAM, 1, m_id.ss58.as_str());
        let removed_key = wrapped_key_key(TEAM, 1, r_id.ss58.as_str());
        let cfg = rotation_test_config();

        let dir = tempfile::tempdir()?;
        let blob = Arc::new(RotateFaultBlob::new(
            fault,
            claim_key,
            member_key.clone(),
            (f_seed, &f_id),
        )?);
        publish_test_member_keys(
            &blob.inner,
            &[(f_seed, &f_id), (m_seed, &m_id), (r_seed, &r_id)],
        )
        .await?;
        let as_dyn: Arc<dyn BlobStore> = Arc::clone(&blob) as Arc<dyn BlobStore>;
        let store = guarded_store_over_dyn(
            Arc::clone(&as_dyn),
            f_seed,
            dir.path(),
            Some(f_id.ss58.clone()),
        )?;
        store
            .publish_membership(BTreeSet::from([
                f_id.ss58.clone(),
                m_id.ss58.clone(),
                r_id.ss58.clone(),
            ]))
            .await?;

        let mut out = Vec::new();
        let err = run_remove_for_test(&cfg, &store, &f_id, &r_id.ss58, &mut out)
            .await
            .expect_err("interrupted remove must return Err");
        assert_outcome_message(
            &format!("{err:#}"),
            fault,
            true,
            true,
            &f_id.ss58,
            &m_id.ss58,
        );
        // Member and removed member both lack epoch-1 wraps right now.
        assert!(matches!(
            blob.inner.get(&member_key).await,
            Err(MemError::NotFound { .. })
        ));
        assert!(matches!(
            blob.inner.get(&removed_key).await,
            Err(MemError::NotFound { .. })
        ));

        // Simulate a NEW `hippius-mem provision` process with confirmed roster.
        blob.clear_fault();
        let new_store = guarded_store_over_dyn(
            Arc::clone(&as_dyn),
            f_seed,
            dir.path(),
            Some(f_id.ss58.clone()),
        )?;
        {
            let mut session = new_store.begin_admin_session().await?;
            let _ = session.confirm_for_command(None).await?;
            bootstrap_epochs_with_identities(&new_store, std::slice::from_ref(&f_id), 0).await;
            let provisioned = session.provision_members().await?;
            assert!(provisioned.written.contains(&(1, m_id.ss58.clone())));
            assert!(!provisioned.written.iter().any(|(_, s)| s == &r_id.ss58));
        }
        super::publish_founder_key_checks(&new_store).await;
        assert!(
            blob.inner
                .get(&hippius_mem_core::key_check_key(TEAM, 1))
                .await
                .is_ok()
        );

        // Remaining member opens epoch 1 and decrypts a note the founder seals
        // under epoch 1; removed member NEVER gets an epoch-1 wrap.
        assert_epoch_one_note_for_remaining_member_only(
            as_dyn,
            &new_store,
            &f_id.ss58,
            (m_seed, &m_id),
            (r_seed, &r_id),
        )
        .await
    }

    async fn assert_epoch_one_note_for_remaining_member_only(
        blob: Arc<dyn BlobStore>,
        founder_store: &MemoryStore,
        founder: &Ss58,
        (member_seed, member_id): ([u8; 32], &Identity),
        (removed_seed, removed_id): ([u8; 32], &Identity),
    ) -> anyhow::Result<()> {
        let note_id = founder_store
            .remember(hippius_mem_core::RememberInput {
                force: true,
                note_type: hippius_mem_core::NoteType::Gotcha,
                repo: hippius_mem_core::RepoScope::Global,
                tags: BTreeSet::new(),
                summary: "post-removal epoch 1 note".to_owned(),
                body: "only remaining members may open this".to_owned(),
            })
            .await?;
        let member_store = store_over_blob(
            Arc::clone(&blob),
            Arc::new(Sr25519Signer::from_seed_with_prefix(
                &member_seed,
                HIPPIUS_SS58_PREFIX,
            )?),
        )
        .with_pinned_founder(Some(founder.clone()));
        assert_eq!(member_store.bootstrap_epoch_keys(member_id, &[1]).await?, 1);
        member_store.sync().await?;
        assert_eq!(
            member_store.get(note_id).await?.summary,
            "post-removal epoch 1 note"
        );

        let removed_store = store_over_blob(
            blob,
            Arc::new(Sr25519Signer::from_seed_with_prefix(
                &removed_seed,
                HIPPIUS_SS58_PREFIX,
            )?),
        )
        .with_pinned_founder(Some(founder.clone()));
        assert!(matches!(
            removed_store.open_epoch_key(removed_id, 1).await,
            Err(MemError::NotFound { .. })
        ));
        assert_eq!(
            removed_store.bootstrap_epoch_keys(removed_id, &[1]).await?,
            0
        );
        Ok(())
    }

    #[tokio::test]
    async fn remove_interrupted_distribution_then_new_process_provision_excludes_removed_member()
    -> anyhow::Result<()> {
        verify_new_process_provision_after_remove_fault(RotateOutcomeFault::PartlyDistributed).await
    }

    #[tokio::test]
    async fn new_process_provision_finishes_stored_but_unknown_claim_and_excludes_removed_member()
    -> anyhow::Result<()> {
        verify_new_process_provision_after_remove_fault(RotateOutcomeFault::UnknownStored).await
    }

    #[test]
    fn recover_args_parse_force_and_roster_code_strictly() -> anyhow::Result<()> {
        let sv = |args: &[&str]| args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        assert!(super::RECOVER_USAGE.contains("--force"));
        assert!(super::RECOVER_USAGE.contains("--roster-code"));

        let empty = parse_recover_options(&[])?.expect("not help");
        assert!(!empty.force && empty.roster_code.is_none());

        let forced = parse_recover_options(&sv(&["--force"]))?.expect("not help");
        assert!(forced.force && forced.roster_code.is_none());

        let both_a =
            parse_recover_options(&sv(&["--force", "--roster-code", "none"]))?.expect("not help");
        assert!(both_a.force && matches!(both_a.roster_code, Some(RosterCodeInput::None)));

        let both_b =
            parse_recover_options(&sv(&["--roster-code=none", "--force"]))?.expect("not help");
        assert_eq!(both_a, both_b);

        assert!(parse_recover_options(&sv(&["--force", "--force"])).is_err());
        assert!(parse_recover_options(&sv(&["--force=true"])).is_err());
        assert!(parse_recover_options(&sv(&["--help"]))?.is_none());
        Ok(())
    }

    async fn setup_rotated_cli_recovery_team(
        blob: Arc<dyn BlobStore>,
        state_dir: &std::path::Path,
        founder_seed: [u8; 32],
        member_seed: [u8; 32],
        no_key_member_seed: [u8; 32],
        rec_signer: &Sr25519Signer,
    ) -> anyhow::Result<(Ss58, Ss58, Ss58, MemoryStore)> {
        let f_signer = Sr25519Signer::from_seed_with_prefix(&founder_seed, HIPPIUS_SS58_PREFIX)?;
        let f_id = Identity::from_seed(Zeroizing::new(founder_seed), HIPPIUS_SS58_PREFIX)?;
        let m_signer = Sr25519Signer::from_seed_with_prefix(&member_seed, HIPPIUS_SS58_PREFIX)?;
        let m_id = Identity::from_seed(Zeroizing::new(member_seed), HIPPIUS_SS58_PREFIX)?;
        let no_key_ss58 =
            Sr25519Signer::from_seed_with_prefix(&no_key_member_seed, HIPPIUS_SS58_PREFIX)?
                .author_ss58();
        publish_member_key(
            blob.as_ref(),
            TEAM,
            &MemberKey::create_signed(&f_signer, &f_id),
        )
        .await?;
        publish_member_key(
            blob.as_ref(),
            TEAM,
            &MemberKey::create_signed(&m_signer, &m_id),
        )
        .await?;
        let founder = f_signer.author_ss58();
        let store = store_over_blob(blob, Arc::new(f_signer))
            .with_pinned_founder(Some(founder.clone()))
            .with_confirmed_roster(hippius_mem_core::ConfirmedRosterConfig::in_state_dir(
                state_dir.to_path_buf(),
            ));
        store
            .publish_membership(BTreeSet::from([
                founder.clone(),
                m_id.ss58.clone(),
                no_key_ss58.clone(),
            ]))
            .await?;
        store
            .publish_recovery_key(rec_signer.verifying_key())
            .await?;
        let rot = store.rotate_key(0).await?;
        assert_eq!(rot.new_epoch, 1);
        Ok((founder, m_id.ss58, no_key_ss58, store))
    }

    #[tokio::test]
    async fn recover_cli_force_notice_before_writes_and_outcome_messages() -> anyhow::Result<()> {
        let rec_seed = [49_u8; 32];
        let rec_signer = Sr25519Signer::from_seed_with_prefix(&rec_seed, HIPPIUS_SS58_PREFIX)?;
        let rec_id = Identity::from_seed(Zeroizing::new(rec_seed), HIPPIUS_SS58_PREFIX)?;
        let blob = Arc::new(MemoryBlobStore::default());
        let dir = tempfile::tempdir()?;
        let (founder, member, no_key, _founder_store) = setup_rotated_cli_recovery_team(
            Arc::clone(&blob) as Arc<dyn BlobStore>,
            dir.path(),
            [46_u8; 32],
            [47_u8; 32],
            [48_u8; 32],
            &rec_signer,
        )
        .await?;

        let keyless = store_over_blob(
            Arc::clone(&blob) as Arc<dyn BlobStore>,
            Arc::new(Sr25519Signer::from_seed_with_prefix(
                &rec_seed,
                HIPPIUS_SS58_PREFIX,
            )?),
        )
        .with_pinned_founder(Some(founder))
        .with_confirmed_roster(hippius_mem_core::ConfirmedRosterConfig::in_state_dir(
            dir.path().to_path_buf(),
        ));
        let before_keys = blob.list(TEAM).await?;
        let opts = |force| hippius_mem_core::RecoverFounderOptions {
            recovery_identity: &rec_id,
            author_identities: &[],
            known_max_epoch: 0,
            force,
        };

        // Without `--force`: refuses, prints zero seed, writes nothing, says NOT published.
        let mut blocked_out = Vec::new();
        let blocked_err = {
            let mut session = keyless.begin_admin_session().await?;
            recover_in_session(&mut session, &rec_signer, opts(false), &mut blocked_out)
                .await
                .expect_err("keyless recover without force must block")
        };
        assert!(blocked_out.is_empty());
        assert_eq!(blob.list(TEAM).await?, before_keys);
        assert!(format!("{blocked_err:#}").contains("NOT published"));

        // With `--force` and failing stdout: pre-write warning fails BEFORE any bucket write.
        {
            let mut session = keyless.begin_admin_session().await?;
            assert!(
                recover_in_session(&mut session, &rec_signer, opts(true), &mut FailingWriter)
                    .await
                    .is_err()
            );
        }
        assert_eq!(blob.list(TEAM).await?, before_keys);

        // With `--force`: prints pre-write warning, seed ONCE, new epoch, wrapped/unwrapped,
        // old founder stays on roster until `remove`, and never advises running `rotate`.
        let mut ok_out = Vec::new();
        let recovery = {
            let mut session = keyless.begin_admin_session().await?;
            recover_in_session(&mut session, &rec_signer, opts(true), &mut ok_out).await?
        };
        let text = String::from_utf8(ok_out)?;
        assert_eq!(text.matches("NEW RECOVERY SEED").count(), 1, "{text}");
        assert!(text.contains("WARNING: `--force`"), "{text}");
        assert!(text.contains("New key epoch: 2"), "{text}");
        assert!(text.contains(member.as_str()), "{text}");
        assert!(text.contains(no_key.as_str()), "{text}");
        assert!(
            text.contains("restart every member session before writing"),
            "{text}"
        );
        assert!(
            text.contains("STILL on the roster until you remove"),
            "{text}"
        );
        assert!(!text.contains("hippius-mem rotate"), "{text}");
        assert_eq!(recovery.rotation.as_ref().map(|r| r.new_epoch), Some(2));
        Ok(())
    }

    /// Blob wrapper that deletes every object under `delete_prefix` immediately
    /// after `trigger_key` is PUT, forcing post-publish epoch verification to
    /// fail right after the recovery manifest lands.
    struct PostPublishDeleteBlob {
        inner: MemoryBlobStore,
        trigger_key: String,
        delete_prefix: String,
        armed: std::sync::atomic::AtomicBool,
    }

    impl PostPublishDeleteBlob {
        /// After a write of the trigger key (plain, or the create-only write a
        /// guarded manifest publish makes here), delete the victims once.
        async fn after_write(&self, key: &str) -> Result<(), MemError> {
            if key == self.trigger_key
                && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                for victim in self.inner.list(&self.delete_prefix).await? {
                    self.inner.delete(&victim).await?;
                }
            }
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl BlobStore for PostPublishDeleteBlob {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.inner.put(key, bytes).await?;
            self.after_write(key).await
        }

        async fn put_if_absent(
            &self,
            key: &str,
            bytes: Vec<u8>,
        ) -> Result<hippius_mem_core::CreateOutcome, MemError> {
            let outcome = self.inner.put_if_absent(key, bytes).await?;
            self.after_write(key).await?;
            Ok(outcome)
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

    async fn run_post_publish_check_case(
        out: &mut (dyn std::io::Write + Send),
    ) -> anyhow::Result<hippius_mem_core::FounderRecovery> {
        let founder_seed = [50_u8; 32];
        let rec_seed = [53_u8; 32];
        let rec_signer = Sr25519Signer::from_seed_with_prefix(&rec_seed, HIPPIUS_SS58_PREFIX)?;
        let rec_id = Identity::from_seed(Zeroizing::new(rec_seed), HIPPIUS_SS58_PREFIX)?;
        let f_id = Identity::from_seed(Zeroizing::new(founder_seed), HIPPIUS_SS58_PREFIX)?;
        let blob = Arc::new(PostPublishDeleteBlob {
            inner: MemoryBlobStore::default(),
            // v0 members, v1 names the recovery key, v2 is the rotation's
            // own link: recovery publishes v3.
            trigger_key: manifest_slot_key(3),
            delete_prefix: format!("{TEAM}/_keys/{:020}/", 2_u64),
            armed: std::sync::atomic::AtomicBool::new(true),
        });
        let dir = tempfile::tempdir()?;
        let (_founder, _member, _no_key, store) = setup_rotated_cli_recovery_team(
            Arc::clone(&blob) as Arc<dyn BlobStore>,
            dir.path(),
            founder_seed,
            [51_u8; 32],
            [52_u8; 32],
            &rec_signer,
        )
        .await?;
        let _ = store.bootstrap_epoch_keys(&f_id, &[1]).await?;
        let mut session = store.begin_admin_session().await?;
        recover_in_session(
            &mut session,
            &rec_signer,
            hippius_mem_core::RecoverFounderOptions {
                recovery_identity: &rec_id,
                author_identities: std::slice::from_ref(&f_id),
                known_max_epoch: 0,
                force: false,
            },
            out,
        )
        .await
    }

    #[tokio::test]
    async fn recover_cli_post_publish_check_failure_prints_seed_once_with_rotate_guidance()
    -> anyhow::Result<()> {
        let mut ok_out = Vec::new();
        let err = run_post_publish_check_case(&mut ok_out)
            .await
            .expect_err("post-publish check must fail");
        let text = String::from_utf8(ok_out)?;
        assert_eq!(text.matches("NEW RECOVERY SEED").count(), 1, "{text}");
        assert!(text.contains("IS published"), "{text}");
        assert!(text.contains("DO NOT RESTART OR WRITE"), "{text}");
        assert!(text.contains("hippius-mem rotate"), "{text}");
        assert!(err.chain().any(|c| matches!(
            c.downcast_ref::<MemError>(),
            Some(MemError::FounderRecoveryPostPublishEpochCheckFailed {
                version: 3,
                expected_epoch: 2,
                ..
            })
        )));

        // Even when stdout fails, the typed error is preserved alongside fallback guidance.
        let print_err = run_post_publish_check_case(&mut FailingWriter)
            .await
            .expect_err("post-publish check with failing stdout must return error");
        let rendered = format!("{print_err:#}");
        assert!(rendered.contains("writing to stdout failed"), "{rendered}");
        assert!(rendered.contains("hippius-mem rotate"), "{rendered}");
        assert!(print_err.chain().any(|c| matches!(
            c.downcast_ref::<MemError>(),
            Some(MemError::FounderRecoveryPostPublishEpochCheckFailed {
                version: 3,
                expected_epoch: 2,
                ..
            })
        )));
        Ok(())
    }

    /// WS-C: a session-start restore that cannot write warns once, then
    /// stays quiet (debug) until a success clears the marker.
    #[test]
    fn a_failing_restore_warns_only_the_first_time() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let marker = dir.path().join("team").join(super::RESTORE_FAILED_MARKER);
        assert!(super::first_restore_failure(Some(&marker)));
        assert!(!super::first_restore_failure(Some(&marker)));
        std::fs::remove_file(&marker)?;
        assert!(super::first_restore_failure(Some(&marker)));
        assert!(super::first_restore_failure(None));
        Ok(())
    }
}
