//! Keeping a departing member's `forget` and `redact` in force after their
//! removal, when a member who stays decides so.
//!
//! Removing a member drops every op they signed from convergence, the
//! lifecycle ops included, so a note only they forgot comes back and one only
//! they redacted converges live again from its last surviving version. A
//! member who stays can re-issue those ops under their own signature. The
//! rule: nothing gives effect to an op of a key that is no longer a member on
//! the strength of that op alone, because a removed member who can still
//! write the bucket can append, backdate and fork ops at will. Only a
//! decision signed by a current member carries a hide forward.
//!
//! - **Before the removal is published** the departing members are still
//!   listed, so the plan is exactly the notes the caller's current member
//!   view hides because of their ops: hides in force today. The caller
//!   chooses which of them to carry, entry by entry; an entry that fails is
//!   reported and does not stop the others. Nothing is scrubbed: the hide is
//!   what the team sees today, and the scrub, if the departing member's
//!   client ran it, already happened.
//! - **After the removal** (a member removed without the carry) the log
//!   cannot say which of their ops were appended while they were listed: the
//!   signer chooses an op's Lamport time and id, and can fork their chain.
//!   The plan is only a list of candidates, and nothing is carried unless
//!   the caller names the note. A named `redact` whose note still has
//!   ciphertext in the bucket also scrubs it.
//!
//! The op format has no field for "re-issues op X", so a carried op looks like
//! any `forget` or `redact` by the caller in `history`; the plan entry (and
//! the CLI that prints it) names the original author and op hash.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::domain::{Blake3Hash, NoteId, Ss58};
use crate::error::MemError;
use crate::identity::{TeamManifest, members_ever_listed};
use crate::objkey::parse_object_key;
use crate::oplog::{NotePointer, NoteState, Op, OpKind, ResealPolicy, VerifiedOps, converge_with};
use crate::ulid::Ulid;

use super::sync::filter_by_manifest;
use super::{Appended, MemoryStore, OpTarget};

/// One `forget` or `redact` signed by a departing or departed member that a
/// member who stays can re-issue so the note stays hidden.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleCarry {
    /// The note the op hides.
    pub note_id: NoteId,
    /// [`OpKind::Forget`] or [`OpKind::Redact`].
    pub kind: OpKind,
    /// Who signed the op being re-issued.
    pub origin_author: Ss58,
    /// The hash of the op being re-issued, as `history` lists it.
    pub origin_op: Blake3Hash,
    /// That op's Lamport time, as its signer chose it.
    pub origin_lamport: u64,
    /// For a `redact`: whether any ciphertext version of the note is still in
    /// the bucket. Always `false` for a `forget`.
    pub ciphertext_present: bool,
    /// For a `forget`, the summary of the version the note would come back
    /// as, when this machine can read it. Never filled for a `redact`: its
    /// text is what the redaction withdrew.
    pub summary: Option<String>,
    /// The version the note falls back to without the departing members,
    /// which the re-issued op names.
    target: NotePointer,
}

/// What a carry did, entry by entry.
#[derive(Debug, Default)]
pub struct LifecycleCarryOutcome {
    /// The entries re-issued under this store's signature.
    pub carried: Vec<LifecycleCarry>,
    /// The entries that could not be re-issued, with the reason. Their notes
    /// come back for the team once the departing members' ops stop counting.
    pub failed: Vec<(LifecycleCarry, MemError)>,
    /// Carried `redact` entries whose op landed, but whose remaining
    /// ciphertext versions could not be deleted from the bucket.
    pub scrub_failed: Vec<(LifecycleCarry, MemError)>,
    /// Named notes that were no longer in the plan when the carry ran: a
    /// member who stays already hides them, or they no longer are hidden.
    pub no_longer_planned: Vec<NoteId>,
    /// Plan entries, as computed when the carry ran, whose note was not
    /// named: left to come back. Empty after a repair, which refuses a plan
    /// it does not fully see.
    pub not_named: Vec<LifecycleCarry>,
}

impl MemoryStore {
    /// The notes that are forgotten or redacted in the current member view
    /// only because of ops signed by `departing`, who must all be current
    /// members: the candidates for
    /// [`carry_lifecycle_before_removal`](Self::carry_lifecycle_before_removal).
    /// Read-only, for the plan a removal shows before it asks what to carry.
    ///
    /// On an open team (no manifest yet) every author's ops count, so
    /// `departing` is the authors the first manifest is about to leave out.
    ///
    /// # Errors
    ///
    /// [`MemError::Malformed`] when this store's own identity is among
    /// `departing`, or when the team has a manifest that does not list one of
    /// them; whatever the op-log read, the manifest load or the bucket listing
    /// reports.
    pub async fn lifecycle_before_removal(
        &self,
        departing: &BTreeSet<Ss58>,
    ) -> Result<Vec<LifecycleCarry>, MemError> {
        self.refuse_own_departure(departing)?;
        let manifest = self.current_manifest().await?;
        let all = self.oplog.read_all(&self.team).await?;
        if let Some(manifest) = &manifest
            && let Some(outside) = departing
                .iter()
                .find(|member| !manifest.members.contains(*member))
        {
            return Err(MemError::Malformed(format!(
                "{} is not a current member, so there is nothing of theirs in force to carry; \
                 for a member already removed, use `hippius-mem admin repair-lifecycle`",
                outside.as_str()
            )));
        }
        let policy = self.reseal_policy();
        let members_view = filter_by_manifest(all, manifest.as_ref(), &policy);
        let staying = members_view.subset(|op| !departing.contains(&op.author));
        let plan = hidden_only_by(&members_view, &staying, departing, &policy);
        let plan = self.mark_ciphertext(plan).await?;
        Ok(self.with_summaries(plan).await)
    }

    /// Re-issue, signed by this store, the entries of
    /// [`lifecycle_before_removal`](Self::lifecycle_before_removal)`(departing)`
    /// whose note is in `notes`, before a manifest that drops `departing` is
    /// published. The plan is computed again here, so only hides in force at
    /// this moment are carried; a named note no longer in it is reported in
    /// [`LifecycleCarryOutcome::no_longer_planned`].
    ///
    /// Entry by entry: an entry that fails is reported in
    /// [`LifecycleCarryOutcome::failed`] and the rest are still carried. A
    /// plan entry whose note is not named is returned in
    /// [`LifecycleCarryOutcome::not_named`], so a caller can report one that
    /// appeared after it showed the plan. A carried `redact` scrubs nothing.
    /// Idempotent: once this store's op hides a note it no longer depends on
    /// `departing`.
    ///
    /// # Errors
    ///
    /// As [`lifecycle_before_removal`](Self::lifecycle_before_removal), before
    /// anything is appended.
    pub async fn carry_lifecycle_before_removal(
        &self,
        departing: &BTreeSet<Ss58>,
        notes: &BTreeSet<NoteId>,
    ) -> Result<LifecycleCarryOutcome, MemError> {
        let (plan, all, members_view, manifest) =
            self.lifecycle_before_removal_with_ops(departing).await?;
        self.seed_clock_from_ops(&all, &members_view, manifest.as_ref())
            .await;
        let planned: BTreeSet<NoteId> = plan.iter().map(|entry| entry.note_id).collect();
        let no_longer_planned = notes.difference(&planned).copied().collect();
        let (chosen, not_named) = plan
            .into_iter()
            .partition(|entry| notes.contains(&entry.note_id));
        let mut outcome = self.append_carries(chosen, false).await;
        outcome.no_longer_planned = no_longer_planned;
        outcome.not_named = not_named;
        Ok(outcome)
    }

    /// Compute [`lifecycle_before_removal`] and return the verified op-log
    /// views so [`carry_lifecycle_before_removal`] can seed `OpClock` before
    /// minting carried ops.
    async fn lifecycle_before_removal_with_ops(
        &self,
        departing: &BTreeSet<Ss58>,
    ) -> Result<
        (
            Vec<LifecycleCarry>,
            VerifiedOps,
            VerifiedOps,
            Option<TeamManifest>,
        ),
        MemError,
    > {
        self.refuse_own_departure(departing)?;
        let manifest = self.current_manifest().await?;
        let all = self.oplog.read_all(&self.team).await?;
        if let Some(manifest) = &manifest
            && let Some(outside) = departing
                .iter()
                .find(|member| !manifest.members.contains(*member))
        {
            return Err(MemError::Malformed(format!(
                "{} is not a current member, so there is nothing of theirs in force to carry; \
                 for a member already removed, use `hippius-mem admin repair-lifecycle`",
                outside.as_str()
            )));
        }
        let policy = self.reseal_policy();
        let members_view = filter_by_manifest(all.subset(|_| true), manifest.as_ref(), &policy);
        let staying = members_view.subset(|op| !departing.contains(&op.author));
        let plan = hidden_only_by(&members_view, &staying, departing, &policy);
        let plan = self.mark_ciphertext(plan).await?;
        let plan = self.with_summaries(plan).await;
        Ok((plan, all, members_view, manifest))
    }

    /// For `departed`, a member already removed: the notes their `forget` and
    /// `redact` would hide again if carried, as candidates for review.
    ///
    /// Each entry names the original op, but nothing here says whether that
    /// op was signed before or after the removal: `departed` chose its
    /// Lamport time and id, may have appended it after the removal, and may
    /// have forked their chain. Carry only notes the caller has checked.
    ///
    /// # Errors
    ///
    /// [`MemError::Malformed`] when the team has no manifest, `departed` is
    /// this store's identity, still a member, or not listed by any manifest
    /// in the bucket that the current founder key signed; whatever the
    /// op-log read, the manifest reads or the bucket listing reports.
    pub async fn lifecycle_repair_plan(
        &self,
        departed: &Ss58,
    ) -> Result<Vec<LifecycleCarry>, MemError> {
        let departing = BTreeSet::from([departed.clone()]);
        let (all, manifest) = self.lifecycle_inputs(&departing).await?;
        if manifest.members.contains(departed) {
            return Err(MemError::Malformed(format!(
                "{} is still a member; `hippius-mem remove` asks what to carry of their forget \
                 and redact",
                departed.as_str()
            )));
        }
        let ever = members_ever_listed(self.blob.as_ref(), &self.team, &manifest).await?;
        if !ever.contains(departed) {
            return Err(MemError::Malformed(format!(
                "{} is not listed by any membership manifest in the bucket signed by the \
                 current founder key (after a founder recovery, the earlier founder's \
                 manifests do not count); only a former member's ops can be carried",
                departed.as_str()
            )));
        }
        let policy = self.reseal_policy();
        let now = filter_by_manifest(all.subset(|_| true), Some(&manifest), &policy);
        let mut widened = manifest;
        widened.members.insert(departed.clone());
        let with = filter_by_manifest(all, Some(&widened), &policy);
        let plan = hidden_only_by(&with, &now, &departing, &policy);
        let plan = self.mark_ciphertext(plan).await?;
        Ok(self.with_summaries(plan).await)
    }

    /// Re-issue the entries of
    /// [`lifecycle_repair_plan`](Self::lifecycle_repair_plan)`(departed)`
    /// whose note is in `notes`, and nothing else: there is no way to carry
    /// the whole plan without naming each note. A named `redact` whose note
    /// still has ciphertext in the bucket also scrubs it, best-effort (a
    /// failure is logged; `redact` on the note retries it). Entry by entry,
    /// as [`carry_lifecycle_before_removal`](Self::carry_lifecycle_before_removal).
    ///
    /// # Errors
    ///
    /// As [`lifecycle_repair_plan`](Self::lifecycle_repair_plan);
    /// [`MemError::Malformed`], before anything is appended, when `notes`
    /// names a note that is not in the plan, the plan being empty included.
    pub async fn carry_lifecycle_repair(
        &self,
        departed: &Ss58,
        notes: &BTreeSet<NoteId>,
    ) -> Result<LifecycleCarryOutcome, MemError> {
        let (plan, all, now, manifest) = self.lifecycle_repair_plan_with_ops(departed).await?;
        self.seed_clock_from_ops(&all, &now, Some(&manifest)).await;
        let planned: BTreeSet<NoteId> = plan.iter().map(|entry| entry.note_id).collect();
        if let Some(unknown) = notes.difference(&planned).next() {
            return Err(MemError::Malformed(format!(
                "{unknown} is not in the plan for {}: nothing of theirs hides it now",
                departed.as_str()
            )));
        }
        let chosen = plan
            .into_iter()
            .filter(|entry| notes.contains(&entry.note_id))
            .collect();
        Ok(self.append_carries(chosen, true).await)
    }

    /// Compute [`lifecycle_repair_plan`] and return the verified op-log views
    /// so [`carry_lifecycle_repair`] can seed `OpClock` before minting.
    async fn lifecycle_repair_plan_with_ops(
        &self,
        departed: &Ss58,
    ) -> Result<(Vec<LifecycleCarry>, VerifiedOps, VerifiedOps, TeamManifest), MemError> {
        let departing = BTreeSet::from([departed.clone()]);
        let (all, manifest) = self.lifecycle_inputs(&departing).await?;
        if manifest.members.contains(departed) {
            return Err(MemError::Malformed(format!(
                "{} is still a member; `hippius-mem remove` asks what to carry of their forget \
                 and redact",
                departed.as_str()
            )));
        }
        let ever = members_ever_listed(self.blob.as_ref(), &self.team, &manifest).await?;
        if !ever.contains(departed) {
            return Err(MemError::Malformed(format!(
                "{} is not listed by any membership manifest in the bucket signed by the \
                 current founder key (after a founder recovery, the earlier founder's \
                 manifests do not count); only a former member's ops can be carried",
                departed.as_str()
            )));
        }
        let policy = self.reseal_policy();
        let now = filter_by_manifest(all.subset(|_| true), Some(&manifest), &policy);
        let mut widened = manifest.clone();
        widened.members.insert(departed.clone());
        let with = filter_by_manifest(all.subset(|_| true), Some(&widened), &policy);
        let plan = hidden_only_by(&with, &now, &departing, &policy);
        let plan = self.mark_ciphertext(plan).await?;
        let plan = self.with_summaries(plan).await;
        Ok((plan, all, now, manifest))
    }

    /// Seed `self.writer` (`my_last_lamport`, `my_last_hash`, `lamport_tip`)
    /// and the lock-free `lamport_seen` mirror from the verified op-log read
    /// so carried `Forget` ops outrank staying members' content ops even on an
    /// unsynced CLI/dashboard store and never self-fork when no writer lock is
    /// held.
    async fn seed_clock_from_ops(
        &self,
        all: &VerifiedOps,
        members_view: &VerifiedOps,
        manifest: Option<&TeamManifest>,
    ) {
        let my_raw: Vec<(u64, Blake3Hash)> = all
            .iter_effective()
            .filter(|(op, _)| op.author == self.author)
            .map(|(op, eff)| (eff, op.hash()))
            .collect();
        let mut clock = self.writer.lock().await;
        let my_raw_hashes: Vec<Blake3Hash> = my_raw
            .iter()
            .map(|(_, hash)| *hash)
            .filter(|hash| !clock.reclaimed.contains(hash))
            .collect();
        let my_last_raw = my_raw
            .iter()
            .rev()
            .find(|(_, hash)| !clock.reclaimed.contains(hash))
            .copied();
        let my_raw_tip = my_last_raw.map_or(0, |(lamport, _)| lamport);
        let head_visible = clock.my_last_hash == crate::oplog::GENESIS_PREV
            || my_raw_hashes.contains(&clock.my_last_hash);
        if head_visible {
            clock.my_last_lamport = my_last_raw.map_or(0, |(lamport, _)| lamport);
            clock.my_last_hash = my_last_raw.map_or(crate::oplog::GENESIS_PREV, |(_, hash)| hash);
        }
        super::sync::reseed_tip(
            &mut clock,
            members_view,
            manifest.map(|m| &m.members),
            my_raw_tip,
        );
        self.observe_lamport(&mut clock);
    }

    /// Refuse a carry in which this store's own identity departs.
    fn refuse_own_departure(&self, departing: &BTreeSet<Ss58>) -> Result<(), MemError> {
        if departing.contains(&self.author) {
            return Err(MemError::Malformed(
                "the lifecycle of a departing member's notes must be carried forward by \
                 someone who stays"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// The verified op-log and the current manifest, after the checks the
    /// repair shares.
    async fn lifecycle_inputs(
        &self,
        departing: &BTreeSet<Ss58>,
    ) -> Result<(VerifiedOps, TeamManifest), MemError> {
        self.refuse_own_departure(departing)?;
        let Some(manifest) = self.current_manifest().await? else {
            return Err(MemError::Malformed(
                "this team has no membership manifest, so nobody's ops are filtered out \
                 and there is nothing to carry"
                    .to_owned(),
            ));
        };
        let all = self.oplog.read_all(&self.team).await?;
        Ok((all, manifest))
    }

    /// Fill in [`LifecycleCarry::ciphertext_present`]. Lists the team
    /// keyspace once, and only when the plan holds a `redact`.
    async fn mark_ciphertext(
        &self,
        mut plan: Vec<LifecycleCarry>,
    ) -> Result<Vec<LifecycleCarry>, MemError> {
        if !plan.iter().any(|entry| entry.kind == OpKind::Redact) {
            return Ok(plan);
        }
        let stored: HashSet<NoteId> = self
            .blob
            .list(&format!("{}/", self.team))
            .await?
            .iter()
            .filter_map(|key| parse_object_key(key).ok())
            .filter(|(scope, _, _)| scope.team == self.team)
            .map(|(_, note_id, _)| note_id)
            .collect();
        for entry in &mut plan {
            if entry.kind == OpKind::Redact {
                entry.ciphertext_present = stored.contains(&entry.note_id);
            }
        }
        Ok(plan)
    }

    /// Fill in [`LifecycleCarry::summary`] for each `forget`, best-effort: a
    /// version this machine cannot decode keeps `None`.
    async fn with_summaries(&self, mut plan: Vec<LifecycleCarry>) -> Vec<LifecycleCarry> {
        for entry in &mut plan {
            if entry.kind == OpKind::Forget
                && let Ok(record) = self.decode_pointer(entry.note_id, &entry.target).await
            {
                entry.summary = Some(record.summary);
            }
        }
        plan
    }

    /// Append this store's own op for each entry, mirroring what a local
    /// `forget` or `redact` does to the index. An entry that fails is
    /// recorded and the next one is still tried. `scrub` lets a `redact`
    /// whose ciphertext is still in the bucket delete it.
    async fn append_carries(
        &self,
        plan: Vec<LifecycleCarry>,
        scrub: bool,
    ) -> LifecycleCarryOutcome {
        let mut outcome = LifecycleCarryOutcome::default();
        for entry in plan {
            match self.append_carry(&entry, scrub).await {
                Ok(None) => outcome.carried.push(entry),
                Ok(Some(scrub_err)) => {
                    outcome.carried.push(entry.clone());
                    outcome.scrub_failed.push((entry, scrub_err));
                }
                Err(err) => {
                    tracing::warn!(
                        note_id = %entry.note_id,
                        origin_op = %entry.origin_op.to_hex(),
                        error = %err,
                        "could not re-issue a departing member's lifecycle op"
                    );
                    outcome.failed.push((entry, err));
                }
            }
        }
        outcome
    }

    /// Append this store's op for one entry. Returns `Ok(Some(err))` when a
    /// carried `redact` op landed but scrubbing remaining ciphertext versions
    /// failed.
    async fn append_carry(
        &self,
        entry: &LifecycleCarry,
        scrub: bool,
    ) -> Result<Option<MemError>, MemError> {
        if entry.kind == OpKind::Forget {
            let max_mintable = {
                let clock = self.writer.lock().await;
                clock
                    .my_last_lamport
                    .saturating_add(crate::oplog::MAX_LAMPORT_GAP)
            };
            if max_mintable <= entry.target.lamport {
                return Err(MemError::Malformed(format!(
                    "cannot carry forget for {}: its surviving version sits at effective Lamport \
                     {}, which exceeds this author's maximum single-step Lamport ({max_mintable})",
                    entry.note_id, entry.target.lamport
                )));
            }
        }
        let target = OpTarget {
            note_id: entry.note_id,
            object_key: entry.target.object_key.clone(),
            cid: entry.target.cid,
            key_epoch: entry.target.key_epoch,
        };
        let Appended { op, .. } = self
            .mint_and_append(Ulid::new(), entry.kind.clone(), target)
            .await?;
        let mut scrub_err = None;
        if entry.kind == OpKind::Redact {
            self.index
                .redact_at(entry.note_id, op.lamport, &op.object_key)?;
            self.blob.evict_cache(&op.object_key).await;
            if scrub
                && entry.ciphertext_present
                && let Err(err) = self.scrub_note_versions(entry.note_id).await
            {
                tracing::warn!(
                    note_id = %entry.note_id,
                    error = %err,
                    "could not scrub a carried redaction's ciphertext; `redact` on the note retries it"
                );
                scrub_err = Some(err);
            }
            self.checkpoints.drop_disk_copy().await;
        } else {
            self.index
                .remove_at(entry.note_id, op.lamport, &op.object_key)?;
        }
        self.schedule_anchor(op.hash(), op.lamport).await;
        tracing::info!(
            note_id = %entry.note_id,
            origin_author = %entry.origin_author.as_str(),
            origin_op = %entry.origin_op.to_hex(),
            carried_op = %op.hash().to_hex(),
            "re-issued a departing member's lifecycle op"
        );
        Ok(scrub_err)
    }
}

/// The notes `hiding` keeps forgotten or redacted that `baseline` does not,
/// and that still have a version to fall back to there, each attributed to
/// the last op of that kind on the note signed by one of `authors` in
/// `hiding`. A note whose hide has no such op is left out: it is not theirs
/// to carry.
fn hidden_only_by(
    hiding: &VerifiedOps,
    baseline: &VerifiedOps,
    authors: &BTreeSet<Ss58>,
    policy: &ResealPolicy,
) -> Vec<LifecycleCarry> {
    let hidden: BTreeMap<NoteId, NoteState> = converge_with(hiding, policy);
    let shown: BTreeMap<NoteId, NoteState> = converge_with(baseline, policy);
    let mut origins: HashMap<(NoteId, bool), &Op> = HashMap::new();
    for op in hiding.iter().filter(|op| authors.contains(&op.author)) {
        let is_redact = match op.kind {
            OpKind::Redact => true,
            OpKind::Forget => false,
            _ => continue,
        };
        // `VerifiedOps` iterates in convergence order: the last one wins.
        origins.insert((op.note_id, is_redact), op);
    }
    let mut plan = Vec::new();
    for (note_id, now) in &hidden {
        let Some(after) = shown.get(note_id) else {
            continue;
        };
        let Some(pointer) = after.pointer.as_ref() else {
            continue;
        };
        let (kind, is_redact) = if now.redacted && !after.redacted {
            (OpKind::Redact, true)
        } else if now.tombstoned && !after.tombstoned && !after.redacted {
            (OpKind::Forget, false)
        } else {
            continue;
        };
        let Some(origin) = origins.get(&(*note_id, is_redact)) else {
            continue;
        };
        plan.push(LifecycleCarry {
            note_id: *note_id,
            kind,
            origin_author: origin.author.clone(),
            origin_op: origin.hash(),
            origin_lamport: origin.lamport,
            ciphertext_present: false,
            summary: None,
            target: pointer.clone(),
        });
    }
    plan
}
