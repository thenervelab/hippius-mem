//! Orphaned note-blob reclamation (`sweep_orphan_blobs`, write-failure blob
//! cleanup, redaction blob scrubbing) and op-log quarantine remediation.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use crate::domain::{Blake3Hash, NoteId, RepoScope};
use crate::error::MemError;
use crate::identity::TeamManifest;
use crate::objkey::parse_object_key;
use crate::oplog::{
    Op, OpKind, QuarantineRemoval, QuarantinedAuthorDetail, VerifiedHeads, read_heads,
};
use crate::ulid::Ulid;

use super::crud::current_millis;
use super::{Appended, MIN_GC_GRACE, MemoryStore, OpTarget, OrphanSweepReport};

impl MemoryStore {
    /// Best-effort delete of an orphaned ciphertext blob — one written for an edit
    /// that was vetoed or whose append failed. A failed cleanup is logged, never
    /// surfaced, so it does not mask the original cause. NEVER call this once the
    /// naming op is durable: that would vanish the note.
    ///
    /// On the VETOED arm no op was ever minted, so the blob is unreferenced by
    /// construction. On the append-FAILURE arm this runs only when no
    /// cross-process lock was held (with one, the op is kept as pending and so is
    /// its blob), and only once `OpLogStore::reclaim_failed_append` has tried
    /// to delete the op object. That reclaim is best-effort, so a
    /// durable-but-"failed" append whose reclaim also failed leaves an op that
    /// DOES name this blob. Deleting it then produces a durable op pointing at a
    /// deleted body; the caller runs the two in reference-before-referent order
    /// to shrink that window, not to close it.
    pub(super) async fn reclaim_orphan_blob(&self, object_key: &str) {
        if let Err(cleanup) = self.blob.delete(object_key).await {
            tracing::warn!(
                object_key = %object_key,
                error = %cleanup,
                "could not delete the ciphertext written for a rejected or failed edit; unless \
                 a durable op still names it (possible only on the append-failure arm, when the \
                 op's own reclaim also failed), it is unreferenced and `hippius-mem gc` \
                 reclaims it once it is older than the grace window"
            );
        }
    }

    /// Append the op naming an already-written blob, reclaiming the orphaned blob
    /// if the durable append fails.
    ///
    /// `remember`/`edit` write the ciphertext BEFORE the op that names it (the
    /// recoverable-prefix ordering, so a crash never leaves the op pointing at an
    /// unwritten body). The cost of that order is that an `OpLogStore::append`
    /// failure leaves a blob named by no durable op — an orphan no GC reclaims,
    /// since the only sweep targets snapshots. This compensates: on append failure
    /// the just-written blob at `target.object_key` is best-effort deleted, then
    /// the ORIGINAL error is surfaced unchanged. A failed cleanup is logged, never
    /// masking the cause. `delete` is idempotent, so a redundant delete is benign.
    pub(super) async fn append_naming_blob(
        &self,
        op_id: Ulid,
        kind: OpKind,
        target: OpTarget,
    ) -> Result<Appended, MemError> {
        // Capture the key before `target` moves into `mint_and_append`.
        let object_key = target.object_key.clone();
        match self.mint_and_append(op_id, kind, target).await {
            Ok(appended) => Ok(appended),
            // The op is kept for the next writer to complete, and it names this
            // blob, so the blob must stay.
            Err(err @ MemError::WriteOutcomeUnknown { .. }) => Err(err),
            Err(err) => {
                if let Err(cleanup) = self.blob.delete(&object_key).await {
                    tracing::warn!(
                        object_key = %object_key,
                        error = %cleanup,
                        "could not delete the ciphertext written for a failed op append; if the \
                         op's own best-effort reclaim also failed, a DURABLE op may still name \
                         this blob, in which case it is a live body and must not be reaped -- \
                         otherwise it is unreferenced and `hippius-mem gc` reclaims it once it \
                         is older than the grace window"
                    );
                }
                Err(err)
            }
        }
    }

    /// The `object_key` of `note_id`'s converged `Redact` op, if any durable op in
    /// the team log has redacted it.
    ///
    /// Used only by [`redact`](Self::redact)'s retry path, to confirm the note is
    /// durably hidden after it has left the local index. Reads the MEMBER-FILTERED
    /// view ([`read_and_filter`](Self::read_and_filter)), so only a `Redact` that
    /// actually redacts the note team-wide counts: a member's `Redact` is absorbing
    /// (convergence never resurrects it), so its presence proves the note is durably
    /// hidden and a scrub is safe, while a NON-member's `Redact` — which convergence
    /// ignores, leaving the note LIVE — is filtered out and must not trigger a
    /// scrub. Returns `None` when no member `Redact` op names
    /// `note_id` — the note is not team-redacted, and a scrub would delete a live
    /// note's bytes without hiding it.
    pub(super) async fn redacted_note_object_key(
        &self,
        note_id: NoteId,
    ) -> Result<Option<String>, MemError> {
        let (ops, _baseline) = self.read_and_filter().await?;
        Ok(ops
            .iter()
            .find(|op| {
                op.note_id == note_id
                    && matches!(op.kind, OpKind::Redact)
                    && parse_object_key(&op.object_key).is_ok_and(|(scope, parsed_id, _)| {
                        scope.team == self.team && parsed_id == note_id
                    })
            })
            .map(|op| op.object_key.clone()))
    }

    /// Delete every ciphertext blob in `keys`, attempting all keys and surfacing
    /// the first delete error.
    pub(super) async fn scrub_keys(&self, keys: &[String]) -> Result<(), MemError> {
        let mut first_err: Option<MemError> = None;
        for key in keys {
            if let Err(err) = self.blob.delete(key).await {
                tracing::warn!(
                    object_key = %key,
                    error = %err,
                    "could not scrub a redacted note's ciphertext"
                );
                // Remember the first failure but keep scrubbing the remaining
                // versions, so one bad key does not leave the others recoverable.
                first_err.get_or_insert(err);
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Every ciphertext version of `note_id` in this team's keyspace, under
    /// whichever repo segment it sits.
    ///
    /// The honest write path keeps every version of a note under one
    /// `{team}/{repo}/{mem_id}/` prefix. A member's client that skips it can
    /// upload a version under another repo, which convergence accepts as a
    /// change of scope, so a redaction lists the whole team keyspace and
    /// matches on the parsed note id rather than trusting one prefix. Listing
    /// the bytes rather than deriving keys from the op-log also reaches a
    /// straggler whose op has not reached this machine's log yet, and an
    /// orphan whose op never verified. The residual is only a blob written
    /// *after* the list returns, which a re-run scrubs.
    ///
    /// # Errors
    ///
    /// Whatever [`BlobStore::list`](super::BlobStore::list) reports.
    pub(super) async fn note_version_keys(&self, note_id: NoteId) -> Result<Vec<String>, MemError> {
        let team_prefix = format!("{}/", self.team);
        Ok(self
            .blob
            .list(&team_prefix)
            .await?
            .into_iter()
            .filter(|key| {
                parse_object_key(key).is_ok_and(|(scope, parsed_id, _)| {
                    scope.team == self.team && parsed_id == note_id
                })
            })
            .collect())
    }

    /// Delete every ciphertext version of `note_id` (see
    /// [`note_version_keys`](Self::note_version_keys)) and report whether the
    /// scrub completed.
    ///
    /// Every listed key is attempted even if an earlier delete fails, then the
    /// FIRST failure is surfaced — one unreachable key must not leave the rest
    /// recoverable, and the caller ([`redact`](Self::redact)) must learn the scrub
    /// was incomplete rather than report a deletion that did not happen. The
    /// `Redact` op already converge-hides the note, so the durability of the *hide*
    /// never depends on this finishing; only the reclamation of bytes does.
    ///
    /// # Errors
    ///
    /// Whatever [`BlobStore::list`](super::BlobStore::list) reports if the keyspace cannot be listed, or the
    /// first [`BlobStore::delete`](super::BlobStore::delete) error if any version could not be scrubbed.
    pub(super) async fn scrub_note_versions(&self, note_id: NoteId) -> Result<(), MemError> {
        let keys = self.note_version_keys(note_id).await?;
        self.scrub_keys(&keys).await
    }

    /// Reclaim orphaned note-ciphertext blobs: delete every note blob in this team's
    /// keyspace that NO durable op names and that is older than `grace`, returning a
    /// [`OrphanSweepReport`]. With `dry_run` it counts orphans but deletes nothing.
    ///
    /// # Why this exists
    ///
    /// `remember`/`edit` write the ciphertext blob BEFORE appending the op that
    /// names it (the recoverable-prefix ordering, so a crash never leaves an op
    /// pointing at an unwritten body). If that future is DROPPED — cancelled — or the
    /// process dies between those two `.await`s, the blob lands with no op ever
    /// naming it: an orphan the `Err`-only reclaim in `append_naming_blob` never
    /// runs for, wasting storage forever (the CANCELSAFETY finding). This
    /// mark-and-sweep reaps them from OBSERVED durable state, the only way to do it
    /// safely — a `Drop`-guard delete cannot tell a cancelled-before-commit append
    /// (blob is a true orphan) from a cancelled-after-commit one (a durable op DOES
    /// name the blob), so it would risk deleting a live note's body. The sweep
    /// deletes only what the durable op-log proves unreferenced.
    ///
    /// # Safety of scope
    ///
    /// Every listed key runs through [`parse_object_key`], which accepts ONLY the
    /// 4-segment `{team}/{repo}/{mem_id}/ver_{ulid}` note-blob shape and rejects the
    /// `_oplog` / `_snapshots` / `_anchors` / `_keys` / `_memberkeys` / `_heads`
    /// internal namespaces that share the keyspace — so the sweep can never touch
    /// the op-log, snapshots, anchors, key wraps, or the signed head pointers. That
    /// last one is not incidental: a swept `_heads` object would delete the very
    /// claim `reconcile`'s tail check reads. `_heads` keys are 3 segments and fail
    /// the shape check for that reason alone, so keep this list complete — it is
    /// the sweep's stated safety argument, and a future namespace whose keys happen
    /// to have four segments would need more than the shape check.
    ///
    /// The referenced set is drawn from [`OpLogStore::read_all_reporting_quarantine`](crate::OpLogStore::read_all_reporting_quarantine)
    /// (signature- and chain-verified, BEFORE the membership filter
    /// `read_and_filter` applies), so a blob an ex-member's still-valid op names is
    /// kept, never reaped. That reader has two floors this sweep leans on, because
    /// its error direction is destructive-to-live-data (unlike `redact`'s safe
    /// under-deletion):
    ///
    /// - Its systemic-outage guard errors when failed GETs and the ops they orphan
    ///   cost at least half the listed objects, so the sweep aborts rather than reap
    ///   against a partial view. There is no empty-`referenced` check here, so an
    ///   `Ok(empty)` read repeated across both reads below would otherwise
    ///   unreference and DELETE every note blob past the grace window. Weakening the
    ///   guard is a data-loss risk for this function specifically; the gaps it does
    ///   not cover (a backend answering with junk bytes, notably) are listed in
    ///   `read_verified`'s own comment and would have to be floored here.
    /// - Its chain-quarantine report is the second floor. A gateway LIST that omits
    ///   one mid-chain op object quarantines every later op in that author's chain,
    ///   dropping their live note blobs from `referenced` — a hazard the guard above
    ///   cannot catch (zero failed GETs) and the double-read union cannot heal (both
    ///   reads share the one lagging listing). So the sweep REFUSES outright the
    ///   moment either read reports a quarantine, before listing or deleting; a
    ///   transient omission is indistinguishable here from a genuine fork, and both
    ///   name bodies whose ops re-converge on a later, healed read.
    ///
    /// Absent any quarantine, the log is read TWICE and the two referenced sets are
    /// combined by union: an isolated transient op-fetch skip (which the reader
    /// tolerates per-object) that omits a live op from one read is almost never
    /// repeated in the other, so a blob is reaped only when BOTH reads agree it is
    /// unreferenced.
    ///
    /// # Grace window
    ///
    /// A blob is reaped only if `now - version_ulid_time >= grace`. The version ULID
    /// in the key timestamps the write, so a young unreferenced blob — an in-flight
    /// write whose op has not appended, or one hidden by a lagging op-log listing — is
    /// kept. Orphans are permanent and harmless, so a generous `grace` trades
    /// promptness for zero wrongful-delete risk.
    ///
    /// A real sweep (`dry_run` false) refuses a `grace` shorter than
    /// [`MIN_GC_GRACE`]: the window must outlast an in-flight write and the
    /// clock difference between machines, or a blob whose op is still being
    /// appended is deleted and the note body lost for good. A dry run deletes
    /// nothing, so it may preview at any window.
    ///
    /// # Errors
    ///
    /// [`MemError::Malformed`] for a real sweep with a `grace` below
    /// [`MIN_GC_GRACE`]; [`MemError`] if either op-log read or the keyspace
    /// listing fails (the sweep cannot proceed safely without a complete
    /// referenced set). Individual blob deletes are best-effort: a delete
    /// failure is logged and the sweep continues, so one unreachable key never
    /// aborts reclaiming the rest.
    pub async fn sweep_orphan_blobs(
        &self,
        grace: Duration,
        dry_run: bool,
    ) -> Result<OrphanSweepReport, MemError> {
        if !dry_run && grace < MIN_GC_GRACE {
            return Err(MemError::Malformed(format!(
                "a gc grace window of {}s is shorter than the in-flight-write safety window of {}s \
                 and can permanently delete a note whose op is still being appended; use a dry run \
                 to preview at a shorter window",
                grace.as_secs(),
                MIN_GC_GRACE.as_secs()
            )));
        }
        self.sweep_orphan_blobs_unchecked(grace, dry_run).await
    }

    /// [`sweep_orphan_blobs`](Self::sweep_orphan_blobs) without the floor on
    /// `grace`, for tests that reap a blob written a moment ago.
    pub(super) async fn sweep_orphan_blobs_unchecked(
        &self,
        grace: Duration,
        dry_run: bool,
    ) -> Result<OrphanSweepReport, MemError> {
        // Read membership + verified `_heads/` BEFORE the op-log (the same
        // heads-before-ops ordering `reconcile` uses, so a concurrent teammate
        // write landing between the two reads puts its op in the later op-log
        // read rather than appearing as a head ahead of the log). Filtering
        // heads by the active `TeamManifest` prevents an evicted member (who
        // may still hold bucket write credentials) from DoSing GC by publishing
        // a signed `HeadPointer` for a nonexistent `tip_hash`.
        let manifest = self.current_manifest().await?;
        let heads = read_heads(&self.blob, &self.team).await?;
        let (referenced, verified_op_hashes) = self.read_sweep_referenced_ops().await?;

        // List the whole team keyspace once; the note-key parse below is the scope
        // gate that keeps this from ever considering an internal-namespace object.
        let team_prefix = format!("{}/", self.team);
        let all_keys = self.blob.list(&team_prefix).await?;

        self.verify_sweep_oplog_completeness(
            &referenced,
            &verified_op_hashes,
            &heads,
            manifest.as_ref(),
            &all_keys,
        )?;

        let now_ms = current_millis().as_millis();
        let grace_ms = i64::try_from(grace.as_millis()).unwrap_or(i64::MAX);

        let mut report = OrphanSweepReport::default();
        let mut repos_per_note: HashMap<NoteId, HashSet<RepoScope>> = HashMap::new();
        for key in &all_keys {
            // Not a note blob (an internal namespace or a malformed key) — out of
            // scope. This is the invariant that keeps the op-log, snapshots, anchors,
            // and key wraps untouchable.
            let Ok((scope, id, version)) = parse_object_key(key) else {
                continue;
            };
            report.note_blobs_scanned += 1;
            repos_per_note.entry(id).or_default().insert(scope.repo);
            // Named by a durable op — a live note or a superseded version; keep it.
            // Superseded-version compaction is a separate concern from orphan
            // reclamation, so a blob any op still names is never reaped here.
            if referenced.contains(key) {
                continue;
            }
            // Unreferenced but young: an in-flight write's op may not have appended
            // yet, or the op-log listing lags its writes. Keep it; a later sweep reaps
            // it once the grace window proves no op will ever name it. `saturating_sub`
            // guards a version stamped in the future by a skewed clock (age floors at
            // 0, so it is treated as young and kept).
            let version_ms = i64::try_from(version.timestamp_ms()).unwrap_or(i64::MAX);
            if now_ms.saturating_sub(version_ms) < grace_ms {
                report.within_grace_kept += 1;
                continue;
            }
            report.orphans_found += 1;
            if dry_run {
                tracing::info!(object_key = %key, "orphan ciphertext blob (dry-run: not deleted)");
                continue;
            }
            // Best-effort: one unreachable key must not abort reclaiming the rest, and
            // `delete` is idempotent, so a racing sweep or a later retry is harmless.
            match self.blob.delete(key).await {
                Ok(()) => {
                    report.orphans_reclaimed += 1;
                    tracing::info!(object_key = %key, "reclaimed an orphaned ciphertext blob");
                }
                Err(err) => tracing::warn!(
                    object_key = %key,
                    error = %err,
                    "could not delete an orphaned blob; a later sweep will retry"
                ),
            }
        }
        report.notes_under_several_repos = repos_per_note
            .values()
            .filter(|repos| repos.len() > 1)
            .count();
        Ok(report)
    }

    /// Perform the orphan sweep's double verified op-log read, refusing if
    /// either read quarantines any broken author chain.
    async fn read_sweep_referenced_ops(
        &self,
    ) -> Result<(HashSet<String>, HashSet<Blake3Hash>), MemError> {
        let mut referenced: HashSet<String> = HashSet::new();
        let mut verified_op_hashes: HashSet<Blake3Hash> = HashSet::new();
        for _ in 0..2 {
            let (ops, quarantined) = self
                .oplog
                .read_all_strict_reporting_quarantine(&self.team)
                .await?;
            if let Some(first) = quarantined.first() {
                let authors = quarantined.len();
                let dropped: usize = quarantined.iter().map(|q| q.dropped_ops).sum();
                return Err(MemError::Storage(format!(
                    "orphan sweep refused: {authors} broken author chain(s) dropped {dropped} \
                     op(s) from the verified read (e.g. author {}), so the referenced set is \
                     incomplete and a live note blob could be reaped. Run `reconcile` or \
                     `doctor` to inspect it. A TRANSIENT cause (an eventually-consistent \
                     listing that missed an op object) clears on a later read — retry gc \
                     then. A PERSISTENT quarantine (a genuinely forked chain, or a planted \
                     op object) does NOT clear on its own: run `hippius-mem admin \
                     quarantine` to classify it, and — for a fork's losing branch, which \
                     was already excluded from convergence on every machine — delete the \
                     offending `_oplog/` object with `admin quarantine --remove \
                     <object-key> --yes` (gap-classified drops are honest writes whose \
                     predecessor is missing and are refused; restore the missing object \
                     instead). The sweep stays refused until then, because reaping \
                     against a partial view deletes live notes",
                    first.author.as_str()
                )));
            }
            referenced.extend(ops.iter().map(|op| op.object_key.clone()));
            verified_op_hashes.extend(ops.iter().map(Op::hash));
        }
        Ok((referenced, verified_op_hashes))
    }

    /// Refuse `sweep_orphan_blobs` when durable evidence contradicts the
    /// verified op-log view (either an empty read alongside durable history, or
    /// a verified authorized [`HeadPointer`](crate::HeadPointer) whose `tip_hash`
    /// is missing from `verified_op_hashes`).
    fn verify_sweep_oplog_completeness(
        &self,
        referenced: &HashSet<String>,
        verified_op_hashes: &HashSet<Blake3Hash>,
        heads: &VerifiedHeads,
        manifest: Option<&TeamManifest>,
        all_keys: &[String],
    ) -> Result<(), MemError> {
        let head_is_authorized =
            |author: &crate::domain::Ss58| manifest.is_none_or(|m| m.members.contains(author));

        if referenced.is_empty() && all_keys.iter().any(|key| parse_object_key(key).is_ok()) {
            let oplog_prefix = format!("{}/_oplog/", self.team);
            let snapshots_prefix = format!("{}/_snapshots/", self.team);
            let anchors_prefix = format!("{}/_anchors/", self.team);
            let has_durable_history = all_keys.iter().any(|key| {
                key.starts_with(&oplog_prefix)
                    || key.starts_with(&snapshots_prefix)
                    || key.starts_with(&anchors_prefix)
            });
            let has_authorized_heads = heads.iter().any(|head| head_is_authorized(&head.author));
            if has_durable_history || has_authorized_heads {
                return Err(MemError::Storage(format!(
                    "orphan sweep refused: op-log read for team {} returned zero referenced \
                     objects while note blobs and durable history or signed author head \
                     pointers exist; refusing to delete against a suspect empty op-log listing",
                    self.team
                )));
            }
        }

        if let Some(missing_head) = heads
            .iter()
            .filter(|head| head_is_authorized(&head.author))
            .find(|head| !verified_op_hashes.contains(&head.tip_hash))
        {
            return Err(MemError::Storage(format!(
                "orphan sweep refused: verified head pointer for author {} (lamport {}) \
                 names tip {} absent from the verified op-log for team {}; refusing to \
                 delete against a truncated or lagging op-log listing",
                missing_head.author.as_str(),
                missing_head.lamport,
                missing_head.tip_hash.to_hex(),
                self.team
            )));
        }

        Ok(())
    }

    /// Classify this team's current op-log quarantine to remediation grade —
    /// per quarantined author: fork versus gap, every dropped op's exact
    /// bucket object key, and the surviving chain's tip. Empty when clean.
    ///
    /// The remediation-grade counterpart of the count-only
    /// `quarantined_authors` that [`MemoryStore::reconcile`] reports, and the
    /// inspection half of the persistent-quarantine remediation
    /// [`MemoryStore::sweep_orphan_blobs`]'s refusal message points at
    /// (`hippius-mem admin quarantine`). Everything reported is SIGNED
    /// PLAINTEXT op metadata — never note content — so surfacing it to an
    /// operator crosses no privacy boundary.
    ///
    /// # Errors
    ///
    /// Exactly [`OpLogStore::inspect_quarantine`](crate::OpLogStore::inspect_quarantine)'s: backend failures, plus a
    /// hard error on ANY failed GET (classification against a fetch-degraded
    /// view could misname an honest op as removable).
    pub async fn inspect_quarantine(&self) -> Result<Vec<QuarantinedAuthorDetail>, MemError> {
        self.oplog.inspect_quarantine(&self.team).await
    }

    /// Delete exactly one fork-losing op object from this team's op-log — the
    /// in-product remediation for a PERSISTENT quarantine (a genuinely forked
    /// chain, or a planted signed sibling) that previously required removing
    /// the `_oplog/` object with raw S3 tooling.
    ///
    /// # A "fork loser" is not proven illegitimate — confirm before deleting
    ///
    /// The classification proves only that the branch lost convergence over
    /// the CURRENT listing, never who wrote it. Two machines writing under
    /// one identity is routine (MCP registration is user-global), and the
    /// un-synced machine's losing branch is a teammate's GENUINE writes —
    /// indistinguishable, to every rail here, from a planted fork. Deletion
    /// is permanent: the op object immediately, and eventually the note
    /// ciphertext it names, once gc finds that blob unreferenced. Before
    /// confirming a removal, verify every machine writing under the affected
    /// identity has synced, or that the losing branch's writes were re-issued
    /// (see `mint_and_append`'s "Identity reuse" notes); the `admin
    /// quarantine` plan output repeats this warning before `--yes`.
    ///
    /// Safety rails (all enforced in [`OpLogStore::remove_quarantined_op`](crate::OpLogStore::remove_quarantined_op),
    /// which this delegates to):
    ///
    /// - `object_key` must be under this team's `_oplog/` prefix — this can
    ///   never delete a note blob or any other namespace;
    /// - TWO fresh strict reads (the same double-read discipline
    ///   [`MemoryStore::sweep_orphan_blobs`] uses) must BOTH report the object
    ///   among the DROPPED ops, as a fork loser — a transient
    ///   gateway-omission quarantine self-clears and never triggers a delete.
    ///   Each read re-fetches and re-verifies the candidate's BYTES too (the
    ///   key is evicted from the verified-op cache first), and the two reads
    ///   must agree on the op's hash at that key — op-log keys are not
    ///   content-addressed, so a bucket swapping bytes between the reads
    ///   voids both verdicts;
    /// - a gap-classified drop is refused: it is an honest signed write whose
    ///   PREDECESSOR is missing, so deleting it destroys real data and cannot
    ///   heal the gap;
    /// - a fork loser with listed successors is refused (delete leaf-first),
    ///   so a removal can never strand the rest of its branch as
    ///   gap-classified drops this command then refuses forever;
    /// - immediately before the delete, a fresh keys-only listing of the
    ///   author's op objects must equal the one the second read's verdict was
    ///   computed from — a successor appearing after that read would
    ///   otherwise be stranded by the delete ("the log moved since
    ///   inspection" refusal: re-run);
    /// - after the delete, a re-read reports whether the author's chain is
    ///   now whole ([`QuarantineRemoval::author_chain_whole`]).
    ///
    /// Lock-free like the sweep: the deleted object is a losing-branch op no
    /// surviving chain references, every reader already tolerates op objects
    /// vanishing between reads (that is what the quarantine machinery is), and
    /// `delete` is idempotent. The rails above shrink the remaining races to
    /// the LIST-then-DELETE (and GET-then-DELETE) instants but cannot close
    /// them — see [`OpLogStore::remove_quarantined_op`](crate::OpLogStore::remove_quarantined_op)'s "residual window"
    /// section for the honest statement.
    ///
    /// # Errors
    ///
    /// [`MemError::Storage`] on any refusal above or backend failure.
    pub async fn remove_quarantined_op(
        &self,
        object_key: &str,
    ) -> Result<QuarantineRemoval, MemError> {
        self.oplog
            .remove_quarantined_op(&self.team, object_key)
            .await
    }
}
