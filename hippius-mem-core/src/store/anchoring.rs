//! Batched BLAKE3 Merkle anchoring, proof-backed note `history`, `reconcile`,
//! and legacy unsigned anchor re-signing.

use std::collections::HashSet;
use std::sync::PoisonError;

#[cfg(test)]
use crate::audit::inclusion_proof;
use crate::audit::{
    AnchorReceipt, AnchorRecord, AnchorRef, AnchorResignReport, AnchorSignatureState,
    AuditMembership, BatchMeta, MAX_ANCHOR_RECORD_LEAVES, ReconcileReport, anchor_record_exists,
    merkle_root, own_anchors, own_covered_leaves, persist_anchor_record,
    read_anchor_records_with_policy, scan_anchor_records,
};
use crate::domain::{Blake3Hash, NoteId};
use crate::error::MemError;
use crate::identity::TeamManifest;
use crate::oplog::{VerifiedOps, VerifyingKey};

use super::sync::filter_by_manifest;
use super::{AnchorProof, HistoryEntry, MemoryStore, NoteHistory, OpKindLabel};

/// One op buffered for the next anchor batch: its leaf hash and Lamport clock.
///
/// The hash is the Merkle leaf; the Lamport is carried alongside it (rather than
/// in a parallel vector) so a drained batch can fill [`BatchMeta`]'s
/// `first_lamport`/`last_lamport` range without re-reading the op-log.
#[derive(Clone, Copy)]
struct PendingLeaf {
    /// [`Op::hash`](crate::Op::hash) of the buffered op — its Merkle leaf value.
    hash: Blake3Hash,
    /// The op's Lamport clock, for the batch's metadata range.
    lamport: u64,
}

/// The anchor scheduler's mutable state, guarded by [`MemoryStore::anchor_state`].
///
/// `pending` accumulates op leaves until a write drives it to the threshold (or
/// [`MemoryStore::flush_anchors`] forces it); `next_seq` hands out the monotonic
/// sequence number each anchored batch is keyed under. `next_seq` only ever
/// increases — a batch that fails to anchor, or a seq that collides on persist,
/// never reclaims what it consumed, so a later batch can never collide on an
/// object key (the price is a harmless gap in the seq sequence).
///
/// `next_seq` is *per author* and must not restart at 0 on a fresh process, or a
/// restart would overwrite the previous run's anchor records under the same key.
/// Unlike an earlier design, there is no "seeded once" flag: two same-identity
/// processes on one machine can each hold a `MemoryStore` whose LOCAL `next_seq`
/// was correct when last read but has since been overtaken by the other's
/// persisted records, so [`MemoryStore::reserve_seq_and_persist`] re-reads the
/// durable records under the cross-process lock before every reservation, not
/// merely on the first one — see that function's doc for why.
#[derive(Default)]
pub(super) struct AnchorState {
    pending: Vec<PendingLeaf>,
    next_seq: u64,
    /// Batches that were anchored but whose record could not be persisted (the
    /// writer lock stayed busy, or the PUT failed). Kept with their receipt so
    /// the next commit persists them instead of anchoring the same root again,
    /// which would cost a second on-chain fee and orphan the first anchor.
    /// Lost, like `pending`, when the process exits.
    anchored: Vec<AnchorRecord>,
}

impl AnchorState {
    /// Drain every pending leaf into an owned batch. Reserving the batch's actual
    /// seq is deferred to [`MemoryStore::reserve_seq_and_persist`], which runs
    /// under the cross-process lock right before the batch is persisted — see its
    /// doc for why a seq handed out here, before the (unlocked) chain anchor
    /// call, would not be safe to trust.
    ///
    /// At most [`MAX_ANCHOR_RECORD_LEAVES`] leaves, the lowest Lamport values
    /// first, so a record stays under the size readers accept and the
    /// watermark it sets (its highest Lamport value) never passes a leaf still
    /// pending. The rest stay pending for the next batch.
    fn drain_batch(&mut self) -> DrainedBatch {
        self.pending.sort_by_key(|leaf| leaf.lamport);
        let rest = self
            .pending
            .split_off(self.pending.len().min(MAX_ANCHOR_RECORD_LEAVES));
        DrainedBatch {
            leaves: std::mem::replace(&mut self.pending, rest),
        }
    }

    /// Return a failed batch's leaves to the FRONT of `pending`, preserving
    /// Lamport order, so they re-anchor under a fresh seq on the next attempt.
    fn restore(&mut self, mut batch: DrainedBatch) {
        batch.leaves.append(&mut self.pending);
        self.pending = batch.leaves;
    }
}

/// An owned snapshot of pending leaves taken under the lock, anchored only after
/// the guard is dropped — so the `anchor_state` [`std::sync::Mutex`] is never
/// held across the anchor/persist `.await` (avoiding holding a synchronous `MutexGuard` across `.await`). It carries no seq: unlike that local mutex, the
/// cross-process [`WriterLock`](crate::WriterLock) guard IS held across
/// [`MemoryStore::reserve_seq_and_persist`]'s awaits, deliberately, exactly as
/// `mint_and_append` already holds it across the op append and head publish.
struct DrainedBatch {
    /// The batch's leaves, at most [`MAX_ANCHOR_RECORD_LEAVES`], in ascending
    /// Lamport order (`drain_batch` sorts the pending buffer, whose push order
    /// races op-append under concurrent writers). `commit_batch` still derives
    /// the Lamport range with `min`/`max`, so it does not rely on the order.
    leaves: Vec<PendingLeaf>,
}

/// Cancellation guard for [`MemoryStore::commit_batch`]: holds the drained batch
/// while the commit crosses its `.await` points and, if the commit future is
/// dropped mid-flight (a `select!` / `timeout` / task-abort cancellation), returns
/// the leaves to `pending` so a later write or [`MemoryStore::flush_anchors`]
/// re-anchors them.
///
/// Without this, a commit cancelled between `drain_batch` and completion would
/// silently drop the batch — those ops would get no anchor proof, ever, with no
/// warning. Drop is best-effort and NOT relied on for correctness: the ops are
/// already durable in the op-log and anchoring is a separate best-effort layer
/// (a forgotten future skips `Drop`), so the guard only
/// avoids losing the *retry*. Every normal path disarms it via
/// [`disarm`](Self::disarm) — the `Ok` path drops the batch, the `Err` paths
/// restore it by hand exactly as before — so Drop fires only on the cancellation
/// path it exists for.
struct BatchGuard<'s> {
    store: &'s MemoryStore,
    /// `Some` while armed; `None` once [`disarm`](Self::disarm) has taken the batch.
    batch: Option<DrainedBatch>,
}

impl<'s> BatchGuard<'s> {
    /// Arm the guard over `batch`.
    fn arm(store: &'s MemoryStore, batch: DrainedBatch) -> Self {
        Self {
            store,
            batch: Some(batch),
        }
    }

    /// Take the batch out, disarming the guard so its `Drop` is a no-op. Returns
    /// `None` if already disarmed; each commit path calls this exactly once.
    fn disarm(&mut self) -> Option<DrainedBatch> {
        self.batch.take()
    }
}

impl Drop for BatchGuard<'_> {
    fn drop(&mut self) {
        // Fires only when the commit future was dropped before disarming — i.e.
        // cancelled mid-anchor. `restore_pending` takes a `std` Mutex without
        // awaiting and cannot panic (it recovers a poisoned lock), so this is a
        // sound Drop: no panic, no lock held across an await.
        if let Some(batch) = self.batch.take() {
            tracing::warn!(
                leaves = batch.leaves.len(),
                "anchor commit was cancelled mid-flight; returning its leaves to pending for the next attempt"
            );
            self.store.restore_pending(batch);
        }
    }
}

/// How strongly an anchor record vouches for one op's proof in `history`, best
/// first. The derived order is the preference order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ProofRank {
    /// The op author's own validly signed record anchored on-chain.
    OwnSignedOnChain,
    /// The op author's own validly signed record anchored locally.
    OwnSignedLocal,
    /// Another current member's validly signed record anchored on-chain.
    MemberOnChain,
    /// A legacy unsigned record claiming the op author's key, anchored on-chain.
    OwnUnsignedOnChain,
    /// A legacy unsigned local record claiming the op author's key. Below
    /// `OwnUnsignedOnChain` so a planted unsigned local record cannot shadow a
    /// real legacy on-chain proof under the default policy.
    OwnUnsignedLocal,
    /// Anything else that covers the op.
    Other,
}

impl ProofRank {
    /// Rank `record` as the source of a proof for an op by `op_author`.
    /// `members` is `None` on an open team, where every key is a member.
    fn of(
        record: &AnchorRecord,
        signed: bool,
        op_author: &VerifyingKey,
        members: Option<&HashSet<VerifyingKey>>,
    ) -> Self {
        let on_chain = matches!(record.receipt.reference, AnchorRef::OnChain { .. });
        if record.author_key == *op_author {
            match (signed, on_chain) {
                (true, true) => Self::OwnSignedOnChain,
                (true, false) => Self::OwnSignedLocal,
                (false, true) => Self::OwnUnsignedOnChain,
                (false, false) => Self::OwnUnsignedLocal,
            }
        } else if signed
            && on_chain
            && members.is_none_or(|members| members.contains(&record.author_key))
        {
            Self::MemberOnChain
        } else {
            Self::Other
        }
    }
}

/// The proof `history` attaches to each op in `author_of` (op hash to its
/// author's key): from the best-ranked record covering the op whose root
/// commits its leaves (see [`ProofRank`]), ties kept in listing order.
/// `members` is `None` on an open team.
fn best_proofs(
    records: &[AnchorRecord],
    author_of: &std::collections::HashMap<Blake3Hash, VerifyingKey>,
    members: Option<&HashSet<VerifyingKey>>,
) -> std::collections::HashMap<Blake3Hash, AnchorProof> {
    let mut best: std::collections::HashMap<Blake3Hash, (ProofRank, AnchorProof)> =
        std::collections::HashMap::with_capacity(author_of.len());
    for record in records {
        // Only leaves of this note whose proof can still improve: an op already
        // backed by its author's own signed record is settled.
        let matched_indices: Vec<(Blake3Hash, usize)> = record
            .leaves
            .iter()
            .enumerate()
            .filter(|(_, leaf)| {
                author_of.contains_key(*leaf)
                    && best
                        .get(*leaf)
                        .is_none_or(|(rank, _)| *rank > ProofRank::OwnSignedOnChain)
            })
            .map(|(leaf_idx, leaf)| (*leaf, leaf_idx))
            .collect();
        if matched_indices.is_empty() {
            continue;
        }
        let levels = crate::audit::build_tree_levels(&record.leaves);
        let committed_root = levels
            .last()
            .and_then(|top| top.first())
            .copied()
            .unwrap_or_else(Blake3Hash::zero);
        if record.root != committed_root {
            continue;
        }
        let signed = record.signature_state() == AnchorSignatureState::Valid;
        for (op_hash, leaf_idx) in matched_indices {
            let Some(op_author) = author_of.get(&op_hash) else {
                continue;
            };
            let rank = ProofRank::of(record, signed, op_author, members);
            if best.get(&op_hash).is_some_and(|(held, _)| *held <= rank) {
                continue;
            }
            best.insert(
                op_hash,
                (
                    rank,
                    AnchorProof {
                        root: record.root,
                        reference: record.receipt.reference.clone(),
                        proof: crate::audit::proof_from_levels(&levels, leaf_idx),
                        anchored_by: record.author_key,
                    },
                ),
            );
        }
    }
    best.into_iter()
        .map(|(op_hash, (_, proof))| (op_hash, proof))
        .collect()
}

/// How many seqs [`MemoryStore::reserve_seq_and_persist`] tries before it fails
/// the anchor. Arbitrary: under the writer lock a collision needs a second
/// machine under the same identity, and each retry re-reads the seq from the
/// bucket, so two in a row are already rare.
const ANCHOR_SEQ_ATTEMPTS: u32 = 8;

impl MemoryStore {
    /// Reconstruct the full op history of `note_id`, attaching a Merkle
    /// inclusion proof to every op already anchored.
    ///
    /// Reads the shared op-log directly (every op is signature- and
    /// chain-verified by [`OpLogStore::read_all`](crate::OpLogStore::read_all)) and keeps the ops naming
    /// `note_id` in `(lamport, op_id)` order. For each op it finds the anchored
    /// batch whose leaves contain the op's hash and builds an [`AnchorProof`]; an
    /// op not yet anchored carries `None`. An unknown note yields an empty
    /// history, never an error — `history` reads the log, not the index, so "no
    /// ops" is the truthful answer rather than a [`MemError::NotFound`].
    ///
    /// # `entries` vs. the agent-visible flags
    ///
    /// [`NoteHistory::entries`] lists EVERY signed op naming `note_id`, including
    /// one from an author no longer in the team manifest — the audit trail is
    /// deliberately complete, so a removed member's action stays on the record.
    /// `tombstoned`/`redacted`/`links`, by contrast, are converged from
    /// `filter_by_manifest`'s membership-filtered subset — the SAME view
    /// `read_and_filter` hands `sync`, which is what
    /// `recall`/`get` end up reading. Without that filter here, a removed member
    /// — who retains bucket write access even after being dropped from the
    /// manifest — could validly self-sign a Forget/Redact naming someone else's
    /// live note and flip these flags team-wide for every member, even though
    /// `recall`/`get` never surface that op at all: exactly the forgery this
    /// filter closes.
    ///
    /// # Which record backs a proof
    ///
    /// Any key can sign a record whose leaves include someone else's op hash, and
    /// records list in key order, so the first covering record is the one a
    /// writer who grinds a low-sorting key chooses. Among the records that
    /// cover an op and whose root commits their leaves, the proof comes from, in
    /// order: the op author's own validly signed record; a validly signed
    /// on-chain record of a current member (any key on an open team); an
    /// unsigned (legacy) record claiming the op author's key, which anyone can
    /// write under the default policy; any other. Ties keep listing order.
    /// [`AnchorProof::anchored_by`] names the key of the record used.
    ///
    /// # Accountability
    ///
    /// Each [`AnchorProof`] lets a reader recompute the op's inclusion under its
    /// root via [`verify_proof`](crate::audit::verify_proof). That is
    /// trust-minimized only with `chain` anchoring, where the root is on-chain and
    /// a verifier compares it against the chain (see [`AnchorProof`] for the
    /// Local-vs-chain distinction); under the default local anchor it attests only
    /// internal consistency against a root this server itself stored.
    ///
    /// # Errors
    ///
    /// Whatever [`OpLogStore::read_all`](crate::OpLogStore::read_all) reports (storage, deserialization, or a
    /// signature/chain violation), whatever [`load_manifest`](crate::load_manifest) reports (bucket
    /// listing failure only), or [`MemError::Storage`] / [`MemError::Serialize`]
    /// if reading an anchor record or building a proof fails.
    pub async fn history(&self, note_id: NoteId) -> Result<NoteHistory, MemError> {
        let ops = self.oplog.read_all(&self.team).await?;
        // `read_all` returns global ascending `(effective lamport, op_id)` order; a filter
        // preserves relative order, so the note's entries are already in
        // convergence order without a re-sort.
        let note_ops: VerifiedOps = ops.filter(|op| op.note_id == note_id);

        // Under this store's unsigned-anchor policy: in strict mode an unsigned
        // record must not back an `AnchorProof` either — a planted unsigned
        // record covering a real op would otherwise forge "author X anchored
        // this" into the note's audit trail, the history-side face of the same
        // residual `reconcile` closes. The op then honestly reads as unanchored.
        let records =
            read_anchor_records_with_policy(&self.blob, &self.team, self.unsigned_anchor_policy)
                .await?
                .records;
        // The manifest in force decides which keys count as members when ranking
        // the records below, and (further down) which ops drive the flags.
        let manifest = self.current_manifest().await?;
        let members = manifest.as_ref().map(|manifest| {
            manifest
                .members
                .iter()
                .filter_map(|member| crate::identity::ss58_decode(member).ok())
                .map(|(key, _)| key)
                .collect::<HashSet<VerifyingKey>>()
        });
        // Precompute each op's hash once and build a lookup map of only the
        // anchor batches that actually contain at least one op of `note_id`.
        // This avoids hashing every unrelated team anchor batch and builds each
        // matching batch's Merkle tree at most once even when a hot note has
        // hundreds of ops in the same batch.
        let note_hashes: Vec<Blake3Hash> = note_ops.iter().map(crate::Op::hash).collect();
        let author_of: std::collections::HashMap<Blake3Hash, VerifyingKey> = note_hashes
            .iter()
            .zip(note_ops.iter())
            .map(|(hash, op)| (*hash, op.author_key))
            .collect();
        let mut proof_by_op = best_proofs(&records, &author_of, members.as_ref());
        // The audit trail: every signed op naming this note, full stop — built
        // from `note_ops` BEFORE the membership filter below narrows it, so an
        // op from a removed member still shows up here.
        let mut entries = Vec::with_capacity(note_ops.len());
        for ((op, eff), op_hash) in note_ops.iter_effective().zip(note_hashes) {
            entries.push(HistoryEntry {
                op_id: op.op_id.to_string(),
                author: op.author.clone(),
                author_key: op.author_key,
                lamport: op.lamport,
                effective_lamport: (eff != op.lamport).then_some(eff),
                kind: OpKindLabel::from(&op.kind),
                cid: op.cid,
                op_hash,
                anchor: proof_by_op.remove(&op_hash),
            });
        }

        // The agent-visible flags come from the member-filtered view, not the
        // full `note_ops` `entries` above was built from — see the doc section
        // above for why. `current_manifest` (resolved above) is the SAME
        // trusted-founder / anti-rollback manifest `read_and_filter` would use.
        // Re-seal attribution comes from the UNFILTERED view: a note of an
        // author who left the team is invisible in the member view, and the
        // founder may have re-sealed exactly that note.
        let policy = self.reseal_policy();
        let full_pointer = crate::oplog::converge_with(&note_ops, &policy)
            .remove(&note_id)
            .and_then(|state| state.pointer);
        let resealed_by_founder = full_pointer
            .as_ref()
            .is_some_and(crate::oplog::NotePointer::resealed_by_other);
        let resealed_by = full_pointer.and_then(|pointer| pointer.resealed_by);
        let member_ops = filter_by_manifest(note_ops, manifest.as_ref(), &policy);
        // Converge once to read both the tombstone flag and the link set. For a
        // live note the converged `links` is the grow-only union of its `Link`
        // targets; for a REDACTED note it is empty (redaction scrubs the graph
        // metadata) — the audit shell (`redacted` flag + op entries) still stands.
        let converged = crate::oplog::converge_with(&member_ops, &policy);
        let state = converged.get(&note_id);
        let tombstoned = state.is_some_and(|state| state.tombstoned);
        // Redaction is observable HERE (not via `get`): `get` reads the index,
        // from which a redacted note has been removed, so it would only say
        // NotFound. `history` reads the op-log and converges it, so it can report
        // that the note existed and was scrubbed — the audit shell — alongside the
        // surviving op trail in `entries`.
        let redacted = state.is_some_and(|state| state.redacted);
        let links: Vec<NoteId> = state
            .map(|state| state.links.iter().copied().collect())
            .unwrap_or_default();

        Ok(NoteHistory {
            note_id,
            tombstoned,
            redacted,
            links,
            resealed_by,
            resealed_by_founder,
            entries,
        })
    }

    /// Reconcile this team's visible op-log against its anchored Merkle roots.
    ///
    /// # Trust scope (read this before relying on `ok`)
    ///
    /// When a `SubxtAnchor` is wired (the `chain` feature with a configured
    /// endpoint), this reads every on-chain root back from the chain via
    /// `crate::audit::reconcile_with_chain`,
    /// so a record the bucket forged self-consistently (`root ==
    /// merkle_root(leaves)` yet never committed) is still caught — the
    /// trust-minimized check, because the bucket cannot fake the chain.
    ///
    /// In the default **local mode** both the op-log AND the anchor records live
    /// in the same untrusted bucket, so this detects accidental or partial
    /// op-log loss (an op dropped while its anchor record is retained) but NOT
    /// adversarial suppression: a bucket that drops an op *together with* its
    /// anchor record leaves nothing to reconcile against and still reports `ok`.
    ///
    /// Enabling `chain` does NOT close that record-omission gap. The chain pass
    /// hardens *forgery* detection — it catches a record the bucket KEEPS but
    /// never actually committed — but it still iterates only the records the
    /// bucket serves, so a record DROPPED together with its op is never examined.
    /// Detecting that would need an independent enumeration of the team's
    /// committed roots from the chain, which the per-(block, extrinsic) readback
    /// cannot provide. Either way, only ops that were actually anchored are
    /// covered by the ANCHORING checks — an op dropped before its batch anchored
    /// leaves no commitment (see the module docs).
    ///
    /// # The one check that does not depend on anchoring at all
    ///
    /// [`ReconcileReport::suppressed_tails`]
    /// compares each author's own SIGNED head pointer against the visible log, so
    /// it reports a truncated tail even when the bucket dropped the anchor record
    /// along with the op — the combination nothing detected before. It runs
    /// identically in both modes.
    ///
    /// It narrows that gap; it does not close it. A bucket that also drops the
    /// author's head object leaves no claim to contradict, and one that serves an
    /// older, still-validly-signed head names a tip that IS visible. Both stay
    /// silent in THAT vector, because covering them needs state the bucket does not
    /// control.
    ///
    /// # The check whose other input is not the bucket's
    ///
    /// [`ReconcileReport::head_regressions`]
    /// is that state. When this store was built with
    /// [`with_head_watermarks`](Self::with_head_watermarks), the served heads are
    /// also compared against the highest head this MACHINE has already verified for
    /// each author, and a head that is now lower — or gone — is reported. That is
    /// what turns both residuals above from silent into visible.
    ///
    /// It protects a RETURNING machine only. A machine with no mark for an author
    /// has nothing to compare and accepts the same rollback cleanly, so a first
    /// sync, a new teammate and a machine whose local state was cleared are all
    /// still blind — an empty vector is not proof no head moved. Without
    /// [`with_head_watermarks`](Self::with_head_watermarks) the vector is always
    /// empty and every other check is unchanged.
    ///
    /// # Errors
    ///
    /// Propagates whatever [`crate::audit::reconcile`] reports — a
    /// backend listing/fetch failure, an undecodable anchor record, or an op-log
    /// integrity violation from the verified read — plus, on the chain path, any
    /// [`MemError::Storage`] from reading a block back off the chain.
    pub async fn reconcile(&self) -> Result<ReconcileReport, MemError> {
        // `lamport_jumps` is judged over the current members' ops, so a key the
        // team never admitted cannot hide a member's raise of the clock.
        let manifest = self.current_manifest().await?;
        let members = manifest.as_ref().map(|manifest| &manifest.members);
        let membership = self.audit_membership(manifest.as_ref()).await;
        // Recover the concrete chain anchor (if any) to take the trust-minimized
        // readback path; a local fake or a non-chain build falls through to the
        // bucket-only check. Downcast via `AuditAnchor::as_any` so the store need
        // not carry a second, chain-gated anchor field.
        #[cfg(feature = "chain")]
        if let Some(subxt) = self
            .anchor
            .as_any()
            .downcast_ref::<crate::audit::SubxtAnchor>()
        {
            return crate::audit::reconcile_with_chain_for_members(
                &self.blob,
                &self.oplog,
                &self.team,
                subxt,
                self.head_watermarks.as_deref(),
                self.unsigned_anchor_policy,
                membership.as_ref(),
                members,
            )
            .await;
        }
        // `reconcile_with_watermarks`, not `reconcile`: the plain function passes
        // `None` and can never report a head regression, so calling it here would
        // make `with_head_watermarks` dead wiring on the one path every caller of
        // the `reconcile` tool actually takes.
        crate::audit::reconcile_for_members(
            &self.blob,
            &self.oplog,
            &self.team,
            self.head_watermarks.as_deref(),
            self.unsigned_anchor_policy,
            membership.as_ref(),
            members,
        )
        .await
    }

    /// The membership [`reconcile`](Self::reconcile) splits evidence by and
    /// lets hold head watermarks, resolved now: `Ok(None)` on an open team.
    /// For `doctor`, so its op-log lines and its watermark advance follow the
    /// same split.
    ///
    /// # Errors
    ///
    /// When the manifest in force cannot be resolved, as for `reconcile`.
    pub async fn head_mark_membership(&self) -> Result<Option<AuditMembership>, MemError> {
        let manifest = self.current_manifest().await?;
        Ok(self.audit_membership(manifest.as_ref()).await)
    }

    /// The membership `reconcile` splits evidence by: the manifest in force (the
    /// one `sync` applies) as the current roster, plus the delegate keys whose
    /// `Reseal` ops `sync` keeps (see `filter_by_manifest`), and every member a
    /// manifest signed by its founder key ever listed. `None` on an open team.
    ///
    /// The delegates come from the re-seal grants `current_manifest` records
    /// from this reader's verified manifest chain, never from bucket contents,
    /// so they are exactly the non-member keys whose ops converge here. A
    /// reader re-pinned after a founder recovery verifies its chain from the
    /// pin, so the predecessor founder is not a delegate there (its re-seals do
    /// not converge there either) and its evidence is reported as never listed.
    ///
    /// This machine's own key is the reader's (see `AuditMembership::with_reader`),
    /// so its own head keeps its watermark even where no manifest lists it.
    ///
    /// The former-member list only decides between two labels that do not
    /// count, so failing to read it is warned and reported in the result, never
    /// an error: only resolving the manifest in force (`manifest`, which the
    /// caller resolved) can fail the audit.
    async fn audit_membership(&self, manifest: Option<&TeamManifest>) -> Option<AuditMembership> {
        let manifest = manifest?;
        let policy = self.reseal_policy();
        let membership = match crate::identity::members_ever_listed_with_status(
            self.blob.as_ref(),
            &self.team,
            manifest,
        )
        .await
        {
            Ok(mut listed) => {
                // Include members from every manifest in this reader's verified
                // chain (including pre-recovery manifests signed by earlier
                // founders) so founder recovery never prunes former members'
                // head watermarks.
                listed.members.extend(policy.members_ever_listed().cloned());
                let mut known_versions = listed.verified_versions;
                known_versions.extend(policy.grant_versions());
                let below = u64::try_from(known_versions.range(..manifest.version).count())
                    .unwrap_or(u64::MAX);
                let history_gap = listed.any_skipped || below < manifest.version;
                AuditMembership::new(&manifest.members, &listed.members)
                    .with_former_members_unknown(history_gap)
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "could not read which members earlier team manifests listed; \
                     reconcile reports removed members' evidence as never listed"
                );
                AuditMembership::current_only(&manifest.members)
            }
        };
        let delegates: Vec<VerifyingKey> = policy.delegate_keys().copied().collect();
        Some(
            membership
                .with_delegates(delegates)
                .with_reader(self.signer.verifying_key()),
        )
    }

    /// Buffer `leaf` for the next anchor batch without committing one, for a
    /// caller that holds the writer locks a batch commit would take.
    pub(super) fn queue_anchor_leaf(&self, leaf: Blake3Hash, lamport: u64) {
        self.anchor_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pending
            .push(PendingLeaf {
                hash: leaf,
                lamport,
            });
    }

    /// Buffer `leaf` for batched anchoring and seal the batch if it has reached
    /// the threshold.
    ///
    /// Best-effort by contract: the op is already durable in the op-log (the
    /// source of truth), so a failed anchor is logged and its leaves retained for
    /// the next attempt — it never fails the caller's write. The guard over
    /// [`MemoryStore::anchor_state`] is dropped before every `.await`, and the batch commits without it.
    ///
    /// The first full batch in a process first queues this author's ops that no
    /// own record covers ([`requeue_uncovered_own_ops`](Self::requeue_uncovered_own_ops)),
    /// as [`flush_anchors`](Self::flush_anchors) does: the record this batch
    /// persists raises the author's watermark past every op it lists, so ops an
    /// earlier process left unanchored below it would never be queued again.
    pub(super) async fn schedule_anchor(&self, leaf: Blake3Hash, lamport: u64) {
        let full = {
            let mut state = self
                .anchor_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.pending.push(PendingLeaf {
                hash: leaf,
                lamport,
            });
            state.pending.len() >= self.anchor_threshold
        };
        if !full {
            return;
        }
        if let Err(err) = self.requeue_uncovered_own_ops().await {
            // Committing now would raise this author's anchor watermark past the
            // ops the requeue was looking for, and they would never be queued
            // again. Keep the batch pending; the next write or flush retries both.
            tracing::warn!(
                error = %err,
                "could not look for this author's unanchored ops; the full batch stays \
                 pending until that lookup succeeds"
            );
            return;
        }
        let batch = {
            let mut state = self
                .anchor_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // A concurrent write may have drained the batch during the requeue.
            if state.pending.is_empty() {
                None
            } else {
                Some(state.drain_batch())
            }
        };
        let Some(batch) = batch else { return };
        if let Err(err) = self.commit_batch(batch).await {
            tracing::warn!(
                error = %err,
                "anchoring a full batch failed; its leaves are retained for the next attempt"
            );
        }
    }

    /// Queue this author's ops that none of its own anchor records cover, once
    /// per process, ahead of the leaves this process buffered.
    ///
    /// `pending` lives in memory, so the leaves of a process that exits below
    /// the batch threshold were lost: a stdio session that wrote fewer than a
    /// threshold's worth of ops anchored nothing, ever. Run from
    /// [`flush_anchors`](Self::flush_anchors), which the binary calls when a
    /// session ends, and before this process's first full batch
    /// ([`schedule_anchor`](Self::schedule_anchor)), so a later session also
    /// anchors what an earlier one that crashed left behind.
    ///
    /// Coverage is a watermark, not a set: an op counts as covered when its
    /// Lamport value is at or below the newest op this author's newest signed
    /// record covers ([`own_anchors`]). Costs one LIST of this author's anchor
    /// prefix and (in steady state) one GET, one LIST of the op-log keys, and
    /// one GET per own op above the watermark, so it does not grow with the
    /// author's history in GETs (the op-log LIST still grows with the team's
    /// log). An op below the watermark that no record lists (an
    /// op a concurrent process under this identity wrote and never anchored)
    /// stays unanchored.
    ///
    /// Two live processes under one identity can both queue the same uncovered
    /// op, and one still buffering an op queues it too; the op is then in two
    /// records, which `history` and `reconcile` read as two records of one
    /// batch. A caller that arrives while another is queueing waits for it.
    ///
    /// Done once per process only when it succeeds: a failed lookup leaves the
    /// guard unset, and the caller must not commit a batch until a retry
    /// succeeds, because a committed record raises this author's watermark past
    /// the ops the failed lookup would have queued.
    ///
    /// # Errors
    ///
    /// Whatever [`own_anchors`] or the op-log read reports.
    async fn requeue_uncovered_own_ops(&self) -> Result<(), MemError> {
        self.requeued_uncovered
            .get_or_try_init(|| self.queue_uncovered_own_ops())
            .await
            .copied()
    }

    /// The body of [`requeue_uncovered_own_ops`](Self::requeue_uncovered_own_ops),
    /// without its once-per-process guard.
    async fn queue_uncovered_own_ops(&self) -> Result<(), MemError> {
        let uncovered = self.uncovered_own_ops().await?;
        let mut state = self
            .anchor_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Leaves this process holds already: buffered, or in a batch anchored
        // but not yet persisted.
        let buffered: HashSet<Blake3Hash> = state
            .pending
            .iter()
            .map(|leaf| leaf.hash)
            .chain(
                state
                    .anchored
                    .iter()
                    .flat_map(|record| record.leaves.iter().copied()),
            )
            .collect();
        let mut leaves: Vec<PendingLeaf> = uncovered
            .into_iter()
            .filter(|leaf| !buffered.contains(&leaf.hash))
            .collect();
        leaves.append(&mut state.pending);
        state.pending = leaves;
        Ok(())
    }

    /// This author's signed ops above its anchor watermark, in Lamport order.
    ///
    /// When the newest anchor record carries `u64::MAX` (pre-upgrade stuck
    /// clock) or `read_own_after` returns an op far above `through` (a
    /// historical outlier op already covered by an earlier anchor record),
    /// falls back to filtering out leaves already listed by this author's
    /// signed anchor records so post-upgrade writes never oscillate into
    /// re-anchoring historical `u64::MAX` ops.
    async fn uncovered_own_ops(&self) -> Result<Vec<PendingLeaf>, MemError> {
        let author = self.author_key();
        let anchors = own_anchors(&self.blob, &self.team, &author).await?;
        let through = anchors.anchored_through();
        let (ops, check_covered) = if through == Some(u64::MAX) {
            (
                self.oplog.read_own_after(&self.team, &author, None).await?,
                true,
            )
        } else {
            let ops = self
                .oplog
                .read_own_after(&self.team, &author, through)
                .await?;
            let outlier_present = through.is_some_and(|t| {
                ops.iter()
                    .any(|op| op.lamport.saturating_sub(t) > crate::oplog::MAX_LAMPORT_GAP)
            });
            (ops, outlier_present && anchors.taken_seqs().len() > 1)
        };
        let covered = if check_covered {
            own_covered_leaves(&self.blob, &self.team, &author, anchors.taken_seqs()).await?
        } else {
            HashSet::new()
        };
        Ok(ops
            .iter()
            .filter_map(|op| {
                let hash = op.hash();
                (!covered.contains(&hash)).then_some(PendingLeaf {
                    hash,
                    lamport: op.lamport,
                })
            })
            .collect())
    }

    /// This store's sr25519 public key — the identity its ops and anchor records
    /// are attributed to (and the namespace its `_anchors/` keys live under).
    pub(super) fn author_key(&self) -> VerifyingKey {
        self.signer.verifying_key()
    }

    /// Force-anchor any pending leaves, returning the last batch's receipt if a
    /// batch was sealed. More than `MAX_ANCHOR_RECORD_LEAVES` (4096) pending leaves
    /// are sealed as several batches, one record each.
    ///
    /// The first call in a process also queues this author's ops that no own
    /// anchor record covers (`requeue_uncovered_own_ops`):
    /// two LISTs and a GET per own op above the anchor watermark. If that lookup
    /// fails the flush fails before committing anything, leaves pending, and
    /// the next flush or full batch looks again.
    ///
    /// Returns `Ok(None)` when nothing is pending. Intended for tests and graceful
    /// shutdown; the threshold path in `schedule_anchor` handles
    /// steady-state batching. Unlike that path, a failure here PROPAGATES (with the
    /// leaves restored), so a caller flushing before exit learns the batch did not
    /// land.
    ///
    /// # Errors
    ///
    /// Whatever [`AuditAnchor::anchor`](crate::AuditAnchor::anchor) or the blob store reports; on error the
    /// pending leaves are restored before the error returns, so nothing is lost.
    pub async fn flush_anchors(&self) -> Result<Option<AnchorReceipt>, MemError> {
        self.persist_anchored().await?;
        self.requeue_uncovered_own_ops().await?;
        let batch = {
            let mut state = self
                .anchor_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if state.pending.is_empty() {
                None
            } else {
                Some(state.drain_batch())
            }
        };
        let Some(mut batch) = batch else {
            return Ok(None);
        };
        // A batch is at most `MAX_ANCHOR_RECORD_LEAVES` leaves, so a flush
        // commits batches until nothing is pending.
        loop {
            let receipt = self.commit_batch(batch).await?;
            let next = {
                let mut state = self
                    .anchor_state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                (!state.pending.is_empty()).then(|| state.drain_batch())
            };
            match next {
                Some(more) => batch = more,
                None => return Ok(Some(receipt)),
            }
        }
    }

    /// Whether this store anchors on chain (`SubxtAnchor`, `chain` feature), where
    /// anchoring a batch submits a paid transaction and waits for finality.
    ///
    /// A caller that bounds [`flush_anchors`](Self::flush_anchors) in time
    /// must not do so here: cancelling it after the transaction is submitted
    /// pays the fee without persisting the record, so the next flush anchors
    /// the same leaves again.
    #[must_use]
    pub fn anchors_on_chain(&self) -> bool {
        #[cfg(feature = "chain")]
        {
            self.anchor.as_any().is::<crate::SubxtAnchor>()
        }
        #[cfg(not(feature = "chain"))]
        {
            false
        }
    }

    /// Build the batch's Merkle root, anchor it, and persist its [`AnchorRecord`].
    ///
    /// # Ordering, and why leaves can't be lost
    ///
    /// The leaves are ALREADY drained from `pending` (under the lock, by the
    /// caller); a seq is NOT reserved yet — see
    /// [`reserve_seq_and_persist`](Self::reserve_seq_and_persist) for why that
    /// waits until after the (unlocked) chain anchor call. We build the root,
    /// anchor it, then reserve a seq and persist the record. When the anchor
    /// fails, the drained leaves are returned to `pending` (under the lock) so the
    /// next write or [`MemoryStore::flush_anchors`] retries them. When the anchor
    /// succeeded and the persist fails (the writer lock stayed busy, or the PUT
    /// failed), the record is kept with its receipt and persisted by the next
    /// commit, before it anchors anything: anchoring the same root again would
    /// cost a second on-chain fee and orphan the first anchor. A seq consumed
    /// before a failure is not reclaimed, so a later batch never reuses this
    /// one's object key. Earlier anchored records are persisted first, here too.
    ///
    /// # Errors
    ///
    /// Propagates the anchor sink's or blob store's [`MemError`]; on error the
    /// leaves are back in `pending`, or the anchored record is kept.
    async fn commit_batch(&self, batch: DrainedBatch) -> Result<AnchorReceipt, MemError> {
        // Derive everything the anchor and record need from `batch` BEFORE the guard
        // takes ownership. No `.await` runs in this prelude, so a cancellation here
        // is impossible and the record is never half-built.
        let leaves: Vec<Blake3Hash> = batch.leaves.iter().map(|leaf| leaf.hash).collect();
        let root = merkle_root(&leaves);
        let meta = BatchMeta {
            team: self.team.clone(),
            // min/max, not first/last: leaves are in pending-push order, which
            // races op-append under concurrent writers, so first/last could
            // otherwise emit an inverted (first > last) range into the anchor.
            first_lamport: batch
                .leaves
                .iter()
                .map(|leaf| leaf.lamport)
                .min()
                .unwrap_or(0),
            last_lamport: batch
                .leaves
                .iter()
                .map(|leaf| leaf.lamport)
                .max()
                .unwrap_or(0),
            op_count: leaves.len(),
        };

        // From here the commit crosses `.await` points (anchor, then reserve +
        // persist). Arm the cancellation guard so a dropped commit future returns
        // the drained leaves to `pending` rather than silently losing their anchor
        // proof. Each explicit return disarms it — the `Err` paths restore by hand
        // exactly as before, the `Ok` path drops the batch.
        let mut guard = BatchGuard::arm(self, batch);

        // Persist what an earlier commit anchored first, so a busy lock there
        // never makes this batch, or that one, anchor twice.
        if let Err(err) = self.persist_anchored().await {
            if let Some(batch) = guard.disarm() {
                self.restore_pending(batch);
            }
            return Err(err);
        }

        let receipt = match self.anchor.anchor(root, meta.clone()).await {
            Ok(receipt) => receipt,
            Err(err) => {
                if let Some(batch) = guard.disarm() {
                    self.restore_pending(batch);
                }
                return Err(err);
            }
        };

        // `seq` is a placeholder (0) here — `reserve_seq_and_persist` assigns the
        // real, collision-checked value under the cross-process lock and stamps it
        // into both `record.seq` and (for a local sink) `record.receipt.reference`.
        let mut record = AnchorRecord {
            seq: 0,
            author_key: self.author_key(),
            root,
            meta,
            leaves,
            receipt,
            // Signed inside `reserve_seq_and_persist`, after the final `seq` (and a
            // local receipt's stamped slot) — both covered by the transcript — are
            // settled.
            sig: None,
        };
        // The anchor landed, so from here the leaves are the record's. A copy
        // is kept until the record is persisted, so a failed persist, or a
        // dropped future, leaves it for the next commit instead of returning
        // the leaves to be anchored again.
        let _ = guard.disarm();
        self.anchor_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .anchored
            .push(record.clone());
        self.reserve_seq_and_persist(&mut record).await?;
        self.forget_anchored(root);
        Ok(record.receipt)
    }

    /// Drop the kept copy of the record anchored at `root`, once persisted.
    /// Found by root, not position: another commit may have persisted and
    /// removed records meanwhile. A root names one batch's leaves.
    fn forget_anchored(&self, root: Blake3Hash) {
        let mut state = self
            .anchor_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(at) = state.anchored.iter().position(|kept| kept.root == root) {
            state.anchored.remove(at);
        }
    }

    /// Persist every record an earlier commit anchored but could not persist,
    /// oldest first. A failure keeps the rest, the failed one included.
    ///
    /// # Errors
    ///
    /// Whatever [`reserve_seq_and_persist`](Self::reserve_seq_and_persist)
    /// reports for the first record that fails.
    async fn persist_anchored(&self) -> Result<(), MemError> {
        loop {
            // A copy is persisted and the kept record dropped only afterwards,
            // so a cancelled call leaves it in place. The cost: a record whose
            // PUT landed just before a cancellation, or that two commits in this
            // process persist at once, is persisted twice under two seqs for one
            // anchor, which `history` and `reconcile` read as two records of one
            // batch.
            let next = self
                .anchor_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .anchored
                .first()
                .cloned();
            let Some(mut record) = next else {
                return Ok(());
            };
            self.reserve_seq_and_persist(&mut record).await?;
            self.forget_anchored(record.root);
        }
    }

    /// Reserve `record`'s seq and persist it, serialized against any other
    /// same-identity process on this machine via the cross-process
    /// [`WriterLock`](crate::WriterLock).
    ///
    /// # The defect this closes
    ///
    /// Before this existed, seq reservation (the old `ensure_seq_seeded`) and the
    /// persisting `put` each ran unlocked. Two same-identity processes — the
    /// routine case documented on [`mint_and_append`](Self::mint_and_append)'s
    /// "Identity reuse" section, since MCP registration is user-global — could
    /// each seed `next_seq` from the same durable snapshot, reserve the SAME seq,
    /// and the second's unconditional overwrite `put` would permanently destroy
    /// the first's `AnchorRecord`. The op itself survives (its ULID object key
    /// never collides), but its Merkle inclusion proof does not, and `reconcile`
    /// cannot see the loss because it only iterates records the bucket still
    /// serves.
    ///
    /// # Re-seed under the lock, every time, not merely once per process
    ///
    /// `cross` is acquired FIRST and held across every await below — the anchor
    /// path's analogue of `append_under_serialization` holding it across the op
    /// append and head publish. Immediately after acquiring it,
    /// [`reseed_next_seq`](Self::reseed_next_seq) re-reads the durable records:
    /// this is the anchor-sequence equivalent of `adopt_tip` refreshing the
    /// chain tip before every mint. A process's own `next_seq` counter is only
    /// ever correct for what THAT process itself has reserved; trusting it once
    /// and then assuming it stays authoritative is exactly the bug. Re-seeding
    /// under the SAME lock hold that then reserves and persists means no other
    /// same-identity process on this machine can slip a fresher record in between
    /// the read and the write.
    ///
    /// # Fail-on-exists, and why a retry loop
    ///
    /// A create-only put is not enforced by every gateway (`doctor` probes it),
    /// so [`anchor_record_exists`] performs a GET-before-PUT instead. Under the held
    /// lock this is sufficient, not merely best-effort: nothing else can persist
    /// to the reserved key while `cross` is held, so the loop below exists for the
    /// residual cases the lock cannot cover — no [`WriterLock`](crate::WriterLock)
    /// configured (`cross` is `None`), or a second MACHINE under the same
    /// identity, both already-documented open gaps. On a detected collision the
    /// seq is re-reserved (via a fresh [`reseed_next_seq`](Self::reseed_next_seq) call, so the retry
    /// picks up whatever collided) rather than the record silently overwriting it.
    /// The loop gives up after [`ANCHOR_SEQ_ATTEMPTS`] collisions, and a seq past
    /// `u64::MAX` is an error, so a planted record can fail an anchor but never
    /// hang the write that triggered it.
    ///
    /// # Errors
    ///
    /// Whatever [`reseed_next_seq`](Self::reseed_next_seq),
    /// [`anchor_record_exists`], or [`persist_anchor_record`] report.
    async fn reserve_seq_and_persist(&self, record: &mut AnchorRecord) -> Result<(), MemError> {
        let cross = self.lock_across_processes().await?;

        self.reseed_next_seq().await?;

        for attempt in 1.. {
            record.seq = {
                let mut state = self
                    .anchor_state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let seq = state.next_seq;
                state.next_seq = seq.checked_add(1).ok_or_else(|| {
                    MemError::Malformed("this author's anchor seqs are exhausted".to_owned())
                })?;
                seq
            };
            // The anchor sink cannot know the per-author batch seq — it is
            // assigned here, not by the sink — so a local sink's receipt still
            // carries the `Local { seq: 0 }` placeholder from `AuditAnchor::anchor`
            // until stamped. Stamp it (and re-stamp it on every retry below) so
            // `MissingOp::anchor_ref` points at the batch that actually committed
            // the op. The on-chain reference carries block/extrinsic hashes
            // instead and is left untouched.
            if let AnchorRef::Local { seq: slot } = &mut record.receipt.reference {
                *slot = record.seq;
            }

            if !anchor_record_exists(&self.blob, &self.team, &record.author_key, record.seq).await?
            {
                break;
            }
            if attempt == ANCHOR_SEQ_ATTEMPTS {
                return Err(MemError::Storage(format!(
                    "anchor seq {} is taken after {ANCHOR_SEQ_ATTEMPTS} attempts; another \
                     writer under this identity keeps claiming seqs",
                    record.seq
                )));
            }
            tracing::warn!(
                seq = record.seq,
                "anchor seq collided with an existing record; re-seeding and retrying"
            );
            self.reseed_next_seq().await?;
        }

        // Sign LAST, after the retry loop settled the final `seq` and stamped a
        // local receipt's `AnchorRef::Local { seq }` — the transcript covers both,
        // so signing any earlier would sign a placeholder and read back as tamper.
        // The signature binds the record's attribution: without it, any bucket
        // writer can plant a self-consistent record under this author's key.
        record.sign_with(self.signer.as_ref());
        let outcome = persist_anchor_record(&self.blob, &self.team, record).await;
        drop(cross);
        outcome
    }

    /// Refresh this author's `next_seq` from the durable anchor records.
    ///
    /// Sets `next_seq` to `max(next_seq, max(this author's persisted seq) + 1)` —
    /// monotonic, never walked backward, exactly like `adopt_tip`'s tip
    /// refresh. Called only from [`reserve_seq_and_persist`](Self::reserve_seq_and_persist),
    /// under the cross-process lock it holds.
    ///
    /// The seq comes from this author's own prefix ([`own_anchors`]): one LIST
    /// and, in steady state, one GET, never a teammate's record. The first free
    /// seq above the newest record this author signed, so a key planted under
    /// the prefix (one at `u64::MAX` included) is stepped over, not built on.
    ///
    /// # Errors
    ///
    /// Whatever [`own_anchors`] or its `next_seq` report.
    async fn reseed_next_seq(&self) -> Result<(), MemError> {
        let next = own_anchors(&self.blob, &self.team, &self.author_key())
            .await?
            .next_seq()?;
        let mut state = self
            .anchor_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.next_seq = state.next_seq.max(next);
        Ok(())
    }

    /// Re-sign this author's own LEGACY (unsigned) anchor records in place, so
    /// the strict-mode readiness gauge
    /// ([`ReconcileReport::unsigned_anchor_records`])
    /// can actually reach 0 for a team with pre-signing history.
    ///
    /// Nothing else ever rewrites an anchor record: `reserve_seq_and_persist`
    /// only ADDS signed records and gc deliberately never touches the
    /// `_anchors/` namespace, so without this a legacy record stays unsigned
    /// forever and the documented flip criterion for
    /// [`UnsignedAnchorPolicy::Reject`](crate::UnsignedAnchorPolicy::Reject) ("enable once the gauge reads 0") is
    /// unreachable short of deleting proof material from the bucket by hand.
    ///
    /// # What one run does
    ///
    /// Scans every record under the team's `_anchors/` prefix (the raw,
    /// policy-independent scan — a strict store must still SEE its own
    /// unsigned records to sign them) and classifies each into exactly one
    /// [`AnchorResignReport`] count:
    ///
    /// - **another author's record** — skipped. Signing is attestation by the
    ///   record's own `author_key`, and only that member holds the matching
    ///   signer; each member runs this themselves.
    /// - **own, valid signature** — already signed, nothing to do.
    /// - **own, INVALID signature** — skipped with a warning, never re-signed:
    ///   the bytes were altered after signing (or the signature forged), and
    ///   minting a fresh valid signature over them would LAUNDER the tamper
    ///   into an honest-looking record.
    /// - **own, unsigned** — signed via [`AnchorRecord::sign_with`] and
    ///   persisted back at the SAME key. No other field is touched, so the
    ///   serialized object is the byte-identical legacy layout plus the
    ///   trailing `sig` field.
    ///
    /// Structurally-malformed objects (the reader's skip-and-warn set) appear
    /// in no count: they are forgery-shaped and not resignable either.
    ///
    /// # Why overwriting here is legitimate
    ///
    /// The `_anchors/` namespace is append-only by discipline — a same-key
    /// `put` normally DESTROYS another writer's Merkle proof material, which
    /// is exactly what `reserve_seq_and_persist`'s fail-on-exists check
    /// prevents. This method is the one deliberate exception, and it is safe
    /// on three grounds: the record being overwritten is this author's OWN
    /// (the signer in hand is the only one that can attest it); the new bytes
    /// are a strict superset that alters no signed-over field, so any reader
    /// that accepted the old record accepts the new one with strictly more
    /// attribution; and the write happens under the same cross-process
    /// [`WriterLock`](crate::WriterLock) hold as every other anchor persist,
    /// so it cannot interleave with a concurrent same-identity seq
    /// reservation (which, targeting only never-used seqs, could not collide
    /// with an EXISTING key anyway).
    ///
    /// # One honest caveat the operator must know
    ///
    /// Signing cannot distinguish a genuine pre-signing record from a fresh
    /// unsigned record a bucket writer PLANTED under this author's key (the
    /// documented phase-1 residual): resigning adopts whatever unsigned
    /// records exist. Run [`reconcile`](Self::reconcile) FIRST and investigate
    /// any `missing_ops` — a clean Accept-mode reconcile means every unsigned
    /// record is consistent with the visible op-log, which rules a plant with
    /// fabricated leaves out.
    ///
    /// # Verify-after
    ///
    /// After persisting, the prefix is re-read and every resigned record must
    /// read back [`AnchorSignatureState::Valid`];
    /// a record that does not (a backend that acknowledged the put without
    /// applying it, or re-served a stale object) is a loud
    /// [`MemError::Storage`] — never a silent "resigned" count an operator
    /// then trusts to flip strict mode on.
    ///
    /// # Errors
    ///
    /// [`MemError::Storage`] if the scan, a persist, or the verify-after
    /// re-read fails, or if a resigned record does not read back validly
    /// signed; [`MemError::Serialize`] if a record cannot be re-encoded.
    pub async fn resign_anchor_records(&self) -> Result<AnchorResignReport, MemError> {
        let own_key = self.author_key();
        // The same cross-process serialization every anchor persist takes:
        // held across the scan AND the rewrites so a concurrent same-identity
        // `reserve_seq_and_persist` (or a second resign run) on this machine
        // cannot interleave with them.
        let cross = self.lock_across_processes().await?;

        let scanned = scan_anchor_records(&self.blob, &self.team).await?;
        let mut report = AnchorResignReport::default();
        let mut resigned_seqs = Vec::new();
        for entry in scanned.records {
            if entry.record.author_key != own_key {
                report.other_author += 1;
                continue;
            }
            match entry.signature {
                AnchorSignatureState::Valid => report.already_signed += 1,
                AnchorSignatureState::Invalid => {
                    tracing::warn!(
                        object_key = %entry.object_key,
                        seq = entry.record.seq,
                        "skipping own anchor record whose signature does not verify (tamper): \
                         re-signing it would launder the tamper into a validly-signed record"
                    );
                    report.invalid_skipped += 1;
                }
                AnchorSignatureState::Unsigned => {
                    let mut record = entry.record;
                    // `sign_with` sets ONLY `sig`; every signed-over field is
                    // already final (this record has lived at its settled seq
                    // since a pre-signing binary persisted it), so the rewrite
                    // is the byte-identical legacy layout plus the signature —
                    // the deliberate same-key overwrite argued above.
                    record.sign_with(self.signer.as_ref());
                    persist_anchor_record(&self.blob, &self.team, &record).await?;
                    resigned_seqs.push(record.seq);
                    report.resigned += 1;
                }
            }
        }
        drop(cross);

        // Verify-after: trust the bucket's read, not its write acknowledgement.
        if !resigned_seqs.is_empty() {
            let reread = scan_anchor_records(&self.blob, &self.team).await?;
            for seq in resigned_seqs {
                let reads_valid = reread.records.iter().any(|entry| {
                    entry.record.author_key == own_key
                        && entry.record.seq == seq
                        && entry.signature == AnchorSignatureState::Valid
                });
                if !reads_valid {
                    return Err(MemError::Storage(format!(
                        "resign verification failed: this author's anchor record at seq {seq} \
                         was re-signed and persisted but does not read back as validly signed — \
                         the bucket may have dropped or re-served the write; the strict-mode \
                         readiness gauge has NOT moved, re-run `admin resign-anchors` and \
                         investigate the backend before enabling require_signed_anchors"
                    )));
                }
            }
        }
        Ok(report)
    }

    /// Return a failed batch's leaves to `pending` (without reclaiming any seq it
    /// may have consumed).
    fn restore_pending(&self, batch: DrainedBatch) {
        self.anchor_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .restore(batch);
    }
}

/// Find the anchored batch covering `op_hash` and build its inclusion proof.
///
/// The op's hash is its Merkle leaf, stored verbatim in [`AnchorRecord::leaves`]
/// in the same order the tree was built over — so the leaf's
/// position in that slice is exactly the index [`inclusion_proof`] needs.
/// Returns `Ok(None)` when no record covers the op (still pending anchoring).
#[cfg(test)]
pub(super) fn anchor_proof_for(
    records: &[AnchorRecord],
    record_roots: &[Blake3Hash],
    op_hash: Blake3Hash,
) -> Result<Option<AnchorProof>, MemError> {
    // `record_roots[i]` MUST be `merkle_root(&records[i].leaves)`. `history` builds
    // one proof per op, so recomputing a batch's root inside this loop would rehash
    // that batch's whole leaf vector once per op the batch anchors — O(ops × leaves)
    // for what is O(batches × leaves) of distinct work. The caller precomputes the
    // roots once and pairs them here by index; the two slices come from the same
    // `records` listing, so `zip` aligns them and never truncates silently.
    for (record, committed_root) in records.iter().zip(record_roots) {
        let Some(index) = record.leaves.iter().position(|leaf| *leaf == op_hash) else {
            continue;
        };
        // M3: only build a proof from a record whose stored `root` actually commits
        // its leaves. A bucket-forged record can be internally self-consistent
        // (root == receipt.root, correct op_count, unique leaves) yet carry a `root`
        // its leaves do not hash to; `read_anchor_records` deliberately lets such a
        // record through so `reconcile` can report it, so `history` must re-check the
        // binding here rather than hand back an `AnchorProof` that only looks
        // authoritative. Such a proof would fail `verify_proof` (the recomputed root
        // differs), but a caller trusting `anchor.is_some()` without verifying would
        // be misled — skip the record and treat the op as still unproven.
        if record.root != *committed_root {
            continue;
        }
        let proof = inclusion_proof(&record.leaves, index)?;
        return Ok(Some(AnchorProof {
            root: record.root,
            reference: record.receipt.reference.clone(),
            proof,
            anchored_by: record.author_key,
        }));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for fixtures and assert on outcomes"
    )]

    use super::{AnchorState, MAX_ANCHOR_RECORD_LEAVES, PendingLeaf};
    use crate::crypto::content_hash;

    #[test]
    fn a_drained_batch_is_at_most_one_records_worth_of_the_lowest_leaves() {
        let total = MAX_ANCHOR_RECORD_LEAVES + 10;
        // Pushed highest Lamport first: the batch must still take the lowest.
        let mut state = AnchorState {
            pending: (0..total)
                .rev()
                .map(|i| PendingLeaf {
                    hash: content_hash(&i.to_le_bytes()),
                    lamport: u64::try_from(i).unwrap_or(u64::MAX),
                })
                .collect(),
            ..AnchorState::default()
        };

        let first = state.drain_batch();
        assert_eq!(first.leaves.len(), MAX_ANCHOR_RECORD_LEAVES);
        let first_max = first.leaves.iter().map(|leaf| leaf.lamport).max();
        let rest_min = state.pending.iter().map(|leaf| leaf.lamport).min();
        assert!(
            first_max < rest_min,
            "no pending leaf sits below the record's watermark"
        );
        assert_eq!(state.drain_batch().leaves.len(), 10);
        assert!(state.pending.is_empty());
    }

    #[tokio::test]
    async fn a_flush_of_more_than_one_batch_seals_every_pending_leaf()
    -> crate::store::tests::TestResult {
        use crate::audit::read_anchor_records;
        use crate::store::tests::{SOLO_SEED, TEAM, sample_input, store_with};
        use crate::{BlobStore, MemoryBlobStore, RecordingAnchor};
        use std::sync::{Arc, PoisonError};

        let blob: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let store = store_with(
            blob.clone(),
            SOLO_SEED,
            Arc::new(RecordingAnchor::new()),
            1 << 20,
        )?;
        store.remember(sample_input()).await?;
        let extra = MAX_ANCHOR_RECORD_LEAVES + 5;
        store
            .anchor_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pending
            .extend((0..extra).map(|i| PendingLeaf {
                hash: content_hash(&i.to_le_bytes()),
                lamport: 1_000 + u64::try_from(i).unwrap_or(u64::MAX),
            }));

        let receipt = store.flush_anchors().await?.ok_or("a batch was sealed")?;
        let records = read_anchor_records(&blob, TEAM).await?;
        assert_eq!(
            records.len(),
            2,
            "one record per batch of at most 4096 leaves"
        );
        assert!(
            records
                .iter()
                .all(|r| r.leaves.len() <= MAX_ANCHOR_RECORD_LEAVES)
        );
        let sealed: usize = records.iter().map(|r| r.leaves.len()).sum();
        assert_eq!(
            sealed,
            extra + 1,
            "every pending leaf, and the note's op, is sealed"
        );
        assert!(
            store
                .anchor_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pending
                .is_empty()
        );
        let last = records
            .iter()
            .max_by_key(|r| r.meta.last_lamport)
            .ok_or("records")?;
        assert_eq!(receipt.root, last.root, "the receipt is the last batch's");
        Ok(())
    }
}
