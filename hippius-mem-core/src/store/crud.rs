//! Note lifecycle operations (`remember`, `edit`, `get`, `recall`, `forget`,
//! `redact`, `link`, `relate`, `reinforce_use`) and boundary input validation.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::crypto::{content_hash, open, seal};
use crate::domain::{Blake3Hash, Note, NoteId, Scope, Timestamp};
use crate::error::{IntegrityFailure, MemError};
use crate::index::{
    IndexRecord, Located, Query, RecallFilter, RecallScope, SearchResult, WEAK_MATCH_LIMIT,
};
use crate::objkey::{object_key, parse_object_key};
use crate::oplog::{LinkRel, OpKind, TypedLink, VerifyingKey, WriterLockGuard};
use crate::ulid::Ulid;

use super::{Appended, MemoryStore, OpClock, OpTarget, RecallInput, RememberInput, Written};

/// Maximum length, in Unicode scalar values, of a note `summary` accepted at
/// ingestion.
///
/// A note's `summary` is what `recall` ranks on, through two independent legs: a
/// lexical matcher over the whole string, and a semantic (fastembed) matcher that
/// SILENTLY truncates its input at the model's max sequence length. An unbounded
/// summary is therefore indexed inconsistently — its tail is lexically findable
/// but semantically invisible, a non-obvious, silent recall degradation. Capping
/// at ingestion (the MCP schema already calls it a "one-line summary") keeps the
/// two legs consistent; 512 scalar values is a generous one line yet well under
/// the token budget of the embedding models this crate targets, so the semantic
/// leg never truncates an accepted summary. Detail belongs in the body, whose
/// cap ([`MAX_BODY_CHARS`]) is 256 times larger.
pub(super) const MAX_SUMMARY_CHARS: usize = 512;

/// Maximum length, in Unicode scalar values, of a note `body` accepted at
/// ingestion. Generous (a body holds one fact's detail, not a document) but
/// bounded, so a single write cannot durably persist an arbitrarily large blob
/// across the team's shared storage.
///
/// Counted in characters, not bytes, on purpose: the same note length is
/// accepted whatever the script, and the byte bound that matters for storage
/// still follows, at most 4 bytes per scalar value, so 512 KiB of UTF-8. A byte
/// cap would refuse an edit to a non-ASCII note this cap already accepted.
pub(super) const MAX_BODY_CHARS: usize = 128 * 1024;

/// Maximum number of distinct `tags` on a note. Tags are pinned in every machine's
/// in-memory index (the body lives only in the blob), so an unbounded set is the
/// memory-resident half of the resource-exhaustion vector [`MAX_BODY_CHARS`] bounds
/// for storage.
pub(super) const MAX_TAGS: usize = 64;

/// Maximum length, in Unicode scalar values, of a single `tag`.
pub(super) const MAX_TAG_CHARS: usize = 128;

/// Similarity at or above which a `remember` is refused as a near-duplicate,
/// unless forced. Interpreted per retrieval build: cosine on a semantic build,
/// token-set Jaccard on a lexical one (see [`MemoryIndex::nearest_duplicate`](crate::MemoryIndex::nearest_duplicate)).
///
/// `0.9` is a deliberately conservative floor — high precision over high recall —
/// so the gate refuses only clear duplicates and rarely blocks a genuinely new
/// note. On a lexical build a Jaccard of `0.9` means near-identical token sets,
/// so the gate there catches only obvious repeats. Tune against the real corpus
/// with `cargo run --release --example calibrate --features embeddings`, which
/// reports the false-duplicate cosine ceiling this must sit above.
pub(super) const DEDUP_THRESHOLD: f32 = 0.9;

/// How long after a `recall` surfaces a note a subsequent `get` of it still counts
/// as a use signal. Short — a genuine recall→open happens in seconds to minutes,
/// so a stale entry does not later mislabel an unrelated by-id `get` as use.
const RECALL_USE_WINDOW: Duration = Duration::from_mins(5);

/// Minimum spacing between two reinforcements of the SAME note by THIS process.
/// One agent re-reading a note over an hour reinforces it once. A longer
/// session, or a restart, re-earns it only when
/// [`REINFORCE_COALESCE_WINDOW`] allows. Convergence already counts distinct
/// authors, so this only throttles local noise, it is not the Sybil bound.
///
/// It also covers the gap the coalescing check cannot: an appended `Reinforce`
/// reaches the local index only with the next sync, and until then the index
/// still says this author has not reinforced the note.
const REINFORCE_RATE_LIMIT: Duration = Duration::from_hours(1);

/// How long after a note's last reinforcement an author already counted among
/// its reinforcers appends no further `Reinforce` op for it.
///
/// A repeat by the same author cannot raise the reuse boost, which counts
/// distinct authors; it only moves `last_reinforced`, the recency clock. The
/// shortest recency half-life is a week, so refreshing that clock more than
/// once a day changes a score by under 10% and costs one signed op object per
/// use, which every teammate's cold sync then lists and reads.
///
/// [`REINFORCE_RATE_LIMIT`] cannot do this: it lives in one process's memory,
/// and a team's agents run as many short sessions. This check reads the
/// converged index, so it holds across processes and machines once the earlier
/// op has synced. Two sessions that both use a note before either syncs still
/// append one op each, which convergence folds into the same set.
const REINFORCE_COALESCE_WINDOW: Duration = Duration::from_hours(24);

/// Local, per-process bookkeeping for the reinforcement trigger.
///
/// Reinforcement is a USE signal: a `get` that follows a recent `recall` of the
/// same note. Neither map is durable — the convergent signal is the `Reinforce`
/// op in the shared log; these maps only decide LOCALLY whether to emit one. A
/// restart forgets them, and the index-backed check in
/// `reinforcement_would_change_nothing` is what then stops a repeat. Both are
/// keyed by [`NoteId`] with a monotonic [`Instant`] (not wall-clock, so a backward
/// clock step cannot widen a window) and pruned lazily on access.
#[derive(Default)]
pub(super) struct ReinforceTracker {
    /// Notes a recent `recall` surfaced, and when. A `get` of one of these within
    /// [`RECALL_USE_WINDOW`] is a genuine use signal (the agent recalled, then
    /// opened the note), as opposed to a bare `get` by id with no retrieval intent.
    recalled: BTreeMap<NoteId, Instant>,
    /// Notes this machine reinforced recently, and when — the per-(author, note)
    /// rate limit. `author` is always this store's own identity, so the key
    /// collapses to the note. A second reinforce within [`REINFORCE_RATE_LIMIT`] is
    /// skipped so one agent re-getting a note cannot inflate its distinct-author
    /// count (that count is also the Sybil bound, but the throttle avoids the noise).
    reinforced: BTreeMap<NoteId, Instant>,
}

/// How many times [`MemoryStore::lock_for_edit`] syncs and retries when another
/// process on this machine committed since this process last synced. One sync
/// normally suffices; the rest cover a burst of concurrent writers. Arbitrary.
pub(super) const EDIT_SYNC_ATTEMPTS: usize = 3;

impl MemoryStore {
    /// Record a new note: build it, seal it, persist the blob, log a signed
    /// `Remember` op, then index it.
    ///
    /// Returns the freshly minted [`NoteId`].
    ///
    /// # Ordering
    ///
    /// `blob.put` → `oplog.append` → `index.upsert`, on purpose: a crash between
    /// any two steps leaves a recoverable prefix, never a dangling reference. The
    /// blob lands before the op that names it (the op never points at an unwritten
    /// body), the op lands before the index entry (the index never surfaces a note
    /// absent from the durable log), and a teammate's `sync` rebuilds the index
    /// from the log regardless of where a crash struck.
    ///
    /// # Errors
    ///
    /// Returns [`MemError::NearDuplicate`] if `input.summary` is a near-duplicate
    /// of an existing live note and `input.force` is false (the write-time dedup
    /// gate, checked first so nothing is persisted). Otherwise returns
    /// [`MemError::EpochSuperseded`] if the founder provisioned an epoch newer
    /// than the one this store seals under, [`MemError::Crypto`] if sealing fails, [`MemError::Storage`] if the object
    /// key is invalid or the blob/op write fails, [`MemError::Serialize`] if the
    /// op cannot be encoded, or any error the index reports while upserting.
    pub async fn remember(&self, input: RememberInput) -> Result<NoteId, MemError> {
        self.remember_impl(input, None)
            .await
            .map(|written| written.value)
    }

    /// Like [`remember`](Self::remember) but with a caller-precomputed summary
    /// embedding.
    ///
    /// The binary computes the embedding on the blocking pool (`spawn_blocking`) and
    /// hands it in here; [`remember`](Self::remember) does the same itself, so the
    /// CPU-bound ONNX embed never stalls the async runtime worker (ASYNCBLOCK)
    /// either way. The embedding must be
    /// [`MemoryStore::embed_summary`] of `input.summary`; a lexical build's cheap
    /// hash makes this indistinguishable from `remember`.
    ///
    /// # Errors
    ///
    /// The same set as [`remember`](Self::remember): the two share
    /// `remember_impl` and differ only in where the summary
    /// embed ran.
    pub async fn remember_offloaded(
        &self,
        input: RememberInput,
        embedding: Vec<f32>,
    ) -> Result<Written<NoteId>, MemError> {
        self.remember_impl(input, Some(embedding)).await
    }

    /// Embed `summary` into the same dense vector the index would compute for it, so
    /// the binary can precompute it on the blocking pool and pass it to
    /// [`remember_offloaded`](Self::remember_offloaded) /
    /// [`edit_offloaded`](Self::edit_offloaded) (ASYNCBLOCK). Synchronous by design:
    /// the binary is what wraps it in `spawn_blocking`.
    ///
    /// # Errors
    ///
    /// Whatever the index's embedder reports.
    pub fn embed_summary(&self, summary: &str) -> Result<Vec<f32>, MemError> {
        self.index.embed_summary(summary)
    }

    pub(super) async fn remember_impl(
        &self,
        input: RememberInput,
        precomputed: Option<Vec<f32>>,
    ) -> Result<Written<NoteId>, MemError> {
        self.remember_with_id(input, precomputed, NoteId::new())
            .await
    }

    /// Store a new note under the caller's fresh note id `id`, as
    /// [`Self::remember`] does under a random one (a founder bound note's id
    /// carries a reserved mark).
    ///
    /// Any writer can sign a note under any id, so this grants nothing: an id
    /// says nothing about who created it, and readers never trust one alone.
    ///
    /// # Errors
    /// As [`Self::remember`].
    pub async fn remember_with_id(
        &self,
        input: RememberInput,
        precomputed: Option<Vec<f32>>,
        id: NoteId,
    ) -> Result<Written<NoteId>, MemError> {
        // Validate at the boundary, before any id/seal/write work, so an oversized
        // summary is rejected as bad input with nothing written.
        validate_summary(&input.summary)?;
        // Bound the body and tag set at the same boundary point, before any
        // id/seal/write work, so an oversized new note is rejected with nothing
        // written (resource-exhaustion guard).
        validate_body(&input.body)?;
        validate_tags(&input.tags)?;
        // Once, for both the dedup probe and the index entry. The binary passes the
        // vector in; for other callers the model runs on the blocking pool here.
        let embedding = if let Some(vector) = precomputed {
            vector
        } else {
            let index = Arc::clone(&self.index);
            let summary = input.summary.clone();
            tokio::task::spawn_blocking(move || index.embed_summary(&summary))
                .await
                .map_err(|err| MemError::Embedding(format!("embedding task failed: {err}")))??
        };
        // Write-time dedup gate: unless forced, refuse a near-duplicate of an
        // existing live note so recall precision is not eroded as near-identical
        // notes accumulate. Runs BEFORE any id/seal/blob work, so a refused write
        // persists nothing. Best-effort under concurrency: two identical writes
        // racing this probe can both pass — dedup is a precision aid, never a
        // uniqueness invariant, so a rare double is acceptable and self-heals via a
        // later `relate`/`forget`.
        if !input.force
            && let Some(dup) = self.index.nearest_duplicate(
                &input.summary,
                &self.team,
                &input.repo,
                DEDUP_THRESHOLD,
                Some(&embedding),
            )?
        {
            return Err(MemError::NearDuplicate {
                existing: dup.note_id,
                similarity: dup.similarity,
            });
        }

        let now = current_millis();
        let scope = Scope {
            team: self.team.clone(),
            repo: input.repo,
        };
        let note = Note {
            id,
            scope: scope.clone(),
            note_type: input.note_type,
            author: self.author.clone(),
            created: now,
            updated: now,
            tags: input.tags,
            links: BTreeSet::new(),
            summary: input.summary,
            body: input.body,
        };

        let json = note.to_json();

        // Seal under the CURRENT epoch's key, capturing that epoch so the op and
        // index record name the exact key the blob was sealed with — even if a
        // concurrent rotation advances `current_epoch` between here and the append.
        // A member with no configured key loads the wraps addressed to it
        // first, so one provisioned after this process started can write.
        self.load_wrapped_keys_if_empty().await?;
        let epoch = self.current_epoch();
        let seal_key = self.seal_key_for_epoch(epoch)?;
        // Before the blob PUT, so a refused key never uploads ciphertext into
        // the team's namespace.
        self.require_newest_epoch(epoch).await?;
        self.require_team_key(epoch).await?;

        // Mint this write's op id up front and key the blob under it: the object
        // key carries the op's ULID (globally unique), so two concurrent writes
        // never derive the same key and overwrite each other's ciphertext (the
        // edit-race the rev-counter scheme allowed — see `objkey`). The same id
        // is threaded into the op below so the blob and its op agree.
        let op_id = Ulid::new();

        // Derive the object key BEFORE sealing: it is the AEAD associated data,
        // so the ciphertext is cryptographically bound to the identity it is
        // stored under (see `crypto::seal`'s threat model — defeats a gateway
        // relocating note A's bytes onto note B's key).
        let key = object_key(&scope, id, op_id)?;
        let ciphertext = seal(&seal_key, json.as_bytes(), key.as_bytes())?;
        let cid = content_hash(&ciphertext);

        // Step 1 — the body lands first, so the op minted next never names an
        // unwritten blob.
        self.blob.put(&key, ciphertext).await?;

        // Step 2 — mint the signed `Remember` op (under `op_id`) and durably
        // append it under the writer lock, advancing the clock only once the
        // append lands. `op.lamport` is the convergence clock this write was
        // assigned; `epoch` is the key epoch the blob was sealed under. On append
        // failure the orphaned ciphertext from Step 1 is reclaimed before the error
        // surfaces (see `append_naming_blob`).
        let Appended { op, degraded } = self
            .append_naming_blob(
                op_id,
                OpKind::Remember,
                OpTarget {
                    note_id: id,
                    object_key: key.clone(),
                    cid,
                    key_epoch: epoch,
                },
            )
            .await?;

        // Step 3 — index last, stamping the op's Lamport so recall/history see the
        // same convergence order the log records, and the seal epoch so `get` picks
        // the right key without re-reading the op.
        let record = IndexRecord {
            note_id: id,
            object_key: key,
            cid,
            scope,
            note_type: note.note_type,
            author: note.author,
            updated: now,
            lamport: op.lamport,
            key_epoch: epoch,
            tags: note.tags,
            summary: note.summary,
            // A freshly-remembered note asserts no relations and no reinforcement
            // yet; both are stamped from converged state on the next sync when it
            // later gains a `relate`/`reinforce` op.
            relations: Vec::new(),
            reinforcers: BTreeSet::new(),
            last_reinforced: None,
            embedding: Some(embedding),
        };
        self.note_written_taste(&record);
        self.index.upsert(record)?;

        // Step 4 — buffer the op's leaf for batched Merkle anchoring. Best-effort
        // and last: the op is already durable in the log, so a failed anchor is
        // logged and retried, never failing this write.
        self.schedule_anchor(op.hash(), op.lamport).await;
        Ok(Written {
            value: id,
            degraded,
        })
    }

    /// Replace the content of an existing note, keeping its identity.
    ///
    /// Writes a NEW ciphertext version under a fresh object key (the edit op's
    /// own ULID), logs a signed [`OpKind::Edit`] naming the same `id`, and
    /// reindexes. Convergence's latest-`(lamport, op_id, author_key)` rule makes
    /// the edit the winning pointer, so a teammate's next `sync` surfaces the
    /// edited body — the same way `forget`/`link` propagate. The note's `created`
    /// timestamp, existing link set, AND repo scope are preserved (a note cannot be
    /// relocated by an edit; `input.repo` is ignored); the type, tags, summary, and
    /// body come from `input`.
    ///
    /// A fresh version key (not an overwrite of the prior version) is deliberate
    /// on two counts: the prior version's blob stays where its op — and any
    /// anchored history proof — names it, so the audit trail is never invalidated;
    /// and because the key is the globally-unique op ULID, two concurrent edits
    /// can never collide on it and lose the convergence winner's body.
    ///
    /// # Ordering
    ///
    /// `blob.put` → `oplog.append` → `index.upsert_edited`, the order of
    /// [`MemoryStore::remember`]: the new blob lands before the op that names it,
    /// the op before the index entry, so a crash leaves a recoverable prefix.
    ///
    /// # Errors
    ///
    /// [`MemError::NotFound`] if `id` is not indexed; whatever
    /// [`MemoryStore::get`] reports if the current version cannot be read
    /// (you cannot edit a note you cannot decrypt — e.g. a missing epoch key);
    /// [`MemError::Crypto`] if sealing fails; [`MemError::Storage`] if the object
    /// key is invalid or the blob/op write fails; [`MemError::Serialize`] if the
    /// op cannot be encoded; or any error the index reports on upsert.
    pub async fn edit(&self, id: NoteId, input: RememberInput) -> Result<(), MemError> {
        self.edit_with_precondition(id, input, None).await
    }

    /// [`edit`](Self::edit) with an optional compare-and-swap precondition.
    ///
    /// When `precondition` is `Some(version)`, the edit is refused with
    /// [`MemError::Conflict`] unless the note's current content hash still equals
    /// `version` (the `cid` the caller read via
    /// [`current_version`](Self::current_version) / `get`). This is the
    /// optimistic-concurrency guard for agent read-modify-write: it stops a second
    /// agent from silently clobbering a change made between the first agent's read
    /// and write.
    ///
    /// The authoritative check runs INSIDE the append critical section (see
    /// `commit_edit`), not before the write. The op-log — not
    /// the index — is the convergence source of truth, so a stale precondition must
    /// veto the *append*: rejecting only at the index while the op was already
    /// appended would let the rejected edit win last-writer-wins on the next
    /// reconverge, a silent lost update — the exact hazard this guard exists to
    /// prevent. Because that check and the index upsert share the writer locks, two
    /// concurrent same-base edits are serialized: the first commits, the second
    /// observes its `cid` and conflicts, so they can no longer both pass.
    ///
    /// A cheap advisory pre-check rejects an obviously-stale precondition before the
    /// seal/put work, so the common uncontended conflict still costs no I/O; it is
    /// an optimization, not the load-bearing gate.
    ///
    /// # What is and is not guaranteed
    ///
    /// - Guaranteed on ONE machine, when the cross-process writer lock is wired
    ///   and can be taken: the check runs under that lock against an index that
    ///   holds every op this machine's processes committed (it syncs first when
    ///   the tip file shows one it has not seen; see
    ///   `lock_for_edit`). So of two edits from this
    ///   machine that read the same version, the second conflicts, whatever the
    ///   timing. Processes of 0.7.1 or earlier do not record in this build's tip
    ///   file and are not covered.
    /// - Across machines, best effort: before checking, the store probes every
    ///   author's published head and syncs when one moved, so an edit another
    ///   machine committed (and published the head for) before this call started
    ///   is seen. NOT guaranteed: an edit committed on another machine between
    ///   that probe and this append, or one whose head publish failed, is not
    ///   seen, and the two converge last-writer-wins (the losing edit stays in
    ///   `history`). Closing that needs a create-only claim object per note
    ///   version, written with a conditional PUT the gateway must enforce; this
    ///   store does not use one.
    ///
    /// # Errors
    ///
    /// [`MemError::Conflict`] if `precondition` does not match the current
    /// content; [`MemError::EditPreconditionBusy`] when other processes on this
    /// machine kept writing through every sync attempt; otherwise every error
    /// [`edit`](Self::edit) can return.
    pub async fn edit_with_precondition(
        &self,
        id: NoteId,
        input: RememberInput,
        precondition: Option<Blake3Hash>,
    ) -> Result<(), MemError> {
        self.edit_with_precondition_impl(id, input, precondition, None)
            .await
            .map(|written| written.value)
    }

    /// Like [`edit_with_precondition`](Self::edit_with_precondition) but with a
    /// caller-precomputed summary embedding (see
    /// [`remember_offloaded`](Self::remember_offloaded)).
    ///
    /// The binary computes the embedding on the blocking pool and hands it in, so the
    /// ONNX embed never runs on the async runtime worker — AND, because it is
    /// precomputed BEFORE `commit_edit` takes the writer lock, the under-lock upsert
    /// no longer runs inference while serializing writers (ASYNCBLOCK-002). The
    /// embedding must be [`embed_summary`](Self::embed_summary) of `input.summary`;
    /// pass `None` when the edit keeps the summary, and the index keeps its vector.
    ///
    /// # Errors
    ///
    /// The same set as
    /// [`edit_with_precondition`](Self::edit_with_precondition): the two share
    /// `edit_with_precondition_impl`.
    pub async fn edit_offloaded(
        &self,
        id: NoteId,
        input: RememberInput,
        precondition: Option<Blake3Hash>,
        embedding: Option<Vec<f32>>,
    ) -> Result<Written<()>, MemError> {
        self.edit_with_precondition_impl(id, input, precondition, embedding)
            .await
    }

    async fn edit_with_precondition_impl(
        &self,
        id: NoteId,
        input: RememberInput,
        precondition: Option<Blake3Hash>,
        precomputed: Option<Vec<f32>>,
    ) -> Result<Written<()>, MemError> {
        // Validate at the boundary, before the read/seal/write work, so an
        // oversized summary is rejected as bad input with nothing written —
        // except that a summary refused only for a character an older
        // release accepted is judged after the read below, against the
        // stored one, so passing it back unchanged still works.
        let summary_check = match validate_summary(&input.summary) {
            Err(err) if !refused_only_for_characters(&input.summary) => return Err(err),
            checked => checked,
        };
        // A compare-and-swap against this process's index alone misses an edit
        // another process (or machine) committed since this one last synced, and
        // accepts the stale edit. Probe the heads and sync if any moved, so a
        // sequential edit made elsewhere is seen. This costs one heads read, and a
        // sync only when something changed; edits without a precondition skip it.
        if precondition.is_some() {
            self.refresh_now().await?;
        }
        // Load the current note first: this both asserts the note exists and is
        // readable by this member, and yields the `created`/`links` we preserve.
        // `hydrate`, not `get`: reading the note to edit it is not a use, and a
        // `Reinforce` op would land ahead of this `Edit`.
        let current = self.hydrate(id).await?;
        // Grandfather-safe body/tag bounds: validate ONLY when the edit CHANGES
        // them. An edit that leaves a pre-existing (possibly pre-cap, oversized)
        // body or tag set untouched — e.g. changing only the summary — must not be
        // frozen out; a CHANGED body/tag set must come within the caps, so an edit
        // can never grow a note past them.
        if input.summary != current.summary {
            summary_check?;
        }
        if input.body != current.body {
            validate_body(&input.body)?;
        }
        if input.tags != current.tags {
            validate_tags(&input.tags)?;
        }

        // Advisory fast-path: reject an already-stale precondition before doing any
        // seal/put work. NOT authoritative — the load-bearing check is in
        // `commit_edit`, atomic with the append — this only spares the common
        // uncontended conflict a wasted seal + blob round-trip.
        if let Some(expected) = precondition
            && let Some(located) = self.locate_live(id)?
            && located.cid != expected
        {
            return Err(MemError::Conflict {
                expected: expected.to_hex(),
                actual: located.cid.to_hex(),
            });
        }

        let now = current_millis();
        // A note's repo is fixed at `remember` and preserved here, exactly like
        // `created` and `links` below: an edit changes content, never a note's
        // location. `input.repo` is deliberately ignored (the shared
        // `RememberInput` carries it for `remember`'s sake). The honest path so
        // keeps every version of a note under one `{team}/{repo}/{mem_id}/`
        // object-key prefix. Nothing else relies on that: a custom client can
        // move a note, convergence accepts it as a change of scope, and
        // `redact` scrubs versions under any prefix (`note_version_keys`).
        //
        // `team` comes from `self` while `repo` is preserved from the note: this
        // store IS one team, so `self.team` is authoritative, whereas `repo`
        // partitions notes within it and must track the note being edited. (A
        // wrong team would fail anyway — it is AEAD associated data, so `get` above
        // would not have decrypted a foreign-team note.)
        let scope = Scope {
            team: self.team.clone(),
            repo: current.scope.repo.clone(),
        };
        let note = Note {
            id,
            scope: scope.clone(),
            note_type: input.note_type,
            author: self.author.clone(),
            created: current.created,
            updated: now,
            tags: input.tags,
            links: current.links,
            summary: input.summary,
            body: input.body,
        };

        let json = note.to_json();

        // Seal under the CURRENT epoch (capturing it so the op and index record
        // name the exact key the new blob was sealed with), exactly as `remember`.
        // A member with no configured key loads the wraps addressed to it
        // first, so one provisioned after this process started can write.
        self.load_wrapped_keys_if_empty().await?;
        let epoch = self.current_epoch();
        let seal_key = self.seal_key_for_epoch(epoch)?;
        // Before the blob PUT, so a refused key never uploads ciphertext into
        // the team's namespace.
        self.require_newest_epoch(epoch).await?;
        self.require_team_key(epoch).await?;

        // Key the new version under THIS edit's op id (a fresh ULID): every edit
        // lands at a distinct key, so two concurrent edits — even on two machines
        // that both read the same prior version — cannot derive the same key and
        // overwrite the convergence winner's ciphertext. A counter scheme would
        // (both pick `prior+1`); a ULID is globally unique. This is also why the
        // prior version's blob survives untouched for its history/anchor proof.
        let op_id = Ulid::new();
        let key = object_key(&scope, id, op_id)?;
        let ciphertext = seal(&seal_key, json.as_bytes(), key.as_bytes())?;
        let cid = content_hash(&ciphertext);

        self.blob.put(&key, ciphertext).await?;

        let record = IndexRecord {
            note_id: id,
            object_key: key.clone(),
            cid,
            scope,
            note_type: note.note_type,
            author: note.author,
            updated: now,
            // Overwritten with the appended op's lamport inside `commit_edit`.
            lamport: 0,
            key_epoch: epoch,
            tags: note.tags,
            summary: note.summary,
            // An edit changes neither relations nor reinforcement (they live on
            // separate ops); `upsert_edited` keeps the indexed ones.
            relations: Vec::new(),
            reinforcers: BTreeSet::new(),
            last_reinforced: None,
            // The binary's precomputed embedding (offloaded path), or `None`. Threading
            // it here — before `commit_edit` takes the writer lock — is what keeps the
            // under-lock upsert from running ONNX inference while it serializes writers
            // (ASYNCBLOCK-002); a `None` embeds inline under the lock, as before.
            embedding: precomputed,
        };
        let Appended { op, degraded } = self
            .commit_edit(
                op_id,
                OpTarget {
                    note_id: id,
                    object_key: key,
                    cid,
                    key_epoch: epoch,
                },
                record,
                precondition,
            )
            .await?;

        self.schedule_anchor(op.hash(), op.lamport).await;
        Ok(Written {
            value: (),
            degraded,
        })
    }

    /// Append the `Edit` op and upsert the index UNDER ONE writer-lock critical
    /// section, gated by an optional compare-and-swap `precondition`.
    ///
    /// Correctness rests on the writer guards spanning the precondition check, the op
    /// append, and the index upsert: a second concurrent edit on this machine
    /// observes the first's committed version before it decides, so two same-base
    /// edits cannot both pass.
    /// Embedding the (short) summary under the lock is the cost of that guarantee;
    /// edits are not the hot path, `recall` is. That span is why this function takes
    /// both guards itself (for the precondition check) and hands them into
    /// [`append_under_serialization`](Self::append_under_serialization) rather than
    /// letting that helper acquire its own; the helper hands the in-process guard
    /// back on success precisely so the index upsert below can still run under it.
    ///
    /// Blob reclaim is ASYMMETRIC on purpose. A CAS reject or a FAILED append leaves
    /// the just-written blob named by no durable op — an orphan — so it is deleted.
    /// But once the append is DURABLE the blob must never be deleted, even if the
    /// following [`upsert_edited`](crate::MemoryIndex::upsert_edited) fails (its embed
    /// is fallible): the op names the blob and a later `sync` re-reads both, exactly as
    /// `remember`'s Step-3
    /// index upsert propagates without touching the blob (the index is a disposable
    /// cache of the op-log). Deleting a durably-named blob would silently vanish the
    /// note on the next converge — the regression this asymmetry exists to prevent.
    ///
    /// A failed append is the third case. Under the cross-process lock the op
    /// stays recorded as pending and the next writer completes it, so the blob
    /// it names is kept and the error is [`MemError::WriteOutcomeUnknown`].
    /// Without that lock the op is reclaimed BEFORE the writer guard is
    /// dropped, and the blob after: see the append-failure arm inside
    /// `append_under_serialization`, and [`OpLogStore::reclaim_failed_append`](crate::OpLogStore::reclaim_failed_append)'s
    /// own doc, for why that ordering is load-bearing rather than a style choice.
    ///
    /// # Errors
    ///
    /// [`MemError::Conflict`] if `precondition` no longer matches (blob reclaimed);
    /// [`MemError::NotFound`] if the note vanished while waiting for the lock under
    /// a precondition (blob reclaimed); [`MemError::WriteOutcomeUnknown`]
    /// when the append was not confirmed under the cross-process lock (op kept as
    /// pending, blob kept); whatever [`OpLogStore::append`](crate::OpLogStore::append) reports on a failed
    /// append without that lock (op reclaimed under the guard, then blob
    /// reclaimed after it is dropped); or whatever [`MemoryIndex::upsert`](crate::MemoryIndex::upsert)
    /// reports AFTER a durable append (op kept, blob kept, the local index heals
    /// on the next `sync`).
    pub(super) async fn commit_edit(
        &self,
        op_id: Ulid,
        target: OpTarget,
        mut record: IndexRecord,
        precondition: Option<Blake3Hash>,
    ) -> Result<Appended, MemError> {
        // Capture the key before `target` moves into the op below.
        let object_key = target.object_key.clone();
        let (clock, cross) = match self.lock_for_edit(precondition.is_some()).await {
            Ok(locks) => locks,
            Err(err) => {
                self.reclaim_orphan_blob(&object_key).await;
                return Err(err);
            }
        };
        // Authoritative CAS: under both locks the index reflects every edit that
        // has already committed in this process and, where the cross-process lock
        // is held, on this machine (`lock_for_edit`), so a mismatch here means a
        // concurrent edit landed first. Veto the append (not merely the index
        // write): an appended-then-rejected op would still win LWW on the next
        // reconverge. No append happened on this arm, so there is no OP to
        // reclaim, only the just-written blob, which is now an orphan. Drop the
        // guards BEFORE reclaiming IT: a blob delete does not need the writer
        // locks, and holding them across an unnecessary `.await` only serializes
        // other writers for no benefit.
        // Redaction is absorbing: a `get` that raced ahead of `redact`'s
        // `redact_at` must not append an Edit that would re-index the note.
        // Forget is the other case — it uses `remove_at` and a later edit is
        // allowed to resurrect, so this check is redact-only.
        if self.index.is_redacted(target.note_id)? {
            drop(cross);
            drop(clock);
            self.reclaim_orphan_blob(&object_key).await;
            return Err(MemError::NotFound {
                id: target.note_id.to_string(),
            });
        }
        if let Some(expected) = precondition {
            let Some(located) = self.index.locate(target.note_id)? else {
                drop(cross);
                drop(clock);
                self.reclaim_orphan_blob(&object_key).await;
                return Err(MemError::NotFound {
                    id: target.note_id.to_string(),
                });
            };
            let actual = located.cid;
            if actual != expected {
                drop(cross);
                drop(clock);
                self.reclaim_orphan_blob(&object_key).await;
                return Err(MemError::Conflict {
                    expected: expected.to_hex(),
                    actual: actual.to_hex(),
                });
            }
        }
        // Refresh, mint, append, advance, and publish from here on are
        // `append_under_serialization`'s body, the SAME shared helper
        // `mint_and_append` calls. The already-held guards are passed in rather
        // than re-acquired, so the CAS check above and this sequence stay one
        // uninterrupted critical section. An edit committed on ANOTHER machine
        // after `edit_with_precondition_impl` probed the heads is not seen here
        // and converges last-writer-wins.
        let (appended, clock) = match self
            .append_under_serialization(clock, cross, op_id, OpKind::Edit, target)
            .await
        {
            Ok(pair) => pair,
            // The op is kept for the next writer to complete, and it names this
            // blob, so the blob must stay.
            Err(err @ MemError::WriteOutcomeUnknown { .. }) => return Err(err),
            Err(err) => {
                // Nothing was appended, or `append_under_serialization` already
                // reclaimed the op under its guard and dropped that guard on
                // return, so this blob reclaim runs outside it.
                self.reclaim_orphan_blob(&object_key).await;
                return Err(err);
            }
        };
        // The op is now DURABLE, published, and names the blob. Upsert the index
        // under the STILL-HELD guard `append_under_serialization` handed back, so the
        // next edit's CAS observes this version; if the fallible embed inside
        // `upsert` fails, PROPAGATE WITHOUT reclaiming — deleting the blob would
        // orphan a durable op and vanish the note. The local index simply lags until
        // the next `sync` re-reads the op and blob.
        record.lamport = appended.op.lamport;
        self.note_written_taste(&record);
        self.index.upsert_edited(record)?;
        drop(clock);
        Ok(appended)
    }

    /// Take the in-process writer guard and the cross-process lock for an edit.
    ///
    /// With `check_precondition`, also make sure this process's index holds every
    /// op this machine's processes have committed before the caller compares the
    /// note's version: under the cross-process lock, any pending op recorded on
    /// this machine is completed, and the tip file's revision must be the one
    /// this process's last sync started from (see the `writer_lock` module
    /// docs). When it is not, both locks are released, this process syncs, and
    /// it tries again. Syncing under the locks is not possible: `sync` takes
    /// `sync_gate` and then `writer`, and a `remember` in this process holds
    /// `writer` while it waits for the cross-process lock.
    ///
    /// Without a cross-process lock (none wired, or it cannot be taken) the
    /// check covers this process only, as it always did.
    ///
    /// # Errors
    ///
    /// [`MemError::EditPreconditionBusy`] when the revision moved on every one of
    /// [`EDIT_SYNC_ATTEMPTS`] syncs; whatever taking the lock, completing a
    /// pending op, or syncing reports. Nothing has been appended in any case.
    async fn lock_for_edit(
        &self,
        check_precondition: bool,
    ) -> Result<
        (
            tokio::sync::MutexGuard<'_, OpClock>,
            Option<WriterLockGuard<'_>>,
        ),
        MemError,
    > {
        // One more check than syncs: the last check has no sync after it.
        for attempt in 0..=EDIT_SYNC_ATTEMPTS {
            let clock = self.writer.lock().await;
            let cross = self.lock_across_processes().await?;
            let current = match &cross {
                Some(guard) if check_precondition => self.settle_machine_writes(guard).await?,
                _ => true,
            };
            if current {
                return Ok((clock, cross));
            }

            drop(cross);
            drop(clock);
            if attempt == EDIT_SYNC_ATTEMPTS {
                break;
            }
            self.sync().await?;
        }

        Err(MemError::EditPreconditionBusy)
    }

    /// Whether this process's index holds every op this machine's processes
    /// have committed, after completing any pending op the tip file records.
    ///
    /// A pending op is from a writer that died or whose append was not
    /// confirmed. Completing it here (and recording it as committed, which moves
    /// the revision) means a crash cannot leave an op this check never syncs.
    async fn settle_machine_writes(&self, guard: &WriterLockGuard<'_>) -> Result<bool, MemError> {
        let snapshot = guard.snapshot();
        let mut settled = true;
        let own_pending = snapshot
            .authors
            .iter()
            .filter(|(_, entry)| entry.pending.is_some())
            .map(|(author, _)| author);
        let other_pending = snapshot
            .via_other_endpoint
            .iter()
            .filter(|(_, others)| others.iter().any(|other| other.tip.pending.is_some()))
            .map(|(author, _)| author);
        let authors: HashSet<&VerifyingKey> = own_pending.chain(other_pending).collect();

        for author in authors {
            let others = snapshot
                .via_other_endpoint
                .get(author)
                .into_iter()
                .flatten()
                .filter(|other| other.tip.pending.is_some());
            let resolved = self
                .resolve_entries(author, None, snapshot.authors.get(author), others)
                .await?;
            // Only another bucket's pending ops: nothing of this bucket to settle.
            let (true, Some(tip)) = (resolved.had_pending, resolved.tip) else {
                continue;
            };
            guard.record(*author, tip, &resolved.absorbed).await?;
            settled = false;
        }

        let synced = *self
            .synced_tip_revision
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Ok(settled && snapshot.revision == synced)
    }

    /// Retrieve ranked pointers for `input`: every strong match and at most
    /// [`WEAK_MATCH_LIMIT`] weak ones, plus how many of those there were before
    /// `k` and the token budget. Pure index access — never the body.
    ///
    /// The [`SearchResult::total_matched`] count lets a caller tell whether the
    /// returned pointers are everything that matched or only the head of a larger
    /// result the `k`/budget cut off.
    ///
    /// # Errors
    ///
    /// Returns any error the index reports while searching (e.g. embedding the
    /// query text).
    pub fn recall(&self, input: RecallInput) -> Result<SearchResult, MemError> {
        self.recall_filtered(input, RecallFilter::default())
    }

    /// [`recall`](Self::recall) among the notes `filter` admits.
    ///
    /// # Errors
    ///
    /// As [`recall`](Self::recall).
    pub fn recall_filtered(
        &self,
        input: RecallInput,
        filter: RecallFilter,
    ) -> Result<SearchResult, MemError> {
        let query = Query {
            text: input.text,
            team: self.team.clone(),
            scope: RecallScope::Repo(input.repo),
            k: input.k,
            max_weak: WEAK_MATCH_LIMIT,
            filter,
            token_budget: input.token_budget,
            now: current_millis(),
        };
        let result = self.index.search(&query)?;
        // Feature 4: mark the surfaced notes as recalled, so a following `get` of
        // one is recognized as a USE signal and reinforces it. Best-effort under
        // the tracker lock (recover from poison); the guard never spans an `.await`.
        let now = Instant::now();
        let mut tracker = self
            .reinforce
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        prune_expired(&mut tracker.recalled, now, RECALL_USE_WINDOW);
        for pointer in &result.pointers {
            tracker.recalled.insert(pointer.note_id, now);
        }
        drop(tracker);
        Ok(result)
    }

    /// Rank `text` against every repository of this team, instead of one
    /// repository plus team-global as [`recall`](Self::recall) does.
    ///
    /// For local tooling that searches a whole vault (the dashboard). Agents keep
    /// the repo-scoped [`recall`](Self::recall), so a query never surfaces another
    /// repository's notes into their context.
    ///
    /// Unlike [`recall`](Self::recall), this does not mark the hits as recalled:
    /// a person browsing a vault is not an agent using a note, so a following
    /// [`get`](Self::get) appends no `Reinforce` op and moves no reuse count.
    ///
    /// # Errors
    ///
    /// Returns any error the index reports while searching (e.g. embedding the
    /// query text).
    pub fn recall_all_repos(&self, text: &str, k: usize) -> Result<SearchResult, MemError> {
        self.index.search(&Query {
            text: text.to_owned(),
            team: self.team.clone(),
            scope: RecallScope::AllRepos,
            k,
            // A person browsing filters this ranking themselves (by repository,
            // type or tag), so it must hold every match: capping the weak ones
            // here could leave a filtered view empty while matches exist.
            max_weak: usize::MAX,
            filter: RecallFilter::default(),
            token_budget: None,
            now: current_millis(),
        })
    }

    /// Enumerate every note in this machine's converged index, unranked.
    ///
    /// The browse/enumeration counterpart to [`recall`](Self::recall): `recall`
    /// ranks against a query, this returns the whole set in unspecified order for
    /// local tooling (the dashboard browse view). It reads the index as-is — the
    /// caller runs [`sync`](Self::sync) first if it wants teammates' latest notes
    /// folded in. Each [`IndexRecord`] carries the summary, never the body, so this
    /// is a safe local read; hydrate a body with [`get`](Self::get). Dense
    /// embeddings are stripped: they are an index-internal cache used by
    /// checkpoint persist, not part of the browse/report payload.
    ///
    /// # Errors
    ///
    /// Whatever the backing index reports; the in-memory index never errors.
    pub fn list_records(&self) -> Result<Vec<IndexRecord>, MemError> {
        self.index.all_records_without_embeddings()
    }

    /// [`list_records`](Self::list_records) narrowed to the notes of `repo` (its
    /// name compared without regard to ASCII case,
    /// [`repo_scope_visible`](crate::index::repo_scope_visible)) and team-global
    /// ones, cloning only those: what the brief and the edit hook's path notes
    /// for `repo` read.
    ///
    /// # Errors
    ///
    /// Whatever the backing index reports; the in-memory index never errors.
    pub fn list_records_in_repo(
        &self,
        repo: &crate::domain::RepoScope,
    ) -> Result<Vec<IndexRecord>, MemError> {
        self.index.records_in_repo_scope(repo)
    }

    /// The spellings under which notes of the repository `repo` are stored,
    /// compared without regard to ASCII case. See
    /// [`MemoryIndex::repo_spellings`](crate::MemoryIndex::repo_spellings).
    ///
    /// # Errors
    ///
    /// Whatever the backing index reports; the in-memory index never errors.
    pub fn repo_spellings(&self, repo: &crate::domain::RepoScope) -> Result<Vec<String>, MemError> {
        self.index.repo_spellings(repo)
    }

    /// Number of currently indexed notes, without cloning records or embeddings.
    ///
    /// # Errors
    ///
    /// Whatever the backing index reports; the in-memory index never errors.
    pub fn indexed_count(&self) -> Result<usize, MemError> {
        self.index.len()
    }

    /// Incoming typed relations targeting `id` (plus mutual `Contradicts`
    /// outgoing from `id`) within this store's team, without cloning the corpus.
    ///
    /// # Errors
    ///
    /// Whatever the backing index reports; the in-memory index never errors.
    pub fn incoming_relations_for(
        &self,
        id: NoteId,
    ) -> Result<Vec<crate::index::PointerRelation>, MemError> {
        self.index.incoming_relations_for(&self.team, id)
    }

    /// [`hydrate`](Self::hydrate) the note behind `id`, then count the read as a
    /// use of a recently recalled note ([`reinforce_use`](Self::reinforce_use)).
    ///
    /// The reinforcement can append a signed op: it takes the writer lock and
    /// waits for the PUTs. A read-only session, or one that must not wait for a
    /// write, calls `hydrate` and decides on reinforcement itself.
    ///
    /// # Errors
    ///
    /// Whatever [`hydrate`](Self::hydrate) reports; reinforcement never fails
    /// the read.
    pub async fn get(&self, id: NoteId) -> Result<Note, MemError> {
        let note = self.hydrate(id).await?;
        self.reinforce_use(id).await;
        Ok(note)
    }

    /// Where `id` is, unless it is redacted. The index still locates a redacted
    /// note until its scrub succeeds, for the retry; nothing else may use that.
    fn locate_live(&self, id: NoteId) -> Result<Option<Located>, MemError> {
        let located = self.index.locate(id)?;
        Ok(if self.index.is_redacted(id)? {
            None
        } else {
            located
        })
    }

    /// Fetch a version of note `id`, refusing and uncaching it when the note was
    /// redacted by the time it arrived.
    ///
    /// Checked after the fetch: a redaction marks the note before it clears the
    /// caches, so a fetch it overtook is either seen here or cleared there.
    pub(super) async fn fetch_note_blob(
        &self,
        id: NoteId,
        object_key: &str,
    ) -> Result<Vec<u8>, MemError> {
        let ciphertext = self
            .blob
            .get_capped(object_key, super::MAX_NOTE_BLOB_BYTES)
            .await?;
        if self.index.is_redacted(id)? {
            self.blob.evict_cache(object_key).await;
            return Err(MemError::NotFound { id: id.to_string() });
        }
        Ok(ciphertext)
    }

    /// Hydrate the full [`Note`] behind `id`: locate, fetch, verify, decrypt.
    ///
    /// Writes nothing: no op, no lock, unlike [`get`](Self::get).
    ///
    /// # Errors
    ///
    /// Returns [`MemError::NotFound`] if `id` is not indexed,
    /// [`MemError::KeyUnavailable`] if the note's key epoch is not in this store's
    /// key-ring (this member was never provisioned that epoch), including a note
    /// the last sync left out of the index for that reason,
    /// [`MemError::Integrity`] if the fetched ciphertext does not match the
    /// indexed content hash, or the last sync left the note out because its
    /// ciphertext failed a check, [`MemError::Crypto`] if decryption or UTF-8
    /// decoding fails, or [`MemError::Serialize`] if the decrypted JSON is not a
    /// valid note.
    ///
    /// Unlike [`MemoryStore::sync`], which *skips* a note whose epoch key is absent
    /// (a member missing one old epoch must still index the rest), `get` *errors*:
    /// the caller asked for this specific note and cannot be served it.
    pub async fn hydrate(&self, id: NoteId) -> Result<Note, MemError> {
        self.hydrate_with_version(id).await.map(|(note, _)| note)
    }

    /// Hydrate `id` together with the exact verified content hash (`cid`) of
    /// the revision that was fetched and opened.
    ///
    /// Returning `(Note, Blake3Hash)` from one lookup eliminates the TOCTOU
    /// between reading the body and reporting `version` for compare-and-swap
    /// edits when another session or background sync updates `id` concurrently.
    ///
    /// # Errors
    ///
    /// Identical to [`hydrate`](Self::hydrate).
    pub async fn hydrate_with_version(&self, id: NoteId) -> Result<(Note, Blake3Hash), MemError> {
        let Some(located) = self.locate_live(id)? else {
            // A note the last sync left out because its ciphertext was bad, or
            // because this process holds no key for its epoch, exists; calling it
            // "not found" would invite re-creating it.
            let undecodable = self
                .undecodable
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&id)
                .copied();
            if let Some(reason) = undecodable {
                return Err(MemError::Integrity {
                    id: id.to_string(),
                    reason,
                });
            }
            let keyless = self
                .keyless
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&id)
                .copied();
            return Err(match keyless {
                Some(epoch) => MemError::KeyUnavailable { epoch },
                None => MemError::NotFound { id: id.to_string() },
            });
        };
        // Select the note's epoch key before fetching: a missing epoch is a clear,
        // immediate error and there is no point pulling the blob we cannot open.
        let key = self.key_for_epoch(located.key_epoch)?;
        let ciphertext = self.fetch_note_blob(id, &located.object_key).await?;

        // Integrity gate before decryption: if the stored object was corrupted
        // or a different object was swapped under this key, its hash will not
        // match the cid the index recorded at write time. Reject it here so a
        // mismatch surfaces as a clear storage error instead of an opaque AEAD
        // failure — or, worse, a successful decrypt of a substituted ciphertext
        // under the shared team key.
        if content_hash(&ciphertext) != located.cid {
            self.blob.evict_cache(&located.object_key).await;
            return Err(MemError::Integrity {
                id: id.to_string(),
                reason: IntegrityFailure::HashMismatch,
            });
        }

        // The object key is passed as AEAD associated data: if these bytes were
        // relocated from another key, authentication fails here even though the
        // content hash matched, because the key the bytes were fetched from is
        // not the key they were sealed under.
        //
        // Only the hash mismatch above evicts the cached copy. Past it the bytes
        // are exactly the ones the signed op names, so a fresh GET returns the
        // same bytes and any failure below (an AEAD failure, which is also what
        // a wrong or stale epoch key produces, or a body that does not decode
        // or bind) would recur; evicting would only re-download it every time.
        let plaintext = open(&key, &ciphertext, located.object_key.as_bytes())?;
        let Ok(json) = std::str::from_utf8(&plaintext) else {
            return Err(MemError::Crypto);
        };
        let note = Note::from_json(json)?;
        // Bind the opened body to the lookup: a well-formed seal of a DIFFERENT
        // note (or team/repo) under this object key must not be returned as `id`.
        // Detail-free `Crypto` matches the rest of this surface.
        if !note_matches_object(&note, id, &self.team, &located.object_key) {
            return Err(MemError::Crypto);
        }
        // The indexed author was bound to the signer of the content op at
        // ingest (`decode_pointer`, the checkpoint cross-check, or this
        // process's own write), so a body naming someone else is not the
        // revision the index vouches for. An index that keeps no records
        // (`get_record` answers `None`) has nothing to compare against.
        let indexed_author = self
            .index
            .get_record(id)?
            .filter(|record| record.object_key == located.object_key)
            .map(|record| record.author);
        if indexed_author.is_some_and(|author| author != note.author) {
            return Err(MemError::Crypto);
        }
        Ok((note, located.cid))
    }

    /// Best-effort reinforcement of a note opened after a recent recall (Feature 4).
    ///
    /// Emits a signed [`OpKind::Reinforce`] at most once per note per
    /// `REINFORCE_RATE_LIMIT`, only when a `recall` within
    /// `RECALL_USE_WINDOW` surfaced the note, and not when this author is
    /// already counted and the note was reinforced within
    /// `REINFORCE_COALESCE_WINDOW`. Any append failure is logged at
    /// debug and swallowed: reinforcement is a convergent side signal, never a
    /// reason to fail the caller's `get`. The op is idempotent under convergence
    /// (a duplicate folds into the same distinct-author set), so a dropped append
    /// self-heals on the next qualifying use.
    ///
    /// Call it after a successful [`hydrate`](Self::hydrate) of `id`: a failed
    /// read is not a use.
    pub async fn reinforce_use(&self, id: NoteId) {
        if self.reinforcement_would_change_nothing(id) || !self.reinforce_qualifies(id) {
            return;
        }
        if let Err(err) = self.append_reinforce(id).await {
            tracing::debug!(error = %err, note_id = %id, "reinforce append failed (non-fatal)");
            // Give the rate-limit slot back: `reinforce_qualifies` claims it under
            // the lock BEFORE the append (so concurrent gets cannot double-emit),
            // but a slot held for an op that never landed would make the next
            // qualifying use wait out the whole window — the opposite of the
            // "self-heals on the next qualifying use" contract above. The remove
            // is unconditional: in the (pathological) interleaving where this
            // failed append outlived the whole window and a NEWER attempt re-took
            // the slot, releasing that newer slot costs at most one extra
            // Reinforce op, which folds idempotently into the distinct-author set.
            self.reinforce
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .reinforced
                .remove(&id);
        }
    }

    /// Whether this author is already counted among `id`'s reinforcers and the
    /// note was reinforced within [`REINFORCE_COALESCE_WINDOW`], so one more
    /// `Reinforce` op would move neither the boost nor, meaningfully, recency.
    ///
    /// A last reinforcement dated in the future of this machine's clock (a
    /// teammate's clock running ahead, or a forged ULID) also counts as
    /// recent. The convergent value is an absorbing maximum, so while that op
    /// stands no honest op can move `last_reinforced`, and ranking ignores a
    /// future value whatever is appended: one more op changes nothing there
    /// either. Not suppressing it was tried and gave such a note one new op
    /// per session until real time caught up, the growth this check removes.
    ///
    /// An index error counts as "would change something": at worst one extra
    /// op, which convergence folds into the same set.
    fn reinforcement_would_change_nothing(&self, id: NoteId) -> bool {
        let Ok(Some(last)) = self.index.last_reinforced_with(id, &self.author) else {
            return false;
        };
        let age = current_millis()
            .as_millis()
            .saturating_sub(last.as_millis());
        let window = i64::try_from(REINFORCE_COALESCE_WINDOW.as_millis()).unwrap_or(i64::MAX);
        age < window
    }

    /// Decide, under the tracker lock, whether to emit a `Reinforce` for `id`, and
    /// if so record it so the rate limit holds. Returns `true` at most once per note
    /// per [`REINFORCE_RATE_LIMIT`], and only when a recent recall surfaced `id`.
    ///
    /// The guard is taken and DROPPED here, before [`reinforce_use`](Self::reinforce_use) awaits the
    /// append, so the tracker lock never spans an `.await`.
    fn reinforce_qualifies(&self, id: NoteId) -> bool {
        let now = Instant::now();
        let mut tracker = self
            .reinforce
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        prune_expired(&mut tracker.recalled, now, RECALL_USE_WINDOW);
        prune_expired(&mut tracker.reinforced, now, REINFORCE_RATE_LIMIT);

        // Only a note a recent recall surfaced is a use signal — a bare by-id `get`
        // with no preceding recall does not reinforce.
        if !tracker.recalled.contains_key(&id) {
            return false;
        }

        // Rate limit: at most one reinforce per note per window from this machine.
        if tracker.reinforced.contains_key(&id) {
            return false;
        }

        tracker.reinforced.insert(id, now);
        true
    }

    /// Append a signed [`OpKind::Reinforce`] naming `id`, mirroring [`Self::relate`]'s
    /// blob-less op path: the op carries `id`'s current object coordinates so the
    /// signed frame is complete, but writes no new blob.
    ///
    /// # Errors
    ///
    /// [`MemError::NotFound`] if `id` is not indexed; otherwise whatever
    /// [`Self::mint_and_append`] reports (serialize / storage).
    async fn append_reinforce(&self, id: NoteId) -> Result<(), MemError> {
        let located = self
            .locate_live(id)?
            .ok_or_else(|| MemError::NotFound { id: id.to_string() })?;

        let Appended { op, .. } = self
            .mint_and_append(
                Ulid::new(),
                OpKind::Reinforce,
                OpTarget {
                    note_id: id,
                    object_key: located.object_key,
                    cid: located.cid,
                    key_epoch: located.key_epoch,
                },
            )
            .await?;

        self.schedule_anchor(op.hash(), op.lamport).await;
        Ok(())
    }

    /// The current content version (ciphertext `cid`) of `id` in this machine's
    /// converged index — the token an agent reads here (or alongside `get`) and
    /// passes back to [`edit_with_precondition`](Self::edit_with_precondition) for
    /// a compare-and-swap.
    ///
    /// # Errors
    ///
    /// [`MemError::NotFound`] if `id` is not indexed (never seen, forgotten, or
    /// redacted on this machine); whatever the index reports on lookup.
    pub fn current_version(&self, id: NoteId) -> Result<Blake3Hash, MemError> {
        Ok(self
            .locate_live(id)?
            .ok_or_else(|| MemError::NotFound { id: id.to_string() })?
            .cid)
    }

    /// The authors who signed a content op (`Remember` or `Edit`) of
    /// `note_id` in the verified op log, for a caller deciding whether a note
    /// holds only its own writing. `None` when the read quarantined any
    /// author's chain: the ops it dropped could include one of this note's.
    ///
    /// One op-log read (a listing, then only the ops this process has not
    /// verified before): no anchor record, manifest or proof is read, unlike
    /// [`history`](Self::history).
    ///
    /// # Errors
    ///
    /// Whatever [`OpLogStore::read_all`](crate::OpLogStore::read_all) reports.
    pub async fn content_authors(
        &self,
        note_id: NoteId,
    ) -> Result<Option<BTreeSet<crate::domain::Ss58>>, MemError> {
        let (ops, quarantined) = self.oplog.read_all_reporting_quarantine(&self.team).await?;
        if !quarantined.is_empty() {
            return Ok(None);
        }
        Ok(Some(
            ops.iter()
                .filter(|op| {
                    op.note_id == note_id && matches!(op.kind, OpKind::Remember | OpKind::Edit)
                })
                .map(|op| op.author.clone())
                .collect(),
        ))
    }

    /// Tombstone `note_id`: append a signed `Forget` op, then drop it from the
    /// local index so `recall` stops surfacing it.
    ///
    /// The op carries the note's *current* object key and content hash, looked up
    /// from the index ([`MemoryIndex::locate`](crate::MemoryIndex::locate)). Convergence reads only the op's
    /// kind to decide the tombstone, but stamping the real coordinates keeps every
    /// op a faithful record of the blob it acted on. A note the index no longer
    /// holds (its ciphertext is gone because a teammate redacted it, say, or
    /// this machine has not synced it yet) is found in the op-log instead, from
    /// its newest op, so it can still be retired (the owner retiring a redacted
    /// taste profile, for one). That costs one full verified read of the
    /// op-log per id the index does not know. Forgetting a note no op names is
    /// [`MemError::NotFound`].
    ///
    /// # Ordering
    ///
    /// `oplog.append` → `index.remove_at`: the forget is durable in the shared
    /// log before it is hidden locally, so a crash cannot hide a note whose
    /// tombstone was never recorded (which `sync` would then resurrect).
    ///
    /// `remove_at` (not the plain `remove`) records the `Forget` op's own
    /// `(lamport, object_key)` as a removal watermark, so a concurrent sync
    /// whose view was captured before this call — and whose `retain`/
    /// `upsert_batch` finish after it — cannot resurrect the note (see
    /// [`crate::index::MemoryIndex::remove_at`]).
    ///
    /// # Errors
    ///
    /// [`MemError::NotFound`] if neither the index nor the op-log knows `note_id`;
    /// [`MemError::Serialize`] / [`MemError::Storage`] if the op cannot be encoded
    /// or appended, or the op-log cannot be read; or whatever the index reports on
    /// remove.
    pub async fn forget(&self, note_id: NoteId) -> Result<Written<()>, MemError> {
        let target = if let Some(located) = self.index.locate(note_id)? {
            OpTarget {
                note_id,
                object_key: located.object_key,
                cid: located.cid,
                key_epoch: located.key_epoch,
            }
        } else {
            let (ops, _) = self.read_and_filter().await?;
            // The newest op by convergence order: the effective Lamport value,
            // which the author's own chain bounds, not the value it signed.
            ops.iter_effective()
                .filter(|(op, _)| op.note_id == note_id)
                .max_by_key(|(op, eff)| (*eff, *op.hash().as_bytes()))
                .map(|(op, _)| OpTarget {
                    note_id,
                    object_key: op.object_key.clone(),
                    cid: op.cid,
                    key_epoch: op.key_epoch,
                })
                .ok_or_else(|| MemError::NotFound {
                    id: note_id.to_string(),
                })?
        };

        let Appended { op, degraded } = self
            .mint_and_append(Ulid::new(), OpKind::Forget, target)
            .await?;

        self.index.remove_at(note_id, op.lamport, &op.object_key)?;
        self.schedule_anchor(op.hash(), op.lamport).await;

        Ok(Written {
            value: (),
            degraded,
        })
    }

    /// Permanently scrub `note_id`'s content: append a signed `Redact` op, delete
    /// every ciphertext version it has, then drop it from the local index.
    ///
    /// The irreversible counterpart to [`forget`](Self::forget). `forget` only
    /// tombstones — the blob stays for the audit trail; `redact` additionally
    /// deletes the blob, so the body can never be recovered. Use it for a leaked
    /// secret, PII, or a deletion request. The signed op (and its anchored Merkle
    /// leaf) survive, so the redaction itself stays provable in `history`
    /// ([`NoteHistory::redacted`](super::NoteHistory::redacted)); convergence makes a redacted note absorbing —
    /// no later op resurrects it.
    ///
    /// # Ordering
    ///
    /// `oplog.append` → `index.mark_redacted` → `blob.delete(...)` →
    /// `index.redact_at`, INVERTING
    /// `remember`/`edit` (which write the blob before the op). The op's job is to
    /// *hide*, so it lands first and is durable even if scrubbing is interrupted.
    /// Every read stops returning the note at once, but the index keeps its location
    /// until the scrub succeeds, and the outcome is propagated: a scrub failure
    /// returns an error with the note still locatable, so `redact` is genuinely
    /// re-runnable and never reports a deletion that did not happen. There is no
    /// background sweep — an un-propagated failure would leave ciphertext the log
    /// claims is gone, decryptable by any team-key holder. The op is queued for
    /// anchoring either way.
    ///
    /// Re-runnable even across a sync boundary: if a first `redact` appended the
    /// durable `Redact` op, its scrub failed, and a later sync then converged that
    /// op and dropped the note from the local index, a retry can no longer `locate`
    /// it — so it confirms that converged `Redact` op exists (see
    /// `redacted_note_object_key`) and scrubs every surviving version. Without this, the surviving ciphertext would be unreclaimable
    /// forever, since gc keeps any op-named blob and the cache purge is local-only.
    ///
    /// `redact_at` (not the plain `remove`) records the `Redact` op's own
    /// `(lamport, object_key)` as a removal watermark, so a concurrent sync
    /// whose view was captured before this call — and whose `retain`/
    /// `upsert_batch` finish after it — cannot resurrect the note (see
    /// [`crate::index::MemoryIndex::redact_at`]).
    ///
    /// Caveat: scrubbing lists the team's keyspace on the shared store and keeps
    /// the keys of this note under any repo segment, so it covers every version
    /// present when the list runs — including a straggler an
    /// unsynced machine already uploaded, which the earlier op-log scan missed.
    /// The residual is only a blob written *after* that list returns; the note
    /// still converges redacted (so it never surfaces), and a re-run scrubs the
    /// straggler.
    ///
    /// Scope of the scrub: it reclaims the note's BODY ciphertext (the sealed
    /// blobs). A note's `summary`, however, is also sealed into any
    /// [`IndexSnapshot`](super::IndexSnapshot) envelope taken while the note was live, and redaction does
    /// NOT rewrite those envelopes — so a secret placed in the *summary* can
    /// survive inside an existing snapshot until it is pruned or superseded. Put
    /// secrets in the body, not the summary; purging snapshot envelopes on redact
    /// is future work.
    ///
    /// # Errors
    ///
    /// [`MemError::NotFound`] if `note_id` is neither in the local index nor named
    /// by a converged `Redact` op in the durable log (a note this machine has never
    /// seen); [`MemError::Serialize`] / [`MemError::Storage`] if the op cannot be
    /// encoded or appended; a [`BlobStore::delete`](super::BlobStore::delete) error if any ciphertext version
    /// could not be scrubbed (the note stays reclaimable for a re-run); or whatever
    /// the index reports on remove.
    pub async fn redact(&self, note_id: NoteId) -> Result<Written<()>, MemError> {
        let Some(located) = self.index.locate(note_id)? else {
            // The note is not in the LOCAL index. This is the retry path for the
            // dead-end where a first `redact` appended the (durable, converge-hiding)
            // `Redact` op but its scrub failed, and a later sync then converged that
            // op and dropped the note from the index — after which `locate` can never
            // find it again and the surviving, team-key-decryptable ciphertext would
            // be unreclaimable forever (gc keeps any op-named blob; the cache purge
            // is local-only). Recover by finding the note's OWN converged `Redact` op
            // in the durable log: if present, the hide is already durable, so RETRY
            // the (idempotent) scrub of every surviving version. Requiring a `Redact`
            // op is the safety gate — a note merely unknown to this machine (never
            // redacted, e.g. a teammate's note not yet synced here) still returns
            // `NotFound`, so a live note is never scrubbed without first being hidden.
            //
            // Cheap gate FIRST: the retry exists solely to reclaim SURVIVING
            // ciphertext, and one keys-only LIST answers "does any blob for this
            // note exist" without fetching or verifying a single op. A mistyped or
            // unknown id (the common miss) therefore costs one listing, not an
            // O(full-log) network + signature pass — which any MCP caller could
            // otherwise trigger at will as an amplification lever. A note whose
            // blobs are already fully scrubbed lands here too: nothing remains to
            // reclaim, and `NotFound` matches what the pre-recovery code reported.
            let surviving_keys = self.note_version_keys(note_id).await?;
            if surviving_keys.is_empty() {
                return Err(MemError::NotFound {
                    id: note_id.to_string(),
                });
            }
            // Confirm a verified `Redact` op exists for `note_id` before
            // scrubbing surviving blobs.
            let _ = self
                .redacted_note_object_key(note_id)
                .await?
                .ok_or_else(|| MemError::NotFound {
                    id: note_id.to_string(),
                })?;
            self.scrub_keys(&surviving_keys).await?;
            self.checkpoints.drop_disk_copy().await;
            return Ok(Written {
                value: (),
                degraded: Vec::new(),
            });
        };
        let appended = self
            .mint_and_append(
                Ulid::new(),
                OpKind::Redact,
                OpTarget {
                    note_id,
                    object_key: located.object_key.clone(),
                    cid: located.cid,
                    key_epoch: located.key_epoch,
                },
            )
            .await;
        // An unconfirmed op may be in the log, and the next write completes it if
        // not, so it hides the note here like a confirmed one.
        if matches!(appended, Ok(_) | Err(MemError::WriteOutcomeUnknown { .. })) {
            self.hide_redacted(note_id, &located.object_key).await?;
        }
        let Appended { op, degraded } = appended?;
        // A failure is propagated, never reported as a deletion that did not
        // happen. The `Redact` op above has already converge-hidden the note, so the
        // hide is durable regardless of whether the scrub completes.
        let scrubbed = self.scrub_note_versions(note_id).await;
        if scrubbed.is_ok() {
            self.index.redact_at(note_id, op.lamport, &op.object_key)?;
        }
        // Whatever the scrub did, the op is in the log and needs its proof. Last,
        // because a full batch can wait on chain finality.
        self.schedule_anchor(op.hash(), op.lamport).await;
        scrubbed?;
        Ok(Written {
            value: (),
            degraded,
        })
    }

    /// Hide `note_id` from every read on this machine and drop the local copies of
    /// it, before its scrub: a failed scrub (one that can't even list the note's
    /// versions, say) must leave none behind.
    ///
    /// `locate` still finds it, for a retry right after a failed scrub; once a
    /// sync runs, `retain` drops it from there too, and a retry takes the op-log
    /// recovery path at the top of [`redact`](Self::redact) instead.
    async fn hide_redacted(&self, note_id: NoteId, object_key: &str) -> Result<(), MemError> {
        self.index.mark_redacted(note_id)?;
        self.blob.evict_cache(object_key).await;
        self.checkpoints.drop_disk_copy().await;
        Ok(())
    }

    /// Assert a directed link from `from` to `to` by appending a signed
    /// `Link { to }` op.
    ///
    /// Links feed convergence and the history/graph view, *not* recall ranking,
    /// so there is no index change here — the link surfaces through
    /// [`MemoryStore::history`], which reads the converged link set
    /// ([`NoteHistory::links`](super::NoteHistory::links)). The op is stamped with `from`'s current object
    /// key and content hash (from the index); `from` must therefore be a note this
    /// machine knows, else [`MemError::NotFound`].
    ///
    /// # Errors
    ///
    /// [`MemError::Malformed`] if `from == to`; [`MemError::NotFound`] if `from`
    /// is not indexed; [`MemError::Serialize`] / [`MemError::Storage`] if the op
    /// cannot be encoded or appended.
    pub async fn link(&self, from: NoteId, to: NoteId) -> Result<(), MemError> {
        self.relate(from, to, LinkRel::Related)
            .await
            .map(|written| written.value)
    }

    /// Assert a TYPED relationship from `from` to `to` — the note `from` supersedes
    /// / duplicates / contradicts / refines `to` (or, for [`LinkRel::Related`], a
    /// plain link).
    ///
    /// A `Supersedes`/`Duplicates` relation is what demotes `to` in recall: the
    /// superseded note is still returned and tagged `[superseded by from]`, never
    /// dropped, so the decision trail stays auditable. The relation is
    /// source-stamped on `from` (the op's `note_id`), which is where converge
    /// groups it; recall inverts it at query time. Self-links (`from == to`) are
    /// refused so a note can never self-demote.
    ///
    /// [`LinkRel::Related`] emits the legacy [`OpKind::Link`] op (byte-identical to
    /// pre-typed-relation writes); every other relation emits [`OpKind::Relate`].
    /// The op is stamped with `from`'s current object key and content hash, so
    /// `from` must be a note this machine knows, else [`MemError::NotFound`].
    ///
    /// # Errors
    ///
    /// [`MemError::Malformed`] if `from == to`; [`MemError::NotFound`] if `from`
    /// is not indexed; [`MemError::Serialize`] / [`MemError::Storage`] if the op
    /// cannot be encoded or appended.
    pub async fn relate(
        &self,
        from: NoteId,
        to: NoteId,
        rel: LinkRel,
    ) -> Result<Written<()>, MemError> {
        if from == to {
            return Err(MemError::Malformed(
                "cannot link a note to itself".to_owned(),
            ));
        }
        let located = self.locate_live(from)?.ok_or_else(|| MemError::NotFound {
            id: from.to_string(),
        })?;

        // A plain relation keeps emitting `Link` so its signed bytes match every
        // pre-typed-relation op; a typed relation uses the new `Relate` variant.
        let kind = if rel == LinkRel::Related {
            OpKind::Link { to }
        } else {
            OpKind::Relate { to, rel }
        };

        let Appended { op, degraded } = self
            .mint_and_append(
                Ulid::new(),
                kind,
                OpTarget {
                    note_id: from,
                    object_key: located.object_key,
                    cid: located.cid,
                    key_epoch: located.key_epoch,
                },
            )
            .await?;

        // Recall demotes a superseded note through the relations in the index,
        // which only a sync used to fill, so the new relation had no effect until
        // the next refresh or restart. This op is the newest for its target, so it
        // is what convergence will pick.
        if rel != LinkRel::Related {
            self.index.set_relation(from, TypedLink { to, rel })?;
        }

        self.schedule_anchor(op.hash(), op.lamport).await;
        Ok(Written {
            value: (),
            degraded,
        })
    }
}

/// Drop entries older than `window` from a note→instant recency map, in place.
///
/// `saturating_duration_since` (not `duration_since`) so an entry stamped after
/// `now` — which a monotonic `Instant` should never produce, but the saturating
/// form is total regardless — reads as age zero rather than panicking.
fn prune_expired(map: &mut BTreeMap<NoteId, Instant>, now: Instant, window: Duration) {
    map.retain(|_, at| now.saturating_duration_since(*at) < window);
}

/// Reject a `summary` that is not a single, non-blank line within
/// [`MAX_SUMMARY_CHARS`] Unicode scalar values.
///
/// The boundary-validation point for `remember`/`edit`: a summary is validated
/// once here, at ingestion, so every downstream consumer — both recall legs and
/// the brief renderer — can trust its shape. A summary is malformed three ways,
/// each a silent product bug if admitted:
///
/// - **Blank** (empty, or only whitespace, `U+200C` ZWNJ and `U+200D` ZWJ, see
///   [`is_blank`]): it carries no lexical signal, so the
///   note is unrecallable by keyword, and it renders as an empty line — a note
///   that costs a write yet can never be found or read meaningfully.
/// - **Multi-line / control / disallowed format characters**: the summary is
///   spliced verbatim into a one-line markdown list item by
///   [`render_brief`](crate::brief::render_brief) (`- {summary}`) and shown as
///   one line by every `recall` client, so an embedded line break fractures that
///   list or lets a summary start a line of its own, control characters corrupt
///   single-line display, and invisible or bidirectional format characters can
///   spoof text or smuggle invisible prompt instructions. Refused via
///   [`breaks_a_line`]: `char::is_control` (`Cc`), the line and paragraph
///   separators `U+2028` and `U+2029` (`Zl` and `Zp`), and
///   [`is_disallowed_format_char`](crate::is_disallowed_format_char) (while
///   preserving `U+200C` ZWNJ and `U+200D` ZWJ). Multi-line detail belongs in
///   the body, which is free-form.
/// - **Over-length**: counted in scalar values (`chars().count()`), not bytes,
///   so the cap means the same for ASCII and multibyte prose rather than
///   rejecting a short line of non-ASCII text (see [`MAX_SUMMARY_CHARS`] for why
///   an unbounded summary is a silent recall bug).
///
/// # Errors
///
/// [`MemError::Malformed`] — bad input the caller should fix, never retry — for
/// any of the three, with a message naming which rule failed and how to fix it.
#[doc(hidden)]
pub fn validate_summary(summary: &str) -> Result<(), MemError> {
    if is_blank(summary) {
        return Err(MemError::Malformed(
            "summary is blank; a note's summary is its one-line, recallable fact — put it here and any longer detail in the body".to_owned(),
        ));
    }
    if let Some(forbidden) = summary.chars().find(|&c| breaks_a_line(c)) {
        return Err(MemError::Malformed(format!(
            "summary contains U+{:04X}, a control, line-separator, or invisible format character; remove it (the summary must be one line of visible text — put multi-line detail in the body)",
            forbidden as u32
        )));
    }
    let len = summary.chars().count();
    if len > MAX_SUMMARY_CHARS {
        return Err(MemError::Malformed(format!(
            "summary is {len} characters; the maximum is {MAX_SUMMARY_CHARS} (it is a one-line summary — put detail in the body)"
        )));
    }
    Ok(())
}

/// Whether `summary` is within every [`validate_summary`] rule but the
/// refused characters: not blank and not over length once they are left out.
/// `edit` defers such a summary until it knows whether it is the stored one.
fn refused_only_for_characters(summary: &str) -> bool {
    let visible: String = summary.chars().filter(|&c| !breaks_a_line(c)).collect();
    !is_blank(&visible) && summary.chars().count() <= MAX_SUMMARY_CHARS
}

/// Whether `c` is refused in a note summary or tag: a control character, a
/// Unicode line or paragraph separator (`U+2028`, `U+2029`), or a disallowed
/// invisible/bidirectional format character
/// ([`crate::is_disallowed_format_char`], which preserves `U+200C` ZWNJ and
/// `U+200D` ZWJ). A caller that builds a summary from foreign text drops these
/// first, or the note is refused.
#[must_use]
pub fn breaks_a_line(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{2028}' | '\u{2029}')
        || crate::brief::is_disallowed_format_char(c)
}

/// Whether `text` shows nothing: empty, or only whitespace and the two joiners
/// [`breaks_a_line`] allows (`U+200C` ZWNJ, `U+200D` ZWJ). They are valid only
/// between visible characters, and `str::trim` does not remove them.
fn is_blank(text: &str) -> bool {
    text.chars()
        .all(|c| c.is_whitespace() || matches!(c, '\u{200C}' | '\u{200D}'))
}

/// Reject a note `body` longer than [`MAX_BODY_CHARS`] Unicode scalar values.
///
/// The body is free-form and may be empty or multi-line (unlike the one-line
/// [`validate_summary`]), so this caps only its length — bounding a
/// resource-exhaustion vector where one write would durably persist an arbitrarily
/// large blob. Counted in scalar values, not bytes.
///
/// # Errors
///
/// [`MemError::Malformed`] when the body exceeds the cap.
pub(super) fn validate_body(body: &str) -> Result<(), MemError> {
    let len = body.chars().count();
    if len > MAX_BODY_CHARS {
        return Err(MemError::Malformed(format!(
            "body is {len} characters; the maximum is {MAX_BODY_CHARS} (a note body holds one fact's detail — split a document across linked notes)"
        )));
    }
    Ok(())
}

/// Reject a `tags` set with more than [`MAX_TAGS`] entries, any blank tag, any
/// tag containing a character rejected by [`breaks_a_line`], or any tag longer
/// than [`MAX_TAG_CHARS`] Unicode scalar values.
///
/// Tags are pinned in every machine's in-memory index and rendered inline in
/// recall pointers and briefs, so control characters, line breaks, and Unicode
/// Bidi/Tag format characters are rejected alongside blank and oversized tags.
///
/// # Errors
///
/// [`MemError::Malformed`] when the set is over-large or any tag is blank,
/// contains a forbidden character, or exceeds [`MAX_TAG_CHARS`].
pub(super) fn validate_tags(tags: &BTreeSet<String>) -> Result<(), MemError> {
    if tags.len() > MAX_TAGS {
        return Err(MemError::Malformed(format!(
            "note has {} tags; the maximum is {MAX_TAGS}",
            tags.len()
        )));
    }
    for tag in tags {
        if is_blank(tag) {
            return Err(MemError::Malformed(
                "a tag is blank; every tag must contain visible text".to_owned(),
            ));
        }
        if let Some(forbidden) = tag.chars().find(|&c| breaks_a_line(c)) {
            return Err(MemError::Malformed(format!(
                "tag {:?} contains U+{:04X}, a control, line-separator, or invisible format character; remove it (tags must be single-line printable labels)",
                tag.chars()
                    .filter(|&c| !breaks_a_line(c))
                    .collect::<String>(),
                forbidden as u32
            )));
        }
        let len = tag.chars().count();
        if len > MAX_TAG_CHARS {
            return Err(MemError::Malformed(format!(
                "a tag is {len} characters; the maximum per tag is {MAX_TAG_CHARS}"
            )));
        }
    }
    Ok(())
}

/// Whether an opened note body is the note the caller asked for, under the
/// object key it was fetched from.
///
/// `id` and `team` must match the lookup; `scope.repo` must match the repo
/// segment of `object_key` (the same bind `snapshot_body_disagreement`
/// applies). A custom writer can seal a well-formed `Note` whose JSON
/// disagrees with the key; without this check `get` would return that body
/// and `decode_pointer` would index it into the wrong repo.
pub(super) fn note_matches_object(
    note: &Note,
    expected_id: NoteId,
    expected_team: &str,
    object_key: &str,
) -> bool {
    if note.id != expected_id || note.scope.team != expected_team {
        return false;
    }
    match parse_object_key(object_key) {
        Ok((scope, parsed_id, _)) => scope == note.scope && parsed_id == expected_id,
        Err(_) => false,
    }
}

/// [`validate_body`]/[`validate_tags`] bound the LOCAL write path, but a note
/// arriving via `sync`/convergence was authored by a teammate (or an older/hostile
/// binary) that may not have — and its summary and tags land in THIS machine's
/// index. Clamping here caps the index's memory growth from an untrusted-remote
/// note (the body is not indexed — it stays only in the blob, whose size is
/// inherent once a teammate has uploaded it). This is a local, deterministic safety
/// clamp on what recall ranks/displays for such a note; it never mutates the
/// durable op or blob, and a within-caps note is returned unchanged.
///
/// The characters [`breaks_a_line`] refuses on a local write are dealt with
/// here too, once, by [`single_line`](crate::brief::single_line): format
/// characters are dropped and line breaks become spaces. Every consumer of the
/// index (recall, the brief, path notes, `garden`) then gets text that cannot
/// start a line of its own or carry invisible instructions, without each
/// renderer having to remember to clean it.
pub(super) fn bound_index_fields(
    summary: &str,
    tags: BTreeSet<String>,
) -> (String, BTreeSet<String>) {
    // Cleaned and cut in one pass: the summary is untrusted and may be as
    // large as a note blob, so it is never copied whole first.
    let summary = crate::brief::single_line_chars(summary)
        .take(MAX_SUMMARY_CHARS)
        .collect();
    let tags = tags
        .into_iter()
        .take(MAX_TAGS)
        .map(|tag| {
            crate::brief::single_line_chars(&tag)
                .take(MAX_TAG_CHARS)
                .collect()
        })
        .collect();
    (summary, tags)
}

/// Whether [`bound_index_fields`] would return `summary` and `tags` unchanged.
/// Reads at most one character past each length bound, so the cost does not
/// grow with an oversized input.
pub(super) fn within_index_bounds(summary: &str, tags: &BTreeSet<String>) -> bool {
    let clean = |text: &str| {
        text.chars()
            .take(MAX_SUMMARY_CHARS + 1)
            .all(|c| !breaks_a_line(c))
    };
    summary.chars().nth(MAX_SUMMARY_CHARS).is_none()
        && clean(summary)
        && tags.len() <= MAX_TAGS
        && tags
            .iter()
            .all(|tag| tag.chars().nth(MAX_TAG_CHARS).is_none() && clean(tag))
}

/// How far ahead of this machine's clock a note body's `updated` may be and
/// still count as an honest clock difference.
const FUTURE_DATE_SKEW_MS: i64 = 5 * 60 * 1000;

/// The bound on a timestamp a note body claims, which nothing signs. Applied
/// at the sync ingest boundary so a body dated in the future cannot hold the
/// top of every recency order.
///
/// A date up to [`FUTURE_DATE_SKEW_MS`] ahead is a fast clock and becomes
/// now. A date further ahead is not believed at all and becomes the epoch,
/// so the note sorts last: clamping it to now would still put it ahead of
/// every honest note on each cold sync (a session-start brief, a daemon
/// restart), which is exactly where the order matters most.
pub(super) fn bound_claimed_date(at: Timestamp) -> Timestamp {
    let now = current_millis();
    if at.as_millis() <= now.as_millis() {
        at
    } else if at.as_millis() - now.as_millis() <= FUTURE_DATE_SKEW_MS {
        now
    } else {
        Timestamp::new(0)
    }
}

/// "Now" as a [`Timestamp`].
///
/// On the practically-impossible event of a system clock set before the Unix
/// epoch, `duration_since` errors; we fall back to the epoch (0) rather than
/// panic, so a misconfigured clock degrades a timestamp instead of crashing a
/// write. A clock past `i64::MAX` milliseconds (year ~292 million) saturates
/// likewise — both paths avoid `unwrap`/`panic` entirely.
pub(super) fn current_millis() -> Timestamp {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX)
        });
    Timestamp::new(millis)
}
