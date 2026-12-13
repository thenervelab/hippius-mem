//! [`VerifiedOps`] — a witness that a set of ops passed [`OpLogStore`]'s read
//! verification, so [`converge`](super::converge()) can require it by type.
//!
//! The op-log lives in an untrusted bucket. `OpLogStore::read_verified` is the
//! one place that checks each op's signature, its author-SS58 binding, its team
//! prefix, and its per-author hash chain, dropping anything that fails.
//! [`converge`](super::converge()) trusts its input completely — it folds
//! latest-wins state without re-checking any of that — so feeding it raw bucket
//! objects would converge forged or foreign ops as if genuine.
//!
//! `VerifiedOps` moves that precondition from a doc comment into the type: it is
//! minted only at the tail of `read_verified` and its transforms preserve the
//! property, so a caller cannot hand `converge` an unverified `Vec<Op>` by
//! mistake.
//!
//! # Effective Lamport values
//!
//! An op's signed `lamport` is whatever its author chose, so ordering by it lets
//! one author push every honest clock to `u64::MAX`. Each verified op therefore
//! also carries an *effective* Lamport value, a function of its own author's
//! hash chain alone ([`effective_lamport`]): a chain root's is its value clamped
//! to `1..=MAX_LAMPORT_GAP`, any other op's is its value clamped to
//! `parent + 1 ..= parent + MAX_LAMPORT_GAP`, where `parent` is the effective
//! value of the op it names as `prev_op_hash`. Nothing another writer adds,
//! removes or forks, and no membership change, can alter it, because it reads
//! only ops the author signed and that the op's own hash chain pins. Every
//! ordering decision (convergence, the iteration order, tips and the mint clock)
//! uses it; the signed value stays what signatures, hashes, object keys and
//! anchor records name.
//!
//! [`OpLogStore`]: super::OpLogStore

use std::collections::HashMap;
use std::ops::Deref;

use super::op::Op;
use super::store::GENESIS_PREV;
use crate::domain::Blake3Hash;

/// The largest step an op's effective Lamport value may take above its
/// parent's (and the largest effective value of a chain root).
///
/// An honest writer mints `max(seen) + 1`, so its op sits above its own parent
/// by the number of ops it saw from others since its previous write: 2^24, about
/// sixteen million, is far beyond that for any real team, and a writer who
/// climbs by the whole step each time still needs about 2^40 ops to approach
/// `u64::MAX`.
///
/// The bound applies to honest writers too, so whenever the team tip is more
/// than 2^24 above an author's chain, that author's ops take an effective
/// value below the tip and order lower than their author saw, until its chain
/// catches up at most 2^24 per op. That happens to a new member on a team past
/// 2^24 ops, to a member who missed that many, and to every honest writer
/// after a member signs ops exactly 2^24 above their own parents (none of
/// which is an outlier): then a later honest edit can rank below an earlier
/// one its writer had seen, for as long as that member keeps writing.
/// `reconcile` may name such ops in `lamport_jumps`, a best-effort hint that
/// misses raises another member or later honest ops reached (see
/// [`lamport_jumps`](super::lamport_jumps)).
pub const MAX_LAMPORT_GAP: u64 = 1 << 24;

/// The effective Lamport value of an op whose signed value is `raw` and whose
/// parent in its author's chain has effective value `parent` (`None` for a
/// chain root).
///
/// A root clamps to `1..=MAX_LAMPORT_GAP`; any other op clamps to
/// `parent + 1 ..= parent + MAX_LAMPORT_GAP`. Both bounds saturate at
/// `u64::MAX`, which a chain reaches only after about 2^40 ops; past that
/// point [`mint_lamport`] refuses to mint.
#[must_use]
pub fn effective_lamport(raw: u64, parent: Option<u64>) -> u64 {
    match parent {
        None => raw.clamp(1, MAX_LAMPORT_GAP),
        Some(parent) => raw.clamp(
            parent.saturating_add(1),
            parent.saturating_add(MAX_LAMPORT_GAP),
        ),
    }
}

/// The Lamport value to sign into this author's next op: one above `tip` (the
/// highest effective value the author has seen, its own chain included),
/// clamped to the range [`effective_lamport`] gives the next op of a chain
/// whose head has effective value `parent` (`None` when the author has no op).
///
/// The clamp changes nothing for an honest view; it only means that the value
/// signed is the value every reader orders the op by, so readers that order by
/// the signed value agree too. `None` when the next value would pass
/// `u64::MAX`, where no op could order after the tip: the caller must refuse
/// to mint rather than sign an op every reader ties.
#[must_use]
pub fn mint_lamport(tip: u64, parent: Option<u64>) -> Option<u64> {
    let (low, high) = match parent {
        None => (1, MAX_LAMPORT_GAP),
        Some(parent) => (
            parent.checked_add(1)?,
            parent.saturating_add(MAX_LAMPORT_GAP),
        ),
    };
    Some(tip.checked_add(1)?.clamp(low, high))
}

/// A set of ops that passed [`OpLogStore`](super::OpLogStore)'s read
/// verification — signature, author-SS58 binding, team-prefix, and per-author
/// hash-chain checks — held so [`converge`](super::converge()) can demand it by
/// type, each with its effective Lamport value (see the module docs).
///
/// This is a *witness*, not a validate-at-construction value: there is no cheap
/// runtime check that re-proves verification, so the invariant is upheld by
/// restricting construction rather than by re-validating. The inner vectors are
/// private, and the only routes that produce a `VerifiedOps` are
/// `Self::from_chains` — the trust boundary, called inside the op-log reads —
/// the test-only `Self::from_verified`, and the verified-preserving transforms
/// `Self::filter` / `Self::subset` / `Self::partition` / `Self::concat`, because
/// a subset or union of a verified set is still verified. Each transform keeps
/// every op's effective value, which was fixed from its author's whole chain
/// when the set was read, so narrowing a set never changes it. Read access is
/// `Deref` to `[Op]`; [`Self::effective`] gives the effective values.
///
/// Deliberately absent (each would mint the witness without the checks):
/// `DerefMut`, `Default`, `Deserialize`, and any `From<Vec<Op>>`.
#[derive(Debug)]
pub struct VerifiedOps {
    /// The ops.
    ops: Vec<Op>,
    /// `effective[i]` is the effective Lamport value of `ops[i]`.
    effective: Vec<u64>,
}

impl VerifiedOps {
    /// Wrap `ops` as verified, with effective values computed from the chains
    /// they hold, in the order given. Test fixtures only: production reads go
    /// through [`Self::from_chains`].
    #[cfg(test)]
    pub(crate) fn from_verified(ops: Vec<Op>) -> Self {
        let hashed: Vec<(Op, Blake3Hash)> = ops
            .into_iter()
            .map(|op| {
                let hash = op.hash();
                (op, hash)
            })
            .collect();
        let effective = effective_lamports(&hashed);
        Self {
            ops: hashed.into_iter().map(|(op, _)| op).collect(),
            effective,
        }
    }

    /// Wrap `ops` (each with its [`Op::hash`]) as verified. THE trust boundary.
    ///
    /// The caller asserts every op in `ops` passed `OpLogStore`'s read checks,
    /// chain selection included, so each author's ops form one chain rooted at
    /// [`GENESIS_PREV`]. Scoped `pub(in crate::oplog)` so only this module tree
    /// can mint a witness; adding a call site means re-establishing the
    /// verification guarantee there.
    ///
    /// Computes every op's effective Lamport value from its author's chain and
    /// returns the ops in the global total order: effective value, then
    /// `op_id`, then author key, then op hash. The hash makes the key total, so
    /// the order does not depend on the order `ops` arrived in.
    pub(in crate::oplog) fn from_chains(ops: Vec<(Op, Blake3Hash)>) -> Self {
        let effective = effective_lamports(&ops);
        let mut ordered: Vec<(u64, Op, Blake3Hash)> = effective
            .into_iter()
            .zip(ops)
            .map(|(eff, (op, hash))| (eff, op, hash))
            .collect();
        ordered.sort_by_key(|(eff, op, hash)| {
            (*eff, op.op_id, *op.author_key.as_bytes(), *hash.as_bytes())
        });
        let (effective, ops) = ordered.into_iter().map(|(eff, op, _)| (eff, op)).unzip();
        Self { ops, effective }
    }

    /// The effective Lamport values, index-aligned with the ops.
    #[must_use]
    pub fn effective(&self) -> &[u64] {
        &self.effective
    }

    /// Each op with its effective Lamport value.
    pub fn iter_effective(&self) -> impl Iterator<Item = (&Op, u64)> {
        self.ops.iter().zip(self.effective.iter().copied())
    }

    /// The highest effective Lamport value in the set, or `0` when it is empty.
    #[must_use]
    pub fn effective_tip(&self) -> u64 {
        self.effective.iter().copied().max().unwrap_or(0)
    }

    /// Keep only the ops matching `keep`, staying verified.
    ///
    /// A subset of a verified set is verified, so the result is a `VerifiedOps` —
    /// this is what lets `history` narrow to one note, and membership filtering
    /// narrow to current members, and still feed `converge`. Consumes `self`, so
    /// no op is cloned.
    #[must_use]
    pub(crate) fn filter(self, keep: impl Fn(&Op) -> bool) -> VerifiedOps {
        let (ops, effective) = self
            .ops
            .into_iter()
            .zip(self.effective)
            .filter(|(op, _)| keep(op))
            .unzip();
        VerifiedOps { ops, effective }
    }

    /// Copy out the ops matching `keep`, staying verified, and leave `self` as
    /// it is: [`Self::filter`] for a caller that still needs the whole set (the
    /// rekey paths converge both the member view and the unfiltered view).
    #[must_use]
    pub(crate) fn subset(&self, keep: impl Fn(&Op) -> bool) -> VerifiedOps {
        let (ops, effective) = self
            .iter_effective()
            .filter(|(op, _)| keep(op))
            .map(|(op, eff)| (op.clone(), eff))
            .unzip();
        VerifiedOps { ops, effective }
    }

    /// Split into `(matching, rest)` by `left`, which sees each op with its
    /// effective Lamport value; both halves stay verified.
    ///
    /// Used to separate the snapshot base (effective value `<= L`) from the
    /// incremental tail — each half is a subset of a verified set. Consumes
    /// `self`.
    #[must_use]
    pub(crate) fn partition(self, left: impl Fn(&Op, u64) -> bool) -> (VerifiedOps, VerifiedOps) {
        type Ranked = Vec<(Op, u64)>;
        let (matching, rest): (Ranked, Ranked) = self
            .ops
            .into_iter()
            .zip(self.effective)
            .partition(|(op, eff)| left(op, *eff));
        let (ops, effective) = matching.into_iter().unzip();
        let (rest_ops, rest_effective) = rest.into_iter().unzip();
        (
            VerifiedOps { ops, effective },
            VerifiedOps {
                ops: rest_ops,
                effective: rest_effective,
            },
        )
    }

    /// Concatenate two verified sets into one still-verified set.
    ///
    /// The union of two verified sets is verified. Used by the incremental-sync
    /// safety valve to reassemble base + tail before a full replay.
    #[must_use]
    pub(crate) fn concat(mut self, other: VerifiedOps) -> VerifiedOps {
        self.ops.extend(other.ops);
        self.effective.extend(other.effective);
        self
    }
}

impl Deref for VerifiedOps {
    type Target = [Op];

    fn deref(&self) -> &[Op] {
        &self.ops
    }
}

/// The effective Lamport value of every op of `ops`, index-aligned.
///
/// An op's parent is the op of the SAME author whose hash its `prev_op_hash`
/// names. A verified read holds each author's chain whole from
/// [`GENESIS_PREV`], so every non-root op finds its parent; an op that does not
/// (possible only in a hand-built test set) is treated as a root. Each op is
/// computed once, walking up to the nearest computed ancestor, so the whole pass
/// is linear in the number of ops.
fn effective_lamports(ops: &[(Op, Blake3Hash)]) -> Vec<u64> {
    let by_hash: HashMap<Blake3Hash, usize> = ops
        .iter()
        .enumerate()
        .map(|(index, (_, hash))| (*hash, index))
        .collect();
    let parent_of = |index: usize| -> Option<usize> {
        let (op, _) = ops.get(index)?;
        if op.prev_op_hash == GENESIS_PREV {
            return None;
        }
        by_hash.get(&op.prev_op_hash).copied().filter(|&parent| {
            ops.get(parent)
                .is_some_and(|(candidate, _)| candidate.author_key == op.author_key)
        })
    };

    let mut effective: Vec<Option<u64>> = vec![None; ops.len()];
    let mut on_path = vec![false; ops.len()];
    let mut path: Vec<usize> = Vec::new();
    for start in 0..ops.len() {
        let mut cursor = Some(start);
        // Climb to the nearest ancestor already computed (or the root). A hash
        // cycle cannot occur (it would need a hash preimage), but `on_path`
        // treats one as a root rather than looping.
        while let Some(index) = cursor {
            if effective.get(index).copied().flatten().is_some()
                || on_path.get(index).copied().unwrap_or(true)
            {
                break;
            }
            if let Some(flag) = on_path.get_mut(index) {
                *flag = true;
            }
            path.push(index);
            cursor = parent_of(index);
        }
        while let Some(index) = path.pop() {
            let parent =
                parent_of(index).and_then(|parent| effective.get(parent).copied().flatten());
            let raw = ops.get(index).map_or(0, |(op, _)| op.lamport);
            if let Some(slot) = effective.get_mut(index) {
                *slot = Some(effective_lamport(raw, parent));
            }
            if let Some(flag) = on_path.get_mut(index) {
                *flag = false;
            }
        }
    }
    effective.into_iter().map(|eff| eff.unwrap_or(1)).collect()
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for fixtures and assert on outcomes"
    )]

    use proptest::prelude::*;

    use super::{MAX_LAMPORT_GAP, VerifiedOps, effective_lamport, mint_lamport};
    use crate::NetworkPrefix;
    use crate::crypto::content_hash;
    use crate::domain::{Blake3Hash, NoteId};
    use crate::oplog::{GENESIS_PREV, Op, OpContent, OpKind, Sr25519Signer};

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    use crate::ulid::Ulid;

    fn signer(seed: u8) -> Result<Sr25519Signer, TestCaseError> {
        Sr25519Signer::from_seed_with_prefix(&[seed; 32], NetworkPrefix::HIPPIUS)
            .map_err(|err| TestCaseError::fail(err.to_string()))
    }

    fn chained(signer: &Sr25519Signer, prev: &mut Blake3Hash, lamport: u64, seq: u128) -> Op {
        let op = Op::create_signed(
            signer,
            OpContent {
                op_id: Ulid::from(seq),
                lamport,
                key_epoch: 0,
                kind: OpKind::Remember,
                note_id: NoteId::from(Ulid::from(seq)),
                object_key: format!("team/global/notes/{seq}"),
                cid: content_hash(&seq.to_le_bytes()),
                prev_op_hash: *prev,
            },
        );
        *prev = op.hash();
        op
    }

    #[test]
    fn effective_values_are_bounded_by_the_parent_and_saturate() {
        assert_eq!(effective_lamport(0, None), 1);
        assert_eq!(effective_lamport(7, None), 7);
        assert_eq!(effective_lamport(u64::MAX, None), MAX_LAMPORT_GAP);
        assert_eq!(effective_lamport(3, Some(10)), 11, "never below the parent");
        assert_eq!(
            effective_lamport(10 + MAX_LAMPORT_GAP, Some(10)),
            10 + MAX_LAMPORT_GAP
        );
        assert_eq!(effective_lamport(u64::MAX, Some(10)), 10 + MAX_LAMPORT_GAP);
        assert_eq!(effective_lamport(5, Some(u64::MAX - 1)), u64::MAX);
        assert_eq!(effective_lamport(5, Some(u64::MAX)), u64::MAX);
    }

    #[test]
    fn minting_signs_the_effective_value_and_refuses_past_u64_max() {
        assert_eq!(mint_lamport(0, None), Some(1));
        assert_eq!(mint_lamport(41, Some(7)), Some(42));
        assert_eq!(
            mint_lamport(u64::MAX - 1, Some(7)),
            Some(7 + MAX_LAMPORT_GAP),
            "a head far behind the tip signs the value readers will order it by"
        );
        assert_eq!(
            mint_lamport(3, Some(7)),
            Some(8),
            "never at or below its own head"
        );
        assert_eq!(
            mint_lamport(u64::MAX, Some(7)),
            None,
            "no op orders after u64::MAX"
        );
        assert_eq!(mint_lamport(5, Some(u64::MAX)), None);
    }

    #[test]
    fn a_new_member_of_a_team_past_the_gap_orders_low_until_its_chain_catches_up() -> TestResult {
        // The documented limit of an honest log: an older build's new member
        // mints its first op at `tip + 1` with no chain to bound it by.
        let veteran = Sr25519Signer::from_seed_with_prefix(&[1; 32], NetworkPrefix::HIPPIUS)?;
        let newcomer = Sr25519Signer::from_seed_with_prefix(&[2; 32], NetworkPrefix::HIPPIUS)?;
        let mut old = GENESIS_PREV;
        let tip = 3 * MAX_LAMPORT_GAP;
        let ops = vec![
            chained(&veteran, &mut old, MAX_LAMPORT_GAP, 1),
            chained(&veteran, &mut old, 2 * MAX_LAMPORT_GAP, 2),
            chained(&veteran, &mut old, tip, 3),
        ];
        let mut new = GENESIS_PREV;
        let mut all = ops.clone();
        all.push(chained(&newcomer, &mut new, tip + 1, 4));
        all.push(chained(&newcomer, &mut new, tip + 2, 5));
        let view = VerifiedOps::from_verified(all);
        let effective = view.effective().to_vec();
        assert_eq!(
            effective,
            vec![
                MAX_LAMPORT_GAP,
                2 * MAX_LAMPORT_GAP,
                tip,
                MAX_LAMPORT_GAP,
                2 * MAX_LAMPORT_GAP
            ],
            "steps of exactly the gap keep their value; the newcomer is ordered low"
        );
        Ok(())
    }

    #[test]
    fn an_offline_author_that_missed_more_than_the_gap_orders_low_until_its_chain_catches_up()
    -> TestResult {
        // Synthetic values stand for 3 * 2^24 ops the busy author wrote while
        // the other was offline (each step of the busy chain is one gap, as if
        // it had missed the rest). Materializing them is out of reach.
        let busy = Sr25519Signer::from_seed_with_prefix(&[1; 32], NetworkPrefix::HIPPIUS)?;
        let away = Sr25519Signer::from_seed_with_prefix(&[2; 32], NetworkPrefix::HIPPIUS)?;
        let mut busy_head = GENESIS_PREV;
        let mut away_head = GENESIS_PREV;
        let first = chained(&away, &mut away_head, 1, 1);
        let away_author = first.author.clone();
        let mut ops = vec![first.clone()];
        for (n, seq) in (1..=3).zip(2..) {
            ops.push(chained(&busy, &mut busy_head, n * MAX_LAMPORT_GAP, seq));
        }
        let tip = 3 * MAX_LAMPORT_GAP;

        // An older build back online signs one above what it now sees.
        let mut old_head = away_head;
        let mut older = ops.clone();
        older.push(chained(&away, &mut old_head, tip + 1, 10));
        let view = VerifiedOps::from_verified(older);
        assert_eq!(
            view.effective().last().copied(),
            Some(1 + MAX_LAMPORT_GAP),
            "its op is bounded by its own chain"
        );
        assert_eq!(
            crate::oplog::lamport_outliers(&view).len(),
            1,
            "so it is a listed outlier, ordered below the ops it followed"
        );

        // This build signs the bounded value itself: no outlier, same order.
        let minted = mint_lamport(tip, Some(1)).ok_or("mint")?;
        assert_eq!(minted, 1 + MAX_LAMPORT_GAP);
        let mut newer = ops;
        newer.push(chained(&away, &mut away_head, minted, 11));
        let view = VerifiedOps::from_verified(newer);
        assert!(crate::oplog::lamport_outliers(&view).is_empty());
        assert!(
            view.effective().last().copied() < Some(tip),
            "it orders below the busy author's later ops until its chain catches up"
        );
        // (The busy chain's synthetic steps are named: the ops they stand for
        // are not in this view.)
        assert!(
            crate::oplog::lamport_jumps(&view, &[])
                .iter()
                .all(|jump| jump.author != away_author),
            "an author catching up is never named as raising the clock"
        );
        Ok(())
    }

    proptest! {
        /// Effective values and the order of a read depend on the op set
        /// alone: any arrival order gives the same result.
        #[test]
        fn effective_values_and_order_do_not_depend_on_arrival_order(
            spec in proptest::collection::vec((0_u8..3, prop_oneof![
                0_u64..20,
                Just(u64::MAX),
                (MAX_LAMPORT_GAP - 2)..(MAX_LAMPORT_GAP + 2),
            ]), 1..16),
            rotate in 0_usize..16,
        ) {
            let signers = [signer(1)?, signer(2)?, signer(3)?];
            let mut heads = [GENESIS_PREV; 3];
            let ops: Vec<(Op, Blake3Hash)> = spec
                .iter()
                .enumerate()
                .map(|(i, &(author, lamport))| {
                    let slot = usize::from(author);
                    let seq = u128::try_from(i).unwrap_or_default() + 100;
                    let op = chained(&signers[slot], &mut heads[slot], lamport, seq);
                    let hash = op.hash();
                    (op, hash)
                })
                .collect();
            let mut rotated = ops.clone();
            rotated.rotate_left(rotate % ops.len());
            rotated.reverse();
            let a = VerifiedOps::from_chains(ops);
            let b = VerifiedOps::from_chains(rotated);
            let summary = |view: &VerifiedOps| -> Vec<(Blake3Hash, u64)> {
                view.iter_effective().map(|(op, eff)| (op.hash(), eff)).collect()
            };
            prop_assert_eq!(summary(&a), summary(&b));
            // Effective values strictly increase along every chain link.
            let by_hash: std::collections::HashMap<Blake3Hash, u64> =
                a.iter_effective().map(|(op, eff)| (op.hash(), eff)).collect();
            for (op, eff) in a.iter_effective() {
                if let Some(&parent) = by_hash.get(&op.prev_op_hash) {
                    prop_assert!(parent < eff);
                }
            }
        }
    }
}
