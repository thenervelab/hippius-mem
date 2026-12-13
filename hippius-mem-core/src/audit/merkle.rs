//! A binary Merkle tree over [`Blake3Hash`] leaves with inclusion proofs.
//!
//! # Domain separation
//!
//! Leaves and internal nodes are hashed with a distinct one-byte prefix:
//! a leaf is `H(0x00 ++ leaf_bytes)` and an internal node is
//! `H(0x01 ++ left ++ right)`. This guards against second-preimage /
//! leaf-vs-node confusion: an internal node's preimage is 64 bytes
//! (`left ++ right`) while a leaf preimage is 32 bytes, so without domain
//! separation an attacker could take an internal node's two children and
//! present them as if they were a leaf's preimage (or vice versa), forging a
//! proof for a value that was never a leaf.
//!
//! Today the operative barrier against that specific confusion is [`Blake3Hash`]
//! itself: it wraps a fixed `[u8; 32]`, so [`hash_leaf`] and [`verify_proof`]'s
//! `leaf` parameter can never be handed a 64-byte value in the first place —
//! the type system rules it out before any hashing happens, independent of
//! whether the prefix below exists. The prefix is the layer that survives a
//! future API change relaxing that width (e.g. a leaf constructor accepting
//! arbitrary bytes rather than a pre-hashed digest): it puts leaf hashes and
//! node hashes in disjoint input spaces regardless of length, so no node hash
//! can ever collide with a leaf hash by construction, with or without the
//! type-level guarantee standing behind it.
//!
//! # Odd levels
//!
//! When a tree level has an odd number of nodes, the last node is duplicated
//! and paired with itself (`H(0x01 ++ last ++ last)`) — the common
//! Bitcoin-style rule. This makes every level above the leaves a full binary
//! layer without padding with a distinguished constant.
//!
//! The duplicate-node rule has a known weakness (the CVE-2012-2459 class):
//! because a lone node is hashed against a copy of itself, two *different* leaf
//! multisets can map to the same root, so the root alone does not uniquely
//! commit to the leaf count. That is acceptable here: our leaves are unique op
//! hashes and the leaf count is fixed per anchored batch, so the ambiguous
//! shapes that the attack relies on cannot arise — a verifier always checks a
//! proof against the exact batch it anchored.
//!
//! # Prove / verify share one hashing definition
//!
//! [`merkle_root`], [`inclusion_proof`], and [`verify_proof`] all route every
//! hash through the private [`hash_leaf`] and [`hash_node`] helpers. This is
//! deliberate: if the prover and the verifier ever disagreed on the leaf
//! prefix, the node prefix, or the child order, every proof would silently
//! fail (or, worse, a wrong proof could verify). One definition, used in both
//! directions, removes that drift by construction.

use crate::domain::Blake3Hash;
use crate::error::MemError;
use serde::{Deserialize, Serialize};

/// Domain-separation prefix for a leaf hash input.
const LEAF_PREFIX: u8 = 0x00;
/// Domain-separation prefix for an internal-node hash input.
const NODE_PREFIX: u8 = 0x01;

/// Which side a proof step's sibling sits on, relative to the running node.
///
/// At each level the verifier must combine the running node and its sibling in
/// the *same order* the tree builder used, or the recomputed root is garbage.
/// `Side` records that order: it names where the sibling is, so the verifier
/// knows whether to hash `(sibling, node)` or `(node, sibling)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Side {
    /// The sibling is the left child; hash as `H(node_prefix ++ sibling ++ node)`.
    Left,
    /// The sibling is the right child; hash as `H(node_prefix ++ node ++ sibling)`.
    Right,
}

/// A Merkle inclusion proof: the sibling path from a leaf up to the root.
///
/// `siblings` is ordered bottom-up — index 0 is the sibling at the leaf level,
/// the last entry is the sibling just below the root. A single-leaf tree has an
/// empty `siblings` vector (the leaf hash *is* the root).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    /// Index of the proven leaf in the original leaf slice.
    ///
    /// [`verify_proof`] cryptographically binds every bit of `leaf_index` to the
    /// [`Side`] sequence along `siblings` (at depth `i`, `(leaf_index >> i) & 1 == 1`
    /// iff `siblings[i]` is [`Side::Left`]) and rejects any non-zero bits at or
    /// above `siblings.len()`.
    ///
    /// That binds the index to the path, not to the leaf count, which the root
    /// does not commit to (see the module docs on odd levels). In a tree whose
    /// width is not a power of two, a position past the last leaf holds a copy of
    /// a real node, so an index at or beyond the leaf count can verify: it names
    /// a duplicated position, and the leaf it proves is still the real leaf that
    /// position copies. Membership of the leaf under the root holds either way;
    /// the index is unique only for a verifier that also knows the batch's leaf
    /// count (the anchored `op_count`) and rejects an index at or beyond it.
    pub leaf_index: usize,
    /// Sibling hash and its side, one entry per tree level, bottom-up.
    pub siblings: Vec<(Blake3Hash, Side)>,
}

/// Hash a leaf with the leaf domain-separation prefix: `H(0x00 ++ leaf_bytes)`.
fn hash_leaf(leaf: &Blake3Hash) -> Blake3Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[LEAF_PREFIX]);
    hasher.update(leaf.as_bytes());
    Blake3Hash::new(hasher.finalize().into())
}

/// Hash two children with the node prefix: `H(0x01 ++ left ++ right)`.
fn hash_node(left: &Blake3Hash, right: &Blake3Hash) -> Blake3Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[NODE_PREFIX]);
    hasher.update(left.as_bytes());
    hasher.update(right.as_bytes());
    Blake3Hash::new(hasher.finalize().into())
}

/// Build every tree level bottom-up: `levels[0]` is the leaf-hash layer and the
/// final level is the single-element root layer.
///
/// Each layer halves the one below it, duplicating a lone trailing node so the
/// parent layer is always full (the odd-level rule from the module docs). The
/// returned outer vector is never empty — it is seeded with the leaf layer —
/// so callers may index its last element. An empty leaf slice yields
/// `vec![vec![]]`, which `merkle_root` handles via its empty-slice convention.
fn build_levels(leaves: &[Blake3Hash]) -> Vec<Vec<Blake3Hash>> {
    let leaf_layer: Vec<Blake3Hash> = leaves.iter().map(hash_leaf).collect();
    let mut levels = vec![leaf_layer];
    while levels[levels.len() - 1].len() > 1 {
        let current = &levels[levels.len() - 1];
        let mut next = Vec::with_capacity(current.len().div_ceil(2));
        for pair in current.chunks(2) {
            let left = &pair[0];
            // A trailing lone node (odd layer) is paired with itself.
            let right = pair.get(1).unwrap_or(left);
            next.push(hash_node(left, right));
        }
        levels.push(next);
    }
    levels
}

/// The Merkle root over `leaves`, domain-separated per the module docs.
///
/// The empty slice convention is `Blake3Hash::zero()` (BLAKE3 never produces
/// the all-zero digest for real input, so it is an unambiguous "no leaves"
/// sentinel). A single leaf yields its domain-separated leaf hash.
///
/// # Examples
///
/// ```
/// use hippius_mem_core::{Blake3Hash, content_hash, merkle_root};
///
/// assert_eq!(merkle_root(&[]), Blake3Hash::zero());
/// let leaves = [content_hash(b"op-1"), content_hash(b"op-2")];
/// let root = merkle_root(&leaves);
/// assert_ne!(root, Blake3Hash::zero());
/// ```
#[must_use]
pub fn merkle_root(leaves: &[Blake3Hash]) -> Blake3Hash {
    if leaves.is_empty() {
        return Blake3Hash::zero();
    }
    let mut layer: Vec<Blake3Hash> = leaves.iter().map(hash_leaf).collect();
    while layer.len() > 1 {
        let pairs = layer.len().div_ceil(2);
        for i in 0..pairs {
            let left = layer[2 * i];
            let right = if 2 * i + 1 < layer.len() {
                layer[2 * i + 1]
            } else {
                left
            };
            layer[i] = hash_node(&left, &right);
        }
        layer.truncate(pairs);
    }
    layer[0]
}

/// Build all levels of the Merkle tree once so callers generating multiple
/// inclusion proofs from the same batch can reuse them without rebuilding the
/// tree per leaf.
#[must_use]
pub(crate) fn build_tree_levels(leaves: &[Blake3Hash]) -> Vec<Vec<Blake3Hash>> {
    build_levels(leaves)
}

/// Extract the inclusion proof for `leaf_index` from prebuilt `levels`.
#[must_use]
pub(crate) fn proof_from_levels(levels: &[Vec<Blake3Hash>], leaf_index: usize) -> MerkleProof {
    let mut siblings = Vec::with_capacity(levels.len().saturating_sub(1));
    let mut index = leaf_index;
    for layer in &levels[..levels.len().saturating_sub(1)] {
        if index % 2 == 1 {
            siblings.push((layer[index - 1], Side::Left));
        } else {
            let sibling = if index + 1 < layer.len() {
                layer[index + 1]
            } else {
                layer[index]
            };
            siblings.push((sibling, Side::Right));
        }
        index /= 2;
    }
    MerkleProof {
        leaf_index,
        siblings,
    }
}

/// Build the inclusion proof for the leaf at `leaf_index`.
///
/// # Errors
///
/// Returns [`MemError::Malformed`] when `leaf_index` is out of range for
/// `leaves` (including any index into an empty slice).
///
/// # Examples
///
/// ```
/// use hippius_mem_core::{content_hash, inclusion_proof, merkle_root, verify_proof};
///
/// let leaves = [content_hash(b"a"), content_hash(b"b"), content_hash(b"c")];
/// let root = merkle_root(&leaves);
/// let proof = inclusion_proof(&leaves, 2)?;
/// assert_eq!(proof.leaf_index, 2);
/// assert!(verify_proof(root, leaves[2], &proof));
/// # Ok::<(), hippius_mem_core::MemError>(())
/// ```
pub fn inclusion_proof(leaves: &[Blake3Hash], leaf_index: usize) -> Result<MerkleProof, MemError> {
    if leaf_index >= leaves.len() {
        return Err(MemError::Malformed(format!(
            "merkle inclusion_proof: leaf_index {leaf_index} out of range for {} leaves",
            leaves.len()
        )));
    }

    let levels = build_levels(leaves);
    let mut siblings = Vec::with_capacity(levels.len().saturating_sub(1));
    let mut index = leaf_index;
    // Walk every level except the root layer, collecting the sibling and the
    // side it sits on. `index` is the position within the *current* layer; the
    // parent position is `index / 2`.
    for layer in &levels[..levels.len() - 1] {
        if index % 2 == 1 {
            // Right child: its sibling is the node to the left.
            siblings.push((layer[index - 1], Side::Left));
        } else {
            // Left child: sibling to the right, or itself when this node is the
            // odd trailing one that the builder duplicated.
            let sibling = if index + 1 < layer.len() {
                layer[index + 1]
            } else {
                layer[index]
            };
            siblings.push((sibling, Side::Right));
        }
        index /= 2;
    }

    Ok(MerkleProof {
        leaf_index,
        siblings,
    })
}

/// Recompute the root from `leaf` and `proof` and compare it to `root`.
///
/// Uses the same domain separation and child order as the builder, so it needs
/// only the leaf and its sibling path — never the original leaf slice. Rejects
/// oversized sibling paths (`siblings.len() >= usize::BITS` or `> 64`), proofs
/// where any bit of `leaf_index` disagrees with that level's [`Side`], and
/// proofs whose `leaf_index` has non-zero bits above `siblings.len()` levels.
///
/// It does not know the leaf count, so it cannot reject an index past the last
/// leaf that lands on a duplicated position: such a proof shows the leaf is in
/// the tree, under an index that is not its own. See
/// [`MerkleProof::leaf_index`].
///
/// # Examples
///
/// ```
/// use hippius_mem_core::{content_hash, inclusion_proof, merkle_root, verify_proof};
///
/// let leaves = [content_hash(b"first"), content_hash(b"second")];
/// let root = merkle_root(&leaves);
/// let proof = inclusion_proof(&leaves, 0)?;
/// assert!(verify_proof(root, leaves[0], &proof));
/// assert!(!verify_proof(root, leaves[1], &proof));
/// # Ok::<(), hippius_mem_core::MemError>(())
/// ```
#[must_use]
pub fn verify_proof(root: Blake3Hash, leaf: Blake3Hash, proof: &MerkleProof) -> bool {
    if proof.siblings.len() > 64 || proof.siblings.len() >= usize::BITS as usize {
        return false;
    }
    let mut idx = proof.leaf_index;
    let mut node = hash_leaf(&leaf);
    for (sibling, side) in &proof.siblings {
        if (*side == Side::Left) != (idx & 1 == 1) {
            return false;
        }
        node = match side {
            Side::Left => hash_node(sibling, &node),
            Side::Right => hash_node(&node, sibling),
        };
        idx >>= 1;
    }
    idx == 0 && node == root
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        reason = "tests assert on known-valid fixtures where construction cannot fail"
    )]

    use super::*;
    use proptest::prelude::*;

    /// A distinct, deterministic leaf for fixture trees.
    fn leaf(n: u8) -> Blake3Hash {
        Blake3Hash::new([n; 32])
    }

    #[test]
    fn single_leaf_root_is_domain_separated_leaf_hash() {
        let a = leaf(1);
        assert_eq!(merkle_root(&[a]), hash_leaf(&a));
    }

    #[test]
    fn empty_is_zero() {
        assert_eq!(merkle_root(&[]), Blake3Hash::zero());
    }

    #[test]
    fn two_leaf_root_matches_manual() {
        let a = leaf(1);
        let b = leaf(2);
        let expected = hash_node(&hash_leaf(&a), &hash_leaf(&b));
        assert_eq!(merkle_root(&[a, b]), expected);
    }

    #[test]
    fn out_of_range_index_errors() {
        let leaves = [leaf(1), leaf(2)];
        assert!(inclusion_proof(&leaves, 0).is_ok());
        assert!(inclusion_proof(&leaves, 1).is_ok());
        assert!(inclusion_proof(&leaves, 2).is_err());
        assert!(inclusion_proof(&[], 0).is_err());
    }

    #[test]
    fn odd_leaf_count_proof_verifies() {
        for count in [3usize, 5, 7] {
            let leaves: Vec<Blake3Hash> =
                (0..count).map(|i| leaf(u8::try_from(i).unwrap())).collect();
            let root = merkle_root(&leaves);
            for index in 0..count {
                let proof = inclusion_proof(&leaves, index).unwrap();
                assert!(
                    verify_proof(root, leaves[index], &proof),
                    "proof for leaf {index} of {count} failed to verify"
                );
            }
        }
    }

    prop_compose! {
        fn arb_leaf()(bytes in proptest::array::uniform32(any::<u8>())) -> Blake3Hash {
            Blake3Hash::new(bytes)
        }
    }

    prop_compose! {
        fn arb_leaves_and_index()
            (leaves in proptest::collection::vec(arb_leaf(), 1..=64))
            (index in 0..leaves.len(), leaves in Just(leaves))
            -> (Vec<Blake3Hash>, usize) {
            (leaves, index)
        }
    }

    proptest! {
        #[test]
        fn every_leaf_proof_verifies((leaves, index) in arb_leaves_and_index()) {
            let root = merkle_root(&leaves);
            let proof = inclusion_proof(&leaves, index).unwrap();
            prop_assert!(verify_proof(root, leaves[index], &proof));
        }
    }

    proptest! {
        #[test]
        fn wrong_leaf_or_root_fails((leaves, index) in arb_leaves_and_index()) {
            let root = merkle_root(&leaves);
            let proof = inclusion_proof(&leaves, index).unwrap();

            // Flip one byte of the leaf: a different leaf must not verify under
            // the honest root.
            let mut wrong_bytes = *leaves[index].as_bytes();
            wrong_bytes[0] ^= 0xFF;
            let wrong_leaf = Blake3Hash::new(wrong_bytes);
            prop_assert!(!verify_proof(root, wrong_leaf, &proof));

            // Flip one byte of the root: the honest leaf must not verify under a
            // different root.
            let mut wrong_root_bytes = *root.as_bytes();
            wrong_root_bytes[0] ^= 0xFF;
            let wrong_root = Blake3Hash::new(wrong_root_bytes);
            prop_assert!(!verify_proof(wrong_root, leaves[index], &proof));
        }
    }

    prop_compose! {
        fn arb_multi_leaves_and_index()
            (leaves in proptest::collection::vec(arb_leaf(), 2..=64))
            (index in 0..leaves.len(), leaves in Just(leaves))
            -> (Vec<Blake3Hash>, usize) {
            (leaves, index)
        }
    }

    proptest! {
        /// A proof whose sibling PATH is tampered — a mutated sibling hash, a
        /// truncated path, or an extended path — must NOT verify under the honest
        /// root. `verify_proof` checks both the sibling path and its bit-by-bit
        /// agreement with `leaf_index`; these proptests cover the path-tampering
        /// cases that the wrong-leaf / wrong-root proptests above did not cover.
        #[test]
        fn tampered_proof_path_fails((leaves, index) in arb_multi_leaves_and_index()) {
            let root = merkle_root(&leaves);
            let leaf = leaves[index];
            let proof = inclusion_proof(&leaves, index).unwrap();
            prop_assert!(!proof.siblings.is_empty(), "a multi-leaf tree has a non-empty path");

            // (a) Mutate one byte of a sibling hash.
            let mut tampered = proof.clone();
            let mut bytes = *tampered.siblings[0].0.as_bytes();
            bytes[0] ^= 0xFF;
            tampered.siblings[0].0 = Blake3Hash::new(bytes);
            prop_assert!(!verify_proof(root, leaf, &tampered), "a mutated sibling must not verify");

            // (b) Truncate the path by one step: the recomputation stops short of the
            // root, so the running node cannot equal it.
            let mut truncated = proof.clone();
            truncated.siblings.pop();
            prop_assert!(!verify_proof(root, leaf, &truncated), "a truncated path must not verify");

            // (c) Extend the path by one bogus step past the root level.
            let mut extended = proof.clone();
            extended.siblings.push((leaf, Side::Right));
            prop_assert!(!verify_proof(root, leaf, &extended), "an extended path must not verify");
        }
    }

    #[test]
    fn flipped_sibling_side_fails() {
        // On a two-leaf tree the sibling differs from the running node, so flipping
        // its `Side` swaps the child order into `hash_node(sibling, node)` — a
        // different, non-commutative hash — and the proof must not verify.
        let leaves = [leaf(1), leaf(2)];
        let root = merkle_root(&leaves);
        let mut proof = inclusion_proof(&leaves, 0).unwrap();
        assert!(
            verify_proof(root, leaves[0], &proof),
            "sanity: the honest proof verifies"
        );
        proof.siblings[0].1 = match proof.siblings[0].1 {
            Side::Left => Side::Right,
            Side::Right => Side::Left,
        };
        assert!(
            !verify_proof(root, leaves[0], &proof),
            "flipping the sibling side must break the proof"
        );
    }

    #[test]
    fn mutated_leaf_index_disagreeing_with_side_fails() {
        let leaves = [leaf(1), leaf(2)];
        let root = merkle_root(&leaves);

        let mut proof0 = inclusion_proof(&leaves, 0).unwrap();
        assert!(verify_proof(root, leaves[0], &proof0));
        proof0.leaf_index = 1;
        assert!(
            !verify_proof(root, leaves[0], &proof0),
            "mutating leaf 0's leaf_index to 1 must fail Side bit-binding"
        );

        let mut proof1 = inclusion_proof(&leaves, 1).unwrap();
        assert!(verify_proof(root, leaves[1], &proof1));
        proof1.leaf_index = 0;
        assert!(
            !verify_proof(root, leaves[1], &proof1),
            "mutating leaf 1's leaf_index to 0 must fail Side bit-binding"
        );
    }

    /// The documented limit: an index past the last leaf that lands on a
    /// duplicated position verifies, but only for the real leaf that position
    /// copies, never for any other value.
    #[test]
    fn an_index_past_the_last_leaf_proves_only_the_leaf_it_duplicates() {
        let leaves = [leaf(1), leaf(2), leaf(3)];
        let root = merkle_root(&leaves);
        // Position 3 holds the copy of leaf 2 the builder paired it with, so
        // its sibling at the leaf level is leaf 2 itself, on the left.
        let mut aliased = inclusion_proof(&leaves, 2).unwrap();
        aliased.leaf_index = 3;
        aliased.siblings[0].1 = Side::Left;
        assert!(
            verify_proof(root, leaves[2], &aliased),
            "index 3 of a 3-leaf tree names the duplicate of leaf 2"
        );
        for other in [leaves[0], leaves[1], leaf(9)] {
            assert!(
                !verify_proof(root, other, &aliased),
                "an aliased index proves no leaf but the one it duplicates"
            );
        }
    }

    #[test]
    fn oversized_sibling_path_and_out_of_range_index_bits_are_rejected() {
        let a = leaf(1);
        let b = leaf(2);

        // Single-leaf tree: `siblings` is empty, so `leaf_index >= 1` has
        // non-zero bits above depth 0 and must be rejected even though the root
        // matches.
        let root_single = merkle_root(&[a]);
        let mut single_proof = inclusion_proof(&[a], 0).unwrap();
        assert!(verify_proof(root_single, a, &single_proof));
        single_proof.leaf_index = 1;
        assert!(
            !verify_proof(root_single, a, &single_proof),
            "out-of-range leaf_index on depth-0 proof must be rejected"
        );

        // Two-leaf tree: `siblings.len() == 1`, so `leaf_index == 2` (`2 >> 1 != 0`)
        // must be rejected even with a valid sibling path for leaf 0.
        let root_pair = merkle_root(&[a, b]);
        let mut pair_proof = inclusion_proof(&[a, b], 0).unwrap();
        assert!(verify_proof(root_pair, a, &pair_proof));
        pair_proof.leaf_index = 2;
        assert!(
            !verify_proof(root_pair, a, &pair_proof),
            "leaf_index with bits above siblings.len() must be rejected"
        );

        // Oversized sibling paths (`len == usize::BITS` and `len == 65`) must be
        // rejected even if the caller recomputed a matching root over the padded
        // chain.
        for path_len in [usize::BITS as usize, 65] {
            let siblings = vec![(b, Side::Right); path_len];
            let mut synthetic_root = hash_leaf(&a);
            for (sib, _) in &siblings {
                synthetic_root = hash_node(&synthetic_root, sib);
            }
            let oversized = MerkleProof {
                leaf_index: 0,
                siblings,
            };
            assert!(
                !verify_proof(synthetic_root, a, &oversized),
                "oversized sibling path of length {path_len} must be rejected"
            );
        }
    }

    #[test]
    fn an_internal_node_preimage_is_not_a_valid_leaf() {
        // Tree A: two leaves, so its only internal node is the root itself.
        // `hash_node` feeds that node exactly `left ++ right` (64 bytes) after
        // its `NODE_PREFIX` byte — that concatenation is "an internal node's
        // preimage" per the module docs.
        let a = leaf(1);
        let b = leaf(2);
        let root_a = merkle_root(&[a, b]);
        let left = hash_leaf(&a);
        let right = hash_leaf(&b);

        let mut internal_node_preimage = [0u8; 64];
        internal_node_preimage[..32].copy_from_slice(left.as_bytes());
        internal_node_preimage[32..].copy_from_slice(right.as_bytes());

        // Present those exact 64 bytes as a leaf's preimage. `hash_leaf`
        // cannot literally be called on them — its parameter is
        // `&Blake3Hash`, fixed at 32 bytes by type (see the `Blake3Hash` doc
        // comment) — so `hash_bytes_as_leaf` replicates its exact recipe
        // (`LEAF_PREFIX`, then the bytes, through BLAKE3) generalized to the
        // wider input. That is the only way to express "hash this 64-byte
        // node preimage as a leaf" at all; the module's own typed API
        // structurally refuses a 64-byte leaf.
        //
        // A parallel implementation is only trustworthy if it is checked
        // against the real one, so `hash_bytes_as_leaf` is a single closure
        // used for BOTH the guard below and `root_b` — not two hand-written
        // blocks that merely look the same today. The guard runs it on
        // `a`'s bytes, the one width both it and `hash_leaf` can accept, and
        // requires the two to agree. If `hash_leaf`'s recipe ever changes (a
        // different prefix byte, a keyed or salted hash, an extra domain
        // field) without this closure being updated to match, the guard
        // fails at the point of divergence instead of leaving the
        // assertions below green while modelling nothing.
        let hash_bytes_as_leaf = |bytes: &[u8]| -> Blake3Hash {
            let mut hasher = blake3::Hasher::new();
            hasher.update(&[LEAF_PREFIX]);
            hasher.update(bytes);
            Blake3Hash::new(hasher.finalize().into())
        };
        assert_eq!(
            hash_bytes_as_leaf(a.as_bytes()),
            hash_leaf(&a),
            "hash_bytes_as_leaf has drifted from hash_leaf's real recipe"
        );

        let root_b = hash_bytes_as_leaf(&internal_node_preimage);

        assert_ne!(
            root_a, root_b,
            "hashing an internal node's preimage with the leaf prefix must \
             not reproduce the internal node's own hash"
        );

        // Genuine cross-check, not two independently-failing verifications:
        // tree A's real inclusion proof for leaf `a` recomputes
        // `hash_node(hash_leaf(a), right)`, which equals `root_a` regardless
        // of which root it is compared against. Checking that recomputation
        // against `root_b` directly tests whether tree A's own membership
        // evidence could be mistaken for evidence that the internal-node
        // preimage is a leaf.
        let proof_a = inclusion_proof(&[a, b], 0).unwrap();
        assert!(
            verify_proof(root_a, a, &proof_a),
            "sanity: the honest proof verifies against tree A's own root"
        );
        assert!(
            !verify_proof(root_b, a, &proof_a),
            "tree A's proof must not verify against the leaf-prefixed hash \
             of tree A's own internal-node preimage"
        );

        // What this test cannot show: `verify_proof`'s `leaf` parameter is
        // also `Blake3Hash`, fixed at 32 bytes, so the reverse direction — a
        // proof asserting the 64-byte preimage itself is a leaf, checked
        // against `root_a` — cannot even be constructed here; the type
        // system rules it out before any hashing happens. This test only
        // exercises the direction the typed API can express.
    }
}
