//! Audit primitives for cheaply anchoring the op-log on-chain.
//!
//! Op hashes are batched into a binary Merkle tree ([`merkle_root`]) and only the
//! root is anchored on-chain (the [`AuditAnchor`] seam), so one extrinsic covers a
//! whole batch instead of one per op; [`crate::store::MemoryStore::history`] then
//! proves a specific op was committed under an anchored root with a Merkle
//! inclusion proof, and [`reconcile()`] cross-checks the visible op-log against the
//! anchored roots to detect suppression.

// Submodules are private behind a curated facade (matching `oplog`/`identity`):
// audit items are reached only through this re-export, not a deep
// `audit::anchor::…` submodule path.
mod anchor;
mod batch;
mod merkle;
mod reconcile;

#[cfg(feature = "chain")]
pub use anchor::SubxtAnchor;
pub use anchor::{
    AnchorReceipt, AnchorRef, AuditAnchor, BatchMeta, NoopAnchor, RecordingAnchor, anchor_payload,
    parse_anchor_payload,
};
pub use batch::{
    AnchorRecord, AnchorRecordsRead, AnchorResignReport, AnchorSignatureState,
    UnsignedAnchorPolicy, persist_anchor_record, read_anchor_records,
    read_anchor_records_with_policy,
};
// Test-only re-export: the cross-type domain-separation test in `oplog::op`
// asserts against the REAL constant (like the identity domains), not a copied
// literal. `cfg(test)` because no non-test code outside `batch` reads it.
#[cfg(test)]
pub(crate) use anchor::ANCHOR_TAG;
#[cfg(test)]
pub(crate) use batch::ANCHOR_RECORD_SIGNING_DOMAIN;
// `anchor_record_exists` and `own_anchors` are crate-internal: only
// `MemoryStore`'s anchor paths need them, so they stay off the curated public
// facade the rest of this module presents.
pub(crate) use batch::{
    MAX_ANCHOR_RECORD_LEAVES, anchor_record_exists, create_anchor_record, own_anchors,
    own_covered_leaves,
};
// The raw scan is crate-internal for the same reason: only the store's resign
// flow may see `Invalid` records (to count and warn — never to read or sign),
// so the public facade keeps serving only the policy readers above.
pub(crate) use batch::scan_anchor_records;
pub use merkle::{MerkleProof, Side, inclusion_proof, merkle_root, verify_proof};
pub(crate) use merkle::{build_tree_levels, proof_from_levels};
pub(crate) use reconcile::reconcile_for_members;
#[cfg(feature = "chain")]
pub use reconcile::reconcile_with_chain;
#[cfg(feature = "chain")]
pub(crate) use reconcile::reconcile_with_chain_for_members;
pub use reconcile::{
    AnchorRecordId, AuditMembership, MissingOp, ReconcileReport, RootMismatch, Standing,
    SuppressedTail, UncountedEvidence, Verification, find_suppressed_tails, observe_heads,
    reconcile, reconcile_with_watermarks,
};
