#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(rust_2018_idioms, missing_debug_implementations, unreachable_pub)]
//! Hippius Memory core: an encrypted, signed, CRDT-style team memory store.
//!
//! Implemented here: the [`domain`] types (notes, scopes, ids, hashes); client
//! side [`crypto`] (XChaCha20-Poly1305 seal/open over note blobs); the
//! [`BlobStore`] object store (in-memory fake, local filesystem trial vault,
//! and S3 gateway); the in-memory
//! hybrid [`index`] (lexical + semantic retrieval, pointers-not-bodies); the
//! signed, hash-chained [`oplog`] (ops + convergence); cryptographic [`identity`]
//! (BIP-39/SS58 derivation, x25519 team-key wrapping, founder-signed membership);
//! the [`audit`] layer (BLAKE3 Merkle anchoring, on-chain commitment, and op-log
//! reconciliation); and the [`store::MemoryStore`] that composes them into
//! `remember` / `recall` / `get` / `forget` / `link` / `history` plus
//! [`store::MemoryStore::sync`], which replays the shared op-log to rebuild the
//! local index.
//!
//! The crate contains no `unsafe` code (enforced by `#![forbid(unsafe_code)]`):
//! all memory-safety rests on safe Rust and audited dependencies.

pub mod atomic_file;
pub mod audit;
pub mod base64;
pub mod brief;
pub mod crypto;
pub mod domain;
pub mod error;
mod file_lock;
pub mod hex;
// Crate-internal: the single source of truth for canonical length-prefix
// framing across signed records (`Op`, `TeamManifest`, `MemberKey`,
// `HeadPointer`, `WrappedKey`, `AnchorRecord`), AEAD AAD (`wrap_aad`), and
// binary ledger encoding (`DecodedLedger`).
mod framing;
pub mod fs_owner;
pub mod garden;
pub mod identity;
pub mod index;
pub mod objkey;
pub mod open_files;
pub mod oplog;
pub mod path_notes;
pub mod release_sig;
pub mod report;
mod serde_compact;
pub mod store;
pub mod taste;
pub mod taste_curation;
pub mod taste_governance;
pub mod taste_personal;
pub mod tls;
pub mod ulid;

pub use atomic_file::AtomicFile;
#[cfg(feature = "chain")]
pub use audit::SubxtAnchor;
#[cfg(feature = "chain")]
pub use audit::reconcile_with_chain;
pub use audit::{
    AnchorReceipt, AnchorRef, AuditAnchor, BatchMeta, NoopAnchor, RecordingAnchor, anchor_payload,
    parse_anchor_payload,
};
pub use audit::{
    AnchorRecord, AnchorRecordsRead, AnchorResignReport, AnchorSignatureState,
    UnsignedAnchorPolicy, persist_anchor_record, read_anchor_records,
    read_anchor_records_with_policy,
};
pub use audit::{
    AnchorRecordId, AuditMembership, MissingOp, ReconcileReport, RootMismatch, Standing,
    SuppressedTail, UncountedEvidence, Verification, find_suppressed_tails, observe_heads,
    reconcile, reconcile_with_watermarks,
};
pub use audit::{MerkleProof, Side, inclusion_proof, merkle_root, verify_proof};
pub use brief::{
    DEFAULT_TOKEN_BUDGET, is_disallowed_format_char, render_brief, render_brief_with_taste,
    single_line,
};
pub use crypto::{
    SecretKey, content_hash, derive_cache_key, derive_member_cache_root, open, seal, token_proof,
};
pub use domain::{
    Blake3Hash, InvalidBlake3Hex, InvalidNetworkPrefix, InvalidSs58, NetworkPrefix, Note, NoteId,
    NoteType, ParseNoteIdError, ParseNoteTypeError, RepoScope, Scope, Ss58, Timestamp,
};
pub use garden::{
    Contradiction, GardenNote, GardenReport, LikelyDuplicate, MAX_GARDEN_ENTRIES, Replaced, garden,
};
// `Result` is re-exported as `MemResult` so it never silently shadows
// `std::result::Result` in sibling modules that glob-import the crate root.
pub use crate::ulid::Ulid;
pub use error::{
    ConfirmedRosterFileError, FounderRecoveryAbort, IntegrityFailure, MemError,
    RecoveryMigrationIssue, RecoveryMigrationReason, RecoveryRotationAbort, Result as MemResult,
    RotationConflictReason, RotationIncompleteReason,
};
pub use identity::{
    ADMIN_LOCK_FILE_NAME, CONFIRMED_ROSTER_FILE_NAME, CONFIRMED_ROSTER_VERSION, ChallengeResp,
    ConfirmedRoster, ConfirmedRosterConfig, ConfirmedRosterSize, ConfirmedRosterState,
    DEFAULT_CONSOLE_BASE_URL, EpochIntroduced, FileManifestMarker, HybridPart, Identity,
    MANIFEST_FORMAT_V3, MANIFEST_FORMAT_V4, MAX_CONFIRMED_ROSTER_BYTES, MLDSA65_PUBLIC_LEN,
    MLDSA65_SIGNATURE_LEN, MLKEM768_CIPHERTEXT_LEN, MLKEM768_PUBLIC_LEN, ManifestMarker,
    ManifestPqFields, MemberEncCommitment, MemberKey, MnemonicChallengeReq, PendingRekey,
    PqSignature, PqSigningKey, Provisioned, ROSTER_CODE_CONTEXT, RecipientKeys, RecipientSecret,
    RecoveryPublicKey, RekeyStatement, RosterCode, RosterCodeInput, S3Creds, SessionData,
    SubTokenLimits, SubTokenReq, SubTokenResp, TeamManifest, VerifyReq, VerifyResp, WrapFormat,
    WrappedKey, check_manifests_readable, derive_identity, fetch_team_key, is_bip39_english_word,
    legacy_format_wraps, load_manifest, load_manifest_pinned, load_member_keys,
    member_enc_commitments, member_encryption_key_digest, members_ever_listed, pq_fingerprint,
    pq_key_digest, provision_team_key, publish_manifest, publish_member_key, read_wrapped_key,
    rotate_team_key, signer_from_mnemonic, ss58_decode, ss58_encode, stale_member_key_guidance,
    unwrap_team_key, verify_mldsa65, wrap_team_key, wrapped_key_key, wrapped_key_recipients,
};
#[cfg(feature = "console")]
pub use identity::{
    ConsoleClient, check_challenge_message, eth_signer_from_mnemonic, is_loopback_base_url,
};
pub use index::{
    DEFAULT_EMBED_DIM, Embedder, HashEmbedder, InMemoryIndex, IndexRecord, Located, MemoryIndex,
    NearDuplicate, Pointer, PointerRelation, Query, RecallFilter, RecallScope, SearchResult,
    WEAK_MATCH_LIMIT,
};
#[cfg(feature = "embeddings")]
pub use index::{EmbedModel, FastEmbedder};
pub use objkey::{note_blob_prefix, object_key, parse_object_key};
pub use oplog::{
    ConvergedState, DelegateGrant, DropClass, DroppedOp, GENESIS_PREV, HeadPointer, HeadRegression,
    HeadWatermarks, HexError, LamportJump, LamportOutlier, LinkRel, MAX_LAMPORT_GAP, NotePointer,
    NoteState, Op, OpContent, OpKind, OpLogStore, QuarantineClass, QuarantineRemoval,
    QuarantinedAuthor, QuarantinedAuthorDetail, ResealPolicy, Signature, Signer, Sr25519Signer,
    SurvivingTip, TypedLink, VerifiedHeads, VerifiedOps, VerifyingKey, WriterLock, converge,
    converge_with, lamport_jumps, lamport_outliers, lamport_tip, next_lamport, publish_head,
    read_heads, verify,
};
pub use path_notes::notes_for_path;
pub use report::{
    ActivityCounts, MAX_REUSE_ENTRIES, NoteReuse, ReportWindow, TeamReport, build_report,
};
pub use store::{
    AdminSession, AnchorProof, BlobStats, BlobStore, CachingBlobStore, CommitmentMismatch,
    ConfirmedOutcome, CreateOnly, CreateOutcome, Degradation, FounderRecovery,
    FounderRecoveryRotation, FsBlobStore, HistoryEntry, IndexSnapshot, InstrumentedBlobStore,
    Joined, KeyCheckMatch, KeyCheckPublished, KeyProbe, KeyShares, LifecycleCarry,
    LifecycleCarryOutcome, ListPage, MIN_GC_GRACE, MemoryBlobStore, MemoryStore, NoteHistory,
    OpKindLabel, OpStats, OrphanSweepReport, PendingAuthor, PostRecoveryWrapWarning,
    PublishKeyCheck, RecallInput, RecoverFounderOptions, RecoveryForceNotice, RecoveryKeyRotation,
    RekeyFinishPlan, RekeyFinished, RekeyState, RekeyStatus, RekeyTarget, RememberInput,
    ResealReport, ResolvedRoster, RestoreOutcome, RestoreSlotAction, RestoreSlotPlan,
    RetireBlocker, RetireOutcome, RosterInspection, RosterStatus, RotationOutcome, S3BlobStore,
    SealedRecord, TASTE_STATE_FILENAME, TeamKeyCheck, UnconfirmedPostRecoveryHintStatus,
    UnconfirmedPostRecoveryWrapHint, Written, breaks_a_line, copy_store, key_check_key,
    load_latest_snapshot, matches_published_key_check, pending_rekey_notice, probe_create_only,
    save_snapshot, validate_summary,
};
pub use taste::{
    AppendResult, CROSS_CUTTING_TOPICS, DEFAULT_TASTE_INJECTION_BUDGET, InvalidTasteTopic,
    MAX_TOPIC_LEN, RemoveResult, TASTE_TAG_PREFIX, TasteMatch, TasteNoteView, TasteTopic,
    append_rule_to_body, body_rules, fold_taste_duplicate_records, is_cross_cutting,
    is_taste_record, language_for_path, merge_duplicate_bodies, normalize_rule_text,
    remove_rule_from_body, render_taste_for_file, retire_taste_duplicates, rule_key,
    sanitize_multiline, taste_records_for_file, taste_records_for_topic, taste_records_in_scope,
    taste_topic_of,
};
pub use taste_curation::{
    AUTO_SUMMARY_TAG, ConsolidationReport, EmptySection, FindingKind, MAX_RATIONALE_CHARS,
    RulePair, RuleRef, SummaryChoice, append_taste_rule, auto_summary, consolidation_report,
    delivery_tokens, is_auto_summary, normalize_rationale, resolve_summary, rule_with_rationale,
    set_auto_summary_tag, split_rationale,
};
pub use taste_governance::{
    BoundBasis, BoundNote, FormerFounder, FounderBound, FounderBoundWritten, PendingProposal,
    ProposalBody, ProposalChange, ProposalDecision, ProposalDecisions, ProposalSource,
    ProposalStatus, RedactedTaste, TASTE_FOUNDER_TAG_PREFIX, TASTE_PROPOSAL_TAG_PREFIX,
    TASTE_RULE_TAG_PREFIX, TASTE_THROUGH_TAG_PREFIX, TasteAuthority, UnreadableBound,
    UnsanctionedTaste, decision_for, founder_bound_note_id, founder_bound_of, founder_bound_tags,
    is_founder_bound_id, is_taste_proposal_record, proposal_rule_tag, proposal_summary,
    proposal_tags, proposal_topic_of,
};
pub use tls::install_default_tls_provider;
