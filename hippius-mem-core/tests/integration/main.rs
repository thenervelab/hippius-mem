//! Consolidated integration test binary for `hippius-mem-core`.
//!
//! All integration suites live as submodules of this single Cargo test target
//! instead of 14 separate `tests/*.rs` binaries, avoiding 13 redundant links
//! and hundreds of megabytes of duplicated test executables in `target/`.

mod blob_contract;
mod convergence_edges;
mod e2e_durability;
mod e2e_phase2;
mod e2e_phase3;
mod e2e_recall_quality;
mod e2e_rekey;
#[cfg(feature = "embeddings")]
mod e2e_semantic;
mod e2e_sharing;
mod e2e_store_copy;
mod retrieval_efficiency;
#[cfg(feature = "embeddings")]
mod retrieval_quality;
mod retrieval_ranking;
mod stress_convergence;
mod wire_fuzz;
