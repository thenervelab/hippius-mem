//! In-memory hybrid retrieval index and the [`Embedder`] seam.
//!
//! The index returns *pointers* — a [`NoteId`], its summary, and a relevance
//! score — never note bodies. A caller ranks the pointers, then hydrates only
//! the few it picks. This module ships an in-memory [`InMemoryIndex`] behind the
//! [`MemoryIndex`] trait; a persistent backend (`LanceDB`) plugs in behind the
//! same trait later without touching callers.
//!
//! Retrieval is *hybrid*. A lexical leg measures the share of the query a note
//! covers (`QueryWeights::coverage`) and a semantic leg how far its cosine clears the
//! embedder's floor (`cosine_strength`). Both are in `[0, 1]`, so they fuse by
//! magnitude into one relevance (`fuse_relevance`) that means the same across
//! queries. Recency and reuse then scale it, damped by `PRIOR_EXPONENT` so
//! they reorder notes of similar relevance without overriding it.
//!
//! The legs were once fused by rank (Reciprocal Rank Fusion). Rank fusion has no
//! magnitude: adjacent ranks differed by under 2%, so any multiplier applied
//! afterwards decided the order, and no score could say "nothing matches".

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};

use crate::domain::{Blake3Hash, NoteId, NoteType, RepoScope, Scope, Ss58, Timestamp};
use crate::error::MemError;
use crate::oplog::{LinkRel, TypedLink};
use crate::path_notes::PATH_TAG_PREFIX;

// The real dense embedder lives in its own module so the heavy `fastembed`/ONNX
// stack is compiled only under the opt-in `embeddings` feature and stays out of
// the default build.
#[cfg(feature = "embeddings")]
mod fastembed;
#[cfg(feature = "embeddings")]
pub use fastembed::{EmbedModel, FastEmbedder, model_or_lexical};

/// Turns text into a dense vector for semantic similarity.
///
/// Pluggable so a real model (`fastembed`) can replace the fallback later
/// without touching the index. The trait is object-safe and `Send + Sync`, so
/// the index can hold an `Arc<dyn Embedder>` and share it across tasks.
pub trait Embedder: Send + Sync {
    /// Embed a batch of texts. Returns one vector per input, each of length
    /// [`Embedder::dim`].
    ///
    /// # Errors
    ///
    /// Returns a [`MemError`] if the underlying model fails. The
    /// [`HashEmbedder`] fallback is infallible and always returns `Ok`.
    fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError>;

    /// The fixed output dimensionality.
    #[must_use]
    fn dim(&self) -> usize;

    /// Names the vector space this embedder writes into.
    ///
    /// Vectors from two embedders may be compared, or one reused for the other,
    /// only when this is equal. Width alone is not enough: two models of the same
    /// width place the same text at unrelated points. A persisted checkpoint
    /// records it so a restore can discard vectors another model produced.
    #[must_use]
    fn vector_space(&self) -> String;

    /// The semantic (vector) leg's per-embedder relevance floor: a candidate
    /// counts as relevant only when its cosine is STRICTLY above this (the
    /// ranker counts `cosine > floor` — a candidate at exactly the floor is no
    /// evidence, matching the lexical leg where a coverage of 0 is no signal).
    ///
    /// The lexical leg's floor is always exactly `0.0` (a coverage of 0 means no
    /// shared term — unambiguously "no signal"). A real dense model returns small
    /// NON-zero cosines for unrelated text, so it overrides this to its own
    /// calibrated threshold, keeping the floor with the embedder that defines
    /// "similar" rather than hard-coding it in the ranker.
    ///
    /// The default `0.0` is only ever consulted for an embedder that actually runs
    /// the vector leg. The bag-of-tokens [`HashEmbedder`] does NOT: hashing tokens
    /// into a small bucket space makes two DISJOINT texts collide into a spurious
    /// non-zero (up to `1.0`) cosine — it does *not* yield exactly `0.0` for disjoint
    /// text — so its vector leg would readmit unrelated notes the exact keyword leg
    /// already ranks precisely. It therefore reports
    /// [`contributes_semantic_leg`](Self::contributes_semantic_leg)` == false` and
    /// the ranker runs keyword-only, so this threshold is never applied to it.
    #[must_use]
    fn relevance_threshold(&self) -> f32 {
        0.0
    }

    /// Whether this embedder's vector output carries retrieval signal BEYOND the
    /// exact keyword leg — i.e. whether the ranker should run the semantic leg at all.
    ///
    /// A real dense model earns its vector leg: it matches paraphrases the keyword
    /// leg misses. The [`HashEmbedder`] fallback does not — its vector is a lossy,
    /// collision-prone re-derivation of the token overlap the keyword leg
    /// already computes exactly, so running it only adds false positives. Returning
    /// `false` makes the ranker skip the vector leg (keyword-only), the correct
    /// behavior for a lexical build.
    #[must_use]
    fn contributes_semantic_leg(&self) -> bool {
        true
    }

    /// Embed query texts for retrieval. Defaults to [`embed`](Self::embed)
    /// (documents and queries share a vector space). A model that was trained
    /// with an asymmetric query instruction (BGE) overrides this so recall
    /// prefixes queries and leaves document vectors unprefixed.
    ///
    /// # Errors
    ///
    /// Same as [`embed`](Self::embed).
    fn embed_queries(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
        self.embed(texts)
    }

    /// Why this embedder ranks by keywords in place of the model the
    /// configuration asked for, or `None` when it is what was asked for.
    ///
    /// Recall reports it as a warning, so a model build that could not load
    /// its model is visible to the caller and not only in the server log.
    #[must_use]
    fn degraded(&self) -> Option<String> {
        None
    }
}

/// Default [`HashEmbedder`] dimensionality.
///
/// 64 buckets keep collisions tolerable for short summaries while staying
/// cheap; this is a lexical proxy, not a tuned model dimension.
pub const DEFAULT_EMBED_DIM: usize = 64;

/// Deterministic bag-of-tokens embedding used for tests and the offline
/// fallback.
///
/// Each token is lowercased, hashed with `FNV-1a` into one of `dim` buckets,
/// counts are accumulated, and the vector is `L2`-normalized. This is a cheap
/// lexical-overlap proxy, **not** real semantics: it captures word co-occurrence
/// only. Determinism is a hard guarantee — the same text always yields the same
/// vector, on any platform and across instances — because `FNV-1a` uses fixed
/// constants rather than a randomized hasher.
#[derive(Debug, Clone)]
pub struct HashEmbedder {
    dim: usize,
}

impl HashEmbedder {
    /// Build an embedder producing `dim`-dimensional vectors.
    #[must_use]
    pub const fn new(dim: usize) -> Self {
        Self { dim }
    }
}

impl Default for HashEmbedder {
    fn default() -> Self {
        Self::new(DEFAULT_EMBED_DIM)
    }
}

impl Embedder for HashEmbedder {
    fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
        Ok(texts.iter().map(|t| embed_one(t, self.dim)).collect())
    }

    fn dim(&self) -> usize {
        self.dim
    }

    fn vector_space(&self) -> String {
        format!("hash-fnv1a/{}", self.dim)
    }

    // The hashed bag-of-tokens vector only re-derives token overlap — with bucket
    // collisions — which the exact keyword leg already computes; running its
    // vector leg would add only collision false-positives, so a lexical build ranks
    // keyword-only.
    fn contributes_semantic_leg(&self) -> bool {
        false
    }
}

// `FNV-1a` 64-bit constants (Fowler–Noll–Vo). Chosen over `std`'s
// `DefaultHasher` because `FNV-1a` is specified by fixed constants, so the
// embedding is reproducible across toolchains and process runs; `RandomState`
// is seeded per-process and would break the determinism contract.
const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Lowercase and split on any non-alphanumeric boundary, dropping empties.
pub(crate) fn tokenize(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|piece| !piece.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// The words inside the identifiers of `text`, lowercased: `WrappedKey` gives
/// `wrapped` and `key`. [`tokenize`] keeps such an identifier as one token, and
/// must, because the duplicate gate, `garden` and [`HashEmbedder`] compare
/// whole words; the keyword leg adds these on top.
///
/// Each item is one identifier's token and its parts. A word that does not
/// split into two or more parts of at least two letters is left out.
fn identifiers(text: &str) -> impl Iterator<Item = (String, Vec<String>)> + '_ {
    text.split(|c: char| !c.is_alphanumeric())
        .filter_map(|piece| {
            let parts = identifier_parts(piece);
            (parts.len() > 1).then(|| (piece.to_lowercase(), parts))
        })
}

/// Split one alphanumeric `piece` where a capital follows a small letter or a
/// digit (`wrapped|Key`, `sr25519|Signer`), and before the last capital of a run
/// that starts a word (`HTTP|Server`). A run followed by fewer than two small
/// letters is a plural (`URLs`) and stays whole.
fn identifier_parts(piece: &str) -> Vec<String> {
    let chars: Vec<char> = piece.chars().collect();
    let small = |at: usize| chars.get(at).is_some_and(|c| c.is_lowercase());
    let mut parts = vec![String::new()];
    for (at, &c) in chars.iter().enumerate() {
        let after = at.checked_sub(1).and_then(|before| chars.get(before));
        let starts_word = c.is_uppercase()
            && after
                .is_some_and(|before| !before.is_uppercase() || (small(at + 1) && small(at + 2)));
        if starts_word {
            parts.push(String::new());
        }
        if let Some(part) = parts.last_mut() {
            part.extend(c.to_lowercase());
        }
    }
    parts.retain(|part| part.chars().nth(1).is_some());
    parts
}

/// English function words dropped from the QUERY side of the keyword leg.
///
/// Without this, any note sharing "the" or "for" with a query scores above the
/// keyword leg's `0.0` floor, so on a vault of about 2,000 notes an unrelated
/// query matched over half the corpus (measured 2026-11-18: 1,181 matches for a
/// query about bread).
///
/// Filtering is query-side only. Documents keep their function words so
/// [`jaccard`], the lexical near-duplicate gate, still compares whole summaries,
/// and the dense embedder still receives the full query text.
///
/// The list is arbitrary. It holds articles, pronouns, auxiliaries and the
/// commonest prepositions and conjunctions. It leaves out negations ("no",
/// "not", "never") and most words that are also keywords of a programming
/// language or names a note is plausibly about ("from", "into", "where",
/// "while", "if", "do", "as", "this", "all", "any", "each", "with"): on a
/// lexical build, dropping one of those from a query about it loses the note.
/// "for", "in" and "is" are keywords too and are listed anyway, because they
/// are in nearly every English sentence; [`query_tokens`] keeps them when they
/// are all the query has. Sorted, because [`is_stopword`] binary-searches it.
const STOPWORDS: &[&str] = &[
    "a", "about", "again", "also", "am", "an", "and", "are", "at", "be", "because", "been",
    "being", "between", "both", "but", "by", "can", "could", "did", "does", "doing", "during",
    "for", "had", "has", "have", "having", "he", "her", "here", "hers", "him", "his", "how", "i",
    "in", "is", "it", "its", "me", "my", "of", "on", "or", "our", "ours", "she", "should", "so",
    "some", "such", "than", "that", "the", "their", "theirs", "them", "there", "these", "they",
    "those", "through", "to", "too", "was", "we", "were", "what", "which", "who", "whom", "whose",
    "why", "will", "would", "you", "your", "yours",
];

/// Whether `token` (already lowercased by [`tokenize`]) is a function word the
/// keyword leg ignores in a query.
fn is_stopword(token: &str) -> bool {
    STOPWORDS.binary_search(&token).is_ok()
}

/// The query's tokens for the keyword leg: [`tokenize`] minus [`STOPWORDS`].
///
/// A query made only of stopwords keeps all its tokens. Such a query is rare
/// and deliberate ("for in", "is"), and matching it on those words gives a
/// lexical build its only chance of answering.
fn query_tokens(text: &str) -> Vec<String> {
    let tokens = tokenize(text);
    let content: Vec<String> = tokens
        .iter()
        .filter(|token| !is_stopword(token))
        .cloned()
        .collect();
    if content.is_empty() { tokens } else { content }
}

/// Scale a vector to unit `L2` length in place. A zero vector (no tokens) is
/// left untouched so callers never divide by zero — cosine treats it as 0.
fn l2_normalize(vector: &mut [f32]) {
    let norm = vector.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 0.0 {
        for x in vector.iter_mut() {
            *x /= norm;
        }
    }
}

fn embed_one(text: &str, dim: usize) -> Vec<f32> {
    let mut vector = vec![0.0_f32; dim];
    if dim == 0 {
        return vector;
    }
    let dim_u64 = dim as u64;
    for token in tokenize(text) {
        // Modulo a non-zero `dim` is always in `0..dim`, so the cast back to
        // `usize` cannot truncate and `unwrap_or` never fires.
        let bucket = usize::try_from(fnv1a(token.as_bytes()) % dim_u64).unwrap_or(0);
        vector[bucket] += 1.0;
    }
    l2_normalize(&mut vector);
    vector
}

/// Precomputed L2 norm of `vector` so [`cosine_with_norms`] avoids recomputing
/// norms and square roots on every candidate during search and dedup.
fn l2_norm(vector: &[f32]) -> f32 {
    vector.iter().map(|x| x * x).sum::<f32>().sqrt()
}

/// Cosine similarity of two equal-length vectors using their precomputed L2
/// norms. Numerically matches [`cosine`] (including zero-norm and `NaN`
/// propagation) while eliminating per-candidate norm/sqrt work.
fn cosine_with_norms(left: &[f32], norm_left: f32, right: &[f32], norm_right: f32) -> f32 {
    if left.len() != right.len() {
        return 0.0;
    }
    let denom = norm_left * norm_right;
    if denom <= 0.0 {
        return 0.0;
    }
    let mut dot = 0.0_f32;
    for (x, y) in left.iter().zip(right.iter()) {
        dot += x * y;
    }
    dot / denom
}

/// Cosine similarity of two equal-length vectors.
///
/// Returns `0.0` (never `NaN`) when either vector has zero norm — the degenerate
/// case for empty/again-zero embeddings — or when the lengths differ. Length
/// equality is the [`Embedder::dim`] contract (query and doc are embedded by the
/// same embedder); guarding it returns "no signal" rather than letting `zip`
/// silently truncate to the shorter vector and report a meaningless partial score
/// if a misbehaving embedder ever violates that contract.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "pinned directly by unit tests; production uses cosine_with_norms"
    )
)]
fn cosine(left: &[f32], right: &[f32]) -> f32 {
    if left.len() != right.len() {
        return 0.0;
    }
    let mut dot = 0.0_f32;
    let mut norm_left = 0.0_f32;
    let mut norm_right = 0.0_f32;
    for (x, y) in left.iter().zip(right.iter()) {
        dot += x * y;
        norm_left += x * x;
        norm_right += y * y;
    }
    let denom = norm_left.sqrt() * norm_right.sqrt();
    // `denom` is a product of square roots, so it is `>= 0`; guarding `<= 0`
    // catches the zero-norm case without an exact float equality test.
    if denom <= 0.0 { 0.0 } else { dot / denom }
}

/// Multiplier applied to a note that a `Supersedes`/`Duplicates` relation targets.
/// It is demoted hard (0.2x) but still returned and tagged — never dropped — so
/// the decision trail stays auditable, matching the append-only ethos. A stale
/// decision therefore ranks below its live replacement without vanishing.
const RELATION_DEMOTION: f32 = 0.2;

/// Slope of the reinforcement boost: `1 + k·ln(1 + |reinforcers|)`. A logarithm,
/// not a linear term, so the tenth distinct endorsement moves rank far less than
/// the first — usefulness is diminishing-returns evidence, and the log blunts a
/// coordinated burst even before the distinct-author Sybil bound applies.
const REINFORCE_BOOST_K: f32 = 0.5;

/// Hard ceiling on the reinforcement boost, so no amount of endorsement lets a
/// note dominate relevance and recency outright — reinforcement re-ranks within
/// the relevant set, it does not override it. `3.0` ≈ `REINFORCE_BOOST_K·ln(1+n)`
/// saturating around 50 distinct reinforcers.
const MAX_REINFORCE_BOOST: f32 = 3.0;

/// How strongly recency and reuse move a score: the exponent applied to
/// `recency_weight * reinforcement_boost` before it multiplies relevance.
///
/// At `1.0` the two priors outvoted relevance. Measured on the live team vault
/// on 2026-11-18 (6,875 notes, `hippius-mem eval --sample 150`): with the priors
/// at full strength a sentence from a note's body recalled that note first for
/// 8% of notes, and with the priors removed, for 27%.
///
/// At `0.25` a note one half-life old keeps 84% of its score and the largest
/// reuse boost ([`MAX_REINFORCE_BOOST`]) adds 32%. So among notes of the same
/// age, reuse cannot reorder two whose relevance differs by more than 1.32x,
/// and each half-life of age difference moves that bound by 1.19x. The
/// value is a judgment, not a fit: the known-item measurement rewards relevance
/// alone, so it always prefers `0.0`, which would discard the product's intent
/// that fresh and proven notes win ties.
const PRIOR_EXPONENT: f32 = 0.25;

/// Fused relevance ([`Pointer::relevance`]) at or above which a match is
/// strong on a build that runs the semantic leg: always returned.
///
/// Measured on the live team vault on 2026-11-18 (6,899 notes, `hippius-mem
/// eval --sample 150`): the best pointer for an off-topic query reached at most
/// 0.34, and a note recalled by a sentence from its own body, when returned,
/// reached 0.48 or more in 90% of cases. The value sits in that gap; at 0.44
/// the top-5 share was 46%, against 50% here, because the cap on weak matches
/// cut found notes. Re-measure with `hippius-mem eval` on the vault in question
/// before moving it.
const STRONG_RELEVANCE_SEMANTIC: f32 = 0.40;

/// The same threshold on a lexical build, where relevance is keyword coverage
/// alone (at most `LEXICAL_CEILING`) and so runs lower: a 20-word question
/// against a one-line summary rarely covers a third of its words.
///
/// Measured as above with the lean build: the found note reached 0.18 or more
/// in 90% of cases, and the best off-topic pointer had a median of 0.14 and a
/// highest of 0.21. The two overlap slightly, so no value separates them: at
/// this one, 1 of 34 off-topic pointers was strong and 16 of 84 found notes
/// were returned as weak.
const STRONG_RELEVANCE_LEXICAL: f32 = 0.20;

/// Most weak matches ([`Pointer::strong`] false) an agent's recall returns: the value
/// [`MemoryStore::recall`](crate::store::MemoryStore::recall) passes as
/// [`Query::max_weak`].
///
/// Weak matches cannot be dropped outright. The default model puts a distant
/// paraphrase of a note at a cosine only just over its floor, the same place a
/// large vault's best unrelated note sits, so no score separates the two (on
/// the labelled corpus in `tests/shared/calibration_corpus.rs` dropping every
/// match under 0.35 lost 3 of 8 paraphrase targets). The paraphrase does
/// rank first among the weak, though. So the best few are returned as guesses,
/// and a query nothing answers costs its caller three summaries, where it used
/// to cost a full page. Arbitrary: three.
pub const WEAK_MATCH_LIMIT: usize = 3;

/// A query's distinct keyword tokens that occur in the in-scope notes, each
/// with its IDF weight, and the weight a note covering the whole query reaches.
/// Built once per search, because none of it depends on the note.
#[cfg(test)]
struct QueryWeights {
    known: Vec<(String, f32)>,
    total: f32,
}

#[cfg(test)]
impl QueryWeights {
    /// `unseen_weight` is what a query token no in-scope note contains adds to
    /// `total`: the weight of the rarest possible term, `ln(1 + N)`
    /// ([`unseen_token_weight`]). That is the IDF the token would have if one
    /// note used it, so writing such a note does not move any other note's
    /// coverage. Weighing it at the mean of the known tokens was tried and
    /// let one common word carry a query: "sourdough hippius" against 40 notes
    /// that all say "hippius" read as half covered, a strong match.
    ///
    /// The downside accepted: the keyword leg has no stemming, so "decisions"
    /// against notes that say "decision" is an unseen token and deflates the
    /// coverage of every note. `total` is the same for every note of a query,
    /// so this never changes their order, only whether they read as strong.
    fn new(query_tokens: &[String], idf: &BTreeMap<String, f32>, unseen_weight: f32) -> Self {
        let distinct: BTreeSet<&String> = query_tokens.iter().collect();
        let known: Vec<(String, f32)> = distinct
            .iter()
            .filter_map(|&token| Some((token.clone(), *idf.get(token)?)))
            .collect();
        let known_weight: f32 = known.iter().map(|(_, weight)| weight).sum();
        #[expect(
            clippy::cast_precision_loss,
            reason = "token counts of one query are small; f32 represents them exactly"
        )]
        let unseen = (distinct.len() - known.len()) as f32;
        // With no unseen token the second term is exactly zero, so `total` is
        // the same sum `coverage` computes for a note covering every token.
        let total = known_weight + unseen * unseen_weight;
        Self { known, total }
    }

    /// The share of the query `doc_tokens` (a note's summary and tags) cover,
    /// in `[0, 1]`: the covered tokens' weight over the whole query's.
    ///
    /// Each token weighs its IDF, so covering a rare term counts for more than
    /// covering a common one.
    ///
    /// This replaces a BM25 sum. A BM25 score is unbounded and depends on the
    /// corpus, so it can order notes within one query but says nothing a caller
    /// can compare across queries or fuse with a cosine. Term-frequency
    /// saturation is dropped with it: a summary is one line, where repeating a
    /// word is noise.
    fn coverage(&self, doc_tokens: &[String]) -> f32 {
        if self.total <= 0.0 {
            return 0.0;
        }
        let covered: f32 = self
            .known
            .iter()
            .filter(|(token, _)| doc_tokens.contains(token))
            .map(|(_, weight)| weight)
            .sum();
        // The same weights summed in the same order as `total` when every
        // query token is known and covered, so full coverage is exactly `1.0`;
        // `min` guards the partial sums against rounding above it.
        (covered / self.total).min(1.0)
    }
}

/// How far `cosine` clears the embedder's relevance `floor`, in `[0, 1]`:
/// `0.0` at or below the floor, `1.0` for identical direction.
///
/// Rescaling from the floor, not from zero, is what makes models comparable: a
/// model whose unrelated texts sit at cosine 0.5 and one whose sit at 0.2 both
/// report "no evidence" as `0.0`. A `NaN` cosine compares false and yields
/// `0.0`.
fn cosine_strength(cosine: f32, floor: f32) -> f32 {
    if cosine > floor && floor < 1.0 {
        ((cosine - floor) / (1.0 - floor)).min(1.0)
    } else {
        0.0
    }
}

/// The IDF of a term exactly one of `notes` in-scope notes contains, and so
/// the weight of a query token none of them contains: `ln(1 + N)`, the largest
/// value [`corpus_idf`] can produce.
fn unseen_token_weight(notes: usize) -> f32 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "in-scope corpus size is a small count; f32 represents it exactly"
    )]
    let notes = notes as f32;
    (1.0 + notes).ln()
}

/// The most the keyword leg alone contributes to relevance.
///
/// Below one so that the semantic leg still orders notes that all contain
/// every query word. At `1.0` a one- or two-word query, the common case, tied
/// every such note at relevance `1.0` and left their order to recency and
/// reuse: a fresh note that merely used the words outranked an older one about
/// the subject. Arbitrary within that constraint: at `0.8` the semantic leg
/// moves a fully covered note between `0.8` and `1.0`.
const LEXICAL_CEILING: f32 = 0.8;

/// Combine the two legs' evidence into one relevance in `[0, 1]`:
/// `1 - (1 - LEXICAL_CEILING * lexical)(1 - semantic)`.
///
/// Either leg alone carries a note (a paraphrase has no shared word, an
/// identifier has no semantic neighbour), agreement scores higher than either,
/// and a note with no evidence in both scores exactly `0.0`.
fn fuse_relevance(lexical: f32, semantic: f32) -> f32 {
    1.0 - (1.0 - LEXICAL_CEILING * lexical) * (1.0 - semantic)
}

/// What a query word a note carries in its tags but not its summary is worth
/// to the keyword leg when deciding whether the match is strong, as a share
/// of the same word in the summary.
///
/// A note whose tags name the whole query must read as a strong match on both
/// builds, so the weak cap cannot drop it unseen. With no semantic evidence
/// that relevance is `LEXICAL_CEILING * 0.6 = 0.48`: clear of
/// [`STRONG_RELEVANCE_SEMANTIC`] (`0.40`) and [`STRONG_RELEVANCE_LEXICAL`]
/// rather than on either. At `0.5` it landed on `0.40` exactly, and f32
/// rounding put it a hair below. Ranking uses [`TAG_RANK_WEIGHT`] instead.
const TAG_STRONG_WEIGHT: f32 = 0.6;

/// What the same tag-only word is worth when ranking.
///
/// Tags are indexed but recall never shows them, so a word there is weaker
/// evidence than one the reader sees. Below a half, so hidden tags naming
/// every word of a query rank below a summary covering half of it: the
/// strength needed to keep a tag lookup out of the weak cap
/// ([`TAG_STRONG_WEIGHT`]) would otherwise let four targeted tag words
/// outrank any summary covering less than 60% of the query. Arbitrary within
/// that bound.
const TAG_RANK_WEIGHT: f32 = 0.35;

/// Distinct tag-only words a note may carry at the full tag weights.
///
/// Past it each word counts for proportionally less, so the tag words of one
/// note together never weigh more than this many: a note cannot cover every
/// likely query by listing a vocabulary in its 64 tags. Honest tags are a few
/// words each and mostly repeat the summary, so eight words a summary does
/// not state is already a long list.
const TAG_TOKEN_ALLOWANCE: usize = 8;

/// Words a note may hold before its keyword matches are diluted
/// ([`length_factor`]), counted as its summary's distinct words, the words
/// inside its summary's identifiers included, plus at most
/// [`TAG_TOKEN_ALLOWANCE`] tag-only words ([`note_length`]).
///
/// This team's summaries are keyword-rich: twelve sampled from the live vault
/// had 22 to 51 distinct words, a median of about 40, and a 512-character
/// summary holds about 80. At 64 an honest summary keeps every match whole,
/// and only a vocabulary dump is diluted. The pivot is fixed, not the corpus
/// mean as in BM25, so a note's relevance does not move when teammates write
/// longer or shorter notes, and stays comparable across queries and vaults.
const LENGTH_PIVOT: usize = 64;

/// How strongly length past [`LENGTH_PIVOT`] dilutes a note's keyword
/// matches: BM25's `b`. At `0.5` a 100-word note keeps 0.78 of each match,
/// and one of twice the pivot two thirds.
const LENGTH_SLOPE: f32 = 0.5;

/// What each keyword match of a note of `words` ([`note_length`]) is worth,
/// in `(0, 1]`: `1.0` up to [`LENGTH_PIVOT`], then BM25's length
/// normalisation `1 / (1 - b + b * words / pivot)`.
///
/// The keyword leg asks what share of the query a note covers, so a summary
/// that lists more words covers more queries; this makes each of its words
/// count for less once it is longer than an honest summary.
fn length_factor(words: usize) -> f32 {
    if words <= LENGTH_PIVOT {
        return 1.0;
    }
    #[expect(
        clippy::cast_precision_loss,
        reason = "token counts of one note are small; f32 represents them exactly"
    )]
    let ratio = words as f32 / LENGTH_PIVOT as f32;
    1.0 / (1.0 - LENGTH_SLOPE + LENGTH_SLOPE * ratio)
}

/// The length [`length_factor`] reads: a note's distinct summary words plus
/// its tag-only words up to [`TAG_TOKEN_ALLOWANCE`].
///
/// Tag-only words past the allowance are already diluted by
/// [`tag_share`]; counting them again would also shrink the note's summary
/// matches for tags nobody chose (an imported note carries a dozen).
fn note_length(summary_tokens: usize, tag_only_tokens: usize) -> usize {
    summary_tokens + tag_only_tokens.min(TAG_TOKEN_ALLOWANCE)
}

/// The share of the full tag weights each tag-only word of a note with
/// `tag_only_tokens` of them keeps: `1.0` up to [`TAG_TOKEN_ALLOWANCE`], then
/// proportionally less.
fn tag_share(tag_only_tokens: usize) -> f32 {
    if tag_only_tokens <= TAG_TOKEN_ALLOWANCE {
        1.0
    } else {
        #[expect(
            clippy::cast_precision_loss,
            reason = "token counts of one note are small; f32 represents them exactly"
        )]
        let share = TAG_TOKEN_ALLOWANCE as f32 / tag_only_tokens as f32;
        share
    }
}

/// What covering one query word is worth for one note, once for ranking and
/// once for deciding whether the match is strong. The two differ only for a
/// word the note has in its tags but not its summary ([`TAG_RANK_WEIGHT`],
/// [`TAG_STRONG_WEIGHT`]).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct MatchWeight {
    rank: f32,
    strong: f32,
}

impl MatchWeight {
    /// The weight of a summary word, for a note whose matches keep `length`
    /// ([`length_factor`]).
    fn in_summary(length: f32) -> Self {
        Self {
            rank: length,
            strong: length,
        }
    }

    /// The weight of a word only the tags have, of which each keeps `share`
    /// ([`tag_share`]).
    fn in_tags(share: f32, length: f32) -> Self {
        Self {
            rank: TAG_RANK_WEIGHT * share * length,
            strong: TAG_STRONG_WEIGHT * share * length,
        }
    }

    /// `self` with a query word of IDF `weight` added: the covered weight sum.
    fn add_scaled(&mut self, weight: f32, other: Self) {
        self.rank += weight * other.rank;
        self.strong += weight * other.strong;
    }
}

/// An interned [`Scope`]: its index in `IndexState::scopes`.
type ScopeId = u32;

/// A pointer returned by search — NEVER contains the note body.
///
/// Hydration of the body is a separate, caller-driven step; this type is the
/// whole search result contract, so the absence of a body field is enforced at
/// compile time.
#[derive(Debug, Clone)]
pub struct Pointer {
    /// Identity of the pointed-to note.
    pub note_id: NoteId,
    /// The note's short summary (safe to surface; not the body).
    pub summary: String,
    /// Final score, the order of the result: [`relevance`](Self::relevance)
    /// scaled by damped recency and reuse and by relation demotion. Comparable
    /// across queries: a fresh, never-reused note covering the whole query
    /// scores `1.0` when both legs agree (`0.8` on the keyword leg alone, see
    /// `LEXICAL_CEILING`), and the largest reuse boost multiplies that by `1.32`.
    pub score: f32,
    /// Evidence that this note answers the query, in `[0, 1]`, before recency,
    /// reuse and demotion: the two legs fused.
    pub relevance: f32,
    /// Whether the evidence clears the build's strong-match threshold. A weak
    /// match is a guess: the best of what little evidence there was, returned
    /// only up to [`Query::max_weak`] per search.
    ///
    /// Usually the same as `relevance` clearing it. A word found only in a
    /// note's tags counts for more here than in `relevance`, so a query naming
    /// a note's tags is always returned as strong, while those hidden words
    /// still rank below a summary the reader can see.
    pub strong: bool,
    /// Where the note lives.
    pub scope: Scope,
    /// What kind of knowledge the note records.
    pub note_type: NoteType,
    /// Who authored the note.
    pub author: Ss58,
    /// When the note was last updated. Wall-clock; the recency leg decays on
    /// the later of this and the note's last (non-future) reinforcement — see
    /// [`IndexRecord::last_reinforced`] — because "recent" to a human reader
    /// means recently written OR recently proven useful.
    pub updated: Timestamp,
    /// Lamport clock of the write that produced this pointer.
    ///
    /// The convergence clock, distinct from `updated`: it total-orders writes
    /// across machines whose wall-clocks cannot be trusted to agree. Nothing in
    /// ranking reads it (recency decays on `updated`/`last_reinforced`); it
    /// rides along so callers can reason about convergence order and history.
    pub lamport: u64,
    /// Incoming typed relations to this note, so recall can tag it (e.g.
    /// `[superseded by mem_X]`). Empty for a note nothing relates to. A
    /// `Supersedes`/`Duplicates` entry here means this pointer was demoted.
    pub relations: Vec<PointerRelation>,
}

/// One incoming typed relation surfaced on a recall [`Pointer`]: note `from`
/// asserts `rel` about the pointed-to note (e.g. `from` supersedes it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointerRelation {
    /// The note asserting the relation.
    pub from: NoteId,
    /// How `from` relates to the pointed-to note.
    pub rel: LinkRel,
}

/// The outcome of a [`MemoryIndex::search`]: the returned pointers plus how many
/// in-scope, relevant notes matched in total.
///
/// `total_matched` counts every in-scope candidate the search would return with
/// no `k` cap and no token budget: each strong match, and up to
/// [`Query::max_weak`] weak ones (evidence in at least one leg, but under the
/// strong-match threshold). So
/// `total_matched >= pointers.len()`,
/// and a caller can tell whether it saw everything (`total_matched ==
/// pointers.len()`) or whether more matches exist beyond the budget it asked for.
#[derive(Debug, Clone)]
pub struct SearchResult {
    /// The ranked pointers actually returned, after `k`/budget truncation.
    pub pointers: Vec<Pointer>,
    /// Count of returnable candidates before `k`/budget truncation.
    pub total_matched: usize,
}

/// The existing note a candidate summary most resembles, when it is close enough
/// to count as a probable duplicate at write time.
///
/// Returned by [`MemoryIndex::nearest_duplicate`] and surfaced to the caller as
/// [`crate::MemError::NearDuplicate`]. This is a raw-similarity probe, distinct
/// from [`Pointer`]'s fused-and-decayed relevance `score`: dedup asks "is this
/// almost the same note?", which is the retrieval similarity BEFORE fusion and
/// recency decay reshape it, so the two must not share a scale.
#[derive(Debug, Clone)]
pub struct NearDuplicate {
    /// The existing note the candidate most resembles.
    pub note_id: NoteId,
    /// Similarity in `[0, 1]`: cosine on a semantic build, token-set Jaccard on a
    /// lexical build (see [`MemoryIndex::nearest_duplicate`]).
    pub similarity: f32,
}

/// One indexed note. The index computes and stores the embedding of `summary`.
///
/// `Serialize`/`Deserialize` let a converged set of records be persisted as an
/// [`crate::store::IndexSnapshot`] and restored without re-embedding every note
/// summary; `PartialEq` lets a restored record be compared field-for-field against a
/// freshly decoded one (the snapshot round-trip and incremental-equals-full tests
/// rely on this). `Eq` is deliberately NOT derived: `embedding` is `Vec<f32>`,
/// which is not `Eq`. `upsert` `take`s the vector out of the stored
/// [`IndexRecord`] into the in-memory entry, so an in-index record still
/// compares without it; [`MemoryIndex::all_records`] reattaches it so a
/// checkpoint can persist the vector.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct IndexRecord {
    /// Identity of the note.
    pub note_id: NoteId,
    /// Object-store key locating the sealed body.
    pub object_key: String,
    /// Content hash of the sealed body.
    pub cid: Blake3Hash,
    /// Where the note lives.
    pub scope: Scope,
    /// What kind of knowledge the note records (drives recency decay).
    pub note_type: NoteType,
    /// Who authored the note.
    pub author: Ss58,
    /// When the note was last updated. Wall-clock; recency decay reads the
    /// later of this and [`Self::last_reinforced`].
    pub updated: Timestamp,
    /// Lamport clock of the write that produced this record.
    ///
    /// The convergence clock — it orders writes across machines for convergence
    /// where untrusted wall-clocks cannot. `updated` stays the recency clock;
    /// `lamport` rides along for convergence/history and is not read by ranking.
    pub lamport: u64,
    /// Team-key epoch the sealed body was encrypted under. Carried so
    /// [`crate::store::MemoryStore::get`] picks the right key from the key-ring
    /// without re-reading the op that recorded it.
    pub key_epoch: u64,
    /// Free-form tags, included in the lexical leg.
    pub tags: BTreeSet<String>,
    /// The short summary, indexed for both retrieval legs.
    pub summary: String,
    /// This note's OUTGOING typed relations. Recall scans candidates' relations
    /// to demote the notes THIS one supersedes/duplicates and to tag those it
    /// contradicts/refines. `#[serde(default)]` so a snapshot written before typed
    /// relations existed restores with an empty set (append-only wire discipline).
    #[serde(default)]
    pub relations: Vec<TypedLink>,
    /// Distinct identities that reinforced this note (each `Reinforce` op's
    /// author). Recall boosts a note by `|reinforcers|`; carried as the full set
    /// (not just a count) so convergence fidelity and future author-trust
    /// weighting are preserved. `#[serde(default)]` for snapshot back-compat.
    #[serde(default)]
    pub reinforcers: BTreeSet<Ss58>,
    /// The latest reinforcement time, or `None`. Recall ages the note on
    /// `max(updated, last_reinforced)`, so repeated use keeps a note fresh.
    /// `#[serde(default)]` restores a pre-reinforcement snapshot as `None`.
    #[serde(default)]
    pub last_reinforced: Option<Timestamp>,
    /// A precomputed summary embedding. Two sources feed it:
    ///
    /// 1. The binary offloads the ONNX embed onto the blocking pool and threads
    ///    the vector in so [`MemoryIndex::upsert`] does not run that CPU-bound
    ///    work on the async runtime worker (ASYNCBLOCK).
    /// 2. A snapshot restore carries the vector persisted at the last checkpoint,
    ///    so a cold process does not re-embed the whole corpus.
    ///
    /// `None` when neither applied (lexical builds, a snapshot written before
    /// embeddings were persisted, one from another vector space, or a vector
    /// whose length does not match the live embedder). `upsert` then embeds
    /// inline.
    ///
    /// `#[serde(default, skip_serializing_if = "Option::is_none")]`: persisted in
    /// snapshots so restore can skip the model. An older snapshot without the
    /// field deserializes as `None` and re-embeds — the previous behaviour.
    /// Written as base64 of the little-endian floats, read as that or the legacy
    /// number array (see `crate::serde_compact`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::serde_compact::floats"
    )]
    pub embedding: Option<Vec<f32>>,
}

impl IndexRecord {
    /// Take the relations and reinforcement of `existing`, an earlier version
    /// of the same note.
    fn keep_signals_of(&mut self, existing: &Self) {
        self.relations.clone_from(&existing.relations);
        self.reinforcers.clone_from(&existing.reinforcers);
        self.last_reinforced = existing.last_reinforced;
    }
}

/// A retrieval request.
#[derive(Debug, Clone)]
pub struct Query {
    /// The natural-language query text.
    pub text: String,
    /// Team whose notes are in scope.
    pub team: String,
    /// Which of the team's repositories the query may rank.
    pub scope: RecallScope,
    /// Maximum number of pointers to return.
    pub k: usize,
    /// Most weak matches ([`Pointer::strong`] false) to return; every strong
    /// match is returned whatever this is. [`WEAK_MATCH_LIMIT`] for an agent's recall,
    /// `usize::MAX` for tooling that filters the ranking itself and must see all
    /// of it. Applied before `k`.
    pub max_weak: usize,
    /// Which notes may be returned at all, whatever they score.
    pub filter: RecallFilter,
    /// Optional cap on the summed estimated token cost of returned summaries.
    pub token_budget: Option<usize>,
    /// "Now", used as the reference point for recency decay.
    pub now: Timestamp,
}

/// Conditions a note must meet to be returned by a [`Query`]; the default
/// admits every note.
///
/// Applied before the weak-match cap and `k`, so a filtered search returns the
/// best notes that qualify, not what is left of an unfiltered one. Term weights
/// still come from every note in scope, so a filter never changes a note's score.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecallFilter {
    /// Only notes of this type.
    pub note_type: Option<NoteType>,
    /// Only notes carrying every one of these tags, ASCII case ignored.
    pub tags: BTreeSet<String>,
    /// Only notes by this author.
    pub author: Option<Ss58>,
    /// Only notes last updated at or after this time.
    pub updated_from: Option<Timestamp>,
    /// Only notes last updated before this time.
    pub updated_before: Option<Timestamp>,
}

impl RecallFilter {
    /// Whether `record` meets every condition.
    fn admits(&self, record: &IndexRecord) -> bool {
        self.note_type
            .is_none_or(|wanted| record.note_type == wanted)
            && self
                .author
                .as_ref()
                .is_none_or(|wanted| record.author == *wanted)
            && self.updated_from.is_none_or(|from| record.updated >= from)
            && self
                .updated_before
                .is_none_or(|before| record.updated < before)
            && self.tags.iter().all(|wanted| {
                record
                    .tags
                    .iter()
                    .any(|tag| tag.eq_ignore_ascii_case(wanted))
            })
    }
}

/// Which of a team's notes a [`Query`] may rank.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecallScope {
    /// One repository plus the team-global notes, which are always visible.
    /// What an agent's `recall` uses, so it sees its own repo's notes.
    Repo(RepoScope),
    /// Every repository of the team. For local tooling that browses a whole
    /// vault, such as the dashboard search with no repo selected.
    AllRepos,
}

/// The stored location of a note's sealed body, resolved from its [`NoteId`].
///
/// Returned by [`MemoryIndex::locate`] so a caller can fetch and integrity-check
/// the object behind a known id. It carries the object key (where the ciphertext
/// lives) and the ciphertext's content hash (what it should hash to), and
/// deliberately nothing else — `locate` answers "where is it", not "what is it".
#[derive(Debug, Clone)]
pub struct Located {
    /// Object-store key locating the sealed body.
    pub object_key: String,
    /// Content hash of the sealed body, for post-fetch integrity verification.
    pub cid: Blake3Hash,
    /// Team-key epoch the body was sealed under, so the caller selects the right
    /// key from the key-ring.
    pub key_epoch: u64,
}

/// Summaries a sync embeds per blocking task.
///
/// Two of the model's own batches: a multiple of that batch moves no batch
/// boundary, and more than one makes `BatchedModel` treat the call as a bulk
/// embed, which lets a waiting query go first.
pub(crate) const EMBED_CHUNK: usize = 512;

/// A hybrid retrieval index over note summaries.
///
/// Implementations rank by relevance and recency and return [`Pointer`]s, never
/// bodies. The trait is object-safe and `Send + Sync`.
pub trait MemoryIndex: Send + Sync {
    /// Insert `record`, replacing any existing record with the same
    /// [`NoteId`].
    ///
    /// # Errors
    ///
    /// Returns a [`MemError`] if embedding `record.summary` fails.
    fn upsert(&self, record: IndexRecord) -> Result<(), MemError>;

    /// Insert every record in `records`, replacing any existing record with the
    /// same [`NoteId`] — the batch form of [`upsert`](Self::upsert).
    ///
    /// The point of the batch is that an implementation backed by an expensive
    /// embedder can embed all summaries in ONE call: the per-call model-run
    /// overhead dominates a cold rebuild, so folding N single embeds into one
    /// batch is the difference between a slow and a fast reindex. The default
    /// impl is the correct-but-serial fallback (one `upsert` per record); an
    /// impl that owns a batching embedder should override it.
    ///
    /// # Errors
    ///
    /// Returns a [`MemError`] if embedding the summaries fails.
    fn upsert_batch(&self, records: Vec<IndexRecord>) -> Result<(), MemError> {
        for record in records {
            self.upsert(record)?;
        }
        Ok(())
    }

    /// Install `records` as the live set of a rebuild whose writer stamp has
    /// been re-validated: skip the stale-rollback gate so a legitimate
    /// downgrade (removed or quarantined author's higher version no longer
    /// converges) can replace the warmer entry. Redaction and removal
    /// watermarks still refuse resurrection.
    ///
    /// The default forwards to [`upsert_batch`](Self::upsert_batch) (monotonic).
    /// [`InMemoryIndex`] overrides it.
    ///
    /// # Errors
    ///
    /// Same as [`upsert_batch`](Self::upsert_batch).
    fn replace_batch(&self, records: Vec<IndexRecord>) -> Result<(), MemError> {
        self.upsert_batch(records)
    }

    /// Return up to `query.k` pointers ranked by relevance and recency, plus the
    /// total number of in-scope relevant matches (see [`SearchResult`]).
    ///
    /// Only candidates that are relevant — non-zero in at least one retrieval
    /// leg — are eligible; a note unrelated to the query in both legs never
    /// surfaces, even on recency alone.
    ///
    /// # Errors
    ///
    /// Returns a [`MemError`] if embedding the query text fails.
    fn search(&self, query: &Query) -> Result<SearchResult, MemError>;

    /// Find the in-scope live note most similar to `summary` whose similarity is
    /// at least `threshold`, or `None` if nothing is that close.
    ///
    /// This is the write-time dedup probe. Unlike [`search`](Self::search) it
    /// returns RAW similarity, not the fused-and-decayed ranking score — dedup
    /// must ask "is this almost the same note?" on the retrieval scale, before
    /// fusion and recency reshape it. Similarity is cosine on a semantic build and
    /// token-set Jaccard on a lexical build, so a lexical build only catches
    /// near-identical summaries (a deliberately weaker guarantee, documented so a
    /// caller does not over-trust it).
    ///
    /// The default returns `Ok(None)`: an index with no similarity probe simply
    /// does not gate, which fails open (a write is never wrongly refused). The
    /// real [`InMemoryIndex`] overrides it.
    ///
    /// # Errors
    ///
    /// Returns a [`MemError`] if embedding `summary` fails (semantic build only).
    fn nearest_duplicate(
        &self,
        summary: &str,
        team: &str,
        repo: &RepoScope,
        threshold: f32,
        precomputed_vec: Option<&[f32]>,
    ) -> Result<Option<NearDuplicate>, MemError> {
        let _ = (summary, team, repo, threshold, precomputed_vec);
        Ok(None)
    }

    /// Embed `summary` into the same dense vector [`upsert`](Self::upsert) /
    /// [`nearest_duplicate`](Self::nearest_duplicate) would compute for it, so a
    /// caller can precompute it on a blocking thread (see
    /// `MemoryStore::remember_offloaded`) and pass it back — keeping the CPU-bound
    /// ONNX embed off the async runtime worker (ASYNCBLOCK).
    ///
    /// The default returns an empty vector (an index with no embedder contributes no
    /// semantic vector); [`InMemoryIndex`] overrides it to run its embedder.
    ///
    /// # Errors
    ///
    /// Returns a [`MemError`] if the embedder fails.
    fn embed_summary(&self, summary: &str) -> Result<Vec<f32>, MemError> {
        let _ = summary;
        Ok(Vec::new())
    }

    /// Embed every summary in one call — the batch form of
    /// [`embed_summary`](Self::embed_summary).
    ///
    /// Used when persisting a checkpoint built from decoded blobs (the admin
    /// `snapshot` path) so those records carry vectors the next cold process can
    /// reuse. The default loops [`embed_summary`](Self::embed_summary); an
    /// implementation backed by a batching embedder should override it.
    ///
    /// # Errors
    ///
    /// Returns a [`MemError`] if the embedder fails.
    fn embed_summaries(&self, summaries: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
        let mut vectors = Vec::with_capacity(summaries.len());
        for summary in summaries {
            vectors.push(self.embed_summary(summary)?);
        }
        Ok(vectors)
    }

    /// [`upsert`](Self::upsert) a new version of a note's CONTENT, keeping the
    /// relations and reinforcement already indexed for it.
    ///
    /// Those ride on their own ops, so an edit does not change them and its
    /// record cannot know them. `upsert` takes the record's as given, which a
    /// sync relies on to clear them; after an edit it would drop them, and a
    /// superseded note would rank as live, until the next sync restamped them.
    ///
    /// An implementation whose [`set_relation`](Self::set_relation) can run
    /// concurrently should override this to read and write in one step.
    ///
    /// # Errors
    ///
    /// Same as [`upsert`](Self::upsert).
    fn upsert_edited(&self, mut record: IndexRecord) -> Result<(), MemError> {
        if let Some(existing) = self.get_record(record.note_id)? {
            record.keep_signals_of(&existing);
        }
        self.upsert(record)
    }

    /// Remove the record with id `id`, if present.
    ///
    /// # Errors
    ///
    /// This in-memory implementation never errors; the signature is fallible so
    /// a persistent backend can report a storage failure.
    fn remove(&self, id: NoteId) -> Result<(), MemError>;

    /// Remove the record with id `id`, if present, and record `(lamport,
    /// object_key)` as a per-id REMOVAL WATERMARK.
    ///
    /// This is the version-aware counterpart to [`remove`](Self::remove) that
    /// `redact`/`forget` must call instead of the plain form: [`upsert`](Self::upsert)
    /// and [`upsert_batch`](Self::upsert_batch) refuse any later record for `id`
    /// whose `version_key` (see the free function of that name) is at or below
    /// this watermark, exactly like the existing lamport-monotonic guard against
    /// a stale rollback of a still-PRESENT entry — extended to cover an ABSENT
    /// one. Without this, a note `redact`/`forget` just removed has no entry left
    /// to compare a stale sync's re-insert against, so the existing guard cannot
    /// see it and the stale record sails back in.
    ///
    /// A record whose `version_key` is genuinely GREATER than the watermark is a
    /// legitimate later op (e.g. an edit that lands after a [`forget`](Self::remove_at)
    /// tombstone) and is applied normally, clearing the watermark. Redaction is
    /// the other case: call [`redact_at`](Self::redact_at), which never clears.
    ///
    /// # Errors
    ///
    /// Same as [`remove`](Self::remove).
    fn remove_at(&self, id: NoteId, lamport: u64, object_key: &str) -> Result<(), MemError>;

    /// Remove `id` and mark it permanently redacted.
    ///
    /// Unlike [`remove_at`](Self::remove_at), a later higher-lamport upsert
    /// cannot clear this mark — redaction is absorbing. [`retain`](Self::retain)
    /// will not keep the id even when its lamport exceeds the sync baseline, and
    /// [`is_redacted`](Self::is_redacted) reports true so `commit_edit` can
    /// refuse a racing edit.
    ///
    /// The default forwards to [`remove_at`](Self::remove_at) so test fakes that
    /// do not model redaction keep compiling; [`InMemoryIndex`] overrides it.
    ///
    /// # Errors
    ///
    /// Same as [`remove_at`](Self::remove_at).
    fn redact_at(&self, id: NoteId, lamport: u64, object_key: &str) -> Result<(), MemError> {
        self.remove_at(id, lamport, object_key)
    }

    /// Mark `id` permanently redacted: every read stops returning it at once, and
    /// only [`locate`](Self::locate) still finds it.
    ///
    /// Used by `MemoryStore::redact` immediately after the `Redact` op is
    /// durably appended (before the scrub), so a racing `edit` sees
    /// `is_redacted(id) == true` while a failed scrub still leaves the note
    /// locatable for a retry until the next sync's `retain` drops it.
    ///
    /// The default does nothing, for fakes that do not model redaction. An
    /// index that wraps another must forward this, [`redact_at`](Self::redact_at)
    /// and [`is_redacted`](Self::is_redacted), or the race guard silently
    /// turns off.
    ///
    /// # Errors
    ///
    /// Same as [`locate`](Self::locate).
    fn mark_redacted(&self, id: NoteId) -> Result<(), MemError> {
        let _ = id;
        Ok(())
    }

    /// Whether `id` was permanently redacted on this index.
    ///
    /// Default `false` so test fakes that do not model redaction stay honest.
    ///
    /// # Errors
    ///
    /// Same as [`locate`](Self::locate).
    fn is_redacted(&self, id: NoteId) -> Result<bool, MemError> {
        let _ = id;
        Ok(false)
    }

    /// Resolve a note id to its current stored object (key + ciphertext hash),
    /// if indexed.
    ///
    /// This is the lookup that lets `get` hydrate a body the index already
    /// points at, without scanning the blob store. Returns `None` when no record
    /// with `id` exists. A note marked by [`mark_redacted`](Self::mark_redacted)
    /// is still found, for the retry of its scrub, so a result does not mean the
    /// note is live: check [`is_redacted`](Self::is_redacted) too.
    ///
    /// # Errors
    ///
    /// This in-memory implementation never errors; the signature is fallible so
    /// a persistent backend can report a storage failure.
    fn locate(&self, id: NoteId) -> Result<Option<Located>, MemError>;

    /// Record that note `from` now asserts `link`, replacing any relation `from`
    /// held to the same target: the latest-wins-per-target rule convergence
    /// applies. A no-op when `from` is not indexed.
    ///
    /// For a write path that has just appended the op, so recall reflects it
    /// before the next sync. A later sync rebuilds relations from the op-log and
    /// supersedes whatever this set.
    ///
    /// # Errors
    ///
    /// This in-memory implementation never errors; the signature is fallible so
    /// a persistent backend can report a storage failure.
    fn set_relation(&self, from: NoteId, link: TypedLink) -> Result<(), MemError>;

    /// The last reinforcement time of note `id`, if `author` is already one of
    /// its reinforcers; `None` when the note is unknown, was never reinforced,
    /// or `author` is not among those who did.
    ///
    /// The store asks this before appending a `Reinforce` op, to skip one that
    /// would change nothing. The default answers `None` ("not known to be
    /// counted"), which never suppresses an op.
    ///
    /// # Errors
    ///
    /// The in-memory implementation never errors; the signature is fallible so
    /// a persistent backend can report a storage failure.
    fn last_reinforced_with(
        &self,
        _id: NoteId,
        _author: &Ss58,
    ) -> Result<Option<Timestamp>, MemError> {
        Ok(None)
    }

    /// Drop every indexed note whose id is NOT in `keep`, UNLESS its own
    /// `lamport` is newer than `baseline_lamport`.
    ///
    /// This is the authoritative-pruning primitive [`crate::store::MemoryStore::sync`]
    /// needs: after computing the converged *live* set it calls `retain` so a
    /// note that is no longer live — a removed member's note, or one whose
    /// content op no longer survives convergence — is dropped from a long-lived
    /// (warm) index, not just on a cold from-scratch rebuild. `keep` is a
    /// [`BTreeSet`] so the per-entry membership test is `O(log n)`; the receiver
    /// is `&self` (object-safe, no generics) so the method stays dyn-compatible.
    ///
    /// `baseline_lamport` is the Lamport tip of the op-log view `keep` was
    /// computed from (`sync`'s `lamport_tip(members_view)`). `keep` can go
    /// stale the instant it is computed: a concurrent `remember`/`edit` on
    /// this same store can land — durable in the op-log AND upserted into
    /// this index — between that view being read and this `retain` call
    /// running, entirely outside `keep`'s knowledge. Without the guard,
    /// `retain` would delete that just-written note purely because the stale
    /// `keep` does not name it, even though the write already reported
    /// success to its caller — the next `get`/`recall` would then 404 until
    /// the following sync. An entry survives when EITHER `keep` names it OR
    /// its own `record.lamport > baseline_lamport`: the latter can only be
    /// true for an op this view's own convergence never saw, i.e. one minted
    /// after the view was captured, which by definition `keep` cannot speak
    /// to either way. A cold replay passes the same tip it built `keep` from,
    /// so nothing in a consistent snapshot is newer than its own baseline and
    /// pruning is unconditional, exactly as before this guard existed.
    ///
    /// # Errors
    ///
    /// This in-memory implementation never errors; the signature is fallible so
    /// a persistent backend can report a storage failure.
    fn retain(&self, keep: &BTreeSet<NoteId>, baseline_lamport: u64) -> Result<(), MemError>;

    /// Return every indexed record, in unspecified order.
    ///
    /// This is the plain enumeration path for local tooling (the dashboard browse
    /// view) and for checkpoint persist, NOT a retrieval/ranking path: it applies
    /// no scope filter, no query, and no recency decay — the caller filters.
    /// Records are body-free ([`IndexRecord`] carries the summary, never the note
    /// body). When an embedding is in the live index it is reattached onto
    /// [`IndexRecord::embedding`] so a checkpoint can persist the vector; the
    /// public browse surface ([`crate::store::MemoryStore::list_records`]) strips
    /// it. No default impl: enumeration is a required capability, so a backend
    /// that cannot list must say so rather than silently return an empty set.
    ///
    /// # Errors
    ///
    /// This in-memory implementation never errors; the signature is fallible so
    /// a persistent backend can report a storage failure.
    fn all_records(&self) -> Result<Vec<IndexRecord>, MemError>;

    /// Return every indexed record without cloning stored embedding vectors.
    ///
    /// Used by browse/list callers (`list_records`, `brief`, `garden`, `report`,
    /// `path_notes`) that strip embeddings immediately, avoiding multi-MiB
    /// vector copies on large semantic vaults.
    ///
    /// # Errors
    ///
    /// Same as [`all_records`](Self::all_records).
    fn all_records_without_embeddings(&self) -> Result<Vec<IndexRecord>, MemError> {
        let mut records = self.all_records()?;
        for record in &mut records {
            record.embedding = None;
        }
        Ok(records)
    }

    /// The records of [`all_records_without_embeddings`](Self::all_records_without_embeddings)
    /// scoped to `repo` (in any ASCII case, [`repo_scope_visible`]) or
    /// team-global, in the same order: the whole input of the brief and the
    /// edit hook's path notes for `repo`.
    ///
    /// An index that can filter under its lock overrides this, so a call
    /// clones only the notes it returns rather than the whole corpus.
    ///
    /// # Errors
    ///
    /// Same as [`all_records`](Self::all_records).
    fn records_in_repo_scope(&self, repo: &RepoScope) -> Result<Vec<IndexRecord>, MemError> {
        let mut records = self.all_records_without_embeddings()?;
        records.retain(|record| repo_scope_visible(&record.scope.repo, repo));
        Ok(records)
    }

    /// The distinct spellings under which notes of the repository `repo`
    /// (compared without regard to ASCII case) are stored, sorted. Empty for
    /// [`RepoScope::Global`].
    ///
    /// # Errors
    ///
    /// Same as [`all_records`](Self::all_records).
    fn repo_spellings(&self, repo: &RepoScope) -> Result<Vec<String>, MemError> {
        let mut spellings: Vec<String> = self
            .records_in_repo_scope(repo)?
            .into_iter()
            .filter_map(|record| match record.scope.repo {
                RepoScope::Repo(held) => Some(held),
                RepoScope::Global => None,
            })
            .collect();
        spellings.sort_unstable();
        spellings.dedup();
        Ok(spellings)
    }

    /// Number of currently indexed notes.
    ///
    /// # Errors
    ///
    /// Same as [`all_records`](Self::all_records).
    fn len(&self) -> Result<usize, MemError> {
        Ok(self.all_records_without_embeddings()?.len())
    }

    /// Whether the index currently holds no notes.
    ///
    /// # Errors
    ///
    /// Same as [`len`](Self::len).
    fn is_empty(&self) -> Result<bool, MemError> {
        Ok(self.len()? == 0)
    }

    /// Distinct authors present in the live index, without cloning records or
    /// embeddings.
    ///
    /// # Errors
    ///
    /// Same as [`all_records`](Self::all_records).
    fn indexed_authors(&self) -> Result<HashSet<Ss58>, MemError> {
        Ok(self
            .all_records_without_embeddings()?
            .into_iter()
            .map(|record| record.author)
            .collect())
    }

    /// Indexed `(summary, embedding)` pairs for every note NOT in `excluded`,
    /// without cloning unrelated record fields.
    ///
    /// # Errors
    ///
    /// Same as [`all_records`](Self::all_records).
    fn own_vectors_excluding(
        &self,
        excluded: &BTreeSet<NoteId>,
    ) -> Result<BTreeMap<NoteId, (String, Vec<f32>)>, MemError> {
        Ok(self
            .all_records()?
            .into_iter()
            .filter(|record| !excluded.contains(&record.note_id))
            .filter_map(|record| {
                let vector = record.embedding?;
                Some((record.note_id, (record.summary, vector)))
            })
            .collect())
    }

    /// Ids of indexed notes authored by `author` with `lamport > above`,
    /// without cloning records or embeddings.
    ///
    /// # Errors
    ///
    /// Same as [`all_records`](Self::all_records).
    fn own_note_ids_above(&self, author: &Ss58, above: u64) -> Result<Vec<NoteId>, MemError> {
        Ok(self
            .all_records_without_embeddings()?
            .into_iter()
            .filter(|record| record.author == *author && record.lamport > above)
            .map(|record| record.note_id)
            .collect())
    }

    /// Look up one indexed record by id (without its embedding vector), if
    /// present. Used by warm incremental sync to avoid re-decrypting unchanged
    /// attested checkpoint records.
    ///
    /// # Errors
    ///
    /// Same as [`locate`](Self::locate).
    fn get_record(&self, id: NoteId) -> Result<Option<IndexRecord>, MemError> {
        let _ = id;
        Ok(None)
    }

    /// Incoming typed relations targeting `id` (plus mutual `Contradicts`
    /// outgoing from `id`) within `team`, without cloning the whole corpus.
    ///
    /// # Errors
    ///
    /// Same as [`all_records`](Self::all_records).
    fn incoming_relations_for(
        &self,
        team: &str,
        id: NoteId,
    ) -> Result<Vec<PointerRelation>, MemError> {
        let mut incoming = Vec::new();
        for record in self.all_records_without_embeddings()? {
            if record.scope.team != team {
                continue;
            }
            for tl in &record.relations {
                if tl.to == id {
                    incoming.push(PointerRelation {
                        from: record.note_id,
                        rel: tl.rel,
                    });
                }
                if tl.rel == LinkRel::Contradicts && record.note_id == id {
                    incoming.push(PointerRelation {
                        from: tl.to,
                        rel: LinkRel::Contradicts,
                    });
                }
            }
        }
        Ok(incoming)
    }

    /// Whether this index runs the semantic (dense-vector) retrieval leg in
    /// addition to the exact keyword leg — i.e. whether recall can match
    /// paraphrases, not just shared tokens.
    ///
    /// Defaulted to `false` so a lexical/mock implementation is honest without
    /// having to opt in: a caller that badges retrieval (the dashboard) must not
    /// claim semantics a backend does not provide. The real index overrides this
    /// from its embedder ([`Embedder::contributes_semantic_leg`]).
    #[must_use]
    fn is_semantic(&self) -> bool {
        false
    }

    /// Why this index ranks by keywords in place of the model the
    /// configuration asked for ([`Embedder::degraded`]), or `None`.
    #[must_use]
    fn degraded(&self) -> Option<String> {
        None
    }

    /// The vector space of the embeddings this index stores (see
    /// [`Embedder::vector_space`]), or `None` for an index that stores none.
    ///
    /// Defaulted to `None` so a mock without an embedder never claims that a
    /// checkpoint's vectors are its own.
    #[must_use]
    fn vector_space(&self) -> Option<String> {
        None
    }
}

/// A stored record plus the precomputed embedding and tokenized terms of its
/// summary and tags.
///
/// Tokenizing once at upsert time (outside the index mutex) avoids allocating
/// lowercase `Vec<String>` token bags across the live corpus on every
/// [`InMemoryIndex::search`] and [`InMemoryIndex::nearest_duplicate`] call
/// while holding the lock.
struct Entry {
    record: IndexRecord,
    embedding: Arc<[f32]>,
    norm: f32,
    tokens: NoteTokens,
}

/// The words the keyword leg finds a note by.
#[derive(Clone)]
struct NoteTokens {
    /// Sorted, deduplicated lowercase tokens of `summary` + `tags`, without
    /// `path:` tags.
    doc_tokens: Arc<[String]>,
    /// Sorted, deduplicated lowercase tokens of `summary` only.
    summary_tokens: Arc<[String]>,
    /// Sorted [`identifiers`] parts of `summary` that are not among its tokens.
    summary_parts: Arc<[String]>,
    /// The same for the tags: sorted, and in none of the lists above.
    tag_parts: Arc<[String]>,
}

impl Entry {
    fn located(&self) -> Located {
        Located {
            object_key: self.record.object_key.clone(),
            cid: self.record.cid,
            key_epoch: self.record.key_epoch,
        }
    }
}

/// Where a note has a word, the strongest place first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TermSource {
    /// In the summary, by itself or inside an identifier.
    Summary,
    /// By itself in a tag only.
    Tag,
    /// Inside an identifier of a tag only.
    TagPart,
}

impl NoteTokens {
    fn of(record: &IndexRecord) -> Self {
        let mut summary_vec = tokenize(&record.summary);
        summary_vec.sort_unstable();
        summary_vec.dedup();
        let summary_tokens: Arc<[String]> = summary_vec.into();
        let doc_tokens = if record
            .tags
            .iter()
            .all(|tag| tag.starts_with(PATH_TAG_PREFIX))
        {
            Arc::clone(&summary_tokens)
        } else {
            let mut tokens = summary_tokens.as_ref().to_vec();
            // A `path:` tag ties the note to code for the edit hook; its path
            // segments say nothing about what the note is about.
            for tag in record
                .tags
                .iter()
                .filter(|tag| !tag.starts_with(PATH_TAG_PREFIX))
            {
                tokens.extend(tokenize(tag));
            }
            tokens.sort_unstable();
            tokens.dedup();
            Arc::from(tokens)
        };
        let mut summary_parts: BTreeSet<String> = parts_of(&record.summary).collect();
        summary_parts.retain(|part| summary_tokens.binary_search(part).is_err());
        let mut tag_parts: BTreeSet<String> = record
            .tags
            .iter()
            .filter(|tag| !tag.starts_with(PATH_TAG_PREFIX))
            .flat_map(|tag| parts_of(tag))
            .collect();
        tag_parts.retain(|part| {
            doc_tokens.binary_search(part).is_err() && !summary_parts.contains(part)
        });
        Self {
            doc_tokens,
            summary_tokens,
            summary_parts: summary_parts.into_iter().collect(),
            tag_parts: tag_parts.into_iter().collect(),
        }
    }

    /// Each word once, with where the note has it. A tag word that is also part
    /// of an identifier in the summary counts as the summary's.
    fn terms(&self) -> impl Iterator<Item = (&String, TermSource)> {
        let from_summary = self.summary_tokens.iter().chain(self.summary_parts.iter());
        let from_tags = self.doc_tokens.iter().filter(|term| {
            self.summary_tokens.binary_search(term).is_err()
                && self.summary_parts.binary_search(term).is_err()
        });
        from_summary
            .map(|term| (term, TermSource::Summary))
            .chain(from_tags.map(|term| (term, TermSource::Tag)))
            .chain(
                self.tag_parts
                    .iter()
                    .map(|term| (term, TermSource::TagPart)),
            )
    }

    /// Whether `self` and `other` give a note the same postings.
    fn same_terms(&self, other: &Self) -> bool {
        let same = |a: &Arc<[String]>, b: &Arc<[String]>| Arc::ptr_eq(a, b) || a == b;
        same(&self.doc_tokens, &other.doc_tokens)
            && same(&self.summary_tokens, &other.summary_tokens)
            && same(&self.summary_parts, &other.summary_parts)
            && same(&self.tag_parts, &other.tag_parts)
    }
}

/// Every [`identifiers`] part of `text`.
fn parts_of(text: &str) -> impl Iterator<Item = String> + '_ {
    identifiers(text).flat_map(|(_, parts)| parts)
}

/// One reverse-indexed incoming relation targeting a note. Tracking `owner`
/// (the note whose outgoing `record.relations` produced this entry) ensures
/// removing or editing one side of a mutual `Contradicts` pair never deletes
/// the other note's own `Contradicts` entry.
struct IncomingEntry {
    owner: NoteId,
    from: NoteId,
    owner_scope: Scope,
    rel: LinkRel,
}

/// The mutable state one [`InMemoryIndex`] guards behind a single lock: the
/// live entries, inverted term postings, scope counts, reverse relation index,
/// and per-id removal/redaction watermarks.
///
/// All structures live under ONE lock so [`apply_record`]'s stale-rollback and
/// removal-watermark checks, together with the insert/clear and secondary index
/// updates they gate, are atomic with respect to concurrent `remove_at`/`retain`.
#[derive(Default)]
struct IndexState {
    entries: HashMap<NoteId, Entry>,
    /// Inverted index: `term -> scope -> NoteId -> weight` for the notes
    /// containing `term`, by itself or inside an identifier ([`NoteTokens`]),
    /// the weight being what covering
    /// the term is worth for that note, for ranking and for strength
    /// ([`MatchWeight`]). Gives O(1)
    /// per-scope document frequency and lets lexical recall touch only
    /// matching notes instead of scanning the corpus.
    postings: HashMap<String, HashMap<ScopeId, HashMap<NoteId, MatchWeight>>>,
    /// Live note count per scope for O(1) in-scope corpus size `N`.
    scope_counts: HashMap<ScopeId, usize>,
    /// Every scope holding a live note, interned so postings hash a small
    /// integer rather than a team and repository name. A scope whose last note
    /// goes is dropped, so names a teammate wrote to once and forgot do not
    /// stay behind for every all-repositories search to walk.
    scope_ids: HashMap<Scope, ScopeId>,
    /// Ids of dropped scopes, handed out again before a new one is minted, so
    /// ids stay below the number of live scopes however many come and go.
    free_scope_ids: Vec<ScopeId>,
    /// The next id never handed out.
    next_scope_id: ScopeId,
    /// Reverse relation map: `target -> Vec<IncomingEntry>` (with mutual
    /// `Contradicts` entries). Filtered by `query_in_scope(&entry.owner_scope)`
    /// on read so cross-scope superseders never demote or leak.
    incoming: HashMap<NoteId, Vec<IncomingEntry>>,
    /// `note_id -> (lamport, object_key)` of the op that last removed it via
    /// [`InMemoryIndex::remove_at`] (redact/forget). Consulted by
    /// [`apply_record`] so a stale sync cannot resurrect a note removed since
    /// this index last saw it; cleared once a genuinely newer record
    /// supersedes it (in `apply_record`) or a full [`InMemoryIndex::retain`]
    /// rebuild confirms the id is not live (so this map cannot grow
    /// unbounded — see `retain`'s doc comment). Forget uses this map;
    /// redaction also lands here AND in [`IndexState::redacted`].
    removed: BTreeMap<NoteId, (u64, String)>,
    /// Ids that a [`InMemoryIndex::redact_at`] marked absorbing-redacted.
    /// Never cleared by a later upsert or by `retain`: a `Redact` op stays
    /// absorbing at converge, so the local index must not re-admit the id
    /// even when a racing `edit` minted a higher lamport after the sync
    /// view was captured.
    redacted: BTreeSet<NoteId>,
    /// Where a note marked redacted by [`InMemoryIndex::mark_redacted`] was, and
    /// nothing else about it: a redact whose scrub failed must still find it to
    /// retry, while no read may return it. Cleared by `redact_at`, and by a
    /// `retain` whose view no longer holds the note.
    redacting: BTreeMap<NoteId, Located>,
}

impl IndexState {
    /// The id of `scope`, assigned on first sight.
    fn intern_scope(&mut self, scope: &Scope) -> ScopeId {
        if let Some(&id) = self.scope_ids.get(scope) {
            return id;
        }
        // A dropped scope's id is free to reuse: its count reached zero only
        // once every one of its notes was unindexed, postings included.
        let id = self.free_scope_ids.pop().unwrap_or_else(|| {
            // Ids never exceed the live scopes, so `u32::MAX` of them cannot
            // be reached before memory runs out and the saturation never fires.
            let id = self.next_scope_id;
            self.next_scope_id = self.next_scope_id.saturating_add(1);
            id
        });
        self.scope_ids.insert(scope.clone(), id);
        id
    }

    /// The interned scopes a query over `wanted` reads.
    fn wanted_scopes(&self, team: &str, wanted: &RecallScope) -> Vec<ScopeId> {
        match wanted {
            // Every interned scope the repository reads, whatever the case
            // its notes were stored under (see `repo_scope_visible`). There
            // are as many scopes as repositories, so the walk is short.
            RecallScope::Repo(repo) => self
                .scope_ids
                .iter()
                .filter(|(scope, _)| scope.team == team && repo_scope_visible(&scope.repo, repo))
                .map(|(_, &id)| id)
                .collect(),
            RecallScope::AllRepos => self
                .scope_ids
                .iter()
                .filter(|(scope, id)| scope.team == team && self.scope_counts.contains_key(id))
                .map(|(_, &id)| id)
                .collect(),
        }
    }

    fn index_entry(&mut self, entry: &Entry) {
        let id = entry.record.note_id;
        let scope_id = self.intern_scope(&entry.record.scope);
        *self.scope_counts.entry(scope_id).or_insert(0) += 1;
        let tokens = &entry.tokens;
        let tag_only = tokens.doc_tokens.len() - tokens.summary_tokens.len();
        // The parts of the summary's identifiers count as words here too, or a
        // summary of joined words would cover many queries at the length of one.
        let in_summary = tokens.summary_tokens.len() + tokens.summary_parts.len();
        let length = length_factor(note_length(in_summary, tag_only));
        // The parts of tags are diluted by their own number as well, for the same
        // reason, but leave the weight of the whole tags as it is.
        let whole_tag = MatchWeight::in_tags(tag_share(tag_only), length);
        let tag_part = MatchWeight::in_tags(tag_share(tag_only + tokens.tag_parts.len()), length);
        for (term, source) in tokens.terms() {
            let weight = match source {
                TermSource::Summary => MatchWeight::in_summary(length),
                TermSource::Tag => whole_tag,
                TermSource::TagPart => tag_part,
            };
            let by_scope = if let Some(by_scope) = self.postings.get_mut(term.as_str()) {
                by_scope
            } else {
                self.postings
                    .entry(term.clone())
                    .or_insert_with(|| HashMap::with_capacity(1))
            };
            by_scope
                .entry(scope_id)
                .or_insert_with(|| HashMap::with_capacity(1))
                .insert(id, weight);
        }
        Self::add_incoming(
            &mut self.incoming,
            id,
            &entry.record.scope,
            &entry.record.relations,
        );
    }

    fn unindex_entry(&mut self, entry: &Entry) {
        let id = entry.record.note_id;
        if let Some(&scope_id) = self.scope_ids.get(&entry.record.scope) {
            for (term, _) in entry.tokens.terms() {
                if let Some(by_scope) = self.postings.get_mut(term.as_str()) {
                    if let Some(ids) = by_scope.get_mut(&scope_id) {
                        ids.remove(&id);
                        if ids.is_empty() {
                            by_scope.remove(&scope_id);
                        }
                    }
                    if by_scope.is_empty() {
                        self.postings.remove(term.as_str());
                    }
                }
            }
            if let Some(count) = self.scope_counts.get_mut(&scope_id) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.scope_counts.remove(&scope_id);
                    self.scope_ids.remove(&entry.record.scope);
                    self.free_scope_ids.push(scope_id);
                }
            }
        }
        Self::remove_incoming(&mut self.incoming, id, &entry.record.relations);
    }

    fn add_incoming(
        incoming: &mut HashMap<NoteId, Vec<IncomingEntry>>,
        from: NoteId,
        from_scope: &Scope,
        relations: &[TypedLink],
    ) {
        for tl in relations {
            incoming.entry(tl.to).or_default().push(IncomingEntry {
                owner: from,
                from,
                owner_scope: from_scope.clone(),
                rel: tl.rel,
            });
            if tl.rel == LinkRel::Contradicts {
                incoming.entry(from).or_default().push(IncomingEntry {
                    owner: from,
                    from: tl.to,
                    owner_scope: from_scope.clone(),
                    rel: LinkRel::Contradicts,
                });
            }
        }
    }

    fn remove_incoming(
        incoming: &mut HashMap<NoteId, Vec<IncomingEntry>>,
        from: NoteId,
        relations: &[TypedLink],
    ) {
        for tl in relations {
            if let Some(list) = incoming.get_mut(&tl.to) {
                list.retain(|entry| entry.owner != from);
                if list.is_empty() {
                    incoming.remove(&tl.to);
                }
            }
            if tl.rel == LinkRel::Contradicts
                && let Some(list) = incoming.get_mut(&from)
            {
                list.retain(|entry| entry.owner != from);
                if list.is_empty() {
                    incoming.remove(&from);
                }
            }
        }
    }

    fn insert_entry(&mut self, entry: Entry) {
        let id = entry.record.note_id;
        // Fast path for warm resyncs: when scope, token bags, and outgoing
        // relations are unchanged, skip touching postings/scope_counts/incoming.
        // The summary tokens count too: they decide each term's weight.
        if let Some(existing) = self.entries.get_mut(&id)
            && existing.record.scope == entry.record.scope
            && existing.tokens.same_terms(&entry.tokens)
            && existing.record.relations == entry.record.relations
        {
            *existing = entry;
            return;
        }
        if let Some(old) = self.entries.remove(&id) {
            self.unindex_entry(&old);
        }
        self.index_entry(&entry);
        self.entries.insert(id, entry);
    }

    fn remove_entry(&mut self, id: &NoteId) {
        if let Some(old) = self.entries.remove(id) {
            self.unindex_entry(&old);
        }
    }

    /// Whether `id` has any in-scope incoming relation that demotes it.
    fn is_demoted(&self, id: NoteId, team: &str, wanted: &RecallScope) -> bool {
        self.incoming.get(&id).is_some_and(|list| {
            list.iter().any(|entry| {
                entry.rel.demotes_target() && query_in_scope(&entry.owner_scope, team, wanted)
            })
        })
    }

    /// Collect in-scope incoming relations for `id` in deterministic order.
    fn incoming_for(&self, id: NoteId, team: &str, wanted: &RecallScope) -> Vec<PointerRelation> {
        let Some(list) = self.incoming.get(&id) else {
            return Vec::new();
        };
        let mut rels: Vec<PointerRelation> = list
            .iter()
            .filter(|entry| query_in_scope(&entry.owner_scope, team, wanted))
            .map(|entry| PointerRelation {
                from: entry.from,
                rel: entry.rel,
            })
            .collect();
        rels.sort_by_key(|r| (r.from, r.rel));
        rels
    }

    /// In-scope corpus size `N` over the interned scopes a query reads.
    fn in_scope_count(&self, scopes: &[ScopeId]) -> usize {
        scopes
            .iter()
            .filter_map(|id| self.scope_counts.get(id))
            .sum()
    }
}

/// The version ordering used to keep [`InMemoryIndex`] upserts lamport-monotonic:
/// `(lamport, object_key)`. `object_key` ends in `ver_{op_ulid}` — the winning
/// op's id — so this mirrors converge's `(lamport, op_id)` tiebreak, and the
/// record with the greater key is the newer version of the note.
fn version_key(record: &IndexRecord) -> (u64, &str) {
    (record.lamport, record.object_key.as_str())
}

/// Drop `id` from the live map and raise its removal watermark. Shared by
/// [`InMemoryIndex::remove_at`] (forget) and [`InMemoryIndex::redact_at`].
fn record_removal(state: &mut IndexState, id: NoteId, lamport: u64, object_key: &str) {
    state.remove_entry(&id);
    // Keep the watermark itself lamport-monotonic too: a redundant or
    // out-of-order `remove_at` (e.g. a retried call) must never regress a
    // watermark a prior call already recorded.
    let candidate = (lamport, object_key.to_owned());
    let should_update = state.removed.get(&id).is_none_or(|existing| {
        (candidate.0, candidate.1.as_str()) > (existing.0, existing.1.as_str())
    });
    if should_update {
        state.removed.insert(id, candidate);
    }
}

/// Whether upserting `incoming` would roll a note back to a STALER version than
/// the one already stored.
///
/// A `sync` recomputes the index from a converged op-log view, and its
/// `retain`/`upsert_batch` run OUTSIDE the writer lock. If that view was captured
/// before a concurrent `commit_edit` landed, a naive upsert would revert the
/// committed edit — after which `commit_edit`'s own under-lock CAS reads the
/// rolled-back cid and a stale-precondition edit passes and clobbers the
/// committed one (last-writer-wins), and `get` serves the old body until the next
/// sync. Refusing a strictly-older `(lamport, object_key)` closes that race. The
/// gate is strict (`>`), so a same-version re-upsert that only refreshes ranking
/// signals (a Reinforce/Relate with no new content op) still lands.
///
/// `(lamport, object_key)` alone cannot distinguish "a concurrent edit my view
/// missed" (the race — the stored higher op is still the truth) from "the stored
/// higher op is no longer the converged winner" (a legitimate downgrade). A
/// legitimate downgrade arises two ways: (a) the stored op's author forked their
/// chain, so `quarantine_broken_chains` drops it on the next verified read; or
/// (b) the stored op's author was REMOVED from the team, so `read_and_filter`'s
/// member filter excludes their ops and converge reverts the note to a remaining
/// member's older edit. Public [`InMemoryIndex::upsert`] /
/// [`InMemoryIndex::upsert_batch`]
/// therefore refuse BOTH, which is what closes the permanent lost-update.
/// `MemoryStore::sync` re-validates this author's write stamp under the writer
/// lock and, when it is unchanged, installs via [`MemoryIndex::replace_batch`]
/// so a legitimate downgrade can land on a warm index without reopening the
/// race. Redaction and removal watermarks still refuse resurrection on both
/// paths.
fn is_stale_rollback(entries: &HashMap<NoteId, Entry>, incoming: &IndexRecord) -> bool {
    entries
        .get(&incoming.note_id)
        .is_some_and(|existing| version_key(&existing.record) > version_key(incoming))
}

/// Whether `incoming` is at or below the removal watermark [`InMemoryIndex::remove_at`]
/// recorded for its id — i.e. whether applying it would resurrect a note that
/// `redact`/`forget` removed, with nothing newer since re-establishing it.
///
/// [`is_stale_rollback`] alone cannot see this: once `remove_at` drops the
/// entry, there is nothing left in `entries` to compare a stale re-insert
/// against, so that guard's `entries.get(...).is_some_and(...)` is vacuously
/// `false` and a stale record sails through. `removed` is exactly the
/// watermark that closes the gap. The comparison is `<=`, not the strict `<`
/// [`is_stale_rollback`] itself uses against a live entry: unlike a live
/// entry (where a same-version Reinforce/Relate refresh is legitimate and
/// must land), a same-version record for a REMOVED id can only be the exact
/// stale re-insert this watermark exists to refuse, so nothing is lost by
/// refusing the equal case too.
fn is_at_or_below_removal_watermark(
    removed: &BTreeMap<NoteId, (u64, String)>,
    incoming: &IndexRecord,
) -> bool {
    removed
        .get(&incoming.note_id)
        .is_some_and(|(lamport, object_key)| {
            version_key(incoming) <= (*lamport, object_key.as_str())
        })
}

/// Whether `values` is a usable embedding for an embedder of dimensionality `dim`.
///
/// A snapshot-restored or caller-precomputed vector is kept only when its length
/// matches the live embedder: a `HashEmbedder` (64) snapshot restored into a
/// `FastEmbedder` (384) process, or the reverse, must re-embed rather than rank
/// with a wrong-width vector. `None` and the empty vector are misses.
fn embedding_matches_dim(values: Option<&[f32]>, dim: usize) -> bool {
    values.is_some_and(|vector| vector.len() == dim)
}

/// Apply one already-embedded record to `state`: refuse it if
/// [`is_stale_rollback`] says it would roll a live note back, or
/// [`is_at_or_below_removal_watermark`] says it would resurrect a removed
/// one; else insert it and clear any removal watermark for its id (a record
/// that clears the gate is, by construction, genuinely newer than whatever
/// watermark was recorded, so the watermark's job here is done).
///
/// This is the SINGLE apply path [`InMemoryIndex::upsert`],
/// [`InMemoryIndex::upsert_batch`], and [`InMemoryIndex::replace_batch`] all
/// funnel through — the embedding is computed differently on each entry point
/// (single embed vs. one batched embedder call), but the version-gate-then-insert
/// step is identical, so it lives here once rather than duplicated at the call
/// sites.
///
/// `refuse_rollback` is the concurrent-edit gate ([`is_stale_rollback`]). A
/// rebuild whose writer stamp has been re-validated passes `false` so a
/// legitimate downgrade can land; redaction and removal watermarks still
/// refuse resurrection either way.
fn apply_record(
    state: &mut IndexState,
    record: IndexRecord,
    embedding: Arc<[f32]>,
    norm: f32,
    tokens: NoteTokens,
    refuse_rollback: bool,
) {
    if state.redacted.contains(&record.note_id)
        || (refuse_rollback && is_stale_rollback(&state.entries, &record))
        || is_at_or_below_removal_watermark(&state.removed, &record)
    {
        return;
    }
    state.removed.remove(&record.note_id);
    state.insert_entry(Entry {
        record,
        embedding,
        norm,
        tokens,
    });
}

/// In-memory [`MemoryIndex`] backed by hash tables and an inverted term index,
/// for tests and the offline fallback.
pub struct InMemoryIndex {
    embedder: Arc<dyn Embedder>,
    // `RwLock` lets concurrent readers (`search`, `locate`, `nearest_duplicate`,
    // `all_records`) run in parallel on the shared daemon while serializing
    // mutations (`upsert`, `retain`, `remove_at`).
    state: RwLock<IndexState>,
}

impl InMemoryIndex {
    /// Build an index that embeds summaries with `embedder`.
    #[must_use]
    pub fn new(embedder: Arc<dyn Embedder>) -> Self {
        Self {
            embedder,
            state: RwLock::new(IndexState::default()),
        }
    }

    /// Build an index using the default [`HashEmbedder`] fallback.
    #[must_use]
    pub fn with_hash_embedder() -> Self {
        Self::new(Arc::new(HashEmbedder::default()))
    }

    /// The width of the vectors this index stores: the embedder's, or `0` when
    /// its vectors carry no signal ([`Embedder::contributes_semantic_leg`]).
    ///
    /// Search and the duplicate gate then run on tokens alone, so a vector
    /// would be computed, held and persisted in every checkpoint for nothing.
    /// A precomputed or restored vector is dropped for the same reason.
    fn vector_dim(&self) -> usize {
        if self.embedder.contributes_semantic_leg() {
            self.embedder.dim()
        } else {
            0
        }
    }

    /// Insert `record` into the live map, bypassing [`apply_record`].
    ///
    /// Test-only: production upserts must go through the watermark and
    /// redaction gates. This exists so a retain test can plant an entry for
    /// an already-redacted id — a state `upsert` refuses — and prove `retain`
    /// drops it even when `lamport > baseline`.
    #[cfg(test)]
    fn insert_entry_unchecked(&self, record: IndexRecord) {
        let tokens = NoteTokens::of(&record);
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        guard.insert_entry(Entry {
            record,
            embedding: Arc::from([]),
            norm: 0.0,
            tokens,
        });
    }
}

impl fmt::Debug for InMemoryIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `dyn Embedder` is not `Debug`; surface its dimensionality instead.
        // Deliberately does not lock `state`: a `Debug` impl must not risk
        // blocking or interacting with lock poisoning.
        f.debug_struct("InMemoryIndex")
            .field("embed_dim", &self.embedder.dim())
            .finish_non_exhaustive()
    }
}

impl InMemoryIndex {
    fn apply_batch(
        &self,
        records: Vec<IndexRecord>,
        refuse_rollback: bool,
    ) -> Result<(), MemError> {
        type CachedEmbed = (Arc<[f32]>, f32);
        type PreparedRecord = (IndexRecord, Arc<[f32]>, f32, NoteTokens);

        if records.is_empty() {
            return Ok(());
        }
        let dim = self.vector_dim();
        let reused: Vec<(Option<CachedEmbed>, Option<NoteTokens>)> = {
            let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
            records
                .iter()
                .map(|record| {
                    let existing = guard
                        .entries
                        .get(&record.note_id)
                        .filter(|entry| entry.record.summary == record.summary);
                    let reused_embed = if embedding_matches_dim(record.embedding.as_deref(), dim) {
                        None
                    } else {
                        existing.map(|entry| (Arc::clone(&entry.embedding), entry.norm))
                    };
                    let reused_tokens = existing
                        .filter(|entry| entry.record.tags == record.tags)
                        .map(|entry| entry.tokens.clone());
                    (reused_embed, reused_tokens)
                })
                .collect()
        };

        let summaries: Vec<String> = records
            .iter()
            .zip(&reused)
            .filter(|(record, (hit_embed, _))| {
                dim > 0
                    && hit_embed.is_none()
                    && !embedding_matches_dim(record.embedding.as_deref(), dim)
            })
            .map(|(record, _)| record.summary.clone())
            .collect();
        let mut fresh = if summaries.is_empty() {
            Vec::new()
        } else {
            self.embedder.embed(&summaries)?
        };
        fresh.resize(summaries.len(), Vec::new());
        let mut fresh = fresh.into_iter();
        let prepared: Vec<PreparedRecord> = records
            .into_iter()
            .zip(reused)
            .map(|(mut record, (hit_embed, hit_tokens))| {
                let (embedding, norm) = if let Some(values) =
                    record.embedding.take().filter(|values| values.len() == dim)
                {
                    let norm = l2_norm(&values);
                    (Arc::from(values), norm)
                } else if let Some((embed, norm)) = hit_embed {
                    (embed, norm)
                } else {
                    let values = fresh.next().unwrap_or_default();
                    let norm = l2_norm(&values);
                    (Arc::from(values), norm)
                };
                let tokens = hit_tokens.unwrap_or_else(|| NoteTokens::of(&record));
                (record, embedding, norm, tokens)
            })
            .collect();
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        for (record, embedding, norm, tokens) in prepared {
            apply_record(&mut guard, record, embedding, norm, tokens, refuse_rollback);
        }
        Ok(())
    }
}

impl InMemoryIndex {
    /// Embed (or reuse the stored vector), tokenize, and insert `record`; with
    /// `keep_signals`, it takes the relations and reinforcement of the entry it
    /// replaces, under the same write lock.
    fn upsert_record(&self, mut record: IndexRecord, keep_signals: bool) -> Result<(), MemError> {
        let dim = self.vector_dim();
        let precomputed = record.embedding.take().filter(|values| values.len() == dim);
        let (reused_embed, reused_tokens) = {
            let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
            let existing = guard
                .entries
                .get(&record.note_id)
                .filter(|entry| entry.record.summary == record.summary);
            let embed = if precomputed.is_some() {
                None
            } else {
                existing.map(|entry| (Arc::clone(&entry.embedding), entry.norm))
            };
            let tokens = existing
                .filter(|entry| entry.record.tags == record.tags)
                .map(|entry| entry.tokens.clone());
            (embed, tokens)
        };

        let (embedding, norm) = if let Some(values) = precomputed {
            let norm = l2_norm(&values);
            (Arc::from(values), norm)
        } else if let Some((embed, norm)) = reused_embed {
            (embed, norm)
        } else if dim == 0 {
            (Arc::from([]), 0.0)
        } else {
            let values = self
                .embedder
                .embed(std::slice::from_ref(&record.summary))?
                .into_iter()
                .next()
                .unwrap_or_default();
            let norm = l2_norm(&values);
            (Arc::from(values), norm)
        };
        let tokens = reused_tokens.unwrap_or_else(|| NoteTokens::of(&record));

        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if keep_signals && let Some(existing) = guard.entries.get(&record.note_id) {
            record.keep_signals_of(&existing.record);
        }
        apply_record(&mut guard, record, embedding, norm, tokens, true);
        Ok(())
    }
}

impl MemoryIndex for InMemoryIndex {
    fn upsert(&self, record: IndexRecord) -> Result<(), MemError> {
        self.upsert_record(record, false)
    }

    fn upsert_edited(&self, record: IndexRecord) -> Result<(), MemError> {
        self.upsert_record(record, true)
    }

    fn upsert_batch(&self, records: Vec<IndexRecord>) -> Result<(), MemError> {
        self.apply_batch(records, true)
    }

    fn replace_batch(&self, records: Vec<IndexRecord>) -> Result<(), MemError> {
        self.apply_batch(records, false)
    }

    fn embed_summary(&self, summary: &str) -> Result<Vec<f32>, MemError> {
        if self.vector_dim() == 0 {
            return Ok(Vec::new());
        }
        Ok(self
            .embedder
            .embed(&[summary.to_string()])?
            .into_iter()
            .next()
            .unwrap_or_default())
    }

    fn embed_summaries(&self, summaries: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
        if summaries.is_empty() || self.vector_dim() == 0 {
            return Ok(Vec::new());
        }
        self.embedder.embed(summaries)
    }

    fn search(&self, query: &Query) -> Result<SearchResult, MemError> {
        // The vector leg runs only when the embedder's output carries signal
        // beyond the keyword leg. Skip query embedding entirely on lexical builds.
        let semantic_floor = self
            .embedder
            .contributes_semantic_leg()
            .then(|| self.embedder.relevance_threshold());
        let (query_embedding, query_norm) = if semantic_floor.is_some() {
            let vec = self
                .embedder
                .embed_queries(std::slice::from_ref(&query.text))?
                .into_iter()
                .next()
                .unwrap_or_default();
            let norm = l2_norm(&vec);
            (vec, norm)
        } else {
            (Vec::new(), 0.0)
        };
        let mut distinct_tokens = query_tokens(&query.text);
        distinct_tokens.sort_unstable();
        distinct_tokens.dedup();
        // In a map, so an identifier the query repeats counts once.
        let query_identifiers: BTreeMap<String, Vec<String>> = identifiers(&query.text).collect();

        let strong_relevance = if semantic_floor.is_some() {
            STRONG_RELEVANCE_SEMANTIC
        } else {
            STRONG_RELEVANCE_LEXICAL
        };

        let (pointers, total_matched) = {
            let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
            let scopes = guard.wanted_scopes(&query.team, &query.scope);
            let n_in_scope = guard.in_scope_count(&scopes);
            if n_in_scope == 0 {
                return Ok(SearchResult {
                    pointers: Vec::new(),
                    total_matched: 0,
                });
            }

            let terms = QueryTerms::weigh(
                &guard,
                &distinct_tokens,
                &query_identifiers,
                n_in_scope,
                &scopes,
            );
            let hits = match semantic_floor {
                None => collect_lexical_hits(&guard, &terms, &scopes, query, strong_relevance),
                Some(floor) => collect_semantic_hits(
                    &guard,
                    &terms,
                    &scopes,
                    &query_embedding,
                    query_norm,
                    floor,
                    query,
                    strong_relevance,
                ),
            };

            let (hits, total_matched) = select_ranked(hits, query.max_weak, query.k);
            let pointers = materialize_pointers(&guard, hits, &query.team, &query.scope);
            (pointers, total_matched)
        };

        Ok(SearchResult {
            pointers: apply_token_budget(pointers, query.token_budget),
            total_matched,
        })
    }

    fn nearest_duplicate(
        &self,
        summary: &str,
        team: &str,
        repo: &RepoScope,
        threshold: f32,
        precomputed_vec: Option<&[f32]>,
    ) -> Result<Option<NearDuplicate>, MemError> {
        let semantic = self.embedder.contributes_semantic_leg();
        let (query_vec, query_norm) = if semantic {
            let vec = match precomputed_vec {
                Some(precomputed) => precomputed.to_vec(),
                None => self
                    .embedder
                    .embed(&[summary.to_string()])?
                    .into_iter()
                    .next()
                    .unwrap_or_default(),
            };
            let norm = l2_norm(&vec);
            (vec, norm)
        } else {
            (Vec::new(), 0.0)
        };
        let query_tokens = if semantic {
            Vec::new()
        } else {
            let mut tokens = tokenize(summary);
            tokens.sort_unstable();
            tokens.dedup();
            tokens
        };

        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let mut best: Option<NearDuplicate> = None;
        for entry in guard.entries.values() {
            if !in_scope(&entry.record.scope, team, repo) {
                continue;
            }
            let similarity = if semantic {
                cosine_with_norms(&query_vec, query_norm, &entry.embedding, entry.norm)
            } else {
                jaccard_sorted(&query_tokens, &entry.tokens.summary_tokens)
            };
            if similarity.is_nan() || similarity < threshold {
                continue;
            }
            let improves = match &best {
                Some(current) => match similarity.total_cmp(&current.similarity) {
                    std::cmp::Ordering::Greater => true,
                    std::cmp::Ordering::Equal => entry.record.note_id < current.note_id,
                    std::cmp::Ordering::Less => false,
                },
                None => true,
            };
            if improves {
                best = Some(NearDuplicate {
                    note_id: entry.record.note_id,
                    similarity,
                });
            }
        }
        Ok(best)
    }

    fn remove(&self, id: NoteId) -> Result<(), MemError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        guard.remove_entry(&id);
        Ok(())
    }

    fn remove_at(&self, id: NoteId, lamport: u64, object_key: &str) -> Result<(), MemError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        record_removal(&mut guard, id, lamport, object_key);
        Ok(())
    }

    fn redact_at(&self, id: NoteId, lamport: u64, object_key: &str) -> Result<(), MemError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        record_removal(&mut guard, id, lamport, object_key);
        guard.redacted.insert(id);
        guard.redacting.remove(&id);
        Ok(())
    }

    fn mark_redacted(&self, id: NoteId) -> Result<(), MemError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        guard.redacted.insert(id);
        if let Some(located) = guard.entries.get(&id).map(Entry::located) {
            guard.redacting.insert(id, located);
            guard.remove_entry(&id);
        }
        Ok(())
    }

    fn is_redacted(&self, id: NoteId) -> Result<bool, MemError> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        Ok(guard.redacted.contains(&id))
    }

    fn locate(&self, id: NoteId) -> Result<Option<Located>, MemError> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        Ok(guard
            .entries
            .get(&id)
            .map(Entry::located)
            .or_else(|| guard.redacting.get(&id).cloned()))
    }

    fn set_relation(&self, from: NoteId, link: TypedLink) -> Result<(), MemError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let state = &mut *guard;
        if let Some(entry) = state.entries.get_mut(&from) {
            IndexState::remove_incoming(&mut state.incoming, from, &entry.record.relations);
            let relations = &mut entry.record.relations;
            relations.retain(|held| held.to != link.to);
            // Kept sorted, the order a sync materializes from its `BTreeSet`.
            let at = relations.partition_point(|held| *held < link);
            relations.insert(at, link);
            IndexState::add_incoming(&mut state.incoming, from, &entry.record.scope, relations);
        }
        Ok(())
    }

    fn last_reinforced_with(
        &self,
        id: NoteId,
        author: &Ss58,
    ) -> Result<Option<Timestamp>, MemError> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        Ok(guard
            .entries
            .get(&id)
            .filter(|entry| entry.record.reinforcers.contains(author))
            .and_then(|entry| entry.record.last_reinforced))
    }

    fn retain(&self, keep: &BTreeSet<NoteId>, baseline_lamport: u64) -> Result<(), MemError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let to_drop: Vec<NoteId> = {
            let state = &*guard;
            state
                .entries
                .iter()
                .filter(|(note_id, entry)| {
                    state.redacted.contains(note_id)
                        || (!keep.contains(note_id) && entry.record.lamport <= baseline_lamport)
                })
                .map(|(&note_id, _)| note_id)
                .collect()
        };
        for note_id in to_drop {
            guard.remove_entry(&note_id);
        }
        // An unconfirmed `Redact` may not be in the log yet: then `keep` still names
        // the note, and a retry needs its location.
        guard.redacting.retain(|note_id, _| keep.contains(note_id));
        guard
            .removed
            .retain(|note_id, _watermark| keep.contains(note_id));
        Ok(())
    }

    fn all_records(&self) -> Result<Vec<IndexRecord>, MemError> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let mut records: Vec<IndexRecord> = guard
            .entries
            .values()
            .map(|entry| {
                let mut record = entry.record.clone();
                if !entry.embedding.is_empty() {
                    record.embedding = Some(entry.embedding.to_vec());
                }
                record
            })
            .collect();
        records.sort_unstable_by_key(|record| record.note_id);
        Ok(records)
    }

    fn all_records_without_embeddings(&self) -> Result<Vec<IndexRecord>, MemError> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let mut records: Vec<IndexRecord> = guard
            .entries
            .values()
            .map(|entry| entry.record.clone())
            .collect();
        records.sort_unstable_by_key(|record| record.note_id);
        Ok(records)
    }

    fn records_in_repo_scope(&self, repo: &RepoScope) -> Result<Vec<IndexRecord>, MemError> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let mut records: Vec<IndexRecord> = guard
            .entries
            .values()
            .filter(|entry| repo_scope_visible(&entry.record.scope.repo, repo))
            .map(|entry| entry.record.clone())
            .collect();
        records.sort_unstable_by_key(|record| record.note_id);
        Ok(records)
    }

    fn len(&self) -> Result<usize, MemError> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        Ok(guard.entries.len())
    }

    fn repo_spellings(&self, repo: &RepoScope) -> Result<Vec<String>, MemError> {
        if *repo == RepoScope::Global {
            return Ok(Vec::new());
        }
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        // One walk over the interned scopes (one per repository), not over
        // every note.
        let mut spellings: Vec<String> = guard
            .scope_ids
            .iter()
            .filter(|(_, id)| guard.scope_counts.contains_key(id))
            .filter_map(|(scope, _)| match &scope.repo {
                RepoScope::Repo(held) if repo_scope_visible(&scope.repo, repo) => {
                    Some(held.clone())
                }
                _ => None,
            })
            .collect();
        spellings.sort_unstable();
        spellings.dedup();
        Ok(spellings)
    }

    fn indexed_authors(&self) -> Result<HashSet<Ss58>, MemError> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let mut authors = HashSet::new();
        for entry in guard.entries.values() {
            if !authors.contains(&entry.record.author) {
                authors.insert(entry.record.author.clone());
            }
        }
        Ok(authors)
    }

    fn own_vectors_excluding(
        &self,
        excluded: &BTreeSet<NoteId>,
    ) -> Result<BTreeMap<NoteId, (String, Vec<f32>)>, MemError> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        Ok(guard
            .entries
            .values()
            .filter(|entry| {
                !entry.embedding.is_empty() && !excluded.contains(&entry.record.note_id)
            })
            .map(|entry| {
                (
                    entry.record.note_id,
                    (entry.record.summary.clone(), entry.embedding.to_vec()),
                )
            })
            .collect())
    }

    fn own_note_ids_above(&self, author: &Ss58, above: u64) -> Result<Vec<NoteId>, MemError> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        Ok(guard
            .entries
            .values()
            .filter(|entry| entry.record.author == *author && entry.record.lamport > above)
            .map(|entry| entry.record.note_id)
            .collect())
    }

    fn get_record(&self, id: NoteId) -> Result<Option<IndexRecord>, MemError> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        Ok(guard.entries.get(&id).map(|entry| entry.record.clone()))
    }

    fn incoming_relations_for(
        &self,
        team: &str,
        id: NoteId,
    ) -> Result<Vec<PointerRelation>, MemError> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        Ok(guard.incoming_for(id, team, &RecallScope::AllRepos))
    }

    fn is_semantic(&self) -> bool {
        self.embedder.contributes_semantic_leg()
    }

    fn degraded(&self) -> Option<String> {
        self.embedder.degraded()
    }

    fn vector_space(&self) -> Option<String> {
        Some(self.embedder.vector_space())
    }
}

/// Lightweight ranked hit sorted before materializing `Pointer` strings for
/// only the top `k` results.
#[derive(Clone, Copy)]
struct ScoredHit {
    note_id: NoteId,
    score: f32,
    relevance: f32,
    strong: bool,
}

/// The order of a ranking: score descending with a `note_id` tie-break, so it
/// is total and deterministic; `total_cmp` orders floats without `NaN`
/// ambiguity.
fn hit_order(a: &ScoredHit, b: &ScoredHit) -> std::cmp::Ordering {
    b.score.total_cmp(&a.score).then(a.note_id.cmp(&b.note_id))
}

/// Keep `slice`'s best `n` hits in [`hit_order`] at its front and drop the
/// rest, in linear time; the kept ones are left unordered.
fn keep_best(hits: &mut Vec<ScoredHit>, n: usize) {
    if hits.len() <= n {
        return;
    }
    if n > 0 {
        hits.select_nth_unstable_by(n - 1, hit_order);
    }
    hits.truncate(n);
}

/// Every strong hit and the best `max_weak` weak ones, then the best `k` of
/// those in [`hit_order`], and how many there were before `k` cut them.
///
/// Selects before it sorts, so a broad query sorts at most `k` hits rather
/// than every match. The result is the same as sorting all hits, keeping the
/// strong ones and the first `max_weak` weak ones, and truncating to `k`,
/// because [`hit_order`] is a total order.
fn select_ranked(hits: Vec<ScoredHit>, max_weak: usize, k: usize) -> (Vec<ScoredHit>, usize) {
    let (mut kept, mut weak): (Vec<ScoredHit>, Vec<ScoredHit>) =
        hits.into_iter().partition(|hit| hit.strong);
    keep_best(&mut weak, max_weak);
    kept.append(&mut weak);
    // Captured BEFORE `k` and the token budget drop the tail.
    let total_matched = kept.len();
    keep_best(&mut kept, k);
    kept.sort_unstable_by(hit_order);
    (kept, total_matched)
}

/// The query's words as the in-scope notes weigh them.
struct QueryTerms<'a> {
    /// Each token an in-scope note contains, with its IDF.
    known: Vec<(&'a str, f32)>,
    /// The query's identifiers whose words some in-scope note has.
    identifiers: Vec<IdentifierTerm<'a>>,
    /// What a note covering the whole query reaches.
    total: f32,
}

/// What all the words of an identifier are worth next to the identifier itself:
/// enough below it that a note naming `WrappedKey` ranks before one that only
/// says "wrapped key", when nothing else tells them apart.
const PARTS_WEIGHT: f32 = 0.9;

/// The words inside an identifier of the query. Together they stand in for the
/// identifier on a note that has the words, so a query for `WrappedKey` finds
/// "wrapped key". They only ever count for as much as they beat what the note
/// already gets for the identifier itself, and they never change `total`.
struct IdentifierTerm<'a> {
    /// The whole identifier with its IDF, or `None` when no in-scope note has it.
    whole: Option<(&'a str, f32)>,
    /// Each word an in-scope note has, with its share of the identifier's weight.
    parts: Vec<(&'a str, f32)>,
}

impl<'a> QueryTerms<'a> {
    fn weigh(
        state: &IndexState,
        distinct_tokens: &'a [String],
        identifiers: &'a BTreeMap<String, Vec<String>>,
        n_in_scope: usize,
        scopes: &[ScopeId],
    ) -> Self {
        let unseen = unseen_token_weight(n_in_scope);
        let mut known = Vec::with_capacity(distinct_tokens.len());
        let mut known_weight = 0.0_f32;
        for token in distinct_tokens {
            if let Some(idf) = term_idf(state, token, n_in_scope, scopes) {
                known_weight += idf;
                known.push((token.as_str(), idf));
            }
        }
        #[expect(
            clippy::cast_precision_loss,
            reason = "token counts of one query are small; f32 represents it exactly"
        )]
        let unseen_count = (distinct_tokens.len() - known.len()) as f32;
        let mut terms = Vec::new();
        for (identifier, words) in identifiers {
            let whole = term_idf(state, identifier, n_in_scope, scopes);
            let weight = PARTS_WEIGHT * whole.unwrap_or(unseen);
            let words: BTreeMap<&str, Option<f32>> = words
                .iter()
                .filter(|word| !is_stopword(word))
                .map(|word| (word.as_str(), term_idf(state, word, n_in_scope, scopes)))
                .collect();
            let sum: f32 = words.values().map(|idf| idf.unwrap_or(unseen)).sum();
            // At most its own IDF: a common word is no rarer for being part of an
            // identifier that nothing contains.
            let parts: Vec<(&str, f32)> = words
                .into_iter()
                .filter_map(|(part, idf)| idf.map(|idf| (part, idf.min(weight * idf / sum))))
                .collect();
            if !parts.is_empty() {
                terms.push(IdentifierTerm {
                    whole: whole.map(|idf| (identifier.as_str(), idf)),
                    parts,
                });
            }
        }
        Self {
            known,
            identifiers: terms,
            total: known_weight + unseen_count * unseen,
        }
    }
}

/// The IDF of `token` among the in-scope notes, or `None` when none has it.
fn term_idf(state: &IndexState, token: &str, n_in_scope: usize, scopes: &[ScopeId]) -> Option<f32> {
    let by_scope = state.postings.get(token)?;
    let df: usize = scopes
        .iter()
        .filter_map(|id| by_scope.get(id))
        .map(HashMap::len)
        .sum();
    #[expect(
        clippy::cast_precision_loss,
        reason = "in-scope corpus size and document frequency are small counts; f32 represents them exactly"
    )]
    let idf = (1.0 + n_in_scope as f32 / df as f32).ln();
    (df > 0).then_some(idf)
}

/// Materialize `Pointer`s (cloning summary/scope/author/relations) ONLY for the
/// `<= k` surviving winners.
fn materialize_pointers(
    state: &IndexState,
    hits: Vec<ScoredHit>,
    team: &str,
    scope: &RecallScope,
) -> Vec<Pointer> {
    let mut pointers = Vec::with_capacity(hits.len());
    for hit in hits {
        if let Some(entry) = state.entries.get(&hit.note_id) {
            let record = &entry.record;
            pointers.push(Pointer {
                note_id: hit.note_id,
                summary: record.summary.clone(),
                score: hit.score,
                relevance: hit.relevance,
                strong: hit.strong,
                scope: record.scope.clone(),
                note_type: record.note_type,
                author: record.author.clone(),
                updated: record.updated,
                lamport: record.lamport,
                relations: state.incoming_for(hit.note_id, team, scope),
            });
        }
    }
    pointers
}

/// Pure lexical candidate scoring: touches only documents in the postings lists
/// of matched query tokens.
fn collect_lexical_hits(
    state: &IndexState,
    terms: &QueryTerms<'_>,
    scopes: &[ScopeId],
    query: &Query,
    strong_relevance: f32,
) -> Vec<ScoredHit> {
    let mut hits = Vec::new();
    let QueryTerms {
        known,
        identifiers,
        total,
    } = terms;
    if *total <= 0.0 || (known.is_empty() && identifiers.is_empty()) {
        return hits;
    }
    let mut push = |id: NoteId, covered: MatchWeight| {
        let relevance = fuse_relevance((covered.rank / *total).min(1.0), 0.0);
        let strength = fuse_relevance((covered.strong / *total).min(1.0), 0.0);
        if relevance > 0.0
            && let Some(entry) = state.entries.get(&id)
            && query.filter.admits(&entry.record)
        {
            hits.push(score_entry(
                state,
                entry,
                relevance,
                strength >= strong_relevance,
                query,
            ));
        }
    };
    if identifiers.is_empty()
        && let [(tok, weight)] = known[..]
    {
        if let Some(by_scope) = state.postings.get(tok) {
            for_each_posting(by_scope, scopes, |id, match_weight| {
                let mut covered = MatchWeight::default();
                covered.add_scaled(weight, match_weight);
                push(id, covered);
            });
        }
        return hits;
    }
    let covered_by_id = covered_weights(state, terms, scopes);
    for (id, covered) in covered_by_id {
        push(id, covered);
    }
    hits
}

/// Hybrid candidate scoring: accumulates lexical coverage from postings lists,
/// then scans in-scope embeddings using precomputed norms.
#[expect(
    clippy::too_many_arguments,
    reason = "internal helper splitting semantic scoring out of `InMemoryIndex::search`"
)]
fn collect_semantic_hits(
    state: &IndexState,
    terms: &QueryTerms<'_>,
    scopes: &[ScopeId],
    query_embedding: &[f32],
    query_norm: f32,
    floor: f32,
    query: &Query,
    strong_relevance: f32,
) -> Vec<ScoredHit> {
    let total = terms.total;
    let covered_by_id = if total > 0.0 {
        covered_weights(state, terms, scopes)
    } else {
        HashMap::new()
    };
    let mut hits = Vec::new();
    for entry in state.entries.values() {
        if !query_in_scope(&entry.record.scope, &query.team, &query.scope)
            || !query.filter.admits(&entry.record)
        {
            continue;
        }
        let cos = cosine_with_norms(query_embedding, query_norm, &entry.embedding, entry.norm);
        let semantic = cosine_strength(cos, floor);
        let (lexical_rank, lexical_strong) = if total > 0.0 {
            covered_by_id
                .get(&entry.record.note_id)
                .map_or((0.0, 0.0), |covered| {
                    (
                        (covered.rank / total).min(1.0),
                        (covered.strong / total).min(1.0),
                    )
                })
        } else {
            (0.0, 0.0)
        };
        let relevance = fuse_relevance(lexical_rank, semantic);
        if relevance <= 0.0 {
            continue;
        }
        let strength = fuse_relevance(lexical_strong, semantic);
        hits.push(score_entry(
            state,
            entry,
            relevance,
            strength >= strong_relevance,
            query,
        ));
    }
    hits
}

/// The query weight each in-scope note covers: the IDF of every known query
/// token it contains, scaled by what the token is worth to that note, for
/// ranking and for strength ([`MatchWeight`]).
fn covered_weights(
    state: &IndexState,
    terms: &QueryTerms<'_>,
    scopes: &[ScopeId],
) -> HashMap<NoteId, MatchWeight> {
    let mut covered_by_id: HashMap<NoteId, MatchWeight> = HashMap::new();
    for &(tok, weight) in &terms.known {
        if let Some(by_scope) = state.postings.get(tok) {
            for_each_posting(by_scope, scopes, |id, match_weight| {
                covered_by_id
                    .entry(id)
                    .or_default()
                    .add_scaled(weight, match_weight);
            });
        }
    }
    for term in &terms.identifiers {
        let mut by_parts: HashMap<NoteId, MatchWeight> = HashMap::new();
        for &(part, weight) in &term.parts {
            if let Some(by_scope) = state.postings.get(part) {
                for_each_posting(by_scope, scopes, |id, match_weight| {
                    by_parts
                        .entry(id)
                        .or_default()
                        .add_scaled(weight, match_weight);
                });
            }
        }
        if let Some((whole, weight)) = term.whole
            && let Some(by_scope) = state.postings.get(whole)
        {
            for_each_posting(by_scope, scopes, |id, match_weight| {
                if let Some(covered) = by_parts.get_mut(&id) {
                    // What the note already has for the identifier itself.
                    covered.rank = (covered.rank - weight * match_weight.rank).max(0.0);
                    covered.strong = (covered.strong - weight * match_weight.strong).max(0.0);
                }
            });
        }
        for (id, covered) in by_parts {
            covered_by_id
                .entry(id)
                .or_default()
                .add_scaled(1.0, covered);
        }
    }
    covered_by_id
}

/// Visit every `NoteId` of a term's postings in `scopes`, with the term's
/// weight for that note, without allocating.
fn for_each_posting(
    by_scope: &HashMap<ScopeId, HashMap<NoteId, MatchWeight>>,
    scopes: &[ScopeId],
    mut visit: impl FnMut(NoteId, MatchWeight),
) {
    for scope in scopes {
        if let Some(ids) = by_scope.get(scope) {
            for (&id, &weight) in ids {
                visit(id, weight);
            }
        }
    }
}

/// Compute one candidate's final score without cloning any heap fields.
///
/// `relevance` ranks it; `strong` is decided by the caller, which weighs
/// hidden tag words higher for strength than for rank ([`MatchWeight`]).
fn score_entry(
    state: &IndexState,
    entry: &Entry,
    relevance: f32,
    strong: bool,
    query: &Query,
) -> ScoredHit {
    let record = &entry.record;
    let effective_updated = match record.last_reinforced {
        Some(lr) if lr.as_millis() <= query.now.as_millis() => {
            record.updated.as_millis().max(lr.as_millis())
        }
        _ => record.updated.as_millis(),
    };
    let age = query
        .now
        .as_millis()
        .saturating_sub(effective_updated)
        .max(0);
    let demotion = if state.is_demoted(record.note_id, &query.team, &query.scope) {
        RELATION_DEMOTION
    } else {
        1.0
    };
    let prior =
        recency_weight(age, record.note_type) * reinforcement_boost(record.reinforcers.len());
    // `PRIOR_EXPONENT` is 0.25, so `prior.sqrt().sqrt()` avoids `libm::powf`.
    let damped_prior = if (PRIOR_EXPONENT - 0.25).abs() < f32::EPSILON {
        prior.sqrt().sqrt()
    } else {
        prior.powf(PRIOR_EXPONENT)
    };
    let score = relevance * demotion * damped_prior;
    ScoredHit {
        note_id: record.note_id,
        score,
        relevance,
        strong,
    }
}

/// Zero-allocation Jaccard overlap over two already-sorted, deduplicated token
/// slices.
fn jaccard_sorted(left: &[String], right: &[String]) -> f32 {
    if left.is_empty() || right.is_empty() {
        return 0.0;
    }
    let (mut i, mut j, mut intersection) = (0_usize, 0_usize, 0_usize);
    while i < left.len() && j < right.len() {
        match left[i].cmp(&right[j]) {
            std::cmp::Ordering::Equal => {
                intersection += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    let union = left.len() + right.len() - intersection;
    #[expect(
        clippy::cast_precision_loss,
        reason = "token-set cardinalities are small counts; f32 represents them exactly"
    )]
    let overlap = intersection as f32 / union as f32;
    overlap
}

/// Whether a record may be ranked by a query over `wanted`.
fn query_in_scope(scope: &Scope, team: &str, wanted: &RecallScope) -> bool {
    match wanted {
        RecallScope::Repo(repo) => in_scope(scope, team, repo),
        RecallScope::AllRepos => scope.team == team,
    }
}

/// Whether a note of repository scope `held` is visible from `repo`: a
/// team-global note always is, a repository's note from the same repository.
///
/// Repository names compare without regard to ASCII case, so a note written
/// under `Widget` is read from `widget`: the scope a note was stored under is
/// never rewritten, so case is folded where scopes are compared. Only ASCII
/// letters fold (`Ä` and `ä` stay distinct), as repository names on the
/// hosts teams use are ASCII. Every reader that filters notes by repository
/// should use this one predicate.
#[must_use]
pub fn repo_scope_visible(held: &RepoScope, repo: &RepoScope) -> bool {
    match (held, repo) {
        (RepoScope::Global, _) => true,
        (RepoScope::Repo(held), RepoScope::Repo(repo)) => held.eq_ignore_ascii_case(repo),
        (RepoScope::Repo(_), RepoScope::Global) => false,
    }
}

/// Whether `a` and `b` name the same scope: both team-global, or repositories
/// whose names are equal without regard to ASCII case. The write-side
/// counterpart of [`repo_scope_visible`]: a write that looks for an existing
/// note of a scope (a taste profile, a pending proposal) must find the one
/// stored under another spelling, and keep that spelling.
#[must_use]
pub fn repo_scope_eq(a: &RepoScope, b: &RepoScope) -> bool {
    match (a, b) {
        (RepoScope::Global, RepoScope::Global) => true,
        (RepoScope::Repo(a), RepoScope::Repo(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

/// A record is in scope when its team matches and its repo is either the
/// queried repo or team-global (always visible).
fn in_scope(scope: &Scope, team: &str, repo: &RepoScope) -> bool {
    scope.team == team && repo_scope_visible(&scope.repo, repo)
}

/// Token-set Jaccard overlap in `[0, 1]`: `|A ∩ B| / |A ∪ B|` over DISTINCT
/// tokens. This is the write-time dedup metric on a lexical build, where cosine
/// over the collision-prone `HashEmbedder` vector cannot be trusted (see
/// [`MemoryIndex::nearest_duplicate`]). It is symmetric, which
/// [`QueryWeights::coverage`] is not: coverage asks how much of a query a note answers, Jaccard whether two
/// summaries are the same text. Two summaries
/// share `1.0` only when their token sets are identical; an empty set on either
/// side is no overlap (`0.0`), never a spurious match.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "pinned directly by unit tests; production dedup uses jaccard_sorted over pre-sorted token slices"
    )
)]
fn jaccard(left: &[String], right: &[String]) -> f32 {
    let a: BTreeSet<&str> = left.iter().map(String::as_str).collect();
    let b: BTreeSet<&str> = right.iter().map(String::as_str).collect();
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let intersection = a.intersection(&b).count();
    let union = a.union(&b).count();
    // Both sets are non-empty here, so `union >= 1`: no division by zero. Counts
    // are small distinct-token cardinalities, exactly representable in f32.
    #[expect(
        clippy::cast_precision_loss,
        reason = "token-set cardinalities are small counts; f32 represents them exactly"
    )]
    let overlap = intersection as f32 / union as f32;
    overlap
}

/// Per-term IDF over `docs`: `ln(1 + N / df(t))`. Always positive, so a term
/// present in every in-scope document still contributes (weakly) and a term
/// in one document of many contributes most. `N == 0` yields an empty map.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "pinned directly by unit tests; production search computes query-term IDF directly from the inverted index"
    )
)]
fn corpus_idf<'a>(docs: impl IntoIterator<Item = &'a [String]>) -> BTreeMap<String, f32> {
    let mut df: BTreeMap<&str, u32> = BTreeMap::new();
    let mut n = 0_u32;
    for doc in docs {
        n += 1;
        let unique: BTreeSet<&str> = doc.iter().map(String::as_str).collect();
        for term in unique {
            *df.entry(term).or_insert(0) += 1;
        }
    }
    if n == 0 {
        return BTreeMap::new();
    }
    #[expect(
        clippy::cast_precision_loss,
        reason = "in-scope corpus size is a small count; f32 represents it exactly"
    )]
    let n = n as f32;
    df.into_iter()
        .map(|(term, df)| {
            #[expect(
                clippy::cast_precision_loss,
                reason = "per-term document frequency is a small count; f32 represents it exactly"
            )]
            let idf = (1.0 + n / df as f32).ln();
            (term.to_owned(), idf)
        })
        .collect()
}

/// One day in milliseconds.
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

/// Recency half-life per note type, in milliseconds.
///
/// Rationale: durable knowledge should outlive ephemeral notes in ranking.
/// `Decision`/`Convention`/`Reference` are foundational, so they decay slowly
/// (365 days); a `Gotcha` stays relevant for a release cycle or two then often
/// becomes obsolete (90 days); `Context` frames current work and misleads once
/// stale (7 days).
pub(crate) fn half_life_millis(note_type: NoteType) -> i64 {
    match note_type {
        NoteType::Decision | NoteType::Convention | NoteType::Reference => 365 * DAY_MS,
        NoteType::Gotcha => 90 * DAY_MS,
        NoteType::Context => 7 * DAY_MS,
    }
}

/// Exponential recency weight in `(0, 1]`: `0.5 ^ (age / half_life)`.
///
/// `age` is assumed already clamped to `>= 0`. The weight is 1.0 at age 0 and
/// halves every half-life; computed via `exp` so it never produces `NaN`.
fn recency_weight(age_millis: i64, note_type: NoteType) -> f32 {
    let half_life = half_life_millis(note_type);
    #[expect(
        clippy::cast_precision_loss,
        reason = "age and half-life are heuristic recency scalars; f32 precision is ample for a decay weight"
    )]
    let ratio = age_millis.max(0) as f32 / half_life as f32;
    // 0.5^ratio == exp(ln(0.5)·ratio) == exp(-ln(2)·ratio).
    (-std::f32::consts::LN_2 * ratio).exp()
}

/// Ranking multiplier from a note's distinct-reinforcer count:
/// `min(1 + k·ln(1 + n), MAX)`, always `>= 1.0` (a never-reinforced note, `n = 0`,
/// gets exactly `1.0`).
///
/// The `ln` makes each further endorsement worth less than the last, and the hard
/// `MAX` cap keeps reinforcement from overriding relevance/recency outright —
/// usage re-ranks WITHIN the relevant set, it does not float an off-topic note.
/// `n` is already a distinct-author count (the Sybil bound lives upstream in
/// convergence), so this function trusts its input.
fn reinforcement_boost(reinforcer_count: usize) -> f32 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "reinforcer counts are small; f32 is ample for a heuristic ranking boost"
    )]
    let count = reinforcer_count as f32;
    (1.0 + REINFORCE_BOOST_K * (1.0 + count).ln()).min(MAX_REINFORCE_BOOST)
}

/// Estimate a text's token cost as roughly four characters per token, the common
/// rule of thumb for English text under byte-pair tokenizers.
///
/// Rounds UP (`div_ceil`), so any non-empty text costs at least one token. Plain
/// integer division floored a 1–3-char text to 0, which let a `Some(0)` budget
/// admit such summaries "for free" instead of returning nothing — and made the
/// cost of short summaries systematically understated.
///
/// This is the single token-accounting rule the crate shares: recall's
/// `token_budget` and [`crate::brief`]'s cap both call it, so a budget means the
/// same thing on both paths.
pub(crate) fn estimate_tokens(text: &str) -> usize {
    text.chars().count().div_ceil(4)
}

/// Keep, in rank order, every already-ranked pointer that fits in what
/// `budget` has left of its estimated token cost.
///
/// A pointer that does not fit is skipped, not the end of the list, as in the
/// brief: one long summary at the head of the ranking must not hide every
/// shorter one behind it. The head itself is never skipped while the budget
/// is above zero: a summary longer than the whole budget is cut to fit and
/// ends in `…` ([`TRUNCATION_MARK`]), so the best match stays first and the
/// caller can see it was cut and `get` the note. A caller tells that later
/// pointers were skipped from `total_matched` exceeding what came back.
fn apply_token_budget(pointers: Vec<Pointer>, budget: Option<usize>) -> Vec<Pointer> {
    let Some(budget) = budget else {
        return pointers;
    };
    let mut used = 0_usize;
    let mut kept = Vec::with_capacity(pointers.len());
    for (rank, mut pointer) in pointers.into_iter().enumerate() {
        let cost = estimate_tokens(&pointer.summary);
        if used + cost > budget {
            if rank == 0 && budget > 0 {
                pointer.summary = truncate_to_tokens(&pointer.summary, budget);
                used = estimate_tokens(&pointer.summary);
                kept.push(pointer);
            }
            continue;
        }
        used += cost;
        kept.push(pointer);
    }
    kept
}

/// Appended to a summary [`apply_token_budget`] cut short.
const TRUNCATION_MARK: char = '…';

/// `text` cut to cost at most `tokens` ([`estimate_tokens`], at least one),
/// ending in [`TRUNCATION_MARK`].
fn truncate_to_tokens(text: &str, tokens: usize) -> String {
    let keep = tokens.saturating_mul(4).saturating_sub(1);
    let mut cut: String = text.chars().take(keep).collect();
    cut.push(TRUNCATION_MARK);
    cut
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test, not a crash to avoid"
    )]

    use super::{
        DEFAULT_EMBED_DIM, Embedder, HashEmbedder, InMemoryIndex, IndexRecord, LEXICAL_CEILING,
        MAX_REINFORCE_BOOST, MemoryIndex, Pointer, Query, QueryWeights, RecallFilter, RecallScope,
        STOPWORDS, ScoredHit, WEAK_MATCH_LIMIT, apply_token_budget, corpus_idf, cosine,
        cosine_strength, embed_one, estimate_tokens, fuse_relevance, hit_order, in_scope,
        is_stopword, jaccard, reinforcement_boost, select_ranked, unseen_token_weight,
    };
    use crate::domain::{Blake3Hash, NoteId, NoteType, RepoScope, Scope, Ss58, Timestamp};
    use crate::error::MemError;
    use proptest::prelude::*;
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// An [`Embedder`] whose vectors are all-zero, so the semantic leg always
    /// scores 0 — isolates the lexical leg (a note surfaces only via keyword).
    struct ZeroEmbedder;
    impl Embedder for ZeroEmbedder {
        fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
            Ok(texts.iter().map(|_| vec![0.0; DEFAULT_EMBED_DIM]).collect())
        }
        fn dim(&self) -> usize {
            DEFAULT_EMBED_DIM
        }
        fn vector_space(&self) -> String {
            "test-zero".to_owned()
        }
    }

    /// An [`Embedder`] mapping every text to the SAME unit vector, so cosine is
    /// always 1.0 regardless of words — isolates the semantic leg and lets a test
    /// drive the configurable relevance threshold.
    struct ConstantEmbedder {
        threshold: f32,
    }
    impl Embedder for ConstantEmbedder {
        fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
            Ok(texts
                .iter()
                .map(|_| {
                    let mut v = vec![0.0; DEFAULT_EMBED_DIM];
                    v[0] = 1.0;
                    v
                })
                .collect())
        }
        fn dim(&self) -> usize {
            DEFAULT_EMBED_DIM
        }
        fn vector_space(&self) -> String {
            "test-constant".to_owned()
        }
        fn relevance_threshold(&self) -> f32 {
            self.threshold
        }
    }

    /// An [`Embedder`] whose every vector is all-NaN — models a misbehaving dense
    /// model so a test can drive the NaN-safety path in `nearest_duplicate`
    /// (cosine over NaN components yields NaN).
    struct NanEmbedder;
    impl Embedder for NanEmbedder {
        fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
            Ok(texts
                .iter()
                .map(|_| vec![f32::NAN; DEFAULT_EMBED_DIM])
                .collect())
        }
        fn dim(&self) -> usize {
            DEFAULT_EMBED_DIM
        }
        fn vector_space(&self) -> String {
            "test-nan".to_owned()
        }
    }

    /// An [`Embedder`] that always fails — drives the fallible-embed path so a
    /// test can prove the error propagates rather than being swallowed.
    struct FailingEmbedder;
    impl Embedder for FailingEmbedder {
        fn embed(&self, _texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
            Err(MemError::Storage("simulated embed failure".to_owned()))
        }
        fn dim(&self) -> usize {
            DEFAULT_EMBED_DIM
        }
        fn vector_space(&self) -> String {
            "test-failing".to_owned()
        }
    }

    fn author() -> Result<Ss58, Box<dyn std::error::Error>> {
        Ok(Ss58::new("5".repeat(48))?)
    }

    fn record(
        team: &str,
        repo: RepoScope,
        note_type: NoteType,
        summary: &str,
        updated: i64,
    ) -> Result<IndexRecord, Box<dyn std::error::Error>> {
        Ok(IndexRecord {
            note_id: NoteId::new(),
            object_key: "team/repo/mem/ver_0".to_string(),
            cid: Blake3Hash::new([0_u8; 32]),
            scope: Scope {
                team: team.to_string(),
                repo,
            },
            note_type,
            author: author()?,
            updated: Timestamp::new(updated),
            // The index never ranks on lamport, so these fixtures fix it at 0;
            // convergence ordering is exercised by the op-log/store tests.
            lamport: 0,
            // Single-epoch fixtures: epoch tagging is exercised by the store tests.
            key_epoch: 0,
            tags: BTreeSet::new(),
            summary: summary.to_string(),
            relations: Vec::new(),
            reinforcers: BTreeSet::new(),
            last_reinforced: None,
            embedding: None,
        })
    }

    /// A new relation to a target replaces the held one to that target and
    /// leaves the others, kept sorted, as convergence keeps one relation per
    /// target.
    #[test]
    fn set_relation_keeps_one_relation_per_target_in_order()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::oplog::{LinkRel, TypedLink};
        use std::sync::PoisonError;

        let index = InMemoryIndex::new(Arc::new(HashEmbedder::default()));
        let source = record("team", RepoScope::Global, NoteType::Decision, "source", 1)?;
        let from = source.note_id;
        index.upsert(source)?;
        let (low, high) = {
            let (a, b) = (NoteId::new(), NoteId::new());
            if a < b { (a, b) } else { (b, a) }
        };

        index.set_relation(
            from,
            TypedLink {
                to: high,
                rel: LinkRel::Supersedes,
            },
        )?;
        index.set_relation(
            from,
            TypedLink {
                to: low,
                rel: LinkRel::Contradicts,
            },
        )?;
        index.set_relation(
            from,
            TypedLink {
                to: high,
                rel: LinkRel::Refines,
            },
        )?;

        let held = index
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .get(&from)
            .map(|entry| entry.record.relations.clone())
            .ok_or("the source is indexed")?;
        let mut expected = vec![
            TypedLink {
                to: low,
                rel: LinkRel::Contradicts,
            },
            TypedLink {
                to: high,
                rel: LinkRel::Refines,
            },
        ];
        expected.sort();
        assert_eq!(held, expected);
        Ok(())
    }

    fn query(text: &str, repo: RepoScope, k: usize, now: i64) -> Query {
        Query {
            text: text.to_string(),
            team: "team".to_string(),
            scope: RecallScope::Repo(repo),
            k,
            max_weak: WEAK_MATCH_LIMIT,
            filter: RecallFilter::default(),
            token_budget: None,
            now: Timestamp::new(now),
        }
    }

    fn ids(pointers: &[Pointer]) -> BTreeSet<NoteId> {
        pointers.iter().map(|p| p.note_id).collect()
    }

    #[test]
    fn upsert_batch_indexes_the_same_set_as_serial_upsert() -> TestResult {
        // The batch form must be observably identical to N single `upsert`s —
        // same notes indexed, same ranked output. This is the contract the
        // store's cold-boot rebuild leans on when it swaps its per-note loop for
        // one batched embed, so the test asserts ranking agreement (the batch is
        // the reference impl's fast twin), not just set membership.
        let recs = [
            record(
                "team",
                RepoScope::Global,
                NoteType::Decision,
                "rust async cancellation safety",
                3_000,
            )?,
            record(
                "team",
                RepoScope::Global,
                NoteType::Gotcha,
                "s3 blob decode skip on fault",
                2_000,
            )?,
            record(
                "team",
                RepoScope::Global,
                NoteType::Convention,
                "op-log hash chain verify order",
                1_000,
            )?,
        ];

        let serial = InMemoryIndex::with_hash_embedder();
        for rec in &recs {
            serial.upsert(rec.clone())?;
        }
        let batch = InMemoryIndex::with_hash_embedder();
        batch.upsert_batch(recs.to_vec())?;

        for text in [
            "async cancellation",
            "s3 blob decode",
            "hash chain",
            "nothing matches here",
        ] {
            let q = query(text, RepoScope::Global, 10, 4_000);
            let serial_ranked: Vec<NoteId> = serial
                .search(&q)?
                .pointers
                .iter()
                .map(|p| p.note_id)
                .collect();
            let batch_ranked: Vec<NoteId> = batch
                .search(&q)?
                .pointers
                .iter()
                .map(|p| p.note_id)
                .collect();
            assert_eq!(
                serial_ranked, batch_ranked,
                "batch and serial upsert must rank identically for query {text:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn upsert_batch_empty_is_a_noop() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        index.upsert_batch(Vec::new())?;
        assert_eq!(
            index
                .search(&query("anything", RepoScope::Global, 5, 0))?
                .total_matched,
            0
        );
        Ok(())
    }

    #[test]
    fn upsert_consumes_a_precomputed_embedding_hint() -> TestResult {
        use std::sync::PoisonError;
        // The offload contract (ASYNCBLOCK): when the binary precomputes the summary
        // embedding on the blocking pool and threads it in via `IndexRecord.embedding`,
        // `upsert` must store THAT vector verbatim and NOT re-run the embedder. The
        // sentinel is uniform-valued, which the token-hash embedder behind
        // `CountingEmbedder` cannot produce for a real summary, so an equal stored
        // vector can only mean the hint was consumed rather than recomputed.
        let index = InMemoryIndex::new(Arc::new(CountingEmbedder::new()));
        let sentinel = vec![7.0_f32; DEFAULT_EMBED_DIM];
        let mut rec = record(
            "team",
            RepoScope::Global,
            NoteType::Gotcha,
            "hint summary",
            0,
        )?;
        rec.embedding = Some(sentinel.clone());
        let note_id = rec.note_id;
        index.upsert(rec)?;

        let guard = index.state.read().unwrap_or_else(PoisonError::into_inner);
        let entry = guard
            .entries
            .get(&note_id)
            .ok_or("the record must be indexed")?;
        assert_eq!(
            entry.embedding.as_ref(),
            sentinel.as_slice(),
            "upsert must store the precomputed hint verbatim, not a re-embed"
        );
        // The hint is `take`n out of the stored record — no redundant copy. The
        // live vector lives on the in-memory entry; `all_records` reattaches it
        // for checkpoint persist.
        assert!(
            entry.record.embedding.is_none(),
            "the hint must be taken out of the stored record"
        );
        Ok(())
    }

    /// Counts texts passed to [`Embedder::embed`] so a test can prove a persisted
    /// hint skipped the model. It stands in for a model: it runs the semantic
    /// leg, so the index stores its vectors (a lexical index stores none).
    struct CountingEmbedder {
        inner: HashEmbedder,
        texts: AtomicUsize,
    }

    impl CountingEmbedder {
        fn new() -> Self {
            Self {
                inner: HashEmbedder::default(),
                texts: AtomicUsize::new(0),
            }
        }

        fn texts(&self) -> usize {
            self.texts.load(Ordering::SeqCst)
        }
    }

    impl Embedder for CountingEmbedder {
        fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
            self.texts.fetch_add(texts.len(), Ordering::SeqCst);
            self.inner.embed(texts)
        }

        fn dim(&self) -> usize {
            self.inner.dim()
        }

        fn vector_space(&self) -> String {
            self.inner.vector_space()
        }
    }

    #[test]
    fn index_record_embedding_round_trips() -> TestResult {
        // Snapshots persist the vector so a cold process does not re-embed the
        // corpus. Round-trip a record that carries a hint and assert the field
        // survives both legs.
        let mut rec = record(
            "team",
            RepoScope::Global,
            NoteType::Decision,
            "persist me",
            0,
        )?;
        rec.embedding = Some(vec![1.5_f32; DEFAULT_EMBED_DIM]);
        let json = serde_json::to_string(&rec)?;
        assert!(
            json.contains("embedding"),
            "a present vector must appear in the serialized form"
        );
        let restored: IndexRecord = serde_json::from_str(&json)?;
        assert_eq!(
            restored.embedding.as_ref().map(Vec::len),
            Some(DEFAULT_EMBED_DIM),
            "a deserialized record must carry the persisted vector"
        );
        assert_eq!(
            restored, rec,
            "all persisted fields including embedding round-trip"
        );
        Ok(())
    }

    #[test]
    fn index_record_missing_embedding_field_deserializes_as_none() -> TestResult {
        // An older snapshot written before embeddings were persisted has no
        // `embedding` field. `#[serde(default)]` restores `None` so that process
        // re-embeds, matching the previous behaviour.
        let rec = record(
            "team",
            RepoScope::Global,
            NoteType::Decision,
            "legacy snapshot",
            0,
        )?;
        let mut json: serde_json::Value = serde_json::to_value(&rec)?;
        json.as_object_mut()
            .ok_or("IndexRecord JSON is an object")?
            .remove("embedding");
        let restored: IndexRecord = serde_json::from_value(json)?;
        assert!(
            restored.embedding.is_none(),
            "a snapshot without the field must deserialize as None"
        );
        Ok(())
    }

    #[test]
    fn upsert_batch_reuses_a_matching_persisted_embedding() -> TestResult {
        let embedder = Arc::new(CountingEmbedder::new());
        let index = InMemoryIndex::new(embedder.clone());
        let mut rec = record(
            "team",
            RepoScope::Global,
            NoteType::Gotcha,
            "persisted vector",
            0,
        )?;
        let vector = HashEmbedder::default()
            .embed(std::slice::from_ref(&rec.summary))?
            .into_iter()
            .next()
            .ok_or("HashEmbedder returns one vector per input")?;
        rec.embedding = Some(vector);
        index.upsert_batch(vec![rec])?;
        assert_eq!(
            embedder.texts(),
            0,
            "a matching persisted vector must not re-run the embedder"
        );
        Ok(())
    }

    #[test]
    fn upsert_discards_a_wrong_dim_hint_and_re_embeds() -> TestResult {
        let embedder = Arc::new(CountingEmbedder::new());
        let index = InMemoryIndex::new(embedder.clone());
        let mut rec = record(
            "team",
            RepoScope::Global,
            NoteType::Gotcha,
            "wrong width vector",
            0,
        )?;
        rec.embedding = Some(vec![1.0_f32; 3]);
        index.upsert(rec)?;
        assert_eq!(
            embedder.texts(),
            1,
            "a wrong-width hint must be discarded and the summary re-embedded"
        );
        Ok(())
    }

    #[test]
    fn all_records_reattaches_the_live_embedding() -> TestResult {
        let index = InMemoryIndex::new(Arc::new(CountingEmbedder::new()));
        let rec = record(
            "team",
            RepoScope::Global,
            NoteType::Decision,
            "checkpoint me",
            0,
        )?;
        index.upsert(rec)?;
        let listed = index.all_records()?;
        let stored = listed.first().ok_or("one upserted record")?;
        assert_eq!(
            stored.embedding.as_ref().map(Vec::len),
            Some(DEFAULT_EMBED_DIM),
            "all_records reattaches the live vector for checkpoint persist"
        );
        Ok(())
    }

    #[test]
    fn upsert_batch_propagates_embed_failure() -> TestResult {
        // A failing embedder must surface as an error, exactly as single `upsert`
        // does — the batch must not swallow a systemic embed fault.
        let index = InMemoryIndex::new(Arc::new(FailingEmbedder));
        let result = index.upsert_batch(vec![record(
            "team",
            RepoScope::Global,
            NoteType::Gotcha,
            "x",
            0,
        )?]);
        assert!(
            matches!(result, Err(MemError::Storage(_))),
            "a failing embedder must propagate through upsert_batch"
        );
        Ok(())
    }

    #[test]
    fn hash_collision_does_not_surface_an_unrelated_note() -> TestResult {
        // M4: the lexical fallback ranks keyword-only, so a 64-bucket hash collision
        // (two disjoint texts with an identical HashEmbedder vector, cosine 1.0) can
        // no longer readmit an unrelated note the exact keyword leg would never match.
        assert!(
            !HashEmbedder::default().contributes_semantic_leg(),
            "the lexical fallback must rank keyword-only"
        );

        // Find two DISTINCT single-token texts that collide to the same vector
        // (guaranteed by pigeonhole: 600 tokens into DEFAULT_EMBED_DIM=64 buckets).
        let words: Vec<String> = (0..600).map(|i| format!("tok{i}")).collect();
        let mut collision: Option<(&str, &str)> = None;
        'outer: for (i, wi) in words.iter().enumerate() {
            let ei = embed_one(wi, DEFAULT_EMBED_DIM);
            for wj in &words[i + 1..] {
                if embed_one(wj, DEFAULT_EMBED_DIM) == ei {
                    collision = Some((wi, wj));
                    break 'outer;
                }
            }
        }
        let (word_a, word_b) =
            collision.ok_or("a 64-bucket space must collide within 600 single-token texts")?;

        // Index a note whose only content token is `word_a`; recall `word_b` — a
        // disjoint token with a COLLIDING embedding. Keyword-only ranking surfaces
        // nothing (no shared term); the old vector leg would have matched at cosine 1.
        let index = InMemoryIndex::with_hash_embedder();
        index.upsert(record(
            "team",
            RepoScope::Global,
            NoteType::Gotcha,
            word_a,
            0,
        )?)?;
        let result = index.search(&query(word_b, RepoScope::Global, 5, 0))?;
        assert_eq!(
            result.total_matched, 0,
            "a hash collision must not surface an unrelated note under the lexical build"
        );
        Ok(())
    }

    #[test]
    fn upsert_then_search_returns_pointer_not_body() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        let rec = record(
            "team",
            RepoScope::Repo("thebrain".to_string()),
            NoteType::Decision,
            "rust async cancellation safety",
            1_000,
        )?;
        let id = rec.note_id;
        index.upsert(rec)?;

        let results = index
            .search(&query(
                "async cancellation",
                RepoScope::Repo("thebrain".to_string()),
                5,
                2_000,
            ))?
            .pointers;

        assert!(!results.is_empty());
        let pointer = &results[0];
        // A `Pointer` surfaces a summary and a score and structurally has no
        // body field — hydration is a separate step.
        assert_eq!(pointer.note_id, id);
        assert!(!pointer.summary.is_empty());
        assert!(pointer.score > 0.0);
        Ok(())
    }

    #[test]
    fn scope_filter_excludes_other_repo() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        let here = record(
            "team",
            RepoScope::Repo("thebrain".to_string()),
            NoteType::Reference,
            "shared retrieval topic",
            1_000,
        )?;
        let elsewhere = record(
            "team",
            RepoScope::Repo("other".to_string()),
            NoteType::Reference,
            "shared retrieval topic",
            1_000,
        )?;
        let global = record(
            "team",
            RepoScope::Global,
            NoteType::Reference,
            "shared retrieval topic",
            1_000,
        )?;
        let here_id = here.note_id;
        let elsewhere_id = elsewhere.note_id;
        let global_id = global.note_id;
        index.upsert(here)?;
        index.upsert(elsewhere)?;
        index.upsert(global)?;

        let results = index
            .search(&query(
                "shared retrieval topic",
                RepoScope::Repo("thebrain".to_string()),
                10,
                2_000,
            ))?
            .pointers;
        let result_ids = ids(&results);

        assert!(result_ids.contains(&here_id));
        assert!(result_ids.contains(&global_id));
        assert!(!result_ids.contains(&elsewhere_id));
        Ok(())
    }

    #[test]
    fn all_repos_scope_ranks_every_repo_of_the_team_only() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        let mut wanted = BTreeSet::new();
        for repo in [
            RepoScope::Repo("thebrain".to_string()),
            RepoScope::Repo("other".to_string()),
            RepoScope::Global,
        ] {
            let note = record("team", repo, NoteType::Reference, "shared topic", 1_000)?;
            wanted.insert(note.note_id);
            index.upsert(note)?;
        }
        let foreign = record(
            "another-team",
            RepoScope::Repo("thebrain".to_string()),
            NoteType::Reference,
            "shared topic",
            1_000,
        )?;
        let foreign_id = foreign.note_id;
        index.upsert(foreign)?;

        let mut all = query("shared topic", RepoScope::Global, 10, 2_000);
        all.scope = RecallScope::AllRepos;
        let result_ids = ids(&index.search(&all)?.pointers);

        assert_eq!(result_ids, wanted);
        assert!(!result_ids.contains(&foreign_id));
        Ok(())
    }

    proptest! {
        // `jaccard` is the lexical dedup metric; these are its defining invariants,
        // asserted generatively rather than on hand-picked token bags. It must be
        // bounded to [0,1] (so the fixed DEDUP_THRESHOLD is meaningful against it),
        // symmetric (set overlap does not depend on argument order), exactly 1.0 iff
        // the two token SETS are equal, and exactly 0.0 whenever either side is empty
        // or the sets are disjoint — an empty bag has no overlap, never a spurious
        // full match that would make the dedup gate refuse an empty-summary write.
        #[test]
        fn jaccard_properties(
            left in prop::collection::vec("[a-z]{1,6}", 0..6),
            right in prop::collection::vec("[a-z]{1,6}", 0..6),
        ) {
            // The invariant values (0.0, 1.0, and the symmetric quotient) are exact
            // small rationals here, so `==` would be reliable — but an epsilon check
            // satisfies the float-comparison lint without weakening any property.
            let close = |a: f32, b: f32| (a - b).abs() <= f32::EPSILON;
            let score = jaccard(&left, &right);
            prop_assert!((0.0..=1.0).contains(&score), "jaccard {score} out of [0,1]");
            // Symmetric: set overlap does not depend on argument order.
            prop_assert!(close(score, jaccard(&right, &left)));

            let self_score = jaccard(&left, &left);
            if left.is_empty() {
                // An empty bag floors at 0.0 by contract, not a self-identity 1.0.
                prop_assert!(close(self_score, 0.0));
            } else {
                // A non-empty set against itself: intersection == union, so n/n = 1.0.
                prop_assert!(close(self_score, 1.0));
            }

            let left_set: BTreeSet<&str> = left.iter().map(String::as_str).collect();
            let right_set: BTreeSet<&str> = right.iter().map(String::as_str).collect();
            if left_set.is_disjoint(&right_set) {
                // Disjoint (intersection 0) or empty side: exactly 0.0, no signal.
                prop_assert!(close(score, 0.0));
            }
        }
    }

    proptest! {
        // `reinforcement_boost` is a pure ranking transform; assert its contract
        // generatively. It stays in `[1, MAX]` (a note is never penalized, and no
        // amount of endorsement overrides relevance/recency), is monotonic
        // non-decreasing in the reinforcer count (more distinct endorsements never
        // lower the boost), and is exactly `1.0` at zero reinforcers.
        #[test]
        fn reinforcement_boost_properties(n in 0_usize..100_000) {
            let boost = reinforcement_boost(n);
            prop_assert!(
                (1.0..=MAX_REINFORCE_BOOST).contains(&boost),
                "boost {boost} out of [1, MAX]"
            );
            prop_assert!(
                reinforcement_boost(n + 1) >= boost,
                "boost must be monotonic non-decreasing"
            );
            // Anchor: a never-reinforced note gets exactly the identity multiplier.
            prop_assert!((reinforcement_boost(0) - 1.0).abs() <= f32::EPSILON);
        }
    }

    #[test]
    fn a_forged_future_reinforcement_is_inert_in_ranking() -> TestResult {
        // `last_reinforced` converges by absorbing `max` over an author-chosen
        // ULID time, so one member could mint a far-future Reinforce and hold a
        // note at recency 1.0 forever. The ranker must IGNORE a reinforcement
        // time in the future of `now` — clamping would not do: `min(forged, now)`
        // still reads as "reinforced this instant" on every future query.
        let index = InMemoryIndex::new(Arc::new(HashEmbedder::default()));
        let now: i64 = 1_000_000_000_000;
        let old_updated = now - 30 * 24 * 60 * 60 * 1000; // updated 30 days ago
        let summary = "cache invalidation strategy for the gateway";

        let mut forged = record(
            "team",
            RepoScope::Global,
            NoteType::Decision,
            summary,
            old_updated,
        )?;
        forged.reinforcers = BTreeSet::from([author()?]);
        forged.last_reinforced = Some(Timestamp::new(now + 500 * 24 * 60 * 60 * 1000));
        let forged_id = forged.note_id;
        index.upsert(forged)?;

        let mut unreinforced = record(
            "team",
            RepoScope::Global,
            NoteType::Decision,
            summary,
            old_updated,
        )?;
        unreinforced.reinforcers = BTreeSet::from([author()?]);
        unreinforced.last_reinforced = None;
        let unreinforced_id = unreinforced.note_id;

        let mut honest = record(
            "team",
            RepoScope::Global,
            NoteType::Decision,
            summary,
            old_updated,
        )?;
        honest.reinforcers = BTreeSet::from([author()?]);
        honest.last_reinforced = Some(Timestamp::new(now - 1000)); // just now, in the past
        let honest_id = honest.note_id;

        // Score each note ALONE (single-record indexes) so the keyword-leg
        // coverage is identical across the three and only the recency term differs.
        let score_alone = |rec: IndexRecord,
                           id: NoteId|
         -> Result<f32, Box<dyn std::error::Error>> {
            let idx = InMemoryIndex::new(Arc::new(HashEmbedder::default()));
            idx.upsert(rec)?;
            let result = idx.search(&query("cache invalidation", RepoScope::Global, 10, now))?;
            Ok(result
                .pointers
                .iter()
                .find(|p| p.note_id == id)
                .ok_or("note did not surface")?
                .score)
        };
        let forged_score = {
            let result = index.search(&query("cache invalidation", RepoScope::Global, 10, now))?;
            result
                .pointers
                .iter()
                .find(|p| p.note_id == forged_id)
                .ok_or("forged note did not surface")?
                .score
        };
        let unreinforced_score = score_alone(unreinforced, unreinforced_id)?;
        let honest_score = score_alone(honest, honest_id)?;

        // The forgery contributes NOTHING: same score as never reinforced …
        assert!(
            (forged_score - unreinforced_score).abs() <= f32::EPSILON,
            "a future last_reinforced must be inert: forged {forged_score} vs unreinforced {unreinforced_score}"
        );
        // … while a genuine (past) reinforcement still freshens the note.
        assert!(
            honest_score > unreinforced_score,
            "a past last_reinforced must still freshen: honest {honest_score} !> unreinforced {unreinforced_score}"
        );
        Ok(())
    }

    #[test]
    fn nearest_duplicate_drops_a_nan_similarity_instead_of_blocking() -> TestResult {
        // A NaN cosine passes a naive `similarity < threshold` guard (NaN < t is
        // false) and, once held as `best`, can never be displaced (`x > NaN` is
        // always false) — every subsequent write would be refused naming an
        // arbitrary note. NaN must be dropped, as `cosine_strength` drops it.
        let index = InMemoryIndex::new(Arc::new(NanEmbedder));
        index.upsert(record(
            "team",
            RepoScope::Global,
            NoteType::Decision,
            "an existing unrelated note",
            1_000,
        )?)?;
        let dup = index.nearest_duplicate(
            "a brand new candidate summary",
            "team",
            &RepoScope::Global,
            0.9,
            None,
        )?;
        assert!(
            dup.is_none(),
            "a NaN similarity must never be reported as a duplicate: {dup:?}"
        );
        Ok(())
    }

    proptest! {
        // `in_scope` is the pure predicate `scope_filter_excludes_other_repo`
        // exercises indirectly through `search`; this asserts its contract
        // directly, generatively, over arbitrary team/repo names. The last two
        // assertions pin the exact defect finding [6] is about: a BARE
        // `RepoScope::Global` query — what `parse_repo` maps an omitted `repo`
        // to today — does NOT see a repo-scoped note, only a genuinely global
        // one. `in_scope` itself is correct (global-always-visible,
        // repo-scoped-visible-only-to-its-own-repo); the bug is that
        // `MemoryServer::logic_recall` used to hand it `Global` as the
        // "nothing requested" default instead of a bound repo.
        #[test]
        fn in_scope_properties(
            team in "[a-z0-9-]{1,20}",
            other_team in "[a-z0-9-]{1,20}",
            repo_a in "[a-z0-9-]{1,20}",
            repo_b in "[a-z0-9-]{1,20}",
        ) {
            prop_assume!(team != other_team);
            prop_assume!(repo_a != repo_b);

            let bound_note = Scope { team: team.clone(), repo: RepoScope::Repo(repo_a.clone()) };
            let global_note = Scope { team: team.clone(), repo: RepoScope::Global };
            let other_repo_note = Scope { team: team.clone(), repo: RepoScope::Repo(repo_b) };
            let other_team_note = Scope { team: other_team, repo: RepoScope::Repo(repo_a.clone()) };

            let query_repo = RepoScope::Repo(repo_a);
            let query_global = RepoScope::Global;

            // Explicit repo query: finds its own repo-scoped note plus every
            // team-global note (in_scope's documented contract), never a
            // different repo or a different team.
            prop_assert!(in_scope(&bound_note, &team, &query_repo));
            prop_assert!(in_scope(&global_note, &team, &query_repo));
            prop_assert!(!in_scope(&other_repo_note, &team, &query_repo));
            prop_assert!(!in_scope(&other_team_note, &team, &query_repo));

            // Bare Global query: only a genuinely global note is in scope: the
            // repo-scoped note above is invisible even though it belongs to the
            // same team and the queried scope's own repo.
            prop_assert!(!in_scope(&bound_note, &team, &query_global));
            prop_assert!(in_scope(&global_note, &team, &query_global));
        }
    }

    #[test]
    fn recency_breaks_ties() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        let older = record(
            "team",
            RepoScope::Repo("thebrain".to_string()),
            NoteType::Context,
            "identical body of text",
            1_000,
        )?;
        let newer = record(
            "team",
            RepoScope::Repo("thebrain".to_string()),
            NoteType::Context,
            "identical body of text",
            5_000,
        )?;
        let newer_id = newer.note_id;
        index.upsert(older)?;
        index.upsert(newer)?;

        let results = index
            .search(&query(
                "identical body of text",
                RepoScope::Repo("thebrain".to_string()),
                10,
                10_000,
            ))?
            .pointers;

        assert_eq!(results.first().map(|p| p.note_id), Some(newer_id));
        Ok(())
    }

    #[test]
    fn hash_embedders_of_different_widths_name_different_vector_spaces() {
        assert_ne!(
            HashEmbedder::new(8).vector_space(),
            HashEmbedder::new(16).vector_space()
        );
        assert_eq!(
            HashEmbedder::new(8).vector_space(),
            HashEmbedder::new(8).vector_space()
        );
    }

    #[test]
    fn identifiers_split_into_their_words() {
        for (text, parts) in [
            ("WrappedKey", &["wrapped", "key"][..]),
            ("parseHTTPServer", &["parse", "http", "server"]),
            ("Sr25519Signer", &["sr25519", "signer"]),
            ("URLs", &[]),
            ("PRs", &[]),
            ("iOS", &[]),
            ("Wrapped", &[]),
            ("wrapped_key", &[]),
            ("CID", &[]),
        ] {
            let found: Vec<String> = super::parts_of(text).collect();
            assert_eq!(found, parts, "{text}");
        }
        assert_eq!(super::tokenize("WrappedKey"), ["wrappedkey"]);
    }

    /// An identifier and its words find each other in both directions, an exact
    /// match stays first, and a note that has the identifier scores the same as
    /// before its words counted.
    #[test]
    fn an_identifier_and_its_words_find_each_other() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        let mut ids = Vec::new();
        for summary in [
            "WrappedKey is sealed per member",
            "a wrapped key is sealed per member",
            "github actions cache is per branch",
            "sync probes run hourly",
        ] {
            let rec = record(
                "team",
                RepoScope::Global,
                NoteType::Decision,
                summary,
                1_000,
            )?;
            ids.push(rec.note_id);
            index.upsert(rec)?;
        }
        let search = |text: &str| -> Result<Vec<(crate::domain::NoteId, f32)>, MemError> {
            let found = index.search(&query(text, RepoScope::Global, 10, 2_000))?;
            Ok(found
                .pointers
                .iter()
                .map(|p| (p.note_id, p.relevance))
                .collect())
        };
        let by_words: Vec<_> = search("wrapped key")?.iter().map(|hit| hit.0).collect();
        assert_eq!(
            BTreeSet::from_iter(by_words),
            BTreeSet::from([ids[0], ids[1]])
        );

        let by_name = search("WrappedKey")?;
        assert_eq!(by_name.len(), 2, "{by_name:?}");
        assert_eq!(by_name[0].0, ids[0]);
        let lower = search("wrappedkey")?;
        assert_eq!(by_name[0], lower[0]);
        let words_only = super::LEXICAL_CEILING * super::PARTS_WEIGHT;
        assert!((by_name[1].1 - words_only).abs() < 1e-6, "{by_name:?}");

        // Covering the identifier does not make up for another missing word.
        let half = search("WrappedKey hourly")?;
        let half_lower = search("wrappedkey hourly")?;
        let of_named = |hits: &[(crate::domain::NoteId, f32)]| {
            hits.iter().find(|hit| hit.0 == ids[0]).copied()
        };
        assert!(of_named(&half).is_some());
        assert_eq!(of_named(&half), of_named(&half_lower));

        // The query names an identifier the note writes as one word.
        assert_eq!(search("GitHub actions")?, search("github actions")?);
        Ok(())
    }

    /// The duplicate gate compares whole words, so an identifier is not a copy
    /// of its words.
    #[test]
    fn the_words_of_an_identifier_do_not_make_a_duplicate() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        let rec = record(
            "team",
            RepoScope::Global,
            NoteType::Decision,
            "WrappedKey",
            1,
        )?;
        index.upsert(rec)?;
        let nearest =
            |summary: &str| index.nearest_duplicate(summary, "team", &RepoScope::Global, 0.1, None);
        assert!(nearest("wrapped key")?.is_none());
        assert!(nearest("wrappedkey")?.is_some());
        Ok(())
    }

    /// A word every note has does not count as rare because the query has it
    /// inside an identifier that no note has.
    #[test]
    fn a_common_word_inside_an_unseen_identifier_is_a_weak_match() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        for i in 0..40 {
            let summary = format!("hippius gateway detail item{i}");
            index.upsert(record(
                "team",
                RepoScope::Global,
                NoteType::Reference,
                &summary,
                1_000,
            )?)?;
        }
        for text in ["IsHippius sourdough", "HippiusSourdough"] {
            let result = index.search(&query(text, RepoScope::Global, 12, 2_000))?;
            assert_eq!(result.pointers.len(), WEAK_MATCH_LIMIT, "{text}");
            assert!(result.pointers.iter().all(|pointer| !pointer.strong));
        }
        Ok(())
    }

    /// With a model's vectors in play the words of an identifier count on the
    /// keyword leg as they do without them, and so do the words inside a tag.
    #[test]
    fn identifier_words_count_beside_a_model_and_in_tags() -> TestResult {
        for embedder in [
            Arc::new(ZeroEmbedder) as Arc<dyn Embedder>,
            Arc::new(HashEmbedder::default()),
        ] {
            let semantic = embedder.contributes_semantic_leg();
            let index = InMemoryIndex::new(embedder);
            let mut tagged = record(
                "team",
                RepoScope::Global,
                NoteType::Decision,
                "how sealing works",
                1,
            )?;
            tagged.tags = ["NumbatLedger".to_owned()].into();
            let spelled = record(
                "team",
                RepoScope::Global,
                NoteType::Decision,
                "a wrapped key is sealed per member",
                1,
            )?;
            let ids = (tagged.note_id, spelled.note_id);
            index.upsert(tagged)?;
            index.upsert(spelled)?;
            for (text, id) in [("numbat ledger", ids.0), ("WrappedKey", ids.1)] {
                let found = index.search(&query(text, RepoScope::Global, 5, 2_000))?;
                let found: Vec<_> = found.pointers.iter().map(|p| p.note_id).collect();
                assert_eq!(found, vec![id], "{text}, semantic: {semantic}");
            }
        }
        Ok(())
    }

    /// Tagging a note with the identifier its summary spells out does not lower
    /// it, and the words inside tags do not take weight from the whole tags.
    #[test]
    fn identifier_tags_cost_a_note_nothing() -> TestResult {
        let relevance = |tags: &[&str], text: &str| -> Result<f32, Box<dyn std::error::Error>> {
            let index = InMemoryIndex::with_hash_embedder();
            let mut rec = record(
                "team",
                RepoScope::Global,
                NoteType::Decision,
                "a wrapped key is sealed per member",
                1,
            )?;
            rec.tags = tags.iter().map(|tag| (*tag).to_owned()).collect();
            index.upsert(rec)?;
            let found = index.search(&query(text, RepoScope::Global, 1, 2_000))?;
            Ok(found.pointers.first().ok_or("found")?.relevance)
        };
        let untagged = relevance(&[], "WrappedKey")?;
        assert!(relevance(&["WrappedKey"], "WrappedKey")? >= untagged);

        let joined = [
            "TeamManifest",
            "OpLog",
            "BlobStore",
            "HeadMark",
            "RosterCode",
        ];
        let single = [
            "teammanifest",
            "oplog",
            "blobstore",
            "headmark",
            "rostercode",
        ];
        let of_joined = relevance(&joined, "teammanifest")?;
        let of_single = relevance(&single, "teammanifest")?;
        assert!(
            (of_joined - of_single).abs() < 1e-6,
            "{of_joined} {of_single}"
        );
        Ok(())
    }

    /// Changing only an identifier's capitals changes what finds the note.
    #[test]
    fn the_words_of_an_identifier_follow_an_edit() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        let mut rec = record(
            "team",
            RepoScope::Global,
            NoteType::Decision,
            "WrappedKey",
            1,
        )?;
        index.upsert(rec.clone())?;
        let found = |text: &str| {
            index
                .search(&query(text, RepoScope::Global, 10, 2_000))
                .map(|found| found.total_matched)
        };
        assert_eq!(found("wrapped")?, 1);
        rec.lamport = 5;
        rec.object_key = "team/repo/mem/ver_5".to_owned();
        rec.summary = "wrappedkey".to_owned();
        index.upsert(rec)?;
        assert_eq!(found("wrapped")?, 0);
        assert_eq!(found("wrappedkey")?, 1);
        Ok(())
    }

    /// Words joined into one identifier dilute each other as separate ones do.
    #[test]
    fn joined_words_count_toward_a_notes_length() -> TestResult {
        let words: Vec<String> = (0..80)
            .map(|i| {
                format!(
                    "Word{}{}",
                    char::from(b'a' + i % 26),
                    "x".repeat(usize::from(i / 26))
                )
            })
            .collect();
        let relevance = |summary: String| -> Result<f32, Box<dyn std::error::Error>> {
            let index = InMemoryIndex::with_hash_embedder();
            index.upsert(record(
                "team",
                RepoScope::Global,
                NoteType::Decision,
                &summary,
                1,
            )?)?;
            let found = index.search(&query("wordax", RepoScope::Global, 1, 2_000))?;
            Ok(found.pointers.first().ok_or("found")?.relevance)
        };
        let joined = relevance(words.concat())?;
        assert!(joined < super::LEXICAL_CEILING, "{joined}");
        Ok(())
    }

    /// The pronouns a question leaves beside its one content word are dropped.
    /// Left in, "who wrote it" matched every note that says "it" as strongly
    /// as a note that says "wrote".
    #[test]
    fn question_pronouns_are_not_query_tokens() {
        assert_eq!(super::query_tokens("who wrote it"), ["wrote"]);
    }

    /// `is_stopword` binary-searches `STOPWORDS`, so an out-of-order entry is
    /// silently never matched, and `tokenize` only ever produces lowercase.
    #[test]
    fn stopwords_are_strictly_sorted_and_lowercase() {
        assert!(
            STOPWORDS.windows(2).all(|pair| pair[0] < pair[1]),
            "STOPWORDS must be strictly ascending (sorted, no duplicates)"
        );
        assert!(
            STOPWORDS
                .iter()
                .all(|word| *word == word.to_lowercase() && !word.is_empty())
        );
        assert!(STOPWORDS.iter().all(|word| is_stopword(word)));
    }

    #[test]
    fn hash_embedder_is_deterministic() -> TestResult {
        let text = "the quick brown fox".to_string();
        let first = HashEmbedder::new(DEFAULT_EMBED_DIM).embed(std::slice::from_ref(&text))?;
        let second = HashEmbedder::new(DEFAULT_EMBED_DIM).embed(std::slice::from_ref(&text))?;
        // Bit-exact comparison via `to_bits` proves determinism without a float
        // `==` (which clippy forbids and which would be the wrong tool here).
        let a = &first[0];
        let b = &second[0];
        assert_eq!(a.len(), b.len());
        assert!(a.iter().zip(b).all(|(x, y)| x.to_bits() == y.to_bits()));
        Ok(())
    }

    #[test]
    fn cosine_handles_length_mismatch() {
        // A misbehaving embedder returning differing dimensions must yield "no
        // signal" (0.0), not a meaningless partial score from zip truncating to
        // the shorter vector.
        let mismatch = cosine(&[1.0_f32, 0.0], &[1.0_f32]);
        assert!(mismatch.abs() < 1e-6, "length mismatch must score 0.0");
        // Equal-length identical unit vectors still score ~1.0 (guard is inert on
        // the normal path).
        let ok = cosine(&[1.0_f32, 0.0], &[1.0_f32, 0.0]);
        assert!(
            (ok - 1.0).abs() < 1e-6,
            "equal-length vectors are unaffected"
        );
    }

    #[test]
    fn cosine_handles_zero_vector() {
        let zero = vec![0.0_f32; 8];
        let nonzero = embed_one("some words here", 8);
        let against_nonzero = cosine(&zero, &nonzero);
        let against_zero = cosine(&zero, &zero);
        assert!(!against_nonzero.is_nan());
        assert!(!against_zero.is_nan());
        assert!(against_nonzero.abs() < 1e-6);
        assert!(against_zero.abs() < 1e-6);
    }

    #[test]
    fn empty_index_search_is_empty() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        let result = index.search(&query("anything", RepoScope::Global, 10, 1_000))?;
        assert!(result.pointers.is_empty());
        assert_eq!(result.total_matched, 0);
        Ok(())
    }

    #[test]
    fn irrelevant_note_does_not_surface() -> TestResult {
        // The index holds only notes whose vocabulary is disjoint from the query
        // in BOTH legs (no shared lexical tokens, and — verified below — no shared
        // hash bucket, so cosine is exactly zero). Such notes must NOT surface on
        // recency alone: recall is empty, not "k recency-ranked irrelevant notes".
        let index = InMemoryIndex::with_hash_embedder();
        index.upsert(record(
            "team",
            RepoScope::Repo("thebrain".to_string()),
            NoteType::Context,
            "alpha beta gamma",
            1_000,
        )?)?;
        // Guard the test's premise: "umbrella ferret zodiac" shares neither a
        // token nor a hash bucket with "alpha beta gamma", so both legs score 0.
        let doc = embed_one("alpha beta gamma", DEFAULT_EMBED_DIM);
        let qry = embed_one("umbrella ferret zodiac", DEFAULT_EMBED_DIM);
        assert!(
            cosine(&doc, &qry).abs() < f32::EPSILON,
            "premise broken: the chosen words collide in the hash embedder"
        );

        let result = index.search(&query(
            "umbrella ferret zodiac",
            RepoScope::Repo("thebrain".to_string()),
            10,
            5_000,
        ))?;
        assert!(
            result.pointers.is_empty(),
            "an irrelevant note surfaced: {:?}",
            result.pointers
        );
        assert_eq!(result.total_matched, 0);
        Ok(())
    }

    #[test]
    fn partially_relevant_note_still_surfaces() -> TestResult {
        // A note sharing a single token with the query clears the floor and
        // surfaces. (With HashEmbedder a shared token lights BOTH legs — the same
        // bucket fires lexically and semantically — so the truly single-leg cases
        // are isolated separately by keyword_only_/vector_only_ below with stub
        // embedders that zero out one leg.)
        let index = InMemoryIndex::with_hash_embedder();
        let rec = record(
            "team",
            RepoScope::Repo("thebrain".to_string()),
            NoteType::Context,
            "alpha beta gamma",
            1_000,
        )?;
        let id = rec.note_id;
        index.upsert(rec)?;

        let result = index.search(&query(
            "alpha umbrella ferret",
            RepoScope::Repo("thebrain".to_string()),
            10,
            5_000,
        ))?;
        assert_eq!(result.total_matched, 1);
        assert_eq!(result.pointers.first().map(|p| p.note_id), Some(id));
        Ok(())
    }

    /// A two-dimensional dense embedder with a floor of 0.5: a text holding
    /// `faint` sits at cosine 0.6 from everything else, which sits at cosine 1.
    struct FaintEmbedder;
    impl Embedder for FaintEmbedder {
        fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
            Ok(texts
                .iter()
                .map(|text| {
                    if text.contains("faint") {
                        vec![0.6, 0.8]
                    } else {
                        vec![1.0, 0.0]
                    }
                })
                .collect())
        }
        fn dim(&self) -> usize {
            2
        }
        fn vector_space(&self) -> String {
            "test-faint".to_owned()
        }
        fn relevance_threshold(&self) -> f32 {
            0.5
        }
    }

    /// A search returns every strong match and at most three weak ones. The
    /// bug this catches: on a vault of thousands of notes some note always
    /// clears the model's floor by a hair, so an off-topic query returned a
    /// full page of pointers that all looked like results.
    ///
    /// No note shares a word with the query, so only the vector leg speaks. The
    /// five `faint` notes clear the 0.5 floor at cosine 0.6, a strength of 0.2,
    /// which is weak; the other sits at cosine 1.
    #[test]
    fn weak_matches_are_capped_and_strong_ones_are_not() -> TestResult {
        let index = InMemoryIndex::new(Arc::new(FaintEmbedder));
        let strong = record(
            "team",
            RepoScope::Global,
            NoteType::Reference,
            "alpha",
            1_000,
        )?;
        let strong_id = strong.note_id;
        index.upsert(strong)?;
        for i in 0..5 {
            index.upsert(record(
                "team",
                RepoScope::Global,
                NoteType::Reference,
                &format!("faint beta{i}"),
                1_000,
            )?)?;
        }

        let result = index.search(&query("zeta", RepoScope::Global, 10, 2_000))?;
        assert_eq!(result.pointers.first().map(|p| p.note_id), Some(strong_id));
        assert_eq!(result.pointers.len(), 1 + WEAK_MATCH_LIMIT);
        assert_eq!(
            result.total_matched,
            1 + WEAK_MATCH_LIMIT,
            "the count must not promise weak matches a larger `k` would not return"
        );
        Ok(())
    }

    /// A filter picks the notes before the weak-match cap and `k` cut the
    /// result, and leaves scores alone. The bug this catches: filtering what an
    /// unfiltered search returned, where the only gotcha had already been cut.
    #[test]
    fn a_filter_applies_before_the_caps_and_keeps_scores() -> TestResult {
        for embedder in [
            Arc::new(FaintEmbedder) as Arc<dyn Embedder>,
            Arc::new(HashEmbedder::default()),
        ] {
            let index = InMemoryIndex::new(embedder);
            for i in 0..5 {
                index.upsert(record(
                    "team",
                    RepoScope::Global,
                    NoteType::Reference,
                    &format!("faint beta{i}"),
                    2_000,
                )?)?;
            }
            let mut wanted = record(
                "team",
                RepoScope::Global,
                NoteType::Gotcha,
                "faint gamma with several more words",
                1_000,
            )?;
            wanted.tags = BTreeSet::from(["Deploy".to_owned(), "s3".to_owned()]);
            let (id, author) = (wanted.note_id, wanted.author.clone());
            index.upsert(wanted)?;

            let everything = Query {
                max_weak: usize::MAX,
                ..query("faint", RepoScope::Global, 10, 2_000)
            };
            let unfiltered = index.search(&everything)?;
            let score = unfiltered
                .pointers
                .iter()
                .find(|p| p.note_id == id)
                .ok_or("the note matches")?
                .score;
            let one = query("faint", RepoScope::Global, 1, 2_000);
            assert_ne!(index.search(&one)?.pointers[0].note_id, id);

            let search = |filter: RecallFilter| {
                index.search(&Query {
                    filter,
                    ..one.clone()
                })
            };
            let admits = [
                RecallFilter {
                    note_type: Some(NoteType::Gotcha),
                    ..RecallFilter::default()
                },
                RecallFilter {
                    tags: BTreeSet::from(["deploy".to_owned(), "S3".to_owned()]),
                    ..RecallFilter::default()
                },
                RecallFilter {
                    author: Some(author),
                    updated_from: Some(Timestamp::new(1_000)),
                    updated_before: Some(Timestamp::new(1_001)),
                    ..RecallFilter::default()
                },
            ];
            for filter in admits {
                let found = search(filter)?;
                assert_eq!(found.total_matched, 1);
                assert_eq!(found.pointers[0].note_id, id);
                assert_eq!(found.pointers[0].note_type, NoteType::Gotcha);
                assert!((found.pointers[0].score - score).abs() < f32::EPSILON);
            }

            let refuses = [
                RecallFilter {
                    note_type: Some(NoteType::Decision),
                    ..RecallFilter::default()
                },
                RecallFilter {
                    tags: BTreeSet::from(["deploy".to_owned(), "absent".to_owned()]),
                    ..RecallFilter::default()
                },
                RecallFilter {
                    author: Some(Ss58::new(
                        "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty",
                    )?),
                    ..RecallFilter::default()
                },
                RecallFilter {
                    updated_before: Some(Timestamp::new(1_000)),
                    ..RecallFilter::default()
                },
                RecallFilter {
                    updated_from: Some(Timestamp::new(2_001)),
                    ..RecallFilter::default()
                },
            ];
            for filter in refuses {
                let found = search(filter.clone())?;
                assert!(found.pointers.is_empty(), "{filter:?}");
                assert_eq!(found.total_matched, 0, "{filter:?}");
            }
        }
        Ok(())
    }

    /// Among notes that all contain every query word, the semantic leg still
    /// decides the order. The bug this catches: full keyword coverage fused to
    /// a relevance of exactly 1.0 whatever the cosine, so every such note tied
    /// and the freshest won, here the one that only mentions the words.
    ///
    /// `about` sits at cosine 1 and is a day old; `mention` holds `faint`, so
    /// it sits at cosine 0.6 (a strength of 0.2), and is new. Relevance is 1.0
    /// against 1 - 0.2 * 0.8 = 0.84, and a day of age costs under 1%.
    #[test]
    fn the_semantic_leg_orders_notes_that_cover_the_whole_query() -> TestResult {
        const DAY_MS: i64 = 86_400_000;
        let index = InMemoryIndex::new(Arc::new(FaintEmbedder));
        let about = record(
            "team",
            RepoScope::Global,
            NoteType::Reference,
            "cache eviction policy",
            0,
        )?;
        let about_id = about.note_id;
        index.upsert(about)?;
        index.upsert(record(
            "team",
            RepoScope::Global,
            NoteType::Reference,
            "faint cache eviction",
            DAY_MS,
        )?)?;

        let result = index.search(&query("cache eviction", RepoScope::Global, 10, DAY_MS))?;
        assert_eq!(result.pointers.len(), 2);
        assert_eq!(result.pointers.first().map(|p| p.note_id), Some(about_id));
        Ok(())
    }

    /// A word every note contains does not carry a query whose other word no
    /// note contains. The bug this catches: the unseen word weighed as an
    /// average one, so each of these notes covered half the query, read as a
    /// strong match, and an off-topic question returned a full unmarked page.
    #[test]
    fn a_common_word_beside_an_unseen_one_is_a_weak_match() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        for i in 0..40 {
            index.upsert(record(
                "team",
                RepoScope::Global,
                NoteType::Reference,
                &format!("hippius gateway detail item{i}"),
                1_000,
            )?)?;
        }

        let result = index.search(&query("sourdough hippius", RepoScope::Global, 12, 2_000))?;
        assert_eq!(result.pointers.len(), WEAK_MATCH_LIMIT);
        assert!(result.pointers.iter().all(|pointer| !pointer.strong));
        Ok(())
    }

    #[test]
    fn keyword_only_match_surfaces_with_zero_vector_leg() -> TestResult {
        // M11: isolate the single-leg floor. An all-zero embedder makes the vector
        // leg always 0, so a note surfaces IFF its keyword score is positive —
        // proving one positive leg clears the OR-floor and a both-zero note does
        // not (the case the old test could not isolate, since a shared token lit
        // both legs).
        let index = InMemoryIndex::new(Arc::new(ZeroEmbedder));
        let rec = record(
            "team",
            RepoScope::Global,
            NoteType::Reference,
            "alpha beta",
            1_000,
        )?;
        let id = rec.note_id;
        index.upsert(rec)?;

        // Shared token -> keyword>0, vector==0 -> surfaces.
        let hit = index.search(&query("alpha", RepoScope::Global, 10, 2_000))?;
        assert_eq!(hit.total_matched, 1);
        assert_eq!(hit.pointers.first().map(|p| p.note_id), Some(id));

        // Disjoint -> keyword==0, vector==0 -> nothing surfaces.
        let miss = index.search(&query("zeta", RepoScope::Global, 10, 2_000))?;
        assert!(miss.pointers.is_empty());
        assert_eq!(miss.total_matched, 0);
        Ok(())
    }

    #[test]
    fn vector_only_match_surfaces_with_zero_keyword_leg() -> TestResult {
        // M11 complement: a constant-vector embedder gives cosine ~1 regardless of
        // words, so a query with NO lexical overlap (keyword==0) still surfaces via
        // the vector leg alone — the other half of the OR-floor.
        let index = InMemoryIndex::new(Arc::new(ConstantEmbedder { threshold: 0.0 }));
        let rec = record(
            "team",
            RepoScope::Global,
            NoteType::Reference,
            "alpha beta",
            1_000,
        )?;
        let id = rec.note_id;
        index.upsert(rec)?;

        let result = index.search(&query("zeta umbrella", RepoScope::Global, 10, 2_000))?;
        assert_eq!(
            result.total_matched, 1,
            "a vector-only match clears the OR-floor"
        );
        assert_eq!(result.pointers.first().map(|p| p.note_id), Some(id));
        Ok(())
    }

    // The real-model complement to `vector_only_match_surfaces_with_zero_keyword_leg`:
    // a genuine paraphrase that shares NO tokens with the stored summary, run
    // through the full retrieval path, proving the dense model retrieves meaning the
    // keyword leg structurally cannot.
    //
    // The control is `ZeroEmbedder`, not `HashEmbedder`: it disables the vector leg
    // outright, so retrieval rests purely on token overlap — the exact "lexical
    // signal" we want to out-perform. (`HashEmbedder`'s vector leg is a keyword
    // proxy that hashes tokens into only 64 buckets, so disjoint words can collide
    // into a small spurious cosine; isolating the keyword leg makes the contrast
    // deterministic rather than dependent on that bucket noise.) Gated + ignored
    // because it loads the ONNX model (~130 MB download on first run) — run with
    // `cargo test --features embeddings -- --ignored`.
    #[cfg(feature = "embeddings")]
    #[test]
    #[ignore = "downloads the default embedding model and runs native ONNX Runtime"]
    fn semantic_leg_finds_a_paraphrase_the_keyword_leg_misses() -> TestResult {
        let repo = RepoScope::Repo("thebrain".to_string());
        let summary = "close every database connection in the pool on graceful shutdown";
        // Same meaning, no token in common with the summary (verified term by term),
        // so the keyword leg cannot match it — only meaning can.
        let paraphrase = "release pooled db handles when a service stops cleanly";

        // Keyword-only control: with the vector leg disabled, the zero-overlap
        // paraphrase scores 0 in the only remaining leg, so nothing surfaces.
        let keyword_only = InMemoryIndex::new(Arc::new(ZeroEmbedder));
        keyword_only.upsert(record(
            "team",
            repo.clone(),
            NoteType::Gotcha,
            summary,
            1_000,
        )?)?;
        assert!(
            keyword_only
                .search(&query(paraphrase, repo.clone(), 5, 2_000))?
                .pointers
                .is_empty(),
            "keyword-only recall must miss a paraphrase that shares no tokens"
        );

        // Real semantic leg: the dense model scores the paraphrase above the
        // relevance floor, so the same note surfaces — meaning retrieval the keyword
        // leg cannot do.
        let semantic = InMemoryIndex::new(Arc::new(super::FastEmbedder::try_new()?));
        let rec = record("team", repo.clone(), NoteType::Gotcha, summary, 1_000)?;
        let want = rec.note_id;
        semantic.upsert(rec)?;
        let semantic_hits = semantic
            .search(&query(paraphrase, repo, 5, 2_000))?
            .pointers;
        assert!(
            ids(&semantic_hits).contains(&want),
            "semantic recall must surface the paraphrased note the keyword leg missed"
        );
        Ok(())
    }

    #[test]
    fn relevance_threshold_gates_the_vector_leg() -> TestResult {
        // L4: the semantic floor lives on the embedder. A threshold (1.5) above the
        // achievable cosine (1.0) drops the vector match; with no lexical overlap
        // the note then does not surface — proving the threshold seam gates the
        // semantic leg, not a hard-coded `> 0.0` in the ranker.
        let index = InMemoryIndex::new(Arc::new(ConstantEmbedder { threshold: 1.5 }));
        index.upsert(record(
            "team",
            RepoScope::Global,
            NoteType::Reference,
            "alpha beta",
            1_000,
        )?)?;

        let result = index.search(&query("zeta umbrella", RepoScope::Global, 10, 2_000))?;
        assert!(
            result.pointers.is_empty(),
            "a cosine below the embedder threshold is not a match: {:?}",
            result.pointers
        );
        assert_eq!(result.total_matched, 0);
        Ok(())
    }

    #[test]
    fn embed_failure_propagates_through_upsert_and_search() -> TestResult {
        // M11: the embedder is the one fallible step; a failure must surface as an
        // error, not be swallowed into an empty result.
        let index = InMemoryIndex::new(Arc::new(FailingEmbedder));
        let rec = record(
            "team",
            RepoScope::Global,
            NoteType::Reference,
            "alpha",
            1_000,
        )?;
        assert!(
            index.upsert(rec).is_err(),
            "an embed failure must surface from upsert"
        );
        assert!(
            index
                .search(&query("alpha", RepoScope::Global, 10, 2_000))
                .is_err(),
            "an embed failure must surface from search"
        );
        Ok(())
    }

    #[test]
    fn locate_remove_retain_manage_entries() -> TestResult {
        // M11: cover the index-lifecycle methods directly (previously untested).
        let index = InMemoryIndex::with_hash_embedder();
        let a = record(
            "team",
            RepoScope::Global,
            NoteType::Reference,
            "alpha",
            1_000,
        )?;
        let b = record(
            "team",
            RepoScope::Global,
            NoteType::Reference,
            "beta",
            1_000,
        )?;
        let c = record(
            "team",
            RepoScope::Global,
            NoteType::Reference,
            "gamma",
            1_000,
        )?;
        let (ida, idb, idc) = (a.note_id, b.note_id, c.note_id);
        let key_a = a.object_key.clone();
        index.upsert(a)?;
        index.upsert(b)?;
        index.upsert(c)?;

        // locate: present -> Some with the stored coordinates; absent -> None.
        let located = index.locate(ida)?.ok_or("a present note must locate")?;
        assert_eq!(located.object_key, key_a);
        assert!(
            index.locate(NoteId::new())?.is_none(),
            "an unknown id locates to None"
        );

        // remove: drops just that note, siblings survive.
        index.remove(idb)?;
        assert!(
            index.locate(idb)?.is_none(),
            "a removed note no longer locates"
        );
        assert!(index.locate(ida)?.is_some(), "siblings survive a remove");

        // retain: keep only idc; ida is dropped. All three fixtures sit at
        // lamport 0 (the `record` helper's fixed value), so baseline 0 keeps
        // every non-kept entry eligible for pruning, matching pre-baseline-guard
        // behavior.
        index.retain(&BTreeSet::from([idc]), 0)?;
        assert!(index.locate(idc)?.is_some(), "the retained note survives");
        assert!(
            index.locate(ida)?.is_none(),
            "a note not in keep is dropped by retain"
        );
        Ok(())
    }

    /// Build an [`IndexRecord`] for a fixed note id at a chosen version, so a test
    /// can drive `upsert`'s lamport-monotonicity directly. `object_key` embeds the
    /// version (`ver_{lamport}`) exactly as the real key embeds the winning op's
    /// ULID, and `cid` is distinct per version so `locate` can tell them apart.
    fn versioned(id: NoteId, lamport: u64) -> Result<IndexRecord, Box<dyn std::error::Error>> {
        let mut r = record(
            "team",
            RepoScope::Global,
            NoteType::Reference,
            &format!("body v{lamport}"),
            1_000 + i64::try_from(lamport)?,
        )?;
        r.note_id = id;
        r.lamport = lamport;
        r.object_key = format!("team/repo/mem/ver_{lamport}");
        r.cid = Blake3Hash::new([u8::try_from(lamport)?; 32]);
        Ok(r)
    }

    #[test]
    fn upsert_ignores_a_staler_record_for_the_same_note() -> TestResult {
        // Regression (commit_edit CAS lost-update): a concurrent sync recomputing
        // the index from a PRE-edit op-log view must not roll a committed edit back
        // to its older version. If it could, commit_edit's under-lock CAS would
        // read the stale cid and a stale-precondition edit would pass and clobber
        // the committed one via last-writer-wins; `get` would also serve the old
        // body until the next sync. `upsert` is lamport-monotonic, so the older
        // record is ignored.
        let index = InMemoryIndex::with_hash_embedder();
        let id = NoteId::new();
        index.upsert(versioned(id, 2)?)?; // the committed edit
        index.upsert(versioned(id, 1)?)?; // a stale sync tries to roll it back

        let located = index.locate(id)?.ok_or("note must locate")?;
        assert_eq!(
            located.cid,
            Blake3Hash::new([2_u8; 32]),
            "a staler upsert must not roll the committed edit back"
        );
        assert_eq!(located.object_key, "team/repo/mem/ver_2");
        Ok(())
    }

    #[test]
    fn upsert_applies_a_newer_edit_and_a_same_version_signal_refresh() -> TestResult {
        // Forward progress and ranking-signal refreshes must still land. A
        // higher-lamport edit replaces the stored record; a same-(lamport,
        // object_key) re-upsert (a Reinforce/Relate refreshing relations without a
        // new content op) still applies, which is why the gate rejects only a
        // STRICTLY older version (`is_stale_rollback` uses `>`), i.e. it accepts an
        // equal-or-newer version.
        let index = InMemoryIndex::with_hash_embedder();
        let id = NoteId::new();
        index.upsert(versioned(id, 1)?)?;
        index.upsert(versioned(id, 2)?)?; // a newer edit
        assert_eq!(
            index.locate(id)?.ok_or("note must locate")?.cid,
            Blake3Hash::new([2_u8; 32]),
            "a newer edit must replace the stored record"
        );

        // Same version, but with a fresh reinforcer stamped — must apply.
        let mut refreshed = versioned(id, 2)?;
        refreshed.reinforcers.insert(author()?);
        index.upsert(refreshed)?;
        let stored = index
            .all_records()?
            .into_iter()
            .find(|r| r.note_id == id)
            .ok_or("note must be enumerated")?;
        assert_eq!(
            stored.reinforcers.len(),
            1,
            "a same-version signal refresh must apply"
        );
        Ok(())
    }

    #[test]
    fn a_removed_note_is_not_resurrected_by_a_stale_upsert() -> TestResult {
        // Root cause: `is_stale_rollback` only compares an incoming record
        // against a currently-PRESENT entry. Once `redact`/`forget` removes
        // the note, there is nothing left to compare against, so a stale
        // sync's re-insert used to sail straight through. The removal
        // watermark `remove_at` records closes that gap.
        let index = InMemoryIndex::with_hash_embedder();
        let id = NoteId::new();
        index.upsert(versioned(id, 5)?)?; // live at lamport 5
        index.remove_at(id, 6, "team/repo/mem/ver_6")?; // redact op at lamport 6
        index.upsert(versioned(id, 4)?)?; // stale sync, predates the redact
        assert!(
            index.locate(id)?.is_none(),
            "a stale re-insert must not resurrect it"
        );
        Ok(())
    }

    #[test]
    fn a_genuinely_newer_edit_still_applies_and_clears_the_removal_watermark() -> TestResult {
        // The gate must not be so strict it blocks forward progress: an edit
        // that lands AFTER the redact (a legitimate un-redact / re-remember,
        // or simply the next op in a note's life) is genuinely newer than the
        // watermark and must apply -- and once it does, the watermark's job
        // is done, so a later, still-stale upsert must not resurrect the OLD
        // pre-redact content either.
        let index = InMemoryIndex::with_hash_embedder();
        let id = NoteId::new();
        index.upsert(versioned(id, 5)?)?;
        index.remove_at(id, 6, "team/repo/mem/ver_6")?;
        index.upsert(versioned(id, 7)?)?; // genuinely newer than the watermark
        assert_eq!(
            index
                .locate(id)?
                .ok_or("a newer edit must re-establish the note")?
                .object_key,
            "team/repo/mem/ver_7",
            "an op newer than the removal watermark applies"
        );

        // The now-cleared watermark must not resurface: a subsequently-stale
        // upsert of the ORIGINAL pre-redact version (lamport 5) is refused by
        // ordinary lamport-monotonicity against the live lamport-7 entry, not
        // by the (already-cleared) watermark -- proving the watermark truly
        // cleared rather than merely being shadowed.
        index.upsert(versioned(id, 5)?)?;
        assert_eq!(
            index
                .locate(id)?
                .ok_or("note must still locate")?
                .object_key,
            "team/repo/mem/ver_7",
            "the live lamport-7 entry survives an older re-upsert"
        );
        Ok(())
    }

    #[test]
    fn retain_preserves_the_watermark_when_its_own_view_still_names_the_id() -> TestResult {
        // `retain` always runs paired with an `upsert_batch`/`upsert` built
        // from the SAME converged view (see `replay_full`/`sync_incremental`).
        // If that view is itself stale -- it still names an id a concurrent
        // redact/forget just removed -- clearing the watermark here would
        // defeat the fix for the very upsert this `retain` is paired with.
        let index = InMemoryIndex::with_hash_embedder();
        let id = NoteId::new();
        index.upsert(versioned(id, 5)?)?;
        index.remove_at(id, 6, "team/repo/mem/ver_6")?;
        index.retain(&BTreeSet::from([id]), 5)?; // a stale view (tip 5) that still names id, predating the lamport-6 redact
        index.upsert(versioned(id, 4)?)?; // that same stale view's paired upsert
        assert!(
            index.locate(id)?.is_none(),
            "a retain whose own view still names the id must not clear its watermark"
        );
        Ok(())
    }

    #[test]
    fn retain_clears_the_watermark_once_its_own_view_confirms_the_id_absent() -> TestResult {
        // Bounding growth: once a full rebuild's OWN view agrees the id is
        // not live, the watermark has done its job (the paired upsert_batch
        // cannot possibly carry a record for an id `keep` excludes), so
        // `retain` drops it rather than holding it forever.
        let index = InMemoryIndex::with_hash_embedder();
        let id = NoteId::new();
        index.upsert(versioned(id, 5)?)?;
        index.remove_at(id, 6, "team/repo/mem/ver_6")?;
        index.retain(&BTreeSet::new(), 6)?; // this view (tip 6) already agrees id is gone
        // Prove the watermark is actually gone (not coincidentally absent):
        // with it cleared, even a record older than the watermark applies
        // again, since nothing but the watermark was refusing it.
        index.upsert(versioned(id, 4)?)?;
        assert!(
            index.locate(id)?.is_some(),
            "retain must clear a watermark its own view confirms is absent"
        );
        Ok(())
    }

    #[test]
    fn retain_keeps_an_entry_newer_than_the_sync_baseline() -> TestResult {
        // Regression: a concurrent `remember`/`edit` on the same store
        // can land -- durable AND upserted into this index -- after a sync's
        // op-log view was captured but before that sync's `retain` call runs.
        // `keep` computed from the stale view cannot possibly name a note the
        // view's own convergence never saw, so pruning purely on `keep`
        // membership would delete the freshly-remembered note even though the
        // write already reported success. The baseline guard is what stops that:
        // an entry newer than the view's own tip survives `retain` regardless of
        // `keep`.
        let index = InMemoryIndex::with_hash_embedder();
        let fresh = NoteId::new();
        index.upsert(versioned(fresh, 10)?)?; // remembered at lamport 10
        // A sync whose view topped out at lamport 8 (it predates the remember)
        // prunes to an empty live set.
        index.retain(&BTreeSet::new(), 8)?;
        assert!(
            index.locate(fresh)?.is_some(),
            "an entry newer than the sync's baseline survives retain"
        );
        Ok(())
    }

    #[test]
    fn retain_still_prunes_unconditionally_when_nothing_exceeds_the_baseline() -> TestResult {
        // Cold replay passes the SAME tip it built `keep` from, so nothing in a
        // consistent snapshot can be newer than its own baseline -- this proves
        // the guard does not weaken ordinary pruning in that (the common) case.
        let index = InMemoryIndex::with_hash_embedder();
        let stale = NoteId::new();
        index.upsert(versioned(stale, 5)?)?;
        index.retain(&BTreeSet::new(), 5)?; // baseline == the entry's own lamport
        assert!(
            index.locate(stale)?.is_none(),
            "an entry at or below the baseline is pruned exactly as before the guard existed"
        );
        Ok(())
    }

    #[test]
    fn retain_drops_a_redacted_id_even_when_its_lamport_exceeds_baseline() -> TestResult {
        // Redaction is absorbing. A racing edit can upsert at a lamport above
        // the sync view's tip after `redact_at` ran; the remember/edit escape
        // hatch (`lamport > baseline`) must NOT keep that entry. Forget still
        // uses `remove_at` and is covered by
        // `retain_keeps_an_entry_newer_than_the_sync_baseline`.
        let index = InMemoryIndex::with_hash_embedder();
        let id = NoteId::new();
        index.upsert(versioned(id, 5)?)?;
        index.redact_at(id, 6, "team/repo/mem/ver_6")?;
        // apply_record refuses a later upsert (the public path). That does not
        // exercise retain's `!redacted` conjunct — entries is already empty.
        index.upsert(versioned(id, 10)?)?;
        assert!(
            index.locate(id)?.is_none(),
            "a redacted id must refuse a later upsert"
        );
        // Plant the state retain must actually decide: an entry whose lamport
        // exceeds the baseline on an id that is already redacted. Without the
        // conjunct, `lamport > baseline` would keep it.
        index.insert_entry_unchecked(versioned(id, 10)?);
        assert!(
            index.locate(id)?.is_some(),
            "the planted entry must be visible before retain"
        );
        index.retain(&BTreeSet::new(), 6)?;
        assert!(
            index.locate(id)?.is_none(),
            "retain must not keep a redacted id whose lamport exceeds the baseline"
        );
        assert!(index.is_redacted(id)?, "the redacted mark survives retain");
        Ok(())
    }

    #[test]
    fn all_records_returns_every_upserted_record() -> TestResult {
        // Enumeration is a set-membership contract, not a ranking one: the browse
        // view needs every note regardless of order, so assert the exact id set
        // (order-independent) — a future iteration-order change must not break it.
        let index = InMemoryIndex::with_hash_embedder();
        let a = record(
            "team",
            RepoScope::Global,
            NoteType::Decision,
            "alpha note",
            1_000,
        )?;
        let b = record(
            "team",
            RepoScope::Global,
            NoteType::Gotcha,
            "beta note",
            2_000,
        )?;
        let expected = BTreeSet::from([a.note_id, b.note_id]);
        index.upsert(a)?;
        index.upsert(b)?;

        let got: BTreeSet<NoteId> = index
            .all_records()?
            .into_iter()
            .map(|r| r.note_id)
            .collect();
        assert_eq!(
            got, expected,
            "all_records enumerates exactly the upserted notes"
        );
        Ok(())
    }

    #[test]
    fn hash_embedder_index_reports_lexical() {
        // A HashEmbedder-backed index overrides `contributes_semantic_leg` to
        // false, so `is_semantic` must be false: recall ranks keyword-only. The
        // dashboard badges retrieval from exactly this signal.
        let index = InMemoryIndex::with_hash_embedder();
        assert!(
            !index.is_semantic(),
            "a HashEmbedder-backed index is lexical, not semantic"
        );
    }

    #[test]
    fn dense_embedder_index_reports_semantic() {
        // `ConstantEmbedder` does not override `contributes_semantic_leg`, so it
        // takes the `Embedder` default (true) — the stand-in for a real dense
        // model. This exercises the `true` branch without the optional
        // `embeddings` feature or an ONNX model download; the production
        // FastEmbedder path is likewise semantic by that same default.
        let index = InMemoryIndex::new(Arc::new(ConstantEmbedder { threshold: 0.0 }));
        assert!(
            index.is_semantic(),
            "a dense-embedder index runs the vector leg and is semantic"
        );
    }

    #[test]
    fn zero_token_budget_keeps_nothing() -> TestResult {
        // A non-empty summary costs at least one token (div_ceil), so a Some(0)
        // budget returns no pointers — it no longer admits sub-4-char summaries
        // for free. The match still counts toward total_matched (the budget hides
        // results, it does not change what is relevant).
        let index = InMemoryIndex::with_hash_embedder();
        index.upsert(record(
            "team",
            RepoScope::Global,
            NoteType::Reference,
            "ab",
            1_000,
        )?)?;
        let mut q = query("ab", RepoScope::Global, 10, 2_000);
        q.token_budget = Some(0);
        let result = index.search(&q)?;
        assert!(
            result.pointers.is_empty(),
            "a zero budget keeps no non-empty summary, got {:?}",
            result.pointers
        );
        assert_eq!(
            result.total_matched, 1,
            "the match still counts as relevant"
        );
        Ok(())
    }

    #[test]
    fn token_budget_truncates() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        for _ in 0..10 {
            index.upsert(record(
                "team",
                RepoScope::Repo("thebrain".to_string()),
                NoteType::Reference,
                "alpha beta gamma delta",
                1_000,
            )?)?;
        }
        let repo = RepoScope::Repo("thebrain".to_string());
        let unbudgeted = index.search(&query("alpha beta gamma delta", repo.clone(), 10, 2_000))?;

        let mut budgeted_query = query("alpha beta gamma delta", repo, 10, 2_000);
        budgeted_query.token_budget = Some(6);
        let budgeted = index.search(&budgeted_query)?;

        assert_eq!(unbudgeted.pointers.len(), 10);
        assert!(budgeted.pointers.len() < unbudgeted.pointers.len());
        // The budget hid matches without losing the count: total_matched still
        // reports all ten relevant notes the caller could have paged through.
        assert_eq!(budgeted.total_matched, 10);
        Ok(())
    }

    /// A [`Pointer`] carrying `summary`; the other fields are inert fixtures since
    /// `apply_token_budget` only reads `summary` (via `estimate_tokens`). Fallible
    /// because [`Ss58::new`] validates — keeping it `Result` avoids an `unwrap`
    /// (denied crate-wide) the way the sibling `author()`/`record()` helpers do.
    fn pointer_with_summary(summary: &str) -> Result<Pointer, Box<dyn std::error::Error>> {
        Ok(Pointer {
            note_id: NoteId::new(),
            summary: summary.to_owned(),
            score: 0.0,
            relevance: 0.0,
            strong: false,
            scope: Scope {
                team: "t".to_owned(),
                repo: RepoScope::Global,
            },
            note_type: NoteType::Decision,
            author: author()?,
            updated: Timestamp::new(0),
            lamport: 0,
            relations: Vec::new(),
        })
    }

    proptest! {
        /// `apply_token_budget` keeps, in input order, the pointers that fit in
        /// what the budget has left as it walks the ranking, and skips each one
        /// that does not — the greedy contract, with the shrinker probing the
        /// boundary the hand-picked `zero_token_budget_keeps_nothing` fixture
        /// cannot. The one exception: a head too long for any budget above zero
        /// is kept, cut to fit.
        #[test]
        fn token_budget_keeps_every_pointer_that_still_fits(
            summaries in proptest::collection::vec("[a-z ]{0,40}", 0..20),
            budget in 0_usize..50,
        ) {
            let pointers = summaries
                .iter()
                .map(|s| pointer_with_summary(s))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let ids: Vec<NoteId> = pointers.iter().map(|p| p.note_id).collect();
            let kept = apply_token_budget(pointers, Some(budget));
            let spent: usize = kept.iter().map(|p| estimate_tokens(&p.summary)).sum();
            prop_assert!(spent <= budget, "the budget holds, cut head included");

            // Walk the input: each pointer is kept (in order) exactly when it
            // fits in what the ones kept before it left of the budget, except
            // an over-long head, which is kept cut short.
            let mut used = 0_usize;
            let mut next_kept = kept.iter().peekable();
            for (rank, (id, summary)) in ids.iter().zip(&summaries).enumerate() {
                let cost = estimate_tokens(summary);
                if next_kept.peek().map(|p| p.note_id) == Some(*id) {
                    let pointer = next_kept.next().ok_or_else(|| TestCaseError::fail("peeked"))?;
                    if used + cost > budget {
                        prop_assert_eq!(rank, 0, "only the head is ever cut");
                        prop_assert!(pointer.summary.ends_with('…'));
                        used = estimate_tokens(&pointer.summary);
                    } else {
                        prop_assert_eq!(&pointer.summary, summary);
                        used += cost;
                    }
                } else {
                    prop_assert!(used + cost > budget, "a pointer that fits was dropped");
                    prop_assert!(rank > 0 || budget == 0, "the head is kept while the budget allows anything");
                }
            }
            prop_assert!(next_kept.next().is_none(), "kept pointers are in input order");
        }

        /// `select_ranked` returns exactly what sorting every hit, keeping the
        /// strong ones and the first `max_weak` weak ones, and truncating to
        /// `k` returns, with the same count before `k`.
        #[test]
        fn selecting_before_sorting_ranks_like_sorting_everything(
            hits in proptest::collection::vec((0_u8..8, any::<bool>()), 0..40),
            max_weak in 0_usize..6,
            k in 0_usize..12,
        ) {
            let hits: Vec<ScoredHit> = hits
                .into_iter()
                .map(|(score, strong)| ScoredHit {
                    note_id: NoteId::new(),
                    score: f32::from(score) / 8.0,
                    relevance: 0.0,
                    strong,
                })
                .collect();
            let mut reference = hits.clone();
            reference.sort_by(hit_order);
            let mut weak_kept = 0_usize;
            reference.retain(|hit| {
                if hit.strong {
                    return true;
                }
                weak_kept += 1;
                weak_kept <= max_weak
            });
            let reference_total = reference.len();
            reference.truncate(k);

            let (selected, total) = select_ranked(hits, max_weak, k);
            prop_assert_eq!(total, reference_total);
            let ids = |hits: &[ScoredHit]| hits.iter().map(|h| h.note_id).collect::<Vec<_>>();
            prop_assert_eq!(ids(&selected), ids(&reference));
        }

        /// No budget is identity: every ranked pointer survives.
        #[test]
        fn token_budget_none_keeps_all(
            summaries in proptest::collection::vec("[a-z ]{0,40}", 0..20),
        ) {
            let pointers = summaries
                .iter()
                .map(|s| pointer_with_summary(s))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            let n = pointers.len();
            prop_assert_eq!(apply_token_budget(pointers, None).len(), n);
        }

        /// `QueryWeights::coverage` stays in `[0, 1]`, is zero EXACTLY when no query
        /// token occurs in the document, and is one EXACTLY when every query
        /// token does. A value outside the range would break `fuse_relevance`,
        /// whose `1 - (1 - l)(1 - s)` assumes it.
        #[test]
        fn coverage_is_the_covered_share_of_the_query(
            query in proptest::collection::vec("[a-c]{1,3}", 0..6),
            doc in proptest::collection::vec("[a-c]{1,3}", 0..12),
        ) {
            let idf = corpus_idf(std::iter::once(doc.as_slice()));
            let coverage =
                QueryWeights::new(&query, &idf, unseen_token_weight(1)).coverage(&doc);
            prop_assert!((0.0..=1.0).contains(&coverage));
            let shared = query.iter().filter(|token| doc.contains(token)).count();
            prop_assert_eq!(shared > 0, coverage > 0.0);
            prop_assert_eq!(
                !query.is_empty() && shared == query.len(),
                (coverage - 1.0).abs() < 1e-6
            );
        }

        /// `fuse_relevance` is zero only without evidence in both legs, never
        /// below the stronger leg's contribution, and never above one.
        #[test]
        fn fuse_relevance_is_at_least_the_stronger_leg(
            lexical in 0.0_f32..=1.0,
            semantic in 0.0_f32..=1.0,
        ) {
            let fused = fuse_relevance(lexical, semantic);
            prop_assert!(fused >= (LEXICAL_CEILING * lexical).max(semantic) - 1e-6);
            prop_assert!(fused <= 1.0 + 1e-6);
            prop_assert_eq!(fused > 0.0, lexical > 0.0 || semantic > 0.0);
        }
    }

    /// A token the corpus never uses counts against the query as the rarest
    /// possible term. Weighed at the mean of the known tokens instead, this
    /// query would read as half covered by a word every note contains.
    #[test]
    fn an_unseen_query_token_weighs_as_the_rarest_term() {
        let doc = vec!["cache".to_owned()];
        let idf = corpus_idf([doc.as_slice(), doc.as_slice(), doc.as_slice()]);
        let query = ["cache", "zebra"].map(str::to_owned);
        let coverage = QueryWeights::new(&query, &idf, unseen_token_weight(3)).coverage(&doc);
        // "cache" is in 3 of 3 notes: ln(2). "zebra" is in none: ln(4) = 2 ln(2).
        assert!((coverage - 1.0 / 3.0).abs() < 1e-6, "got {coverage}");
    }

    #[test]
    fn cosine_strength_rescales_from_the_floor() {
        assert!(
            cosine_strength(0.5, 0.5).abs() < f32::EPSILON,
            "the floor is no evidence"
        );
        assert!(cosine_strength(0.2, 0.5).abs() < f32::EPSILON);
        assert!((cosine_strength(0.75, 0.5) - 0.5).abs() < 1e-6);
        assert!((cosine_strength(1.0, 0.5) - 1.0).abs() < 1e-6);
        assert!(
            cosine_strength(f32::NAN, 0.5).abs() < f32::EPSILON,
            "a NaN cosine from a misbehaving model must not reach the score"
        );
        assert!(
            cosine_strength(1.0, 1.0).abs() < f32::EPSILON,
            "a floor of one leaves no range to divide by"
        );
    }

    #[test]
    fn corpus_idf_weights_a_rare_term_above_a_common_one() {
        let common = vec!["the".to_owned(), "cache".to_owned()];
        let rare = vec!["lamport".to_owned()];
        let idf = corpus_idf([
            common.as_slice(),
            common.as_slice(),
            common.as_slice(),
            rare.as_slice(),
        ]);
        let rare_w = idf.get("lamport").copied().unwrap_or(0.0);
        let common_w = idf.get("the").copied().unwrap_or(0.0);
        assert!(
            rare_w > common_w,
            "a term in 1/4 docs must outrank a term in 3/4: {rare_w} vs {common_w}"
        );
        assert!(rare_w > 0.0 && common_w > 0.0, "IDF is always positive");
    }

    #[test]
    fn search_ranks_a_rare_query_term_above_a_common_one() -> TestResult {
        // Corpus-IDF is the difference: with equal per-term weights a one-hit
        // "cache" note and a one-hit "lamport" note would tie on query
        // "cache lamport"; IDF must break that tie toward the rare term.
        let index = InMemoryIndex::with_hash_embedder();
        let now = 1_000;
        for i in 0..4 {
            index.upsert(record(
                "team",
                RepoScope::Global,
                NoteType::Reference,
                &format!("cache note {i}"),
                now,
            )?)?;
        }
        let rare = record(
            "team",
            RepoScope::Global,
            NoteType::Reference,
            "lamport clock",
            now,
        )?;
        let rare_id = rare.note_id;
        index.upsert(rare)?;

        let pointers = index
            .search(&query("cache lamport", RepoScope::Global, 5, now))?
            .pointers;
        assert!(!pointers.is_empty(), "both terms match at least one note");
        assert_eq!(
            pointers[0].note_id, rare_id,
            "the rare-term note must rank first under corpus IDF"
        );
        Ok(())
    }

    #[test]
    fn replace_batch_applies_a_legitimate_downgrade() -> TestResult {
        // The sync path whose writer stamp still matches uses replace_batch so a
        // removed/quarantined author's higher version can yield to the remaining
        // winner. upsert_batch must keep refusing that same pair (the CAS race).
        let index = InMemoryIndex::with_hash_embedder();
        let id = NoteId::new();
        index.upsert(versioned(id, 2)?)?;
        index.upsert_batch(vec![versioned(id, 1)?])?;
        assert_eq!(
            index.locate(id)?.ok_or("note must locate")?.cid,
            Blake3Hash::new([2_u8; 32]),
            "upsert_batch must still refuse a staler version"
        );
        index.replace_batch(vec![versioned(id, 1)?])?;
        assert_eq!(
            index.locate(id)?.ok_or("note must locate")?.cid,
            Blake3Hash::new([1_u8; 32]),
            "replace_batch must apply the legitimate downgrade"
        );
        Ok(())
    }

    #[test]
    fn a_note_marked_redacted_is_only_found_by_locate() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        let id = NoteId::new();
        let record = versioned(id, 2)?;
        let (summary, scope) = (record.summary.clone(), record.scope.clone());
        index.upsert(record)?;
        let repo = scope.repo.clone();
        let search = || index.search(&query(&summary, repo.clone(), 5, 0));
        let duplicate = || index.nearest_duplicate(&summary, &scope.team, &repo, 0.5, None);
        assert_eq!(search()?.pointers.len(), 1, "live: recalled");
        assert!(duplicate()?.is_some(), "live: a duplicate");

        index.mark_redacted(id)?;

        assert!(search()?.pointers.is_empty());
        assert!(duplicate()?.is_none());
        assert!(index.all_records()?.is_empty());
        assert!(index.all_records_without_embeddings()?.is_empty());
        assert!(index.records_in_repo_scope(&repo)?.is_empty());
        assert!(index.get_record(id)?.is_none());
        assert_eq!(index.len()?, 0);
        assert!(index.locate(id)?.is_some(), "a failed scrub retries by it");

        index.mark_redacted(id)?;
        assert!(index.locate(id)?.is_some(), "marking twice keeps it");
        index.retain(&BTreeSet::from([id]), 2)?;
        assert!(
            index.locate(id)?.is_some() && index.get_record(id)?.is_none(),
            "a view without the redact op keeps it, still hidden"
        );
        index.retain(&BTreeSet::new(), 0)?;
        assert!(
            index.locate(id)?.is_none(),
            "a view with the redact op drops it"
        );
        Ok(())
    }

    #[test]
    fn replace_batch_still_refuses_a_redacted_id() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        let id = NoteId::new();
        index.upsert(versioned(id, 5)?)?;
        index.redact_at(id, 6, "team/repo/mem/ver_6")?;
        index.replace_batch(vec![versioned(id, 4)?])?;
        assert!(
            index.locate(id)?.is_none(),
            "replace_batch must not resurrect a redacted note"
        );
        assert!(index.is_redacted(id)?, "the redacted mark survives");
        Ok(())
    }

    #[test]
    fn replace_batch_still_refuses_a_forgotten_watermark() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        let id = NoteId::new();
        index.upsert(versioned(id, 5)?)?;
        index.remove_at(id, 6, "team/repo/mem/ver_6")?;
        index.replace_batch(vec![versioned(id, 4)?])?;
        assert!(
            index.locate(id)?.is_none(),
            "replace_batch must not resurrect a forgotten note"
        );
        Ok(())
    }

    #[test]
    fn cached_entry_tokens_share_allocations_and_refresh_on_tag_or_summary_edit() -> TestResult {
        use std::sync::PoisonError;

        let index = InMemoryIndex::with_hash_embedder();
        let mut rec = record(
            "team",
            RepoScope::Global,
            NoteType::Decision,
            "Verify Frames Before Opening",
            1_000,
        )?;
        let id = rec.note_id;
        rec.lamport = 1;
        index.upsert(rec.clone())?;

        let (initial_doc, initial_summary) = {
            let guard = index.state.read().unwrap_or_else(PoisonError::into_inner);
            let entry = guard.entries.get(&id).ok_or("entry must exist")?;
            assert!(
                Arc::ptr_eq(&entry.tokens.doc_tokens, &entry.tokens.summary_tokens),
                "a tag-free entry shares one Arc<[String]> across doc_tokens and summary_tokens"
            );
            (
                Arc::clone(&entry.tokens.doc_tokens),
                Arc::clone(&entry.tokens.summary_tokens),
            )
        };

        // Same summary and tags (e.g. a reinforcement refresh) reuse the cached Arcs.
        let mut reinforced = rec.clone();
        reinforced.reinforcers.insert(author()?);
        index.upsert(reinforced)?;
        {
            let guard = index.state.read().unwrap_or_else(PoisonError::into_inner);
            let entry = guard.entries.get(&id).ok_or("entry must exist")?;
            assert!(
                Arc::ptr_eq(&entry.tokens.doc_tokens, &initial_doc)
                    && Arc::ptr_eq(&entry.tokens.summary_tokens, &initial_summary),
                "unchanged summary and tags must reuse the precomputed token slices"
            );
        }

        // Adding a tag updates doc_tokens to include the tag while summary_tokens
        // keeps only the summary terms for nearest_duplicate Jaccard checks.
        rec.lamport = 2;
        rec.object_key = "team/repo/mem/ver_2".to_string();
        rec.tags.insert("AEAD-Header".to_string());
        index.upsert_batch(vec![rec])?;
        {
            let guard = index.state.read().unwrap_or_else(PoisonError::into_inner);
            let entry = guard.entries.get(&id).ok_or("entry must exist")?;
            assert!(
                !Arc::ptr_eq(&entry.tokens.doc_tokens, &entry.tokens.summary_tokens),
                "tagged entry splits doc_tokens (summary + tags) from summary_tokens"
            );
            assert!(entry.tokens.doc_tokens.iter().any(|t| t == "aead"));
            assert!(!entry.tokens.summary_tokens.iter().any(|t| t == "aead"));
        }

        let tag_hits = index.search(&query("aead header", RepoScope::Global, 5, 2_000))?;
        assert_eq!(tag_hits.pointers.len(), 1);
        assert_eq!(tag_hits.pointers[0].note_id, id);
        Ok(())
    }

    #[test]
    fn mutual_contradicts_survives_editing_or_removing_one_side() -> TestResult {
        use crate::oplog::{LinkRel, TypedLink};

        let index = InMemoryIndex::with_hash_embedder();
        let rec_a = record(
            "team",
            RepoScope::Global,
            NoteType::Decision,
            "shared keyword alpha",
            1_000,
        )?;
        let rec_b = record(
            "team",
            RepoScope::Global,
            NoteType::Decision,
            "shared keyword beta",
            1_000,
        )?;
        let (a, b) = (rec_a.note_id, rec_b.note_id);
        index.upsert(rec_a)?;
        index.upsert(rec_b)?;

        // Both notes assert Contradicts against each other.
        index.set_relation(
            a,
            TypedLink {
                to: b,
                rel: LinkRel::Contradicts,
            },
        )?;
        index.set_relation(
            b,
            TypedLink {
                to: a,
                rel: LinkRel::Contradicts,
            },
        )?;

        // Changing A's relation to Refines must NOT wipe out B's Contradicts.
        index.set_relation(
            a,
            TypedLink {
                to: b,
                rel: LinkRel::Refines,
            },
        )?;
        let rels_on_a = index.incoming_relations_for("team", a)?;
        assert!(
            rels_on_a
                .iter()
                .any(|r| r.from == b && r.rel == LinkRel::Contradicts),
            "B's Contradicts targeting A must survive A changing its own relation"
        );
        let rels_on_b = index.incoming_relations_for("team", b)?;
        assert!(
            rels_on_b
                .iter()
                .any(|r| r.from == a && r.rel == LinkRel::Contradicts),
            "B's mutual Contradicts on B must survive A changing its own relation"
        );

        // Removing A must still leave B's mutual Contradicts intact on B.
        index.remove(a)?;
        let rels_on_b_after_remove = index.incoming_relations_for("team", b)?;
        assert!(
            rels_on_b_after_remove
                .iter()
                .any(|r| r.from == a && r.rel == LinkRel::Contradicts),
            "B's Contradicts must survive A being removed"
        );
        Ok(())
    }

    /// Tags are indexed but never shown by recall, and a note may carry 64 of
    /// them at 128 characters each. A note whose tags spell out every word of
    /// any likely query, written last so recency favours it, must not take the
    /// top slot from a note whose summary answers the query, nor count as a
    /// strong match.
    #[test]
    fn tag_volume_cannot_outrank_a_summary_match() -> TestResult {
        let now = 100 * super::DAY_MS;
        let index = InMemoryIndex::with_hash_embedder();
        let answer = record(
            "team",
            RepoScope::Global,
            NoteType::Gotcha,
            "rotate the signing key every quarter",
            0,
        )?;
        let answer_id = answer.note_id;
        index.upsert(answer)?;

        let mut stuffed = record(
            "team",
            RepoScope::Global,
            NoteType::Gotcha,
            "unrelated filler",
            now,
        )?;
        let vocabulary = [
            "rotate", "signing", "key", "quarter", "deploy", "database", "token", "cache",
            "release", "secret", "backup", "schema", "index", "network", "build", "test",
        ];
        for i in 0..64 {
            let words: Vec<String> = vocabulary
                .iter()
                .map(|word| (*word).to_owned())
                .chain(vocabulary.iter().map(|word| format!("{word}{i}")))
                .collect();
            let mut tag = words.join("-");
            tag.truncate(128);
            stuffed.tags.insert(format!("{i}-{tag}"));
        }
        let stuffed_id = stuffed.note_id;
        index.upsert(stuffed)?;

        let found = index.search(&query(
            "rotate signing key quarter",
            RepoScope::Global,
            10,
            now,
        ))?;
        assert_eq!(
            found.pointers.first().map(|p| p.note_id),
            Some(answer_id),
            "the summary match must rank first: {:?}",
            found.pointers
        );
        let stuffed_hit = found
            .pointers
            .iter()
            .find(|p| p.note_id == stuffed_id)
            .ok_or("a query naming its tags still finds the stuffed note")?;
        assert!(
            !stuffed_hit.strong,
            "tag volume must not buy a strong match: {stuffed_hit:?}"
        );
        Ok(())
    }

    /// A few honest tags still carry a note for a query that names them.
    #[test]
    fn a_query_naming_a_tag_finds_the_note_as_a_strong_match() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        let mut rec = record(
            "team",
            RepoScope::Global,
            NoteType::Gotcha,
            "select drops the losing branch future",
            1_000,
        )?;
        rec.tags.insert("tokio".to_owned());
        let id = rec.note_id;
        index.upsert(rec)?;

        let found = index.search(&query("tokio", RepoScope::Global, 5, 2_000))?;
        assert_eq!(ids(&found.pointers), BTreeSet::from([id]));
        assert!(found.pointers[0].strong, "{:?}", found.pointers);
        Ok(())
    }

    /// A `path:` tag ties a note to code for the edit hook. Its path segments
    /// (`src`, `index`, `mod`, `rs`) are not what the note is about, so they
    /// must not make it match a query that happens to use them.
    #[test]
    fn path_tags_do_not_feed_the_keyword_leg() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        let mut rec = record(
            "team",
            RepoScope::Global,
            NoteType::Gotcha,
            "the ranking floor is calibrated per model",
            1_000,
        )?;
        rec.tags
            .insert("path:hippius-mem-core/src/index/mod.rs".to_owned());
        index.upsert(rec)?;

        let found = index.search(&query("index", RepoScope::Global, 5, 2_000))?;
        assert!(found.pointers.is_empty(), "{:?}", found.pointers);
        assert_eq!(found.total_matched, 0);
        Ok(())
    }

    /// One summary longer than the whole budget at the head of the ranking
    /// must not blank the recall, nor vanish while weaker matches are shown:
    /// it is kept, cut to the budget and marked as cut.
    #[test]
    fn a_long_top_summary_does_not_blank_a_budgeted_recall() -> TestResult {
        let long = pointer_with_summary(&"x".repeat(400))?;
        let long_id = long.note_id;
        let short = pointer_with_summary("short one")?;
        let kept = apply_token_budget(vec![long, short], Some(10));
        assert_eq!(
            kept.iter().map(|p| p.note_id).collect::<Vec<_>>(),
            vec![long_id]
        );
        assert_eq!(kept[0].summary, format!("{}…", "x".repeat(39)));
        assert_eq!(super::estimate_tokens(&kept[0].summary), 10);
        Ok(())
    }

    /// A long summary below the head is skipped, not cut, and the shorter ones
    /// behind it are still returned, as in the brief.
    #[test]
    fn a_long_lower_summary_is_skipped_not_the_end_of_the_list() -> TestResult {
        let head = pointer_with_summary("head")?;
        let long = pointer_with_summary(&"x".repeat(400))?;
        let short = pointer_with_summary("short one")?;
        let expected = vec![head.note_id, short.note_id];
        let kept = apply_token_budget(vec![head, long, short], Some(10));
        assert_eq!(kept.iter().map(|p| p.note_id).collect::<Vec<_>>(), expected);
        assert!(kept.iter().all(|p| !p.summary.ends_with('…')));
        Ok(())
    }

    /// The filtered listing is the full listing filtered: same records, same
    /// order. So the brief and the path notes, which read only notes of one
    /// repository and team-global ones, render the same from either.
    #[test]
    fn records_in_repo_scope_is_the_full_listing_filtered() -> TestResult {
        use crate::oplog::{LinkRel, TypedLink};

        let index = InMemoryIndex::with_hash_embedder();
        let widget = RepoScope::Repo("widget".to_owned());
        let gadget = RepoScope::Repo("gadget".to_owned());
        let mut records = Vec::new();
        for (i, repo) in [&widget, &gadget, &RepoScope::Global]
            .into_iter()
            .cycle()
            .take(12)
            .enumerate()
        {
            let note_type = [NoteType::Decision, NoteType::Gotcha, NoteType::Reference][i % 3];
            let mut rec = record(
                "team",
                repo.clone(),
                note_type,
                &format!("note {i}"),
                i64::try_from(i)?,
            )?;
            rec.tags.insert("path:src".to_owned());
            if let Some(previous) = records.last().map(|r: &IndexRecord| r.note_id) {
                rec.relations.push(TypedLink {
                    to: previous,
                    rel: LinkRel::Supersedes,
                });
            }
            records.push(rec.clone());
            index.upsert(rec)?;
        }

        let all = index.all_records_without_embeddings()?;
        for repo in [&widget, &gadget, &RepoScope::Global] {
            let filtered = index.records_in_repo_scope(repo)?;
            let expected: Vec<&IndexRecord> = all
                .iter()
                .filter(|r| r.scope.repo == *repo || r.scope.repo == RepoScope::Global)
                .collect();
            assert_eq!(filtered.iter().collect::<Vec<_>>(), expected);
            assert_eq!(
                crate::render_brief(&filtered, repo, 1500),
                crate::render_brief(&all, repo, 1500)
            );
            if let RepoScope::Repo(name) = repo {
                assert_eq!(
                    crate::notes_for_path(&filtered, name, "src/lib.rs"),
                    crate::notes_for_path(&all, name, "src/lib.rs")
                );
            }
        }
        Ok(())
    }

    /// An [`Embedder`] that runs no semantic leg and counts the texts it is
    /// asked to embed.
    struct CountingLexicalEmbedder(AtomicUsize);
    impl Embedder for CountingLexicalEmbedder {
        fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
            self.0.fetch_add(texts.len(), Ordering::SeqCst);
            Ok(texts.iter().map(|_| vec![1.0; DEFAULT_EMBED_DIM]).collect())
        }
        fn dim(&self) -> usize {
            DEFAULT_EMBED_DIM
        }
        fn vector_space(&self) -> String {
            "test-counting-lexical".to_owned()
        }
        fn contributes_semantic_leg(&self) -> bool {
            false
        }
    }

    /// A lexical build reads no vector: search and the duplicate gate run on
    /// tokens. So it computes none, stores none, and hands none to a
    /// checkpoint, and recall still works.
    #[test]
    fn a_lexical_index_computes_and_stores_no_vectors() -> TestResult {
        let embedder = Arc::new(CountingLexicalEmbedder(AtomicUsize::new(0)));
        let index = InMemoryIndex::new(embedder.clone());
        let one = record(
            "team",
            RepoScope::Global,
            NoteType::Decision,
            "alpha decision",
            1_000,
        )?;
        let mut two = record(
            "team",
            RepoScope::Global,
            NoteType::Decision,
            "beta decision",
            1_000,
        )?;
        two.embedding = Some(vec![0.5; DEFAULT_EMBED_DIM]);
        index.upsert(one)?;
        index.upsert_batch(vec![two])?;

        assert!(index.embed_summary("gamma")?.is_empty());
        assert!(index.embed_summaries(&["delta".to_owned()])?.is_empty());
        assert_eq!(embedder.0.load(Ordering::SeqCst), 0, "nothing was embedded");
        assert!(
            index
                .all_records()?
                .iter()
                .all(|record| record.embedding.is_none()),
            "no vector reaches a checkpoint"
        );
        let found = index.search(&query("alpha", RepoScope::Global, 5, 2_000))?;
        assert_eq!(found.pointers.len(), 1);
        Ok(())
    }

    /// A dense embedder with a floor of 0.5 under which no summary in these
    /// tests is related to its query: a text naming `tokio` points one way,
    /// every other text the orthogonal way, so a query for `tokio` against a
    /// summary that does not say it has cosine 0 and no semantic evidence.
    struct UnrelatedSummaryEmbedder;
    impl Embedder for UnrelatedSummaryEmbedder {
        fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
            Ok(texts
                .iter()
                .map(|text| {
                    if text.contains("tokio") {
                        vec![1.0, 0.0]
                    } else {
                        vec![0.0, 1.0]
                    }
                })
                .collect())
        }
        fn dim(&self) -> usize {
            2
        }
        fn vector_space(&self) -> String {
            "test-unrelated-summary".to_owned()
        }
        fn relevance_threshold(&self) -> f32 {
            0.5
        }
    }

    /// The weights behind tag lookups keep their margins: a note whose tags
    /// name the whole query clears both strong thresholds by more than f32
    /// rounding with no semantic evidence, and ranks below a summary covering
    /// half the query.
    #[test]
    fn tag_weights_keep_their_margins() {
        let strength = super::fuse_relevance(super::TAG_STRONG_WEIGHT, 0.0);
        assert!(
            strength >= super::STRONG_RELEVANCE_SEMANTIC + 0.05,
            "{strength}"
        );
        assert!(
            strength >= super::STRONG_RELEVANCE_LEXICAL + 0.05,
            "{strength}"
        );
        let rank = super::fuse_relevance(super::TAG_RANK_WEIGHT, 0.0);
        let half_summary = super::fuse_relevance(0.5, 0.0);
        assert!(rank + 0.05 <= half_summary, "{rank} vs {half_summary}");
    }

    /// On a model build a note found only through its tags has no semantic
    /// evidence when its summary is about something else, so its strength is
    /// the keyword leg's alone. A note whose tags name the whole query must
    /// still be strong there, or five such notes are cut to the three weak
    /// ones recall keeps, with nothing saying two went missing.
    #[test]
    fn a_tag_only_match_is_strong_on_a_model_build() -> TestResult {
        let index = InMemoryIndex::new(Arc::new(UnrelatedSummaryEmbedder));
        assert!(index.is_semantic());
        let mut expected = BTreeSet::new();
        for i in 0..5 {
            let mut rec = record(
                "team",
                RepoScope::Global,
                NoteType::Gotcha,
                &format!("select drops the losing branch future, case {i}"),
                1_000,
            )?;
            rec.tags.insert("tokio".to_owned());
            expected.insert(rec.note_id);
            index.upsert(rec)?;
        }

        let found = index.search(&query("tokio", RepoScope::Global, 12, 2_000))?;
        assert_eq!(ids(&found.pointers), expected, "{:?}", found.pointers);
        for pointer in &found.pointers {
            assert!(pointer.strong, "{pointer:?}");
        }
        Ok(())
    }

    /// The same holds for a long, keyword-rich summary: length dilution must
    /// not push a 60-word note's tag lookup back under the model threshold.
    #[test]
    fn a_tag_only_match_on_a_60_word_note_is_strong_on_a_model_build() -> TestResult {
        let index = InMemoryIndex::new(Arc::new(UnrelatedSummaryEmbedder));
        let words: Vec<String> = (0..60).map(|i| format!("word{i}")).collect();
        let mut rec = record(
            "team",
            RepoScope::Global,
            NoteType::Gotcha,
            &words.join(" "),
            1_000,
        )?;
        rec.tags.insert("tokio".to_owned());
        let id = rec.note_id;
        index.upsert(rec)?;

        let found = index.search(&query("tokio", RepoScope::Global, 5, 2_000))?;
        assert_eq!(ids(&found.pointers), BTreeSet::from([id]));
        assert!(found.pointers[0].strong, "{:?}", found.pointers);
        Ok(())
    }

    /// An honest, keyword-rich 50-word summary covering 30% of a query stays
    /// a strong match on a keyword-only build: its length is no penalty.
    #[test]
    fn a_50_word_summary_covering_30_percent_stays_strong_keyword_only() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        let mut words: Vec<String> = (0..47).map(|i| format!("word{i}")).collect();
        words.extend(["qa", "qb", "qc"].map(str::to_owned));
        let rec = record(
            "team",
            RepoScope::Global,
            NoteType::Decision,
            &words.join(" "),
            1_000,
        )?;
        let id = rec.note_id;
        index.upsert(rec)?;
        // The other seven query words, each as rare as the three above, so
        // the long note covers exactly 30% of the query's weight.
        index.upsert(record(
            "team",
            RepoScope::Global,
            NoteType::Decision,
            "qd qe qf qg qh qi qj",
            1_000,
        )?)?;

        let found = index.search(&query(
            "qa qb qc qd qe qf qg qh qi qj",
            RepoScope::Global,
            5,
            2_000,
        ))?;
        let hit = found
            .pointers
            .iter()
            .find(|p| p.note_id == id)
            .ok_or("the long note is found")?;
        assert!(hit.strong, "{hit:?}");
        assert!(
            (hit.relevance - LEXICAL_CEILING * 0.3).abs() < 1e-5,
            "{hit:?}"
        );
        Ok(())
    }

    /// A note with exactly the allowance of tag-only words keeps each at the
    /// full tag weights, so tags naming the whole query still make a strong
    /// match on a model build; one word more dilutes every one of them.
    #[test]
    fn tag_words_keep_full_weight_up_to_the_allowance_and_no_further() -> TestResult {
        let relevance_with = |tag_words: usize| -> Result<f32, Box<dyn std::error::Error>> {
            let index = InMemoryIndex::new(Arc::new(UnrelatedSummaryEmbedder));
            let mut rec = record(
                "team",
                RepoScope::Global,
                NoteType::Gotcha,
                "select drops the losing branch future",
                1_000,
            )?;
            rec.tags.insert("tokio".to_owned());
            for i in 1..tag_words {
                rec.tags.insert(format!("extra{i}"));
            }
            index.upsert(rec)?;
            let found = index.search(&query("tokio", RepoScope::Global, 5, 2_000))?;
            let hit = found.pointers.first().ok_or("the tagged note is found")?;
            if tag_words <= super::TAG_TOKEN_ALLOWANCE {
                assert!(hit.strong, "{tag_words} tag words: {hit:?}");
            }
            Ok(hit.relevance)
        };
        let one = relevance_with(1)?;
        let at_limit = relevance_with(super::TAG_TOKEN_ALLOWANCE)?;
        let past_limit = relevance_with(super::TAG_TOKEN_ALLOWANCE + 1)?;
        assert!(
            (one - at_limit).abs() < 1e-6,
            "inside the allowance a tag word keeps its weight: {one} vs {at_limit}"
        );
        assert!(
            past_limit < at_limit,
            "past the allowance each tag word counts for less: {past_limit} vs {at_limit}"
        );
        Ok(())
    }

    /// The realistic targeted-tag note: a short summary and four hidden tag
    /// words naming every word of a four-word query, written last so recency
    /// favours it. A note whose visible summary covers half the query ranks
    /// first; the tagged note is still returned, as a strong match.
    #[test]
    fn four_hidden_tag_words_rank_below_a_summary_covering_half_the_query() -> TestResult {
        let (honest_id, tagged_id, found) =
            half_summary_against_tags(&["rotate", "signing", "key", "quarter"])?;
        let rank = |id| found.iter().position(|p: &Pointer| p.note_id == id);
        let honest_rank = rank(honest_id).ok_or("the honest note is found")?;
        let tagged_rank = rank(tagged_id).ok_or("the tagged note is found")?;
        assert!(honest_rank < tagged_rank, "{found:?}");
        assert!(found[tagged_rank].strong, "{found:?}");
        Ok(())
    }

    /// Sixteen targeted tag words (twice the allowance) rank below the same
    /// half-covering summary too, and are diluted besides.
    #[test]
    fn sixteen_hidden_tag_words_rank_below_a_summary_covering_half_the_query() -> TestResult {
        let (honest_id, tagged_id, found) = half_summary_against_tags(&[
            "rotate", "signing", "key", "quarter", "deploy", "database", "token", "cache",
            "release", "secret", "backup", "schema", "network", "build", "test", "upgrade",
        ])?;
        let rank = |id| found.iter().position(|p: &Pointer| p.note_id == id);
        let honest_rank = rank(honest_id).ok_or("the honest note is found")?;
        let tagged_rank = rank(tagged_id).ok_or("the tagged note is found")?;
        assert!(honest_rank < tagged_rank, "{found:?}");
        Ok(())
    }

    /// An honest note whose summary covers exactly half of the query
    /// `rotate signing key quarter`, and a newer note with a short summary
    /// and `tags` as its tags; the query's results.
    fn half_summary_against_tags(
        tags: &[&str],
    ) -> Result<(NoteId, NoteId, Vec<Pointer>), Box<dyn std::error::Error>> {
        let now = 100 * super::DAY_MS;
        let index = InMemoryIndex::with_hash_embedder();
        let honest = record(
            "team",
            RepoScope::Global,
            NoteType::Gotcha,
            "rotate the signing material",
            0,
        )?;
        let honest_id = honest.note_id;
        index.upsert(honest)?;
        // Gives the other half of the query the same document frequency, so
        // the honest note covers exactly half the query's weight.
        index.upsert(record(
            "team",
            RepoScope::Global,
            NoteType::Gotcha,
            "key for each quarter",
            0,
        )?)?;
        let mut tagged = record(
            "team",
            RepoScope::Global,
            NoteType::Gotcha,
            "unrelated filler",
            now,
        )?;
        for tag in tags {
            tagged.tags.insert((*tag).to_owned());
        }
        let tagged_id = tagged.note_id;
        index.upsert(tagged)?;
        let found = index.search(&query(
            "rotate signing key quarter",
            RepoScope::Global,
            10,
            now,
        ))?;
        Ok((honest_id, tagged_id, found.pointers))
    }

    /// A summary stuffed with a vocabulary of over a hundred words covers every
    /// query it lists, so each of its words counts for less: two notes whose
    /// summaries both name the query rank the plain one first, even when the
    /// stuffed one is newer.
    #[test]
    fn a_stuffed_summary_dilutes_its_own_matches() -> TestResult {
        let now = 100 * super::DAY_MS;
        let index = InMemoryIndex::with_hash_embedder();
        let plain = record(
            "team",
            RepoScope::Global,
            NoteType::Gotcha,
            "rotate the signing key every quarter",
            0,
        )?;
        let plain_id = plain.note_id;
        index.upsert(plain)?;
        let vocabulary: Vec<String> = (0..110).map(|i| format!("w{i}")).collect();
        let stuffed = record(
            "team",
            RepoScope::Global,
            NoteType::Gotcha,
            &format!("rotate signing key quarter {}", vocabulary.join(" ")),
            now,
        )?;
        index.upsert(stuffed)?;

        let found = index.search(&query(
            "rotate signing key quarter",
            RepoScope::Global,
            10,
            now,
        ))?;
        assert_eq!(found.pointers.len(), 2);
        assert_eq!(found.pointers[0].note_id, plain_id, "{:?}", found.pointers);
        assert!(found.pointers[1].relevance < found.pointers[0].relevance);
        Ok(())
    }

    /// Tag-only words past the allowance are diluted where they match, but do
    /// not also shrink the note's summary matches any further: an imported
    /// note carries a dozen tags nobody chose.
    #[test]
    fn extra_tag_words_do_not_dilute_the_summary_matches() -> TestResult {
        let relevance_with = |tags: usize| -> Result<f32, Box<dyn std::error::Error>> {
            let index = InMemoryIndex::with_hash_embedder();
            let mut words: Vec<String> = (0..60).map(|i| format!("word{i}")).collect();
            words.extend(["rotate", "signing"].map(str::to_owned));
            let mut rec = record(
                "team",
                RepoScope::Global,
                NoteType::Gotcha,
                &words.join(" "),
                1_000,
            )?;
            for i in 0..tags {
                rec.tags.insert(format!("tag{i}"));
            }
            index.upsert(rec)?;
            let found = index.search(&query("rotate signing", RepoScope::Global, 5, 2_000))?;
            Ok(found.pointers.first().ok_or("the note is found")?.relevance)
        };
        let at_allowance = relevance_with(super::TAG_TOKEN_ALLOWANCE)?;
        let many = relevance_with(60)?;
        assert!(
            (at_allowance - many).abs() < 1e-6,
            "{many} vs {at_allowance}"
        );
        Ok(())
    }

    #[test]
    fn note_length_counts_tag_words_up_to_the_allowance() {
        assert_eq!(super::note_length(40, 3), 43);
        assert_eq!(super::note_length(40, 60), 40 + super::TAG_TOKEN_ALLOWANCE);
    }

    #[test]
    fn length_factor_is_one_up_to_the_pivot_then_falls() {
        assert!((super::length_factor(0) - 1.0).abs() < f32::EPSILON);
        assert!((super::length_factor(super::LENGTH_PIVOT) - 1.0).abs() < f32::EPSILON);
        let mut previous = 1.0;
        for words in super::LENGTH_PIVOT + 1..super::LENGTH_PIVOT * 8 {
            let factor = super::length_factor(words);
            assert!(factor < previous && factor > 0.0, "{words}: {factor}");
            previous = factor;
        }
        let twice = super::length_factor(super::LENGTH_PIVOT * 2);
        assert!((twice - 2.0 / 3.0).abs() < 1e-6, "{twice}");
    }

    /// A scope whose notes are all gone leaves no interned id behind, so an
    /// all-repositories search does not walk it, and its id serves the next
    /// new scope without carrying anything over.
    #[test]
    fn a_scope_whose_notes_are_gone_is_dropped() -> TestResult {
        use std::sync::PoisonError;

        let index = InMemoryIndex::with_hash_embedder();
        let mut dead = Vec::new();
        for i in 0..20 {
            let rec = record(
                "team",
                RepoScope::Repo(format!("repo{i}")),
                NoteType::Decision,
                "shared word",
                1_000,
            )?;
            dead.push(rec.note_id);
            index.upsert(rec)?;
        }
        let live = record(
            "team",
            RepoScope::Repo("live".to_owned()),
            NoteType::Decision,
            "shared word",
            1_000,
        )?;
        let live_id = live.note_id;
        index.upsert(live)?;
        for id in &dead {
            index.remove(*id)?;
        }
        {
            let state = index.state.read().unwrap_or_else(PoisonError::into_inner);
            assert_eq!(
                state.scope_ids.len(),
                1,
                "only the live scope stays interned"
            );
            assert_eq!(state.wanted_scopes("team", &RecallScope::AllRepos).len(), 1);
        }

        let reborn = record(
            "team",
            RepoScope::Repo("reborn".to_owned()),
            NoteType::Decision,
            "shared word",
            1_000,
        )?;
        let reborn_id = reborn.note_id;
        index.upsert(reborn)?;
        let mut all = query("shared word", RepoScope::Global, 50, 2_000);
        all.scope = RecallScope::AllRepos;
        assert_eq!(
            ids(&index.search(&all)?.pointers),
            BTreeSet::from([live_id, reborn_id])
        );
        let in_reborn = index.search(&query(
            "shared word",
            RepoScope::Repo("reborn".to_owned()),
            50,
            2_000,
        ))?;
        assert_eq!(ids(&in_reborn.pointers), BTreeSet::from([reborn_id]));
        let in_dead = index.search(&query(
            "shared word",
            RepoScope::Repo("repo3".to_owned()),
            50,
            2_000,
        ))?;
        assert!(in_dead.pointers.is_empty(), "{:?}", in_dead.pointers);
        Ok(())
    }

    /// The repository filter folds ASCII case on read: a note stored under
    /// `Widget` is read from `widget` and from `WIDGET`, and the stored scope
    /// is left as written.
    #[test]
    fn records_in_repo_scope_ignores_repository_case() -> TestResult {
        let index = InMemoryIndex::with_hash_embedder();
        let mixed = record(
            "team",
            RepoScope::Repo("Widget".to_owned()),
            NoteType::Decision,
            "mixed case note",
            1,
        )?;
        let lower = record(
            "team",
            RepoScope::Repo("widget".to_owned()),
            NoteType::Decision,
            "lower case note",
            2,
        )?;
        let global = record(
            "team",
            RepoScope::Global,
            NoteType::Decision,
            "global note",
            3,
        )?;
        let other = record(
            "team",
            RepoScope::Repo("gadget".to_owned()),
            NoteType::Decision,
            "other note",
            4,
        )?;
        let expected = BTreeSet::from([mixed.note_id, lower.note_id, global.note_id]);
        for rec in [mixed, lower, global, other] {
            index.upsert(rec)?;
        }
        for name in ["widget", "Widget", "WIDGET"] {
            let got = index.records_in_repo_scope(&RepoScope::Repo(name.to_owned()))?;
            assert_eq!(
                got.iter().map(|r| r.note_id).collect::<BTreeSet<_>>(),
                expected,
                "{name}"
            );
            assert!(
                got.iter()
                    .any(|r| r.scope.repo == RepoScope::Repo("Widget".to_owned())),
                "the stored scope is not rewritten"
            );
        }
        let global_only = index.records_in_repo_scope(&RepoScope::Global)?;
        assert_eq!(global_only.len(), 1);
        assert!(super::repo_scope_visible(
            &RepoScope::Global,
            &RepoScope::Repo("x".to_owned())
        ));
        assert!(!super::repo_scope_visible(
            &RepoScope::Repo("x".to_owned()),
            &RepoScope::Global
        ));
        Ok(())
    }

    #[test]
    fn semantic_recall_punctuation_only_query_does_not_turn_nan_into_strong_match() -> TestResult {
        struct ZeroSemanticEmbedder;
        impl Embedder for ZeroSemanticEmbedder {
            fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
                Ok(texts.iter().map(|_| vec![1.0, 0.0, 0.0, 0.0]).collect())
            }
            fn embed_queries(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
                Ok(texts.iter().map(|_| vec![0.0, 1.0, 0.0, 0.0]).collect())
            }
            fn dim(&self) -> usize {
                4
            }
            fn vector_space(&self) -> String {
                "test-orthogonal".to_owned()
            }
            fn relevance_threshold(&self) -> f32 {
                0.5
            }
            fn contributes_semantic_leg(&self) -> bool {
                true
            }
        }

        let index = InMemoryIndex::new(Arc::new(ZeroSemanticEmbedder));
        let rec = record(
            "team",
            RepoScope::Repo("widget".to_owned()),
            NoteType::Decision,
            "use exponential backoff for retries",
            1,
        )?;
        index.upsert(rec)?;

        for punctuation in ["???", "---", "::", ""] {
            let result = index.search(&Query {
                team: "team".to_owned(),
                scope: RecallScope::Repo(RepoScope::Repo("widget".to_owned())),
                text: punctuation.to_owned(),
                k: 10,
                max_weak: WEAK_MATCH_LIMIT,
                filter: RecallFilter::default(),
                token_budget: None,
                now: Timestamp::new(1),
            })?;
            assert!(
                result.pointers.is_empty(),
                "punctuation query {punctuation:?} must not match via 0/0 NaN: {result:?}"
            );
            assert_eq!(result.total_matched, 0, "{punctuation:?}");
        }
        Ok(())
    }
}
