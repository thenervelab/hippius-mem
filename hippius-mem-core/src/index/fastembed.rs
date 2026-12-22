//! Real semantic embeddings via a local ONNX model (`fastembed`).
//!
//! This is the dense [`Embedder`] the index's seam was built for: it replaces
//! the deterministic, keyword-overlap [`HashEmbedder`](super::HashEmbedder)
//! fallback with a real sentence model run locally through ONNX Runtime.
//! Retrieval stays **private and offline**: text is embedded in-process, never
//! sent to a third-party API, so the encryption boundary and the "works without
//! an external service" property both hold — the only network use is the
//! one-time model download into `fastembed`'s own cache on first construction.
//!
//! The downloaded files are not trusted: every model and tokenizer file is
//! checked against a SHA-256 pinned here ([`EmbedModel`]'s `pinned_files`)
//! and the session is built from the checked bytes, so neither the download
//! endpoint nor a writer of the cache directory chooses the model. A cached
//! file is checked before anything reads it; on a first download fastembed
//! parses the new ONNX file once before the check (see
//! [`FastEmbedder::try_with`]).
//!
//! Gated behind the opt-in `embeddings` feature so the heavy ONNX Runtime stack
//! never enters the default build (same discipline as `chain` / `console`).

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use fastembed::{
    AutoDevicePolicy, EmbeddingModel, InitOptionsUserDefined, TextEmbedding, TextInitOptions,
    TokenizerFiles, UserDefinedEmbeddingModel,
};
use sha2::{Digest as _, Sha256};

use crate::error::MemError;
use crate::index::{Embedder, HashEmbedder};

/// A local embedding model bundled by `fastembed`.
///
/// A small, owned enum rather than re-exporting `fastembed::EmbeddingModel`: it
/// keeps the dependency out of this crate's public API (callers and config name
/// a model without depending on `fastembed`), and bounds the set to the
/// short-text retrieval models we have calibrated. Both current variants are
/// 384-dimensional, so swapping between them needs no index resize.
///
/// [`BgeSmallEnV15`](Self::BgeSmallEnV15) is the [`Default`]: calibration
/// (`examples/calibrate.rs`) shows it clears its relevance floor on every probe
/// paraphrase — including near-synonyms like *scrambled*↔*encrypted* that
/// `MiniLM` drops below its own floor — at the cost of a higher noise band the
/// caller re-ranks. The `#[default]` variant keeps that one choice in a single
/// place the constructor and the config default both read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum EmbedModel {
    /// `sentence-transformers/all-MiniLM-L6-v2` — the leaner alternative
    /// (~90 MB, 384-dim). Separates related from unrelated text cleanly around a
    /// low `0.25` floor, but drops more genuine near-synonyms below it; pick it
    /// when precision matters more than recall.
    MiniLmL6V2,
    /// `BAAI/bge-small-en-v1.5` — the default (same 384-dim, so no index resize).
    /// Higher recall: it clears its calibrated `0.51` floor on paraphrases
    /// `MiniLM` misses, trading a compressed high cosine band (more noise) that
    /// the LLM caller re-ranks away. The floor was remeasured with the BGE
    /// query-instruction prefix (`examples/calibrate.rs`).
    #[default]
    BgeSmallEnV15,
}

/// One file of a model's Hugging Face repository and the SHA-256 its bytes
/// must have.
#[derive(Debug, Clone, Copy)]
struct PinnedFile {
    /// The path inside the repository, as fastembed asks for it.
    name: &'static str,
    /// Lowercase hex SHA-256 of the file.
    sha256: &'static str,
}

/// The files of one model, in the order [`build_verified`] reads them: the
/// ONNX model, then the four files fastembed builds the tokenizer from.
type ModelFiles = [PinnedFile; 5];

impl EmbedModel {
    /// The `fastembed` model this maps to.
    fn fastembed(self) -> EmbeddingModel {
        match self {
            Self::MiniLmL6V2 => EmbeddingModel::AllMiniLML6V2,
            Self::BgeSmallEnV15 => EmbeddingModel::BGESmallENV15,
        }
    }

    /// The Hugging Face repository fastembed downloads this model from.
    fn repository(self) -> &'static str {
        match self {
            Self::MiniLmL6V2 => "Qdrant/all-MiniLM-L6-v2-onnx",
            Self::BgeSmallEnV15 => "Xenova/bge-small-en-v1.5",
        }
    }

    /// Every file fastembed reads for this model, with its pinned digest.
    ///
    /// These pin file contents, not a revision: fastembed always downloads
    /// the repository's `main`. A file the repository owner changes upstream
    /// (even `tokenizer_config.json`) fails this check on every machine that
    /// downloads afterwards, until the digest here is updated, which is the
    /// point: a new file is a new model, and stored vectors are only valid for
    /// the one they were computed with ([`EmbedModel::vector_space`]).
    ///
    /// Recorded 2026-12-11 by one person from the files fastembed 7.6.1 had
    /// downloaded on one machine, whose cache named the `main` commits
    /// `d13954661f83248295ba75c1ed411eef3b7b936e` (`MiniLM`) and
    /// `ea104dacec62c0de699686887e3f920caeb4f3e3` (`bge-small`). A reviewer
    /// matched them against that same cache. Neither check reaches past that
    /// one download: the cache's blob names are the `ETag`s it was served
    /// (SHA-256 for the LFS model files, git blob SHA-1 for the JSON files).
    ///
    /// Confirmed upstream 2026-12-13 by Georgios Delkos against the
    /// commit-pinned Hugging Face APIs and raw files:
    ///
    /// - `https://huggingface.co/api/models/Qdrant/all-MiniLM-L6-v2-onnx/revision/d13954661f83248295ba75c1ed411eef3b7b936e`
    /// - `https://huggingface.co/api/models/Qdrant/all-MiniLM-L6-v2-onnx/tree/d13954661f83248295ba75c1ed411eef3b7b936e?recursive=1`
    /// - `https://huggingface.co/Qdrant/all-MiniLM-L6-v2-onnx/resolve/d13954661f83248295ba75c1ed411eef3b7b936e/<json>`
    /// - `https://huggingface.co/api/models/Xenova/bge-small-en-v1.5/revision/ea104dacec62c0de699686887e3f920caeb4f3e3`
    /// - `https://huggingface.co/api/models/Xenova/bge-small-en-v1.5/tree/ea104dacec62c0de699686887e3f920caeb4f3e3?recursive=1`
    /// - `https://huggingface.co/Xenova/bge-small-en-v1.5/resolve/ea104dacec62c0de699686887e3f920caeb4f3e3/<json>`
    ///
    /// Both ONNX files matched their `lfs.oid` (SHA-256), and all eight JSON
    /// files matched both their SHA-256 pins and the tree's git blob SHA-1
    /// `oid`s. Whenever a pin changes, repeat those checks from an independent
    /// machine/network before updating this table.
    fn pinned_files(self) -> ModelFiles {
        match self {
            Self::MiniLmL6V2 => [
                PinnedFile {
                    name: "model.onnx",
                    sha256: "bbd7b466f6d58e646fdc2bd5fd67b2f5e93c0b687011bd4548c420f7bd46f0c5",
                },
                PinnedFile {
                    name: "tokenizer.json",
                    sha256: "851ca67100d372ca3ae031a6abd168f53489eebfd7d89523f35c5c9b4d372c3c",
                },
                PinnedFile {
                    name: "config.json",
                    sha256: "1b4d8e2a3988377ed8b519a31d8d31025a25f1c5f8606998e8014111438efcd7",
                },
                PinnedFile {
                    name: "special_tokens_map.json",
                    sha256: "5d5b662e421ea9fac075174bb0688ee0d9431699900b90662acd44b2a350503a",
                },
                PinnedFile {
                    name: "tokenizer_config.json",
                    sha256: "abda01c8c14c5151ae498aceb30db406d6b91242c394fd88d3b6fd5a63a101e6",
                },
            ],
            Self::BgeSmallEnV15 => [
                PinnedFile {
                    name: "onnx/model.onnx",
                    sha256: "828e1496d7fabb79cfa4dcd84fa38625c0d3d21da474a00f08db0f559940cf35",
                },
                PinnedFile {
                    name: "tokenizer.json",
                    sha256: "d241a60d5e8f04cc1b2b3e9ef7a4921b27bf526d9f6050ab90f9267a1f9e5c66",
                },
                PinnedFile {
                    name: "config.json",
                    sha256: "fa73f90bf92c8cace1fbcb709626306f2bdbc9ea3e5b5f94b440df9b6aa56350",
                },
                PinnedFile {
                    name: "special_tokens_map.json",
                    sha256: "b6d346be366a7d1d48332dbc9fdf3bf8960b5d879522b7799ddba59e76237ee3",
                },
                PinnedFile {
                    name: "tokenizer_config.json",
                    sha256: "9261e7d79b44c8195c1cada2b453e55b00aeb81e907a6664974b4d7776172ab3",
                },
            ],
        }
    }

    /// Output dimensionality. Both bundled models are 384-dimensional; kept as a
    /// method (not a crate const) so adding a different-width model later is a
    /// local change with no silently-wrong shared constant.
    #[must_use]
    pub fn dim(self) -> usize {
        match self {
            Self::MiniLmL6V2 | Self::BgeSmallEnV15 => 384,
        }
    }

    /// Parse a config/CLI model name (case-insensitive). Accepts both the full
    /// HuggingFace-style id and a short alias.
    ///
    /// Returns `None` for an unknown name so the caller can report the offending
    /// value rather than silently falling back to a model the operator did not ask
    /// for.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "all-minilm-l6-v2" | "minilm" | "minilm-l6-v2" => Some(Self::MiniLmL6V2),
            "bge-small-en-v1.5" | "bge-small" | "bge" => Some(Self::BgeSmallEnV15),
            _ => None,
        }
    }

    /// The model's **calibrated** default semantic relevance floor: a candidate
    /// counts as a match only when its cosine is STRICTLY above this (the
    /// ranker filters `score > floor`), used when the deployment does not
    /// override it.
    ///
    /// The floor lives with the model, not as one global constant, because each
    /// model has its own cosine scale. `fastembed` returns L2-normalized vectors
    /// (verified in its `text_embedding::output` transformer), so cosine is the
    /// dot product in `[-1, 1]`; a dense model gives small NON-zero cosines for
    /// unrelated text, so the floor must sit above that noise band and below the
    /// true-paraphrase band. These values come from measuring real note summaries
    /// against paraphrase queries (`examples/calibrate.rs`): `MiniLM` separates
    /// cleanly around `0.25`, while `bge-small` compresses into a high band
    /// (`~0.52–0.68` with the query-instruction prefix) and needs a
    /// correspondingly higher floor.
    #[must_use]
    pub fn default_floor(self) -> f32 {
        match self {
            Self::MiniLmL6V2 => 0.25,
            Self::BgeSmallEnV15 => 0.51,
        }
    }

    /// Instruction prefixed onto QUERY texts for this model, if it was trained
    /// asymmetrically. Document vectors stay unprefixed ([`Embedder::embed`]).
    ///
    /// `BGE-small-en-v1.5` was trained with this exact string (BAAI model card);
    /// `MiniLM` is symmetric and needs none. `fastembed` does not apply the prefix
    /// itself — the caller must.
    #[must_use]
    pub fn query_instruction(self) -> Option<&'static str> {
        match self {
            Self::MiniLmL6V2 => None,
            Self::BgeSmallEnV15 => {
                Some("Represent this sentence for searching relevant passages: ")
            }
        }
    }
}

impl EmbedModel {
    /// The vector space this model embeds into (see
    /// [`Embedder::vector_space`]): its name, since the two bundled models share
    /// a width.
    ///
    /// The name stands for the model files, pooling and normalization, not for
    /// the fastembed or ONNX Runtime version. Going from fastembed 5.17.3 (ONNX
    /// Runtime 1.24.2) to 7.6.1 (ONNX Runtime 1.31.0, CPU) moved vectors only by
    /// float rounding: on the calibration corpus plus 300 more texts, both models
    /// differed from their old vectors by at most 3.0e-7 per component, with a
    /// cosine of 1.0 to nine digits (measured 2026-11-09 on aarch64-apple-darwin).
    /// That is below what ranking can tell apart, so stored vectors stay valid and
    /// re-keying would re-embed every note for nothing. The ignored test
    /// `vectors_match_the_recorded_reference_within_rounding` checks this against
    /// the 5.17.3 vectors; run it on every fastembed or ONNX Runtime upgrade
    /// (`cargo test -p hippius-mem-core --features embeddings --lib -- --ignored
    /// vectors_match`). A change of model files, pooling or normalization changes
    /// results and needs a new name.
    #[must_use]
    pub fn vector_space(self) -> String {
        self.to_string()
    }
}

impl fmt::Display for EmbedModel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::MiniLmL6V2 => "all-MiniLM-L6-v2",
            Self::BgeSmallEnV15 => "bge-small-en-v1.5",
        };
        f.write_str(name)
    }
}

/// A dense, local [`Embedder`] backed by a `fastembed` ONNX sentence model.
///
/// # Concurrency
///
/// `fastembed::TextEmbedding::embed` takes `&mut self`, but [`Embedder::embed`]
/// is `&self`, so the model lives behind a [`Mutex`] that supplies that interior
/// mutability and makes the whole type `Sync` (it is `Send + Sync` by
/// propagation, not by hand — the model is `Send`). [`Embedder::embed`] is
/// **synchronous** and never `.await`s while the guard is held, so a
/// `std::sync::Mutex` is correct here rather than `tokio::sync::Mutex`; this
/// mirrors `InMemoryIndex`'s own `entries` lock and respects the workspace
/// `await_holding_lock = deny` lint. The lock serializes inference. A sync can
/// embed many summaries at once while a query waits, so each hold covers one
/// batch only and a query goes ahead of the next one (see `BatchedModel`).
pub struct FastEmbedder {
    model: BatchedModel<TextEmbedding>,
    // Stored, not hard-coded in the trait methods, so model and floor travel
    // together with the constructed embedder: a different model brings its own
    // dimensionality and its own calibrated floor.
    dim: usize,
    threshold: f32,
    /// BGE query-instruction prefix, or `None` for a symmetric model (`MiniLM`).
    query_prefix: Option<&'static str>,
    /// The model's name: the vector space its embeddings live in.
    space: String,
}

impl fmt::Debug for FastEmbedder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Hand-written because `fastembed::TextEmbedding` is not `Debug` (it wraps
        // an ONNX Runtime session). Name the identifying facts and mark the model
        // field non-exhaustively rather than attempting to render the session.
        f.debug_struct("FastEmbedder")
            .field("dim", &self.dim)
            .field("threshold", &self.threshold)
            .field("query_prefix", &self.query_prefix)
            .field("space", &self.space)
            .finish_non_exhaustive()
    }
}

impl FastEmbedder {
    /// Load the default model ([`EmbedModel::default`]) at its calibrated
    /// default relevance floor ([`EmbedModel::default_floor`]).
    ///
    /// # Errors
    ///
    /// See [`FastEmbedder::try_with`].
    pub fn try_new() -> Result<Self, MemError> {
        let model = EmbedModel::default();
        Self::try_with(model, model.default_floor())
    }

    /// Load `model` and rank with `threshold` as the semantic relevance floor,
    /// downloading the model into `fastembed`'s cache on first use.
    ///
    /// The model is built from cached bytes that match their pinned SHA-256.
    /// On a first download, fastembed parses the downloaded model file once
    /// (it fetches the tokenizer files only after building a session) before
    /// the check runs; nothing is embedded with that session.
    ///
    /// # Errors
    ///
    /// Returns [`MemError::Embedding`] if the model cannot be loaded — a failed
    /// download (offline first run), a cached or freshly downloaded file that
    /// does not match its pinned digest (the message says which, since only
    /// the first is fixed by deleting the cache), a cached file over its size
    /// limit, no usable private cache directory (none, a symbolic link, not a
    /// directory, or another user's), an `HF_ENDPOINT` that is not HTTPS,
    /// or an ONNX Runtime initialization failure. The caller surfaces this at
    /// startup so an embeddings-unavailable boot fails loudly instead of
    /// silently degrading.
    pub fn try_with(model: EmbedModel, threshold: f32) -> Result<Self, MemError> {
        Self::try_with_cache(model, threshold, model_cache(), false)
    }

    /// [`try_with`](Self::try_with) with the model cache already resolved, so
    /// a test can point it at a directory of its own.
    fn try_with_cache(
        model: EmbedModel,
        threshold: f32,
        cache: ModelCache,
        private_already_checked: bool,
    ) -> Result<Self, MemError> {
        // The model download goes through ureq, which falls back to ring (no
        // ML-KEM) when no process default exists. Covers callers that skip
        // `main` (examples, tests, embedders of this library).
        crate::tls::install_default_tls_provider();
        // `show_download_progress(false)`: the server's stdout is the MCP protocol
        // channel (diagnostics go to stderr via `tracing`), so a progress bar must
        // never be written there.
        //
        // `PreferCPU`: ort defaults to `AutoDevicePolicy::MaxEfficiency`, which
        // registers the CoreML execution provider on macOS when the linked ONNX
        // Runtime has it (ort's `SessionBuilder::with_auto_device` docs). Since
        // ort-sys 2.0.0-rc.15 every aarch64-apple-darwin archive does
        // (`build/download/dist.tsv`); the 1.24.2 one used before had no CoreML, so
        // every release before fastembed 7 ran on the CPU. CoreML may run nodes on
        // the GPU or Neural Engine at reduced precision, so the same text could
        // embed to different vectors on different Macs, and stored vectors are
        // reused across processes on the premise that they do not (see
        // `EmbedModel::vector_space`).
        let mut options = TextInitOptions::new(model.fastembed())
            .with_show_download_progress(false)
            .with_auto_device(AutoDevicePolicy::PreferCPU);
        // Anchor the model cache to one per-machine directory. Left to fastembed,
        // it caches under `./.fastembed_cache` relative to the process CWD — which
        // for the MCP server is each served repo — so the ~130 MB model would be
        // re-downloaded into every repo's working tree. An operator who steered
        // fastembed via its own env knobs keeps that resolution (see
        // `ModelCache`).
        let cache_dir = match cache {
            ModelCache::Private(dir) => {
                if !private_already_checked {
                    ensure_private_dir(&dir).map_err(MemError::Embedding)?;
                }
                options = options.with_cache_dir(dir.clone());
                dir
            }
            ModelCache::Operator(dir) => dir,
            ModelCache::Unavailable => return Err(no_private_cache()),
        };
        let files = model.pinned_files();
        let repo_dir = cache_dir.join(repository_folder(model.repository()));
        let verified = cached_or_downloaded(&repo_dir, &files, DOWNLOAD_WAIT, || {
            check_endpoint(std::env::var("HF_ENDPOINT").ok().as_deref())?;
            tracing::info!(
                model = %model,
                cache_dir = %cache_dir.display(),
                "downloading the local embedding model (~130 MB, once per machine)"
            );
            // fastembed downloads the tokenizer files only after it built a
            // session from the model file, so the download runs through
            // `try_new`; that session is dropped unused and the model is
            // built again below from bytes that passed the digest check.
            TextEmbedding::try_new(options.clone())
                .map(drop)
                .map_err(|err| MemError::Embedding(err.to_string()))
        })?;
        let inner = build_verified(model, options, verified)?;
        Ok(Self {
            model: BatchedModel::new(inner),
            dim: model.dim(),
            threshold,
            query_prefix: model.query_instruction(),
            space: model.vector_space(),
        })
    }
}

/// How long a load waits for another process's download of the same model
/// before it fails: enough for ~130 MB at 2 Mbit/s.
const DOWNLOAD_WAIT: Duration = Duration::from_mins(10);

/// The verified model files in `repo_dir`, running `download` first when they
/// are not cached.
///
/// Downloads of one model run one at a time on this machine, and a load that
/// waited uses what the other one fetched, or fails with its error rather than
/// repeat it. `hf-hub` has a lock of its own but gives up on it after five
/// seconds, less than a download takes, so agents starting together for the first
/// time failed.
///
/// # Errors
///
/// Those of [`read_verified`], [`lock_download`] and `download`, and
/// [`MemError::Embedding`] when the download leaves no complete copy.
fn cached_or_downloaded(
    repo_dir: &Path,
    files: &ModelFiles,
    wait: Duration,
    download: impl FnOnce() -> Result<(), MemError>,
) -> Result<Vec<Vec<u8>>, MemError> {
    // An error here is not final: `hf-hub` rewrites `refs/main` in place after
    // each file, so a download in progress can look like a damaged cache. The
    // read under the lock decides.
    if let Ok(Some(verified)) = read_verified(repo_dir, files, Origin::Cache) {
        return Ok(verified);
    }
    let mut lock = lock_download(repo_dir, wait)?;
    if let Some(verified) = read_verified(repo_dir, files, Origin::Cache)? {
        return Ok(verified);
    }
    if let Some(failure) = lock.as_mut().and_then(DownloadLock::awaited_failure) {
        return Err(MemError::Embedding(format!(
            "another process's download of the embedding model just failed: {failure}"
        )));
    }
    if let Some(lock) = &mut lock {
        lock.record("");
    }
    let downloaded = download().and_then(|()| {
        read_verified(repo_dir, files, Origin::Download)?.ok_or_else(|| {
            MemError::Embedding(format!(
                "the embedding model download left no complete copy under {}",
                repo_dir.display()
            ))
        })
    });
    if let (Some(lock), Err(err)) = (&mut lock, &downloaded) {
        lock.record(&err.to_string());
    }
    downloaded
}

/// The lock file beside `repo_dir`. Appended, since a model's name can hold a dot.
fn download_lock_path(repo_dir: &Path) -> PathBuf {
    let mut name = repo_dir.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}

/// The held lock on one model's download. The file holds the error of the last
/// download that failed, for the loads that were waiting on it; it is empty
/// after a success or when the holder was killed.
#[derive(Debug)]
struct DownloadLock {
    file: std::fs::File,
    /// Whether another process held the lock first.
    waited: bool,
}

impl DownloadLock {
    /// Why the download this load waited for failed, if it did.
    fn awaited_failure(&mut self) -> Option<String> {
        use std::io::{Read as _, Seek as _};
        /// Longest error passed on: others may write in a shared cache.
        const MAX_BYTES: u64 = 1000;
        if !self.waited {
            return None;
        }
        let mut bytes = Vec::new();
        self.file.rewind().ok()?;
        (&self.file).take(MAX_BYTES).read_to_end(&mut bytes).ok()?;
        let text = String::from_utf8_lossy(&bytes);
        (!text.is_empty()).then(|| text.escape_debug().to_string())
    }

    /// Leave `failure` for the loads that are waiting. Best-effort: one that
    /// finds nothing runs the download itself.
    fn record(&mut self, failure: &str) {
        use std::io::{Seek as _, Write as _};
        let written = self
            .file
            .set_len(0)
            .and_then(|()| self.file.rewind())
            .and_then(|()| self.file.write_all(failure.as_bytes()));
        if let Err(err) = written {
            tracing::debug!(error = %err, "could not record the download's outcome");
        }
    }
}

/// Take the lock file beside `repo_dir`, waiting up to `wait` for its holder.
///
/// `None`, with a warning, when there can be no lock file: the load then goes on
/// under `hf-hub`'s own lock alone.
///
/// # Errors
///
/// [`MemError::Embedding`] when the holder is still downloading after `wait`. A
/// second download could not start then: `hf-hub` would refuse it.
fn lock_download(repo_dir: &Path, wait: Duration) -> Result<Option<DownloadLock>, MemError> {
    let path = download_lock_path(repo_dir);
    let started = Instant::now();
    let unlocked = |err: &std::io::Error| {
        tracing::warn!(
            lock = %path.display(),
            error = %err,
            "downloading the embedding model without the lock that keeps other processes waiting"
        );
        Ok(None)
    };
    let file = match open_download_lock(&path) {
        Ok(file) => file,
        Err(err) => return unlocked(&err),
    };
    let mut waited = false;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Some(DownloadLock { file, waited })),
            Err(std::fs::TryLockError::Error(err)) => return unlocked(&err),
            Err(std::fs::TryLockError::WouldBlock) => {}
        }
        if started.elapsed() >= wait {
            return Err(MemError::Embedding(format!(
                "another process is still downloading the embedding model after {} s (it holds \
                 {}); start again when it is done, or stop it if it hangs",
                wait.as_secs(),
                path.display()
            )));
        }
        if !waited {
            waited = true;
            tracing::info!(
                lock = %path.display(),
                "waiting for another process to download the embedding model"
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Open the lock file at `path`, creating it. The cache directory may be one the
/// operator shares with other tools, so its permissions are left alone; a planted
/// pipe is refused, and opening it for both directions never waits for a peer.
fn open_download_lock(path: &Path) -> std::io::Result<std::fs::File> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    Ok(file)
}

/// Where the model is cached, and who chose it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ModelCache {
    /// This user's own cache directory, which the embedder passes to fastembed.
    Private(PathBuf),
    /// The directory the operator named with `HF_HOME` or
    /// `FASTEMBED_CACHE_DIR`, which fastembed resolves itself.
    Operator(PathBuf),
    /// No absolute home base and no operator choice: no model is loaded.
    Unavailable,
}

/// The model cache for this process's environment ([`resolve_model_cache`]).
fn model_cache() -> ModelCache {
    // `var_os`, not `var`: a non-UTF-8 cache path is still a valid path, and this
    // is only a base lookup — no reason to reject it as `VarError`.
    let env_path = |var| std::env::var_os(var).map(PathBuf::from);
    let home = env_path("HOME");
    #[cfg(windows)]
    let home = home.or_else(|| env_path("USERPROFILE"));
    resolve_model_cache(
        env_path("HF_HOME").as_deref(),
        env_path("FASTEMBED_CACHE_DIR").as_deref(),
        env_path("XDG_CACHE_HOME").as_deref(),
        home.as_deref(),
    )
}

/// Pure [`ModelCache`] decision, split from [`model_cache`] so it is testable
/// without mutating process-global environment variables.
///
/// fastembed's default cache is `./.fastembed_cache`, resolved against the
/// process CWD — which for the MCP server is each repository it serves — so the
/// default drops the ~130 MB model into every repo's tree. This anchors the
/// cache to one per-user location so the model downloads once per machine.
///
/// fastembed reads `FASTEMBED_CACHE_DIR` itself and `HF_HOME` takes precedence
/// over an explicit `with_cache_dir` (fastembed docs, "Model cache"), so when
/// either is set the operator's choice wins, `HF_HOME` first.
///
/// With neither and no absolute home base (a bare container can leave `HOME`
/// and `XDG_CACHE_HOME` unset) there is nowhere private to put the model. The
/// shared temp directory is not used: another local user could plant files
/// there before the first download. The digest check would refuse them, but
/// it would also refuse every start, so the build ranks lexically instead
/// ([`model_or_lexical`]).
fn resolve_model_cache(
    hf_home: Option<&Path>,
    fastembed_dir: Option<&Path>,
    xdg_cache: Option<&Path>,
    home: Option<&Path>,
) -> ModelCache {
    if let Some(dir) = hf_home.or(fastembed_dir) {
        return ModelCache::Operator(dir.to_path_buf());
    }
    resolve_cache_dir(false, xdg_cache, home).map_or(ModelCache::Unavailable, ModelCache::Private)
}

/// The error a model load reports when [`ModelCache::Unavailable`].
fn no_private_cache() -> MemError {
    MemError::Embedding(
        "no private directory to cache the embedding model in: set HOME, XDG_CACHE_HOME, \
         FASTEMBED_CACHE_DIR or HF_HOME"
            .to_owned(),
    )
}

/// Make `dir`, hippius-mem's own model cache, fit to hold the model: a
/// directory of this user's, readable by this user only.
///
/// A missing one is created `0700`. An existing one must be a real directory,
/// not a symbolic link (anyone who can write its parent could point it at
/// another of this user's directories, which would then be narrowed and
/// filled), and owned by this user ([`owned_by_this_user`]); it is narrowed to
/// `0700` when an earlier release left it open. A failure to create is left
/// to the download, which reports it, and a failure to narrow is a warning,
/// since the pinned digests still decide what is loaded.
///
/// # Errors
///
/// Why `dir` is refused: a link, not a directory, or another user's. The
/// model build then ranks by keywords ([`model_or_lexical`]).
///
/// [`owned_by_this_user`]: crate::fs_owner::owned_by_this_user
fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    let meta = match std::fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder.create(dir).map_err(|err| {
                format!(
                    "cannot create the embedding model cache {}: {err}",
                    dir.display()
                )
            })?;
            // Re-stat after creation so a symlink planted in the race window
            // between `symlink_metadata` and `create` is still caught.
            std::fs::symlink_metadata(dir).map_err(|err| {
                format!(
                    "cannot inspect the embedding model cache {} after creating it: {err}",
                    dir.display()
                )
            })?
        }
        Err(err) => {
            return Err(format!(
                "cannot inspect the embedding model cache {}: {err}",
                dir.display()
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "the embedding model cache {} is a symbolic link or not a directory, so it is not \
             used; remove it to let hippius-mem create a private one",
            dir.display()
        ));
    }
    if !crate::fs_owner::owned_by_this_user(&meta) {
        return Err(format!(
            "the embedding model cache {} belongs to another user, so it is not used; remove \
             it to let hippius-mem create a private one",
            dir.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        // No group or other permission bits (`mode & 0o077 == 0`). Re-check
        // `symlink_metadata` right before tightening so a link swap is not chmod'd.
        if meta.permissions().mode().trailing_zeros() < 6
            && std::fs::symlink_metadata(dir)
                .is_ok_and(|cur| !cur.file_type().is_symlink() && cur.is_dir())
            && let Err(err) = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        {
            tracing::warn!(
                dir = %dir.display(),
                error = %err,
                "the embedding model cache is open to other users and could not be made \
                 private; every file loaded from it is still checked against its pinned digest"
            );
        }
    }
    Ok(())
}

/// The keyword-only embedder a model build ranks with when this machine has
/// nowhere private to cache the model ([`model_or_lexical`]). It ranks as the
/// lexical [`HashEmbedder`] and reports why ([`Embedder::degraded`]), so
/// recall can tell its caller.
#[derive(Debug)]
struct KeywordFallback {
    inner: HashEmbedder,
    reason: String,
}

impl Embedder for KeywordFallback {
    fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
        self.inner.embed(texts)
    }

    fn dim(&self) -> usize {
        self.inner.dim()
    }

    fn vector_space(&self) -> String {
        self.inner.vector_space()
    }

    fn relevance_threshold(&self) -> f32 {
        self.inner.relevance_threshold()
    }

    fn contributes_semantic_leg(&self) -> bool {
        self.inner.contributes_semantic_leg()
    }

    fn embed_queries(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
        self.inner.embed_queries(texts)
    }

    fn degraded(&self) -> Option<String> {
        Some(self.reason.clone())
    }
}

/// The embedder a model build ranks with: a [`FastEmbedder`] for `model` at
/// `threshold`, or a keyword-only one when this machine has no private
/// directory to cache the model in (`resolve_model_cache`) or its private
/// cache is refused (`ensure_private_dir`). The fallback is logged as a
/// warning and reported by every recall ([`Embedder::degraded`]).
///
/// # Errors
///
/// See [`FastEmbedder::try_with`].
pub fn model_or_lexical(model: EmbedModel, threshold: f32) -> Result<Arc<dyn Embedder>, MemError> {
    let cache = model_cache();
    let refused = match &cache {
        ModelCache::Unavailable => Some(
            "there is no private directory to cache it in (HOME and XDG_CACHE_HOME are unset \
             or relative); set HOME, XDG_CACHE_HOME, FASTEMBED_CACHE_DIR or HF_HOME and restart"
                .to_owned(),
        ),
        ModelCache::Private(dir) => ensure_private_dir(dir).err(),
        ModelCache::Operator(_) => None,
    };
    if let Some(why) = refused {
        return Ok(keyword_fallback(model, &why));
    }
    Ok(Arc::new(FastEmbedder::try_with_cache(
        model, threshold, cache, true,
    )?))
}

/// The [`KeywordFallback`] for `model`, refused because of `why`, warned about.
fn keyword_fallback(model: EmbedModel, why: &str) -> Arc<dyn Embedder> {
    let reason = format!(
        "semantic recall is on but {model} is not loaded, so recall ranks by keywords only \
         and a reworded query can miss its note: {why}"
    );
    tracing::warn!(model = %model, "{reason}");
    Arc::new(KeywordFallback {
        inner: HashEmbedder::default(),
        reason,
    })
}

/// The directory the Hugging Face cache keeps `repository` in.
fn repository_folder(repository: &str) -> String {
    format!("models--{}", repository.replace('/', "--"))
}

/// The snapshot of the `main` revision under `repo_dir`, as the Hugging Face
/// cache records it, or `Ok(None)` only when `refs/main` does not exist yet.
///
/// Any existing `refs/main` that is unreadable, non-regular, oversized, empty,
/// whitespace-padded, or contains non-alphanumeric characters is refused with
/// `Err`: `hf-hub` joins `refs/main` onto `snapshots/` verbatim (without
/// trimming or sanitizing), so falling back to a download would hand a planted
/// path directly to ONNX Runtime without digest verification.
fn snapshot_dir(repo_dir: &Path) -> Result<Option<PathBuf>, MemError> {
    let ref_path = repo_dir.join("refs").join("main");
    let bytes = match read_bounded(&ref_path, 256) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(MemError::Embedding(format!(
                "cannot read the cached model revision {}: {err}; delete {} and start again \
                 to download it afresh",
                ref_path.display(),
                repo_dir.display()
            )));
        }
    };
    let commit = std::str::from_utf8(&bytes).map_err(|_| {
        MemError::Embedding(format!(
            "the cached model revision {} is not valid UTF-8; delete {} and start again \
             to download it afresh",
            ref_path.display(),
            repo_dir.display()
        ))
    })?;
    // A ref is a bare commit hash with no whitespace or path separators;
    // `hf-hub` joins it onto `snapshots/` without trimming.
    if commit.is_empty() || !commit.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(MemError::Embedding(format!(
            "the cached model revision {} is malformed; delete {} and start again \
             to download it afresh",
            ref_path.display(),
            repo_dir.display()
        )));
    }
    Ok(Some(repo_dir.join("snapshots").join(commit)))
}

/// Where the files [`read_verified`] checks came from, which decides what a
/// mismatch means and so what its error tells the user to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// Already in the cache when this process started.
    Cache,
    /// Downloaded by this process a moment ago.
    Download,
}

/// The largest ONNX model file read from the cache. The bundled models are
/// about 90 and 130 MB.
const MAX_MODEL_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// The largest tokenizer or configuration file read from the cache. The
/// largest bundled one, `tokenizer.json`, is under 1 MB.
const MAX_CONFIG_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// The size limit for the cached file `name`.
fn size_limit(name: &str) -> u64 {
    if Path::new(name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("onnx"))
    {
        MAX_MODEL_FILE_BYTES
    } else {
        MAX_CONFIG_FILE_BYTES
    }
}

/// Read the regular file at `path`, refusing one longer than `limit` bytes.
///
/// Bounded so a cache directory someone else can write (a shared `HF_HOME`)
/// cannot make the digest check allocate without limit, and regular files
/// only, so a planted device or pipe cannot be read forever.
fn read_bounded(path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        // Open non-blocking so a planted FIFO in a shared `HF_HOME` never
        // hangs inside `open(2)` before `is_file()` runs.
        #[cfg(target_os = "macos")]
        opts.custom_flags(0x0004); // O_NONBLOCK
        #[cfg(target_os = "linux")]
        opts.custom_flags(0o4_000); // O_NONBLOCK
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        if let Ok(meta) = std::fs::metadata(path)
            && !meta.is_file()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "not a regular file",
            ));
        }
        opts.open(path)?
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > limit) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("larger than the {limit}-byte limit"),
        ));
    }
    Ok(bytes)
}

/// The bytes of `files` from the cached snapshot under `repo_dir`, each checked
/// against its pinned digest; `None` while any is not cached.
///
/// Every cached file is checked even when another is missing, so a tampered
/// model is refused before a download would hand it to ONNX Runtime.
///
/// # Errors
///
/// [`MemError::Embedding`] when a cached file cannot be read, is not a
/// regular file or is over its size limit, or its SHA-256 differs from the
/// pinned one. A mismatch in files from `origin` [`Origin::Download`] means
/// the repository serves different files than this release pinned, and the
/// error says that deleting the cache will not help.
fn read_verified(
    repo_dir: &Path,
    files: &ModelFiles,
    origin: Origin,
) -> Result<Option<Vec<Vec<u8>>>, MemError> {
    let Some(snapshot) = snapshot_dir(repo_dir)? else {
        return Ok(None);
    };
    let mut verified = Vec::with_capacity(files.len());
    let mut complete = true;
    for file in files {
        let path = snapshot.join(file.name);
        let bytes = match read_bounded(&path, size_limit(file.name)) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                complete = false;
                continue;
            }
            Err(err) => {
                return Err(MemError::Embedding(format!(
                    "cannot read the cached model file {}: {err}; delete {} and start again \
                     to download it afresh",
                    path.display(),
                    repo_dir.display()
                )));
            }
        };
        let actual = crate::hex::encode(Sha256::digest(&bytes));
        if actual != file.sha256 {
            return Err(MemError::Embedding(digest_mismatch(
                &path,
                &actual,
                file.sha256,
                repo_dir,
                origin,
            )));
        }
        verified.push(bytes);
    }
    Ok(complete.then_some(verified))
}

/// The error text for a file at `path` whose SHA-256 is `actual`, not the
/// `pinned` one.
fn digest_mismatch(
    path: &Path,
    actual: &str,
    pinned: &str,
    repo_dir: &Path,
    origin: Origin,
) -> String {
    let keywords = "or set semantic_embeddings = false to rank by keywords meanwhile";
    match origin {
        Origin::Cache => format!(
            "the cached model file {} has SHA-256 {actual}, not the {pinned} this release \
             pins. If the cache was altered, delete {} and start again to download it afresh. \
             If the files were downloaded unaltered, the model repository has changed them \
             upstream since this release, a fresh download fails the same way, and hippius-mem \
             must be updated to a release that pins the new files ({keywords})",
            path.display(),
            repo_dir.display()
        ),
        Origin::Download => format!(
            "the model file {} just downloaded has SHA-256 {actual}, not the {pinned} this \
             release pins: the model repository has changed its files upstream since this \
             release (or the download was altered on the way). Deleting the cache does not \
             help; update hippius-mem to a release that pins the new files ({keywords})",
            path.display()
        ),
    }
}

/// Refuse a download from a Hugging Face endpoint that is not HTTPS.
///
/// The digests make the endpoint unable to choose the model, but fastembed
/// builds a session from the downloaded model file before its tokenizer files
/// can be fetched, so a first download parses the model once before the check
/// ([`FastEmbedder::try_with`]). An `http://` endpoint would let anyone on the
/// path supply that file.
fn check_endpoint(endpoint: Option<&str>) -> Result<(), MemError> {
    match endpoint {
        Some(url) if !url.trim().to_ascii_lowercase().starts_with("https://") => {
            Err(MemError::Embedding(format!(
                "HF_ENDPOINT {url:?} is not an https:// URL; refusing to download the model from it"
            )))
        }
        _ => Ok(()),
    }
}

/// Build the model from `verified` (the bytes of [`EmbedModel::pinned_files`],
/// in that order) with the session and tokenizer settings `options` carries,
/// as `TextEmbedding::try_new` would from the cached files.
fn build_verified(
    model: EmbedModel,
    options: TextInitOptions,
    verified: Vec<Vec<u8>>,
) -> Result<TextEmbedding, MemError> {
    let embedding_error = |err: fastembed::Error| MemError::Embedding(err.to_string());
    let [onnx, tokenizer, config, special_tokens, tokenizer_config]: [Vec<u8>; 5] = verified
        .try_into()
        .map_err(|_| MemError::Embedding("a model needs exactly five files".to_owned()))?;
    let name = model.fastembed();
    let info = TextEmbedding::get_model_info(&name).map_err(embedding_error)?;
    let mut user_model = UserDefinedEmbeddingModel::new(
        onnx,
        TokenizerFiles {
            tokenizer_file: tokenizer,
            config_file: config,
            special_tokens_map_file: special_tokens,
            tokenizer_config_file: tokenizer_config,
        },
    )
    .with_quantization(TextEmbedding::get_quantization_mode(&name));
    user_model.pooling = TextEmbedding::get_default_pooling_method(&name);
    user_model.output_key.clone_from(&info.output_key);
    TextEmbedding::try_new_from_user_defined(user_model, InitOptionsUserDefined::from(options))
        .map_err(embedding_error)
}

/// Pure cache-directory decision, split from [`default_cache_dir`] so the branch
/// logic is unit-testable without mutating process-global environment variables
/// (`std::env::set_var` is `unsafe` and racy under a parallel test harness).
///
/// Returns `None` when the operator set an override, or when neither candidate
/// is an **absolute** base. Absoluteness is the point of the pin: a relative env
/// value resolves against the process CWD — each served repo — which is the very
/// per-repo caching this avoids, and the XDG base-directory spec likewise
/// mandates ignoring a relative `XDG_CACHE_HOME`. Precedence follows that spec:
/// an absolute `XDG_CACHE_HOME` is itself the cache root, otherwise the cache
/// lives under `$HOME/.cache`.
fn resolve_cache_dir(
    override_present: bool,
    xdg_cache: Option<&Path>,
    home: Option<&Path>,
) -> Option<PathBuf> {
    if override_present {
        return None;
    }
    let base = match xdg_cache.filter(|p| p.is_absolute()) {
        Some(dir) => dir.to_path_buf(),
        None => home.filter(|p| p.is_absolute())?.join(".cache"),
    };
    Some(base.join("hippius-mem").join("fastembed"))
}

/// Texts per model run, and per hold of the model lock.
///
/// This is the batch size fastembed (5.17 through 7.6) uses by default when the
/// whole input goes to it in one call, so chunking here moves no batch boundary
/// and changes no vector. That holds for the unquantized models [`EmbedModel`]
/// offers. A dynamically quantized model must embed its whole input as one batch
/// (its vectors depend on the batch), so adding one means not chunking it.
const EMBED_BATCH: usize = 256;

// A sync embeds in chunks of whole batches, each large enough to count as bulk.
const _: () = assert!(
    crate::index::EMBED_CHUNK > EMBED_BATCH
        && crate::index::EMBED_CHUNK.is_multiple_of(EMBED_BATCH)
);

/// A model behind a lock that a short embed can take between the batches of a
/// bulk one.
///
/// A bulk embed (more than one [`EMBED_BATCH`] of texts) runs batch by batch
/// and, before each batch, waits until no short embed (a query, or one written
/// summary) is pending. A short embed therefore waits for at most the batch in
/// flight, however large the bulk embed is. Holding the lock across a whole
/// corpus embed made a one-text query embed wait for all of it; releasing the
/// lock between batches is not enough on its own, because `std::sync::Mutex` is
/// not fair and a loop that unlocks and re-locks usually takes the lock back
/// before a woken waiter runs.
///
/// Short embeds are not ordered among themselves, and a steady stream of them
/// delays a bulk embed for as long as it lasts. Both are acceptable: a short
/// embed is one model run, and the bulk embed is a background sync.
struct BatchedModel<M> {
    model: Mutex<M>,
    /// Short embeds that have arrived and not yet finished.
    short_pending: Mutex<usize>,
    /// Signalled when `short_pending` returns to zero.
    short_done: Condvar,
}

impl<M> BatchedModel<M> {
    fn new(model: M) -> Self {
        Self {
            model: Mutex::new(model),
            short_pending: Mutex::new(0),
            short_done: Condvar::new(),
        }
    }

    /// Run `run` over `texts`, one [`EMBED_BATCH`] per call, and return the
    /// vectors in input order.
    fn embed(
        &self,
        texts: &[String],
        run: impl Fn(&mut M, Vec<&str>) -> Result<Vec<Vec<f32>>, MemError>,
    ) -> Result<Vec<Vec<f32>>, MemError> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        if texts.len() <= EMBED_BATCH {
            let _pending = self.announce_short();
            return self.run_batch(texts, &run);
        }

        let mut vectors = Vec::with_capacity(texts.len());
        for chunk in texts.chunks(EMBED_BATCH) {
            self.wait_for_short_embeds();
            vectors.extend(self.run_batch(chunk, &run)?);
        }
        Ok(vectors)
    }

    fn run_batch(
        &self,
        texts: &[String],
        run: &impl Fn(&mut M, Vec<&str>) -> Result<Vec<Vec<f32>>, MemError>,
    ) -> Result<Vec<Vec<f32>>, MemError> {
        // Borrow each `String` as `&str` so no clone of the texts is made.
        let docs: Vec<&str> = texts.iter().map(String::as_str).collect();
        // Recover from a poisoned lock rather than propagate the panic: a prior
        // panicked embed leaves the model logically intact (ONNX inference does
        // not mutate caller-visible state), matching `InMemoryIndex`'s poison
        // handling.
        let mut model = self.model.lock().unwrap_or_else(PoisonError::into_inner);
        run(&mut model, docs)
    }

    /// Count a short embed as pending until the returned guard drops.
    fn announce_short(&self) -> ShortPending<'_> {
        let mut pending = self
            .short_pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *pending += 1;
        ShortPending {
            pending: &self.short_pending,
            done: &self.short_done,
        }
    }

    /// Block until no short embed is pending. Never called with the model lock
    /// held, so a short embed can always finish and wake this.
    fn wait_for_short_embeds(&self) {
        let mut pending = self
            .short_pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while *pending > 0 {
            pending = self
                .short_done
                .wait(pending)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// One pending short embed; dropping it (on return, error or unwind) lets a
/// waiting bulk embed continue once it was the last.
struct ShortPending<'a> {
    pending: &'a Mutex<usize>,
    done: &'a Condvar,
}

impl Drop for ShortPending<'_> {
    fn drop(&mut self) {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        *pending -= 1;
        if *pending == 0 {
            self.done.notify_all();
        }
    }
}

impl Embedder for FastEmbedder {
    fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
        self.model.embed(texts, |model, docs| {
            // `docs` is at most `EMBED_BATCH` long, so this is one ONNX run.
            model
                .embed(docs, Some(EMBED_BATCH))
                .map_err(|err| MemError::Embedding(err.to_string()))
        })
    }

    fn dim(&self) -> usize {
        self.dim
    }

    fn vector_space(&self) -> String {
        self.space.clone()
    }

    fn relevance_threshold(&self) -> f32 {
        self.threshold
    }

    fn embed_queries(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, MemError> {
        let Some(prefix) = self.query_prefix else {
            return self.embed(texts);
        };
        let prefixed: Vec<String> = texts
            .iter()
            .map(|text| {
                let mut out = String::with_capacity(prefix.len() + text.len());
                out.push_str(prefix);
                out.push_str(text);
                out
            })
            .collect();
        self.embed(&prefixed)
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        reason = "tests assert on known-good fixtures and model loads"
    )]

    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::thread;
    use std::time::Duration;

    use proptest::prelude::*;

    use sha2::{Digest as _, Sha256};

    use std::sync::Arc;

    use super::{
        BatchedModel, EMBED_BATCH, EmbedModel, FastEmbedder, KeywordFallback,
        MAX_CONFIG_FILE_BYTES, MAX_MODEL_FILE_BYTES, ModelCache, ModelFiles, Origin, PinnedFile,
        cached_or_downloaded, check_endpoint, ensure_private_dir, lock_download, read_bounded,
        read_verified, repository_folder, resolve_cache_dir, resolve_model_cache, size_limit,
    };
    use crate::error::MemError;
    use crate::index::{Embedder, HashEmbedder};

    /// A fake model: the log of batch sizes it was run on.
    fn log_batch(log: &mut Vec<usize>, docs: &[&str]) -> Vec<Vec<f32>> {
        log.push(docs.len());
        docs.iter().map(|_| vec![0.0]).collect()
    }

    #[test]
    fn a_bulk_embed_runs_one_batch_per_model_call_and_keeps_input_order() {
        // Each vector carries its text's number, so a reordered or dropped batch
        // shows up in the output.
        let texts: Vec<String> = (0..EMBED_BATCH * 2 + 3).map(|i| i.to_string()).collect();
        let model = BatchedModel::new(Vec::new());

        let vectors = model
            .embed(&texts, |log: &mut Vec<usize>, docs| {
                log.push(docs.len());
                docs.iter()
                    .map(|doc| {
                        let n: f32 = doc
                            .parse()
                            .map_err(|_| MemError::Embedding(format!("bad test text {doc}")))?;
                        Ok(vec![n])
                    })
                    .collect()
            })
            .expect("the fake model never fails on numeric text");

        assert_eq!(
            *model.model.lock().expect("no run panicked"),
            vec![EMBED_BATCH, EMBED_BATCH, 3]
        );
        let order: Vec<String> = vectors.iter().map(|v| v[0].to_string()).collect();
        assert_eq!(order, texts);
    }

    #[test]
    fn a_bulk_embed_stops_at_the_first_failing_batch() {
        let texts: Vec<String> = vec!["x".to_owned(); EMBED_BATCH + 1];
        let model = BatchedModel::new(0_usize);

        let result = model.embed(&texts, |runs, _docs| {
            *runs += 1;
            Err(MemError::Embedding("model failed".to_owned()))
        });

        assert!(matches!(result, Err(MemError::Embedding(_))));
        assert_eq!(*model.model.lock().expect("no run panicked"), 1);
    }

    #[test]
    fn an_empty_embed_does_not_run_the_model() {
        let model = BatchedModel::new(Vec::new());
        let vectors = model
            .embed(&[], |log: &mut Vec<usize>, docs| Ok(log_batch(log, &docs)))
            .expect("nothing to fail");
        assert!(vectors.is_empty());
        assert!(model.model.lock().expect("no run panicked").is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore = "waits on wall-clock time")]
    fn a_bulk_embed_waits_while_a_short_embed_is_pending() {
        // Issue #125: a query embed waited for a whole corpus embed. A pending
        // short embed must hold every bulk batch back, including the first.
        let bulk: Vec<String> = vec!["bulk".to_owned(); EMBED_BATCH + 2];
        let model = BatchedModel::new(Vec::new());
        let (ran, batch_ran) = mpsc::channel();

        thread::scope(|scope| {
            let pending = model.announce_short();
            scope.spawn(|| {
                model
                    .embed(&bulk, |log: &mut Vec<usize>, docs| {
                        ran.send(docs.len()).expect("the test is listening");
                        Ok(log_batch(log, &docs))
                    })
                    .expect("the fake model never fails");
            });

            // A bulk embed that ignored the pending short one would run its first
            // batch at once. Waiting can only miss a broken gate, never fail a
            // working one.
            assert_eq!(
                batch_ran.recv_timeout(Duration::from_millis(200)),
                Err(RecvTimeoutError::Timeout),
                "no bulk batch may run while a short embed is pending"
            );

            drop(pending);
            assert_eq!(batch_ran.recv().ok(), Some(EMBED_BATCH));
        });

        assert_eq!(
            *model.model.lock().expect("no run panicked"),
            vec![EMBED_BATCH, 2]
        );
    }

    #[test]
    fn a_failed_short_embed_is_no_longer_pending() {
        // Otherwise one failed query would park every later bulk embed for good.
        let model = BatchedModel::new(());
        let result = model.embed(&["query".to_owned()], |(), _docs| {
            Err(MemError::Embedding("model failed".to_owned()))
        });

        assert!(matches!(result, Err(MemError::Embedding(_))));
        assert_eq!(*model.short_pending.lock().expect("no holder panicked"), 0);
    }

    #[test]
    fn each_model_names_its_own_vector_space() {
        // Both are 384 wide, so the name is all that tells their vectors apart.
        assert_eq!(
            EmbedModel::MiniLmL6V2.dim(),
            EmbedModel::BgeSmallEnV15.dim()
        );
        // Checkpoints already on disk carry these exact strings; renaming one
        // makes every stored vector of that model unusable and re-embeds them.
        assert_eq!(EmbedModel::MiniLmL6V2.vector_space(), "all-MiniLM-L6-v2");
        assert_eq!(
            EmbedModel::BgeSmallEnV15.vector_space(),
            "bge-small-en-v1.5"
        );
    }

    #[test]
    fn cache_dir_prefers_xdg_then_home_and_defers_to_operator() {
        let xdg = if cfg!(windows) {
            Path::new(r"C:\xdg")
        } else {
            Path::new("/xdg")
        };
        let home = if cfg!(windows) {
            Path::new(r"C:\Users\u")
        } else {
            Path::new("/home/u")
        };
        // XDG_CACHE_HOME is itself the cache root — used verbatim, not suffixed.
        assert_eq!(
            resolve_cache_dir(false, Some(xdg), Some(home)),
            Some(xdg.join("hippius-mem").join("fastembed"))
        );
        // No XDG override → anchor under `$HOME/.cache`.
        assert_eq!(
            resolve_cache_dir(false, None, Some(home)),
            Some(home.join(".cache").join("hippius-mem").join("fastembed"))
        );
        // An operator env override wins even when both bases resolve — we must
        // not clobber a chosen FASTEMBED_CACHE_DIR / HF_HOME location.
        assert_eq!(resolve_cache_dir(true, Some(xdg), Some(home)), None);
        // A relative XDG_CACHE_HOME is ignored (it would resolve against the CWD,
        // the per-repo bug); resolution falls through to `$HOME/.cache`.
        assert_eq!(
            resolve_cache_dir(false, Some(Path::new("relative/cache")), Some(home)),
            Some(home.join(".cache").join("hippius-mem").join("fastembed"))
        );
        // Neither candidate is absolute → no anchor here (and no model cache,
        // see `no_private_base_means_no_model_cache`); we must not build a
        // CWD-relative cache path.
        assert_eq!(
            resolve_cache_dir(false, Some(Path::new("rel")), Some(Path::new("also/rel"))),
            None
        );
        // No override and nothing to anchor to → defer to fastembed's own default.
        assert_eq!(resolve_cache_dir(false, None, None), None);
    }

    proptest! {
        // The override knob always defers, regardless of the resolved bases: an
        // operator who set FASTEMBED_CACHE_DIR / HF_HOME is never overridden.
        #[test]
        fn override_always_defers(seg in "[^\\x00/]{1,40}") {
            let home = PathBuf::from("/home").join(&seg);
            let xdg = PathBuf::from("/xdg").join(&seg);
            prop_assert_eq!(resolve_cache_dir(true, Some(&xdg), Some(&home)), None);
            prop_assert_eq!(resolve_cache_dir(true, None, Some(&home)), None);
        }

        // Without an override or XDG_CACHE_HOME the cache is anchored under
        // `$HOME/.cache`, and every resolved path ends at `hippius-mem/fastembed`.
        #[test]
        fn home_anchors_under_dot_cache(seg in "[^\\x00/]{1,40}") {
            let home = PathBuf::from("/home").join(&seg);
            let got = resolve_cache_dir(false, None, Some(&home));
            let want = home.join(".cache").join("hippius-mem").join("fastembed");
            prop_assert_eq!(got.as_deref(), Some(want.as_path()));
            prop_assert!(want.ends_with(Path::new("hippius-mem").join("fastembed")));
        }

        // A relative base (no leading `/`) is never used — it would resolve
        // against the process CWD and re-land the model under a served repo.
        #[test]
        fn relative_bases_are_ignored(seg in "[^\\x00/]{1,40}") {
            let rel = PathBuf::from(&seg);
            prop_assert!(!rel.is_absolute());
            prop_assert_eq!(resolve_cache_dir(false, Some(&rel), None), None);
            prop_assert_eq!(resolve_cache_dir(false, None, Some(&rel)), None);
        }
    }

    /// Five fixture files under a Hugging Face cache layout in `repo_dir`, and
    /// their pins.
    fn fixture_snapshot(repo_dir: &Path) -> (ModelFiles, Vec<Vec<u8>>) {
        const NAMES: [&str; 5] = [
            "onnx/model.onnx",
            "tokenizer.json",
            "config.json",
            "special_tokens_map.json",
            "tokenizer_config.json",
        ];
        let snapshot = repo_dir.join("snapshots").join("abc123");
        std::fs::create_dir_all(snapshot.join("onnx")).expect("snapshot dir");
        std::fs::create_dir_all(repo_dir.join("refs")).expect("refs dir");
        std::fs::write(repo_dir.join("refs").join("main"), "abc123").expect("ref");
        let bytes: Vec<Vec<u8>> = NAMES
            .iter()
            .map(|name| format!("fixture bytes of {name}").into_bytes())
            .collect();
        let pins = NAMES.map(|name| {
            let content = format!("fixture bytes of {name}");
            std::fs::write(snapshot.join(name), &content).expect("fixture file");
            let digest = crate::hex::encode(Sha256::digest(content.as_bytes()));
            PinnedFile {
                name,
                sha256: Box::leak(digest.into_boxed_str()),
            }
        });
        (pins, bytes)
    }

    /// Loads that start together on an empty cache share one download.
    ///
    /// Regression test: each ran its own, and those that waited more than five
    /// seconds on `hf-hub`'s lock failed.
    #[test]
    fn concurrent_first_loads_share_one_download() {
        let source = tempfile::TempDir::new().expect("tempdir");
        let (pins, bytes) = fixture_snapshot(source.path());
        let cache = tempfile::TempDir::new().expect("tempdir");
        let repo_dir = cache.path().join("models--a--b");
        let downloads = AtomicUsize::new(0);
        let start = std::sync::Barrier::new(4);
        thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    start.wait();
                    let files =
                        cached_or_downloaded(&repo_dir, &pins, Duration::from_mins(1), || {
                            downloads.fetch_add(1, Ordering::SeqCst);
                            thread::sleep(Duration::from_millis(100));
                            fixture_snapshot(&repo_dir);
                            Ok(())
                        });
                    assert_eq!(files.expect("every load gets the model"), bytes);
                });
            }
        });
        assert_eq!(downloads.load(Ordering::SeqCst), 1);
    }

    /// Loads waiting on a download that fails get its error at once instead of
    /// each repeating it, and the next load tries again.
    #[test]
    fn a_failed_download_is_shared_by_the_loads_that_waited_for_it() {
        let source = tempfile::TempDir::new().expect("tempdir");
        let (pins, bytes) = fixture_snapshot(source.path());
        let cache = tempfile::TempDir::new().expect("tempdir");
        let repo_dir = cache.path().join("models--a--b");
        let downloads = AtomicUsize::new(0);
        let start = std::sync::Barrier::new(4);
        thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    start.wait();
                    let err =
                        cached_or_downloaded(&repo_dir, &pins, Duration::from_mins(1), || {
                            downloads.fetch_add(1, Ordering::SeqCst);
                            thread::sleep(Duration::from_millis(500));
                            Err(MemError::Embedding("offline".to_owned()))
                        })
                        .expect_err("no model");
                    assert!(err.to_string().contains("offline"), "{err}");
                });
            }
        });
        assert_eq!(downloads.load(Ordering::SeqCst), 1);

        let retried = cached_or_downloaded(&repo_dir, &pins, Duration::ZERO, || {
            fixture_snapshot(&repo_dir);
            Ok(())
        });
        assert_eq!(retried.expect("retried"), bytes);
    }

    /// While another process downloads, a load waits even if the cache looks
    /// damaged, then says what it is waiting for; it never downloads too.
    #[test]
    fn a_load_never_downloads_while_another_process_does() {
        let cache = tempfile::TempDir::new().expect("tempdir");
        let repo_dir = cache.path().join("models--a--b");
        let (pins, bytes) = fixture_snapshot(&repo_dir);
        let head = repo_dir.join("refs").join("main");
        // What `hf-hub` leaves for a moment after each file.
        std::fs::write(&head, "").expect("truncate the ref");
        let load = |wait| cached_or_downloaded(&repo_dir, &pins, wait, || unreachable!());

        let holder = lock_download(&repo_dir, Duration::ZERO).expect("free");
        assert!(holder.is_some());
        let err = load(Duration::ZERO).expect_err("held");
        assert!(err.to_string().contains("still downloading"), "{err}");
        thread::scope(|scope| {
            let waiting = scope.spawn(|| load(Duration::from_mins(1)));
            thread::sleep(Duration::from_millis(200));
            std::fs::write(&head, "abc123").expect("the download ends");
            drop(holder);
            assert_eq!(waiting.join().expect("join").expect("loaded"), bytes);
        });
    }

    /// A holder that was killed leaves no error, so a load that waited for it
    /// downloads; so does one that can have no lock file.
    #[test]
    fn a_load_downloads_after_a_killed_holder_or_without_a_lock_file() {
        let source = tempfile::TempDir::new().expect("tempdir");
        let (pins, bytes) = fixture_snapshot(source.path());
        let cache = tempfile::TempDir::new().expect("tempdir");
        let load = |repo_dir: &Path| {
            cached_or_downloaded(repo_dir, &pins, Duration::from_mins(1), || {
                fixture_snapshot(repo_dir);
                Ok(())
            })
        };

        let killed = cache.path().join("models--a--killed");
        let holder = lock_download(&killed, Duration::ZERO).expect("free");
        thread::scope(|scope| {
            let waiting = scope.spawn(|| load(&killed));
            thread::sleep(Duration::from_millis(200));
            drop(holder);
            assert_eq!(waiting.join().expect("join").expect("downloaded"), bytes);
        });

        let blocked = cache.path().join("models--a--blocked");
        std::fs::create_dir(super::download_lock_path(&blocked)).expect("dir in the way");
        assert_eq!(load(&blocked).expect("unlocked"), bytes);

        #[cfg(unix)]
        {
            let piped = cache.path().join("models--a--piped");
            let made = std::process::Command::new("mkfifo")
                .arg(super::download_lock_path(&piped))
                .status()
                .expect("mkfifo runs");
            assert!(made.success());
            assert_eq!(load(&piped).expect("unlocked"), bytes);
        }
    }

    #[test]
    fn cached_files_that_match_their_pins_are_returned_in_order() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let (pins, bytes) = fixture_snapshot(tmp.path());
        let verified = read_verified(tmp.path(), &pins, Origin::Cache).expect("all files match");
        assert_eq!(verified, Some(bytes));
    }

    /// A cached file someone else wrote, or that a download endpoint served, is
    /// refused before ONNX Runtime or the tokenizer reads it.
    #[test]
    fn a_cached_file_that_differs_from_its_pin_is_refused() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let (pins, _) = fixture_snapshot(tmp.path());
        let model = tmp.path().join("snapshots/abc123/onnx/model.onnx");
        std::fs::write(&model, b"a planted model").expect("overwrite");
        let err = read_verified(tmp.path(), &pins, Origin::Cache)
            .expect_err("a planted model is refused");
        assert!(
            matches!(&err, MemError::Embedding(detail) if detail.contains("onnx/model.onnx")),
            "{err}"
        );
    }

    /// A missing file means "download first"; a tampered one beside it still
    /// fails, so a download never runs over a planted model.
    #[test]
    fn a_missing_file_asks_for_a_download_unless_another_is_tampered() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let (pins, _) = fixture_snapshot(tmp.path());
        let snapshot = tmp.path().join("snapshots/abc123");
        std::fs::remove_file(snapshot.join("tokenizer.json")).expect("remove");
        assert_eq!(
            read_verified(tmp.path(), &pins, Origin::Cache).expect("nothing tampered"),
            None
        );

        std::fs::write(snapshot.join("onnx/model.onnx"), b"planted").expect("overwrite");
        assert!(read_verified(tmp.path(), &pins, Origin::Cache).is_err());
    }

    #[test]
    fn no_cached_revision_asks_for_a_download_and_malformed_ref_fails() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let (pins, _) = fixture_snapshot(tmp.path());
        std::fs::write(tmp.path().join("refs").join("main"), "../../elsewhere").expect("ref");
        assert!(
            read_verified(tmp.path(), &pins, Origin::Cache).is_err(),
            "path traversal in refs/main must be refused rather than falling through to hf-hub"
        );
        std::fs::write(tmp.path().join("refs").join("main"), "abc123\n").expect("ref");
        assert!(
            read_verified(tmp.path(), &pins, Origin::Cache).is_err(),
            "trailing whitespace in refs/main must be refused (hf-hub does not trim)"
        );
        std::fs::remove_file(tmp.path().join("refs").join("main")).expect("remove");
        assert_eq!(
            read_verified(tmp.path(), &pins, Origin::Cache).expect("no snapshot"),
            None
        );
    }

    /// The pins name the files fastembed reads for each model, from the
    /// repository it downloads, so a fastembed upgrade that moves either
    /// fails here rather than at a user's first start.
    #[test]
    fn each_model_pins_the_files_fastembed_reads() {
        for model in [EmbedModel::MiniLmL6V2, EmbedModel::BgeSmallEnV15] {
            let code = model.fastembed();
            let info = fastembed::TextEmbedding::get_model_info(&code).expect("a bundled model");
            assert_eq!(model.repository(), info.model_code);
            let files = model.pinned_files();
            assert_eq!(files[0].name, info.model_file);
            assert!(info.additional_files.is_empty(), "{model} needs more files");
            for file in files {
                assert_eq!(file.sha256.len(), 64, "{model} {}", file.name);
                assert!(
                    file.sha256
                        .chars()
                        .all(|c| matches!(c, '0'..='9' | 'a'..='f')),
                    "{model} {}",
                    file.name
                );
            }
        }
        assert_eq!(
            repository_folder("Xenova/bge-small-en-v1.5"),
            "models--Xenova--bge-small-en-v1.5"
        );
    }

    /// A mismatch in files already cached may be fixed by downloading again; one
    /// in files just downloaded cannot, and the error must not send the user
    /// round that loop.
    #[test]
    fn a_mismatch_after_a_download_says_deleting_the_cache_will_not_help() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let (pins, _) = fixture_snapshot(tmp.path());
        std::fs::write(
            tmp.path().join("snapshots/abc123/config.json"),
            b"changed upstream",
        )
        .expect("overwrite");
        let message = |origin| match read_verified(tmp.path(), &pins, origin) {
            Err(MemError::Embedding(detail)) => detail,
            other => format!("a changed file must be refused, got {other:?}"),
        };
        let cached = message(Origin::Cache);
        assert!(cached.contains("delete"), "{cached}");
        assert!(cached.contains("changed them upstream"), "{cached}");
        let downloaded = message(Origin::Download);
        assert!(
            downloaded.contains("Deleting the cache does not help"),
            "{downloaded}"
        );
        assert!(downloaded.contains("update hippius-mem"), "{downloaded}");
    }

    /// A cached file is read only up to its limit, and only when it is a
    /// regular file, so a planted huge file, device or directory cannot make
    /// the check allocate without bound or block.
    #[test]
    fn cached_reads_are_bounded_and_regular_files_only() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let path = tmp.path().join("file");
        std::fs::write(&path, [7_u8; 64]).expect("write");
        assert_eq!(read_bounded(&path, 64).expect("at the limit").len(), 64);
        let err = read_bounded(&path, 63).expect_err("over the limit");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let err = read_bounded(tmp.path(), 1 << 20).expect_err("a directory");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(size_limit("onnx/model.onnx"), MAX_MODEL_FILE_BYTES);
        assert_eq!(size_limit("tokenizer.json"), MAX_CONFIG_FILE_BYTES);

        let (pins, _) = fixture_snapshot(tmp.path());
        let config = tmp.path().join("snapshots/abc123/config.json");
        std::fs::remove_file(&config).expect("remove");
        std::fs::create_dir(&config).expect("plant a directory");
        assert!(read_verified(tmp.path(), &pins, Origin::Cache).is_err());
    }

    /// A cache directory an earlier release created with the default mode is
    /// narrowed to this user, and a new one is created that way.
    #[cfg(unix)]
    #[test]
    fn the_private_cache_is_narrowed_to_its_owner() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let existing = tmp.path().join("existing");
        std::fs::create_dir(&existing).expect("mkdir");
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        ensure_private_dir(&existing).expect("this user's directory is accepted");
        let mode = |dir: &Path| {
            std::fs::metadata(dir)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode(&existing), 0o700);
        let created = tmp.path().join("new").join("fastembed");
        ensure_private_dir(&created).expect("a missing directory is created");
        assert_eq!(mode(&created), 0o700);
    }

    /// A symbolic link at the cache path is refused and its target left as it
    /// was: whoever planted it could point it at another of this user's
    /// directories, which would be narrowed and filled with the model.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_cache_is_refused_and_its_target_untouched() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let target = tmp.path().join("shared-project");
        std::fs::create_dir(&target).expect("mkdir");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o775)).expect("chmod");
        let link = tmp.path().join("fastembed");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let err = ensure_private_dir(&link).expect_err("a link is refused");
        assert!(err.contains("symbolic link"), "{err}");
        let mode = std::fs::metadata(&target)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o775, "the link's target is not narrowed");
    }

    #[test]
    fn a_file_at_the_cache_path_is_refused() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let file = tmp.path().join("fastembed");
        std::fs::write(&file, b"not a directory").expect("write");
        let err = ensure_private_dir(&file).expect_err("a file is refused");
        assert!(err.contains("not a directory"), "{err}");
    }

    /// Another user's directory is refused before anything is narrowed or
    /// read: `/` stands in, being root's on every unix.
    #[cfg(unix)]
    #[test]
    fn another_users_cache_directory_is_refused() {
        if rustix::process::geteuid().is_root() {
            return;
        }
        let err = ensure_private_dir(Path::new("/")).expect_err("root's directory is refused");
        assert!(err.contains("another user"), "{err}");
    }

    /// The model is built only from files that passed the digest check: a
    /// planted model file in the cache fails the load with a digest error,
    /// before any download or session build.
    #[test]
    fn a_planted_cached_model_fails_the_load_before_any_download() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let model = EmbedModel::BgeSmallEnV15;
        let repo_dir = tmp.path().join(repository_folder(model.repository()));
        let snapshot = repo_dir.join("snapshots").join("abc123");
        std::fs::create_dir_all(snapshot.join("onnx")).expect("snapshot dir");
        std::fs::create_dir_all(repo_dir.join("refs")).expect("refs dir");
        std::fs::write(repo_dir.join("refs").join("main"), "abc123").expect("ref");
        std::fs::write(snapshot.join("onnx/model.onnx"), b"a planted graph").expect("plant");

        let err = FastEmbedder::try_with_cache(
            model,
            model.default_floor(),
            ModelCache::Private(tmp.path().to_path_buf()),
            false,
        )
        .expect_err("a planted model is refused");
        assert!(
            matches!(&err, MemError::Embedding(detail) if detail.contains("onnx/model.onnx") && detail.contains("SHA-256")),
            "{err}"
        );
    }

    /// With nowhere private to cache the model, recall ranks by keywords and
    /// says why, through the index every recall reads.
    #[test]
    fn the_keyword_fallback_ranks_lexically_and_says_why() {
        use crate::index::{InMemoryIndex, MemoryIndex as _};
        let fallback = KeywordFallback {
            inner: HashEmbedder::default(),
            reason: "no private cache".to_owned(),
        };
        assert!(!fallback.contributes_semantic_leg());
        assert_eq!(
            fallback.vector_space(),
            HashEmbedder::default().vector_space()
        );
        let index = InMemoryIndex::new(Arc::new(fallback));
        assert!(!index.is_semantic());
        assert_eq!(index.degraded().as_deref(), Some("no private cache"));
        assert_eq!(InMemoryIndex::with_hash_embedder().degraded(), None);
    }

    #[test]
    fn only_an_https_endpoint_may_serve_a_download() {
        assert!(check_endpoint(None).is_ok());
        assert!(check_endpoint(Some("https://huggingface.co")).is_ok());
        assert!(check_endpoint(Some("HTTPS://mirror.example")).is_ok());
        assert!(check_endpoint(Some("http://mirror.example")).is_err());
        assert!(check_endpoint(Some("mirror.example")).is_err());
    }

    /// With no absolute home base and no operator choice there is no private
    /// place for the model; the shared temp directory is not one.
    #[test]
    fn no_private_base_means_no_model_cache() {
        let home = if cfg!(windows) {
            Path::new(r"C:\Users\u")
        } else {
            Path::new("/home/u")
        };
        assert_eq!(
            resolve_model_cache(None, None, None, None),
            ModelCache::Unavailable
        );
        assert_eq!(
            resolve_model_cache(None, None, Some(Path::new("rel")), Some(Path::new("rel"))),
            ModelCache::Unavailable
        );
        assert_eq!(
            resolve_model_cache(None, None, None, Some(home)),
            ModelCache::Private(home.join(".cache").join("hippius-mem").join("fastembed"))
        );
        assert_eq!(
            resolve_model_cache(
                Some(Path::new("/hf")),
                Some(Path::new("/fe")),
                None,
                Some(home)
            ),
            ModelCache::Operator(PathBuf::from("/hf"))
        );
        assert_eq!(
            resolve_model_cache(None, Some(Path::new("/fe")), None, None),
            ModelCache::Operator(PathBuf::from("/fe"))
        );
    }

    #[test]
    fn model_names_parse_case_insensitively() {
        assert_eq!(EmbedModel::parse("MiniLM"), Some(EmbedModel::MiniLmL6V2));
        assert_eq!(
            EmbedModel::parse("all-minilm-l6-v2"),
            Some(EmbedModel::MiniLmL6V2)
        );
        assert_eq!(
            EmbedModel::parse(" BGE-Small "),
            Some(EmbedModel::BgeSmallEnV15)
        );
        assert_eq!(EmbedModel::parse("gpt-9"), None);
        // Both bundled models share the index width, so a swap needs no resize.
        assert_eq!(EmbedModel::MiniLmL6V2.dim(), 384);
        assert_eq!(EmbedModel::BgeSmallEnV15.dim(), 384);
        // The calibrated floors differ per model (measured, not guessed).
        assert!(EmbedModel::MiniLmL6V2.default_floor() < EmbedModel::BgeSmallEnV15.default_floor());
        // BGE is asymmetric; MiniLM is not. The prefix string is the BAAI card's
        // exact instruction, including the trailing space after the colon.
        assert_eq!(EmbedModel::MiniLmL6V2.query_instruction(), None);
        assert_eq!(
            EmbedModel::BgeSmallEnV15.query_instruction(),
            Some("Represent this sentence for searching relevant passages: ")
        );
    }

    /// Cosine of two equal-length, already-L2-normalized vectors (the shape
    /// `fastembed` returns), so cosine reduces to the dot product.
    fn cosine(a: &[f32], b: &[f32]) -> f32 {
        a.iter().zip(b).map(|(x, y)| x * y).sum()
    }

    // Live model test: downloads the model on first run and needs the native ONNX
    // Runtime, so it is `#[ignore]`d in CI — run explicitly with
    // `cargo test --features embeddings -- --ignored`. This mirrors the
    // `s3-integration` live-round-trip test's ignored-by-default discipline.
    #[test]
    #[ignore = "downloads the default embedding model and runs native ONNX Runtime"]
    fn semantic_similarity_orders_related_above_unrelated() {
        // Exercise whatever `EmbedModel::default()` resolves to, so the test
        // tracks the shipped default rather than pinning a specific model.
        let model = EmbedModel::default();
        let embedder = FastEmbedder::try_new().expect("model loads");
        assert_eq!(
            embedder.dim(),
            model.dim(),
            "the default model's index width"
        );
        let floor = model.default_floor();
        assert!((embedder.relevance_threshold() - floor).abs() < f32::EPSILON);

        let texts = [
            "the database connection pool must be closed on shutdown".to_owned(),
            "remember to release db connections when the service stops".to_owned(),
            "the office coffee machine is on the third floor".to_owned(),
        ];
        let vectors = embedder.embed(&texts).expect("embedding succeeds");
        assert_eq!(vectors.len(), 3);
        assert!(vectors.iter().all(|v| v.len() == 384));

        let related = cosine(&vectors[0], &vectors[1]);
        let unrelated = cosine(&vectors[0], &vectors[2]);
        assert!(
            related > unrelated,
            "a paraphrase must score above an unrelated sentence: related {related} vs unrelated {unrelated}"
        );
        assert!(
            related >= floor,
            "a true paraphrase must clear the default floor: {related} < {floor}"
        );
        assert!(
            unrelated < floor,
            "an unrelated sentence must fall below the default floor: {unrelated} >= {floor}"
        );
    }

    /// The text [`REFERENCE`] was recorded for.
    const REFERENCE_TEXT: &str = "Off-chain subkey only: every user-callable thebrain chain \
                                  write is gated, so a memory subkey has no on-chain action";

    /// The first eight components of each model's vectors for [`REFERENCE_TEXT`],
    /// recorded with fastembed 5.17.3 (ONNX Runtime 1.24.2, CPU) on
    /// aarch64-apple-darwin and rounded to 7 decimals. `None` for the query
    /// means the model has no query prefix, so its query vector is the document
    /// vector.
    const REFERENCE: [(EmbedModel, [f32; 8], Option<[f32; 8]>); 2] = [
        (
            EmbedModel::BgeSmallEnV15,
            [
                -0.096_366_7,
                -0.038_425_7,
                -0.035_087_8,
                -0.032_630_9,
                -0.105_380_6,
                -0.031_878_7,
                0.024_149_2,
                -0.003_005_4,
            ],
            Some([
                -0.087_413_4,
                -0.021_696_4,
                -0.027_129_6,
                -0.015_934_5,
                -0.108_256_2,
                -0.068_309_7,
                0.028_875_5,
                -0.002_587_0,
            ]),
        ),
        (
            EmbedModel::MiniLmL6V2,
            [
                -0.007_946_5,
                -0.038_667_6,
                -0.011_143_6,
                0.045_739_2,
                -0.095_085_0,
                -0.027_283_0,
                0.003_283_3,
                0.035_782_7,
            ],
            None,
        ),
    ];

    fn assert_near_reference(model: EmbedModel, kind: &str, got: &[f32], want: &[f32; 8]) {
        // 1e-5 is arbitrary: 30 times the largest drift measured from ONNX Runtime
        // 1.24.2 to 1.31.0 on the CPU (3.0e-7, aarch64-apple-darwin), so rounding
        // noise passes. ONNX Runtime 1.31.0 on x86_64 Linux (semantic-nightly's
        // ubuntu runner, run 42617750723) also matched these aarch64 values within
        // it. Different vectors do not pass: adding one letter to the text moves
        // component 0 of the BGE document vector by 3e-4.
        assert_eq!(got.len(), model.dim(), "{model} {kind} width");
        for (i, (g, w)) in got.iter().zip(want).enumerate() {
            assert!(
                (g - w).abs() < 1e-5,
                "{model} {kind} component {i}: {g} vs recorded {w}; stored vectors would \
                 no longer match new ones under the same vector_space"
            );
        }
    }

    // Live model test, `#[ignore]`d like the one above. It pins the premise of
    // `EmbedModel::vector_space`: a dependency upgrade that moves vectors past
    // rounding must fail here, not silently mix old and new vectors in an index.
    #[test]
    #[ignore = "downloads both embedding models and runs native ONNX Runtime"]
    fn vectors_match_the_recorded_reference_within_rounding() {
        let text = [REFERENCE_TEXT.to_owned()];
        for (model, doc, query) in REFERENCE {
            let embedder =
                FastEmbedder::try_with(model, model.default_floor()).expect("model loads");
            let got = embedder.embed(&text).expect("embedding succeeds");
            assert_near_reference(model, "document", &got[0], &doc);

            let got = embedder.embed_queries(&text).expect("embedding succeeds");
            assert_near_reference(model, "query", &got[0], &query.unwrap_or(doc));
        }
    }
}
