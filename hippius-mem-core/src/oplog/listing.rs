//! Listing a team's op-log in parallel.
//!
//! The op-log only grows, and a listing answers at most [`PAGE_KEYS`] keys per
//! request, so listing it page after page takes one round-trip per thousand ops
//! ever written: about 20 s at 23,000 ops, paid by every sync that finds a
//! teammate's write. Op keys sort by Lamport value, so the key space can be cut
//! into ranges that are listed at the same time.
//!
//! Where the cuts fall never affects WHICH keys come back, only how long it
//! takes: the ranges are contiguous and the last one has no end. A page that
//! breaks the order the cuts rely on discards the whole attempt, and the plain
//! sequential listing answers instead.

use std::cmp::Ordering as CmpOrdering;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use futures_util::StreamExt as _;

use crate::store::{BlobStore, check_list_progress};
use crate::{MemError, read_heads};

/// The most keys a gateway puts in one listing page (the S3 limit).
const PAGE_KEYS: usize = 1_000;

/// The most ranges one listing is cut into, which bounds the extra requests a
/// head pointer naming an absurd Lamport value can cause.
const MAX_RANGES: usize = 64;

/// How many ranges are listed at once. Lower than the 64 GETs of an op read:
/// a listing page costs the gateway far more work than a small object.
const LIST_CONCURRENCY: usize = 8;

/// What a process remembers between listings. Only ever a hint.
#[derive(Debug, Default)]
pub(super) struct ListingHints {
    /// Where the last whole listing of each team would have been cut into
    /// pages, by listing prefix.
    cuts: Mutex<std::collections::HashMap<String, Vec<String>>>,
    /// Set once this gateway answered a range out of order: every later
    /// listing is sequential, without trying ranges first.
    sequential: AtomicBool,
}

/// One listing's keys, or that the gateway's pages cannot be trusted to tile.
enum Ranged {
    Whole(Vec<String>),
    OutOfOrder,
}

/// The keys under `team`'s op-log `prefix`, in lexicographic order: the same
/// answer as [`BlobStore::list`], or its part above `after`.
///
/// # Errors
///
/// [`MemError::Storage`] if a listing request fails, or if the listing passes
/// the same size limits as [`BlobStore::list`].
pub(super) async fn list_ops(
    blob: &Arc<dyn BlobStore>,
    hints: &ListingHints,
    team: &str,
    prefix: &str,
    after: Option<&str>,
) -> Result<Vec<String>, MemError> {
    let progress = Progress::default();
    let keys = if hints.sequential.load(Ordering::Relaxed) {
        Ranged::OutOfOrder
    } else {
        list_in_ranges(blob, hints, team, prefix, after, &progress).await?
    };
    Ok(match keys {
        Ranged::Whole(keys) => {
            // A listing that fit one page needs no cuts. A local store answers
            // any listing as one page, and would walk the whole directory again
            // for every range.
            if after.is_none() && progress.pages.load(Ordering::Relaxed) > 1 {
                hints
                    .cuts
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(prefix.to_owned(), page_cuts(&keys));
            }
            keys
        }
        Ranged::OutOfOrder => {
            if !hints.sequential.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    "the gateway answered an op-log listing out of order; listing it page after \
                     page instead, which is slower on a long history"
                );
            }
            let mut keys = blob.list(prefix).await?;
            keys.retain(|key| after.is_none_or(|after| key.as_str() > after));
            keys
        }
    })
}

async fn list_in_ranges(
    blob: &Arc<dyn BlobStore>,
    hints: &ListingHints,
    team: &str,
    prefix: &str,
    after: Option<&str>,
    progress: &Progress,
) -> Result<Ranged, MemError> {
    let known = hints
        .cuts
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(prefix)
        .cloned();
    let (mut keys, cuts, start) = if let Some(mut cuts) = known {
        cuts.retain(|cut| after.is_none_or(|after| cut.as_str() > after));
        (Vec::new(), cuts, after.map(str::to_owned))
    } else {
        // No listing here has needed a second page yet. One page answers a small team whole;
        // past that, the newest op the heads name says how far the keys reach.
        let page = blob.list_page(prefix, after).await?;
        progress.add(page.keys.len())?;
        if !ascends(&page.keys, after) {
            return Ok(Ranged::OutOfOrder);
        }
        if !page.more {
            return Ok(Ranged::Whole(page.keys));
        }
        let Some(last) = page.keys.last().cloned() else {
            return Ok(Ranged::OutOfOrder);
        };
        let tip = match read_heads(blob, team).await {
            Ok(heads) => heads.iter().map(|head| head.lamport).max().unwrap_or(0),
            // The ranges are only an estimate: without heads there is one.
            Err(_) => 0,
        };
        let cuts = lamport_cuts(prefix, &page.keys, tip);
        (page.keys, cuts, Some(last))
    };

    // Range `i` is (cut i-1, cut i]; the first starts at `start` and the last
    // has no end.
    let starts = std::iter::once(start).chain(cuts.iter().cloned().map(Some));
    let ends = cuts.iter().cloned().map(Some).chain(std::iter::once(None));
    let ranges: Vec<(Option<String>, Option<String>)> = starts.zip(ends).collect();
    // `buffered`, not `buffer_unordered`: the ranges join up in key order.
    let mut listed =
        futures_util::stream::iter(ranges.into_iter().map(|(start, end)| async move {
            list_range(blob, prefix, start, end.as_deref(), progress).await
        }))
        .buffered(LIST_CONCURRENCY);
    while let Some(range) = listed.next().await {
        match range? {
            Ranged::Whole(range) => keys.extend(range),
            Ranged::OutOfOrder => return Ok(Ranged::OutOfOrder),
        }
    }
    Ok(Ranged::Whole(keys))
}

/// The keys above `start` and up to `end`, both optional.
async fn list_range(
    blob: &Arc<dyn BlobStore>,
    prefix: &str,
    start: Option<String>,
    end: Option<&str>,
    progress: &Progress,
) -> Result<Ranged, MemError> {
    let mut keys: Vec<String> = Vec::new();
    let mut cursor = start;
    loop {
        let page = blob.list_page(prefix, cursor.as_deref()).await?;
        if !ascends(&page.keys, cursor.as_deref()) {
            return Ok(Ranged::OutOfOrder);
        }
        let Some(last) = page.keys.last().cloned() else {
            progress.add(0)?;
            // An empty page that promises more gives no key to continue from.
            return Ok(if page.more {
                Ranged::OutOfOrder
            } else {
                Ranged::Whole(keys)
            });
        };
        let within = |key: &str| end.is_none_or(|end| key <= end);
        let reached_end = end.is_some_and(|end| last.as_str() >= end);
        let before = keys.len();
        keys.extend(page.keys.into_iter().filter(|key| within(key)));
        // Only the kept keys: the next range fetches the rest again.
        progress.add(keys.len() - before)?;
        if reached_end || !page.more {
            return Ok(Ranged::Whole(keys));
        }
        cursor = Some(last);
    }
}

/// Whether `keys` strictly ascend from above `after`, as a page of an ordered
/// listing that honors its start does.
fn ascends(keys: &[String], after: Option<&str>) -> bool {
    keys.first()
        .is_none_or(|first| after.is_none_or(|after| first.as_str() > after))
        && keys
            .windows(2)
            .all(|pair| pair[0].cmp(&pair[1]) == CmpOrdering::Less)
}

/// Cut `keys` into pages: the last key of each full page but the final one.
fn page_cuts(keys: &[String]) -> Vec<String> {
    let page = PAGE_KEYS.max(keys.len().div_ceil(MAX_RANGES));
    let full = keys.len().saturating_sub(1) / page;
    (1..=full).map(|at| keys[at * page - 1].clone()).collect()
}

/// Even cuts from the end of `first_page` to Lamport value `tip`, each as wide
/// as the values that page spans: about a page each while the team writes at
/// the same pace.
fn lamport_cuts(prefix: &str, first_page: &[String], tip: u64) -> Vec<String> {
    let lamport = |key: Option<&String>| {
        key.and_then(|key| key.strip_prefix(prefix)?.get(..20)?.parse::<u64>().ok())
    };
    let (Some(first), Some(last)) = (lamport(first_page.first()), lamport(first_page.last()))
    else {
        return Vec::new();
    };
    let span = tip.saturating_sub(last);
    let step = last
        .saturating_sub(first)
        .max(span.div_ceil(MAX_RANGES as u64))
        .max(1);
    (1..=span.saturating_sub(1) / step)
        .map(|at| format!("{prefix}{:020}", last + at * step))
        .collect()
}

/// Pages and keys of one listing over all its ranges, held to the same limits
/// as a sequential one.
#[derive(Default)]
struct Progress {
    pages: AtomicUsize,
    keys: AtomicUsize,
}

impl Progress {
    fn add(&self, keys: usize) -> Result<(), MemError> {
        let pages = self.pages.fetch_add(1, Ordering::Relaxed) + 1;
        let keys = self.keys.fetch_add(keys, Ordering::Relaxed) + keys;
        check_list_progress(pages, keys)
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
    )]

    use super::*;
    use crate::store::ListPage;
    use crate::ulid::Ulid;
    use crate::{
        HeadPointer, MemoryBlobStore, NetworkPrefix, NoteId, Op, OpContent, OpKind, OpLogStore,
        Signer as _, Sr25519Signer, publish_head,
    };
    use async_trait::async_trait;

    const TEAM: &str = "team";
    const PREFIX: &str = "team/_oplog/";

    /// How a [`Paged`] gateway answers.
    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        Honest,
        IgnoresStart,
        EmptyPages,
    }

    /// A gateway that pages like S3, and counts requests and how many overlap.
    struct Paged {
        inner: MemoryBlobStore,
        mode: Mode,
        page_keys: usize,
        pages: AtomicUsize,
        whole: AtomicUsize,
        running: AtomicUsize,
        most: AtomicUsize,
    }

    #[async_trait]
    impl BlobStore for Paged {
        async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), MemError> {
            self.inner.put(key, bytes).await
        }
        async fn get(&self, key: &str) -> Result<Vec<u8>, MemError> {
            self.inner.get(key).await
        }
        async fn list(&self, prefix: &str) -> Result<Vec<String>, MemError> {
            if prefix == PREFIX {
                self.whole.fetch_add(1, Ordering::Relaxed);
            }
            self.inner.list(prefix).await
        }
        async fn list_page(&self, prefix: &str, after: Option<&str>) -> Result<ListPage, MemError> {
            self.pages.fetch_add(1, Ordering::Relaxed);
            let running = self.running.fetch_add(1, Ordering::Relaxed) + 1;
            self.most.fetch_max(running, Ordering::Relaxed);
            tokio::task::yield_now().await;
            self.running.fetch_sub(1, Ordering::Relaxed);
            let after = after.filter(|_| self.mode != Mode::IgnoresStart);
            if after.is_some() && self.mode == Mode::EmptyPages {
                return Ok(ListPage {
                    keys: Vec::new(),
                    more: true,
                });
            }
            let mut keys = self.inner.list(prefix).await?;
            keys.retain(|key| after.is_none_or(|after| key.as_str() > after));
            let more = keys.len() > self.page_keys;
            keys.truncate(self.page_keys);
            Ok(ListPage { keys, more })
        }
        async fn delete(&self, key: &str) -> Result<(), MemError> {
            self.inner.delete(key).await
        }
    }

    fn key(lamport: usize, author: usize) -> String {
        format!("{PREFIX}{lamport:020}_{author:026}_x")
    }

    /// A gateway holding `ops` keys, two per Lamport value, and a head naming
    /// `tip`.
    async fn gateway(
        ops: usize,
        tip: Option<u64>,
        mode: Mode,
    ) -> Result<(Arc<Paged>, Arc<dyn BlobStore>), MemError> {
        let paged = Arc::new(Paged {
            inner: MemoryBlobStore::new(),
            mode,
            page_keys: PAGE_KEYS,
            pages: AtomicUsize::new(0),
            whole: AtomicUsize::new(0),
            running: AtomicUsize::new(0),
            most: AtomicUsize::new(0),
        });
        for op in 0..ops {
            paged.inner.put(&key(op / 2, op % 2), Vec::new()).await?;
        }
        let blob: Arc<dyn BlobStore> = paged.clone();
        if let Some(tip) = tip {
            let signer = Sr25519Signer::from_seed_with_prefix(&[7; 32], NetworkPrefix::HIPPIUS)?;
            let head = HeadPointer::create_signed(&signer, TEAM, tip, crate::GENESIS_PREV);
            publish_head(&blob, TEAM, &head).await?;
        }
        Ok((paged, blob))
    }

    /// Whatever the heads claim, a first and a later listing return exactly the
    /// keys the sequential listing does, in order.
    #[tokio::test]
    async fn ranges_return_what_the_sequential_listing_does() -> Result<(), MemError> {
        for ops in [0, 1, 999, 1_000, 1_001, 2_000, 7_345] {
            for tip in [None, Some(0), Some(3_672), Some(u64::MAX)] {
                let (paged, blob) = gateway(ops, tip, Mode::Honest).await?;
                let hints = ListingHints::default();
                let want = paged.inner.list(PREFIX).await?;
                for pass in ["first", "second"] {
                    let got = list_ops(&blob, &hints, TEAM, PREFIX, None).await?;
                    assert_eq!(got, want, "{ops} ops, tip {tip:?}, {pass}");
                }
                assert_eq!(paged.whole.load(Ordering::Relaxed), 0);
            }
        }
        Ok(())
    }

    /// Keys written since the last listing appear wherever they sort.
    #[tokio::test]
    async fn a_later_listing_sees_keys_added_in_every_range() -> Result<(), MemError> {
        let (paged, blob) = gateway(5_000, Some(2_500), Mode::Honest).await?;
        let hints = ListingHints::default();
        list_ops(&blob, &hints, TEAM, PREFIX, None).await?;
        for lamport in [0, 700, 1_499, 2_499, 9_000] {
            paged.inner.put(&key(lamport, 5), Vec::new()).await?;
        }
        paged.inner.delete(&key(499, 1)).await?;
        let got = list_ops(&blob, &hints, TEAM, PREFIX, None).await?;
        assert_eq!(got, paged.inner.list(PREFIX).await?);

        let after = key(2_000, 1);
        let above = list_ops(&blob, &hints, TEAM, PREFIX, Some(&after)).await?;
        let want: Vec<String> = got.into_iter().filter(|key| *key > after).collect();
        assert_eq!(above, want);
        Ok(())
    }

    /// The pages overlap, up to the limit, and a listing this process has made
    /// before costs no more requests than a sequential one.
    #[tokio::test]
    async fn pages_are_fetched_at_the_same_time() -> Result<(), MemError> {
        let (paged, blob) = gateway(20_000, Some(10_000), Mode::Honest).await?;
        let hints = ListingHints::default();
        list_ops(&blob, &hints, TEAM, PREFIX, None).await?;
        assert_eq!(paged.most.load(Ordering::Relaxed), LIST_CONCURRENCY);
        paged.pages.store(0, Ordering::Relaxed);
        list_ops(&blob, &hints, TEAM, PREFIX, None).await?;
        assert_eq!(paged.pages.load(Ordering::Relaxed), 20);
        Ok(())
    }

    /// A gateway that ignores the start of a range, or answers empty pages that
    /// promise more, gets the sequential listing, and no ranges after that.
    #[tokio::test]
    async fn a_gateway_that_breaks_ranges_is_listed_sequentially() -> Result<(), MemError> {
        for mode in [Mode::IgnoresStart, Mode::EmptyPages] {
            let (paged, blob) = gateway(3_000, Some(1_500), mode).await?;
            let hints = ListingHints::default();
            let want = paged.inner.list(PREFIX).await?;
            assert_eq!(list_ops(&blob, &hints, TEAM, PREFIX, None).await?, want);
            let tried = paged.pages.load(Ordering::Relaxed);
            assert_eq!(list_ops(&blob, &hints, TEAM, PREFIX, None).await?, want);
            assert_eq!(paged.pages.load(Ordering::Relaxed), tried);
            assert_eq!(paged.whole.load(Ordering::Relaxed), 2);
        }
        Ok(())
    }

    /// Whole reads, not only key lists: signed ops spread over many pages come
    /// back as from a store that lists them at once, and an author's own read
    /// starts right after the Lamport value it names.
    #[tokio::test]
    async fn reads_over_several_pages_match_a_whole_listing()
    -> Result<(), Box<dyn std::error::Error>> {
        let whole = Arc::new(MemoryBlobStore::new());
        let paged = Arc::new(Paged {
            inner: MemoryBlobStore::new(),
            mode: Mode::Honest,
            page_keys: 3,
            pages: AtomicUsize::new(0),
            whole: AtomicUsize::new(0),
            running: AtomicUsize::new(0),
            most: AtomicUsize::new(0),
        });
        let author = Sr25519Signer::from_seed_with_prefix(&[7; 32], NetworkPrefix::HIPPIUS)?;
        let expected = OpLogStore::new(whole);
        let store = OpLogStore::new(paged.clone());
        let mut prev = crate::GENESIS_PREV;
        for lamport in 1..=10_u64 {
            let id = Ulid::from(u128::from(lamport));
            let op = Op::create_signed(
                &author,
                OpContent {
                    op_id: id,
                    lamport,
                    key_epoch: 0,
                    kind: OpKind::Remember,
                    note_id: NoteId::from(id),
                    object_key: format!("team/global/notes/{lamport}"),
                    cid: crate::content_hash(&lamport.to_be_bytes()),
                    prev_op_hash: prev,
                },
            );
            prev = op.hash();
            expected.append(TEAM, &op).await?;
            store.append(TEAM, &op).await?;
        }

        let hashes = |ops: &[Op]| ops.iter().map(Op::hash).collect::<Vec<_>>();
        let want = expected.read_all(TEAM).await?;
        assert_eq!(want.len(), 10);
        for _ in 0..2 {
            assert_eq!(hashes(&store.read_all(TEAM).await?), hashes(&want));
        }
        for after in [0, 4, 9, 10] {
            let own = store
                .read_own_after(TEAM, &author.verifying_key(), Some(after))
                .await?;
            let mut lamports: Vec<u64> = own.iter().map(|op| op.lamport).collect();
            lamports.sort_unstable();
            assert_eq!(lamports, (after + 1..=10).collect::<Vec<_>>());
        }
        assert!(paged.pages.load(Ordering::Relaxed) > 8);
        assert_eq!(paged.whole.load(Ordering::Relaxed), 0);
        Ok(())
    }

    /// Every local store: `list_page` is the trait's default, which walks the
    /// whole store, so a listing must stay one call however long the log is.
    #[tokio::test]
    async fn a_store_without_pages_is_never_cut_into_ranges() -> Result<(), MemError> {
        let inner = MemoryBlobStore::new();
        for lamport in 1..=2_500 {
            inner.put(&key(lamport, 0), vec![1]).await?;
        }
        let meter = Arc::new(crate::InstrumentedBlobStore::new(Arc::new(inner)));
        let blob: Arc<dyn BlobStore> = meter.clone();
        let hints = ListingHints::default();

        for listing in 1..=3 {
            let keys = list_ops(&blob, &hints, TEAM, PREFIX, None).await?;
            assert_eq!(keys.len(), 2_500);
            let stats = meter.stats();
            assert_eq!((stats.list_page.calls, stats.list.calls), (listing, 0));
        }
        Ok(())
    }

    /// The key limit counts each key once, although neighboring ranges fetch
    /// some keys twice.
    #[tokio::test]
    async fn the_key_limit_counts_each_key_once() -> Result<(), MemError> {
        let (_, blob) = gateway(2_500, None, Mode::Honest).await?;
        let hints = ListingHints::default();
        hints
            .cuts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(PREFIX.to_owned(), vec![key(249, 1)]);
        let progress = Progress::default();

        let listed = list_in_ranges(&blob, &hints, TEAM, PREFIX, None, &progress).await?;

        assert!(matches!(listed, Ranged::Whole(keys) if keys.len() == 2_500));
        assert_eq!(progress.keys.load(Ordering::Relaxed), 2_500);
        assert_eq!(progress.pages.load(Ordering::Relaxed), 3);
        Ok(())
    }

    #[test]
    fn a_page_out_of_order_is_noticed() {
        let keys = |keys: &[&str]| keys.iter().map(|key| (*key).to_owned()).collect::<Vec<_>>();
        assert!(ascends(&keys(&["b", "c"]), Some("a")));
        assert!(ascends(&[], Some("a")));
        assert!(!ascends(&keys(&["b", "c"]), Some("b")));
        assert!(!ascends(&keys(&["c", "b"]), None));
        assert!(!ascends(&keys(&["b", "b"]), None));
    }
}
