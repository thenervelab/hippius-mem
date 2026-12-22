//! The `profile` subcommand: time each phase of a cold session start against the
//! bound team's REAL bucket and print where the time goes.
//!
//! A new MCP session cannot answer its first `recall` until it has built its
//! store (config, keys, embedding model) and run a cold `sync`; a later `recall`
//! re-probes the op-log once the refresh window lapses, and re-syncs when a
//! teammate has written. Each of those is a phase below, measured separately so
//! a slow recall can be attributed to the gateway, to local verification and
//! decoding, or to the model — rather than guessed at from log timestamps.
//!
//! # Read-only
//!
//! The gateway is wrapped in [`InstrumentedBlobStore::read_only`], under the
//! local cache, so every `put`/`delete` is refused before it leaves the machine.
//! The only write a read path issues is `sync`'s best-effort index checkpoint,
//! which already tolerates a failed put (the next sync just takes the slow
//! path). Local state — the blob cache, head marks — is updated exactly as a
//! normal session would update it.
//!
//! # Reading the numbers
//!
//! `wall` is the phase's elapsed time. `gateway` is the time spent inside S3
//! calls, summed: calls that overlap each add their full duration, so `gateway`
//! can exceed `wall` for the concurrent fetch phases. `wall - gateway` is local
//! CPU: verification, decryption, decoding, rebuilding the index.
//!
//! The checkpoint is cached (in memory, and on disk beside the blob cache), so
//! the cold-sync row reflects this machine's cache: a first-ever run downloads
//! it, a later new process reads it from disk. The "checkpoint load" row runs
//! after the cold sync and so shows what a re-sync pays: one LIST, and a GET
//! only if the bucket now lists a newer checkpoint.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use hippius_mem::server::parse_repo;
use hippius_mem_core::{
    BlobStats, BlobStore, InstrumentedBlobStore, MemoryStore, OpLogStore, RecallInput,
    VerifiedHeads, VerifiedOps, read_heads,
};

use crate::cli::{is_help_flag, print_help, scrub_flag_value};
use crate::config::{Config, TeamProfile};

/// Recalls timed after the syncs; enough for a min/median/max spread.
const RECALL_RUNS: usize = 5;

/// Help text printed by `hippius-mem profile --help`.
const USAGE: &str = "\
hippius-mem profile — time cold-start, sync, and recall phases (read-only)

Usage:
  hippius-mem profile [--json]

Options:
  --json       Print the phases as JSON
  -h, --help   Print this help message
";

/// A query shaped like what an agent asks at the start of a task.
const RECALL_QUERY: &str = "decisions, conventions and gotchas for this repository";

/// Pointers per recall, matching the MCP `recall` tool's default.
const RECALL_K: usize = 10;

/// One measured phase: a row of the printed table.
struct Phase {
    name: String,
    wall: Duration,
    gateway: BlobStats,
    detail: String,
}

impl Phase {
    /// The row with its durations in microseconds.
    fn to_json(&self) -> serde_json::Value {
        let micros = |duration: Duration| u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);
        serde_json::json!({
            "name": self.name,
            "wall_us": micros(self.wall),
            "gateway_us": micros(self.gateway.busy()),
            "list_calls": self.gateway.list.calls,
            "get_calls": self.gateway.get.calls,
            "get_bytes": self.gateway.get.bytes,
            "detail": self.detail,
        })
    }
}

/// Everything a measurement needs, built once from the bound profile.
struct Target<'a> {
    store: &'a MemoryStore,
    blob: &'a Arc<dyn BlobStore>,
    meter: &'a InstrumentedBlobStore,
    team: &'a str,
    repo: Option<&'a str>,
}

/// Build the bound profile's store through a read-only measuring layer, time
/// every phase, and print the table to stdout.
///
/// # Errors
///
/// Returns an error for an unknown argument, a missing or invalid
/// config, a repository that routes to no team, a store that cannot be built, or
/// a phase that fails against the gateway.
pub(crate) async fn run(args: &[String]) -> anyhow::Result<()> {
    let mut json = false;
    for arg in args {
        if is_help_flag(arg) {
            return print_help(USAGE);
        }
        if arg != "--json" {
            let flag = scrub_flag_value(arg);
            anyhow::bail!("unknown profile argument `{flag}`; usage: hippius-mem profile [--json]");
        }
        json = true;
    }

    let cfg = Config::from_env_and_file().context("failed to load the hippius-mem config")?;
    let (profile, launch_repo) = crate::resolve_profile(&cfg)?;

    let mut meter_slot = None;
    let started = Instant::now();
    let (store, blob) = profile
        .build_store_layered(&cfg, |backend| {
            let meter = Arc::new(InstrumentedBlobStore::read_only(backend));
            meter_slot = Some(Arc::clone(&meter));
            meter
        })
        .await
        .context("failed to build the store for this profile")?;
    let key_ring = bootstrap_key_ring(&store, &profile, cfg.max_epoch).await;
    let build_wall = started.elapsed();
    let meter = meter_slot.context("the store was built without its measuring layer")?;

    let build = Phase {
        name: "store build (config, keys, model)".to_owned(),
        wall: build_wall,
        gateway: meter.stats(),
        detail: format!("{}; {key_ring}", retrieval_mode(&store)),
    };
    let target = Target {
        store: &store,
        blob: &blob,
        meter: &meter,
        team: &profile.name,
        repo: launch_repo.as_deref(),
    };
    let mut phases = vec![build];
    phases.extend(measure(&target).await?);

    if json {
        return crate::cli::print_json(&serde_json::json!({
            "team": profile.name,
            "bucket": profile.bucket,
            "phases": phases.iter().map(Phase::to_json).collect::<Vec<_>>(),
        }));
    }
    let title = format!(
        "hippius-mem profile: team {:?}, bucket {:?}, read-only",
        profile.name, profile.bucket
    );
    write_stdout(&render(&title, &phases));
    Ok(())
}

/// Load rotated-epoch keys exactly as `serve`'s warmup and `brief` do, so the
/// checkpoint and syncs are measured with the key ring a real session holds: on
/// a rotated team, a founding-epoch-only store cannot open the current
/// checkpoint and would time a different (full-replay) path.
pub(crate) async fn bootstrap_key_ring(
    store: &MemoryStore,
    profile: &TeamProfile,
    max_epoch: u64,
) -> &'static str {
    crate::admin::bootstrap_epochs_for_profile(store, profile, max_epoch).await;
    "epoch keys bootstrapped"
}

/// Human-readable label for `store`'s active retrieval mode (semantic vs. lexical).
pub(crate) fn retrieval_mode(store: &MemoryStore) -> &'static str {
    if store.is_semantic() {
        "semantic recall (embedding model loaded)"
    } else {
        "lexical recall (no embedding model)"
    }
}

/// Run `work`, returning its output, wall time, and the gateway traffic it
/// caused.
async fn timed<T>(
    meter: &InstrumentedBlobStore,
    work: impl Future<Output = T>,
) -> (T, Duration, BlobStats) {
    let before = meter.stats();
    let started = Instant::now();
    let output = work.await;
    (output, started.elapsed(), meter.stats().since(&before))
}

/// Time the phases after the store build: the cold sync, its components, a
/// re-sync, and recall.
async fn measure(target: &Target<'_>) -> anyhow::Result<Vec<Phase>> {
    // The cold sync runs FIRST because it is what a new session pays, and the
    // component rows fill the local op cache: timed after them, a "cold" sync
    // would undercount its gateway reads.
    let cold = timed_sync(target, "sync, cold (a new session)").await?;
    let components = component_phases(target).await?;
    let resync = timed_sync(target, "re-sync, no new ops (refresh path)").await?;
    let recall = timed_recalls(target)?;

    let mut phases = vec![annotate_cold_sync(cold, &resync)];
    phases.extend(components);
    phases.push(resync);
    phases.push(recall);
    Ok(phases)
}

/// The pieces a sync is made of, timed one by one over the now-warm local cache.
async fn component_phases(target: &Target<'_>) -> anyhow::Result<Vec<Phase>> {
    let oplog = OpLogStore::new(Arc::clone(target.blob));
    let mut phases = Vec::new();

    let (heads, wall, gateway) = timed(target.meter, read_heads(target.blob, target.team)).await;
    let heads = heads.context("heads probe failed")?;
    phases.push(Phase {
        name: "refresh probe (heads)".to_owned(),
        wall,
        gateway,
        detail: format!("{} author heads (what a quiet refresh costs)", heads.len()),
    });

    let (count, wall, gateway) = timed(target.meter, oplog.op_object_count(target.team)).await;
    phases.push(Phase {
        name: "op count (backstop, every 5 min)".to_owned(),
        wall,
        gateway,
        detail: format!("{} op objects", count.context("op count failed")?),
    });

    let (ops, wall, gateway) = timed(target.meter, oplog.read_all(target.team)).await;
    phases.push(Phase {
        name: "op-log read + verify (warm cache)".to_owned(),
        wall,
        gateway,
        detail: {
            let ops = ops.context("op-log read failed")?;
            format!(
                "{} ops verified; {}",
                ops.len(),
                headless_authors(&ops, &heads)
            )
        },
    });

    let (snapshot, wall, gateway) = timed(target.meter, target.store.load_checkpoint()).await;
    let detail = match snapshot.context("checkpoint load failed")? {
        Some(snapshot) => format!(
            "{} records at lamport {} ({})",
            snapshot.records.len(),
            snapshot.last_lamport,
            if gateway.get.calls == 0 {
                "from the local checkpoint cache"
            } else {
                "downloaded"
            }
        ),
        None => "no checkpoint: a cold sync full-replays".to_owned(),
    };
    phases.push(Phase {
        name: "checkpoint load (re-sync path)".to_owned(),
        wall,
        gateway,
        detail,
    });
    Ok(phases)
}

/// Flag what makes a cold sync's numbers differ from a real session's.
///
/// Two more whole listings than the re-sync mean the cold sync re-ran its pass:
/// its install saw this process's write stamp move. One more is the head
/// pointers, which the first listing of a long op-log reads to cut it into
/// ranges. Nothing writes during a profile, so the
/// flag is a tripwire for a regression of the first-sync retry every author
/// used to pay (fixed; see `MemoryStore::read_filtered`). A refused put means a
/// real session would have refreshed the checkpoint here, which this read-only
/// run did not.
fn annotate_cold_sync(mut cold: Phase, resync: &Phase) -> Phase {
    if cold.gateway.list.calls > resync.gateway.list.calls + 1 {
        cold.detail
            .push_str("; re-ran its pass (install stamp moved)");
    }
    if cold.gateway.put.calls > 0 {
        cold.detail
            .push_str("; checkpoint write refused (read-only)");
    }
    cold
}

/// How many op-log authors publish no head, and the newest op among them.
///
/// The quiet refresh probe reads only the heads, so a writer without one is
/// noticed only by the op-count backstop (every few minutes). Every released
/// version publishes heads; this row makes a head-less ACTIVE writer visible
/// (its newest lamport near the log tip) instead of silently slower to appear.
fn headless_authors(ops: &VerifiedOps, heads: &VerifiedHeads) -> String {
    let with_head: BTreeSet<&str> = heads.iter().map(|head| head.author.as_str()).collect();
    let mut authors: BTreeSet<&str> = BTreeSet::new();
    let mut headless_newest: Option<u64> = None;
    for (op, eff) in ops.iter_effective() {
        authors.insert(op.author.as_str());
        if !with_head.contains(op.author.as_str()) {
            headless_newest = Some(headless_newest.map_or(eff, |newest| newest.max(eff)));
        }
    }
    let headless = authors
        .iter()
        .filter(|author| !with_head.contains(*author))
        .count();
    match headless_newest {
        Some(lamport) => format!(
            "{} authors, {headless} without a head (their newest op: lamport {lamport})",
            authors.len()
        ),
        None => format!("{} authors, all with a head", authors.len()),
    }
}

async fn timed_sync(target: &Target<'_>, name: &str) -> anyhow::Result<Phase> {
    let (indexed, wall, gateway) = timed(target.meter, target.store.sync()).await;
    Ok(Phase {
        name: name.to_owned(),
        wall,
        gateway,
        detail: format!("{} notes indexed", indexed.context("sync failed")?),
    })
}

/// Time [`RECALL_RUNS`] recalls over the synced index. The row's `wall` is the
/// median call; the detail carries the spread.
fn timed_recalls(target: &Target<'_>) -> anyhow::Result<Phase> {
    let mut durations = Vec::with_capacity(RECALL_RUNS);
    let mut returned = 0;
    for _ in 0..RECALL_RUNS {
        let input = RecallInput {
            text: RECALL_QUERY.to_owned(),
            repo: parse_repo(target.repo),
            k: RECALL_K,
            token_budget: None,
        };
        let started = Instant::now();
        let result = target.store.recall(input).context("recall failed")?;
        durations.push(started.elapsed());
        returned = result.pointers.len();
    }
    durations.sort_unstable();

    let min = durations.first().copied().unwrap_or_default();
    let median = durations
        .get(durations.len() / 2)
        .copied()
        .unwrap_or_default();
    let max = durations.last().copied().unwrap_or_default();
    Ok(Phase {
        name: format!("recall (median of {RECALL_RUNS})"),
        wall: median,
        gateway: BlobStats::default(),
        detail: format!(
            "min {} / max {}, {returned} pointers",
            format_duration(min),
            format_duration(max)
        ),
    })
}

fn render(title: &str, phases: &[Phase]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{title}");
    let _ = writeln!(
        out,
        "gateway = time inside S3 calls, summed (overlapping calls can exceed wall)\n"
    );
    let _ = writeln!(
        out,
        "{:<36} {:>9} {:>9} {:>5} {:>6} {:>10}  detail",
        "phase", "wall", "gateway", "LIST", "GET", "GET bytes"
    );
    for phase in phases {
        let _ = writeln!(
            out,
            "{:<36} {:>9} {:>9} {:>5} {:>6} {:>10}  {}",
            phase.name,
            format_duration(phase.wall),
            format_duration(phase.gateway.busy()),
            phase.gateway.list.calls + phase.gateway.list_page.calls,
            phase.gateway.get.calls,
            format_bytes(phase.gateway.get.bytes),
            phase.detail
        );
    }
    let _ = writeln!(
        out,
        "\nA new session's first recall waits for: store build + cold sync.\n\
         A later recall, once the refresh window lapses, pays the refresh probe,\n\
         plus a full re-sync when a teammate has written since."
    );
    out
}

fn format_duration(duration: Duration) -> String {
    let micros = duration.as_micros();
    if micros < 1_000 {
        format!("{micros}us")
    } else if micros < 1_000_000 {
        format!("{}ms", micros / 1_000)
    } else {
        format!("{:.2}s", duration.as_secs_f64())
    }
}

#[expect(
    clippy::cast_precision_loss,
    reason = "a human-readable size with one decimal; precision past 2^52 bytes is irrelevant"
)]
fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1_024;
    const MIB: u64 = KIB * 1_024;
    if bytes < KIB {
        format!("{bytes}B")
    } else if bytes < MIB {
        format!("{:.1}KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{:.1}MiB", bytes as f64 / MIB as f64)
    }
}

/// Write the report to stdout. The workspace denies the `print!` family, and
/// `write_all` is not one of them (the same approach `brief` takes). A broken
/// pipe must not turn a finished measurement into an error.
pub(crate) fn write_stdout(report: &str) {
    use std::io::Write;
    let _ = std::io::stdout().write_all(report.as_bytes());
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup but still assert on outcomes"
    )]

    use std::collections::{BTreeMap, BTreeSet};

    use hippius_mem_core::{
        HashEmbedder, InMemoryIndex, MemoryBlobStore, NetworkPrefix, NoopAnchor, NoteType,
        RememberInput, RepoScope, SecretKey, Signer, Sr25519Signer,
    };

    use super::*;

    const TEAM: &str = "profile-team";
    const TEAM_KEY: [u8; 32] = [7_u8; 32];
    const NOTES: usize = 12;

    fn store_over(blob: Arc<dyn BlobStore>, seed: &[u8; 32]) -> anyhow::Result<MemoryStore> {
        let signer: Arc<dyn Signer> = Arc::new(Sr25519Signer::from_seed_with_prefix(
            seed,
            NetworkPrefix::HIPPIUS,
        )?);
        Ok(MemoryStore::new(
            blob.clone(),
            Arc::new(InMemoryIndex::new(Arc::new(HashEmbedder::default()))),
            OpLogStore::new(blob),
            Arc::new(NoopAnchor),
            signer,
            BTreeMap::from([(0_u64, SecretKey::from_bytes(TEAM_KEY))]),
            0,
            TEAM.to_owned(),
            4,
        ))
    }

    /// The corpus author's seed; profiling as it reproduces the author retry.
    const AUTHOR: [u8; 32] = [3_u8; 32];
    /// An identity that never wrote.
    const READER: [u8; 32] = [5_u8; 32];

    /// A bucket holding `NOTES` anchored notes and NO checkpoint, so a profiled
    /// cold sync full-replays and then tries to write one: the write the
    /// read-only layer exists to refuse.
    async fn seeded_bucket() -> anyhow::Result<Arc<dyn BlobStore>> {
        let bucket: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::default());
        let writer = store_over(bucket.clone(), &AUTHOR)?;
        for i in 0..NOTES {
            writer
                .remember(RememberInput {
                    force: true,
                    note_type: NoteType::Decision,
                    repo: RepoScope::Global,
                    tags: BTreeSet::new(),
                    summary: format!(
                        "decisions {i} about gotchas and conventions for this repository"
                    ),
                    body: format!("body {i}"),
                })
                .await?;
        }
        writer.flush_anchors().await?;
        Ok(bucket)
    }

    /// Every object in `bucket`, key and bytes.
    async fn contents(bucket: &Arc<dyn BlobStore>) -> anyhow::Result<Vec<(String, Vec<u8>)>> {
        let mut all = Vec::new();
        for key in bucket.list("").await? {
            let bytes = bucket.get(&key).await?;
            all.push((key, bytes));
        }
        Ok(all)
    }

    /// Profile `bucket` as `seed` through a read-only meter.
    async fn profile_as(
        bucket: &Arc<dyn BlobStore>,
        seed: &[u8; 32],
    ) -> anyhow::Result<Vec<Phase>> {
        let meter = Arc::new(InstrumentedBlobStore::read_only(bucket.clone()));
        let blob: Arc<dyn BlobStore> = meter.clone();
        let store = store_over(blob.clone(), seed)?;
        let target = Target {
            store: &store,
            blob: &blob,
            meter: &meter,
            team: TEAM,
            repo: None,
        };
        measure(&target).await
    }

    #[tokio::test]
    async fn measures_every_phase_and_refuses_the_checkpoint_write() -> anyhow::Result<()> {
        let bucket = seeded_bucket().await?;
        let before = contents(&bucket).await?;

        let phases = profile_as(&bucket, &READER).await?;

        let names: Vec<&str> = phases.iter().map(|phase| phase.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "sync, cold (a new session)",
                "refresh probe (heads)",
                "op count (backstop, every 5 min)",
                "op-log read + verify (warm cache)",
                "checkpoint load (re-sync path)",
                "re-sync, no new ops (refresh path)",
                "recall (median of 5)",
            ]
        );
        let cold = &phases[0];
        assert!(
            cold.gateway.put.calls > 0,
            "the cold sync must have attempted its checkpoint write"
        );
        assert_eq!(
            cold.detail,
            format!("{NOTES} notes indexed; checkpoint write refused (read-only)")
        );
        assert_eq!(
            phases[4].detail, "no checkpoint: a cold sync full-replays",
            "the refused write left no checkpoint behind"
        );
        assert!(phases[1].detail.starts_with("1 author heads"));
        assert!(
            phases[3].detail.ends_with("1 authors, all with a head"),
            "{}",
            phases[3].detail
        );
        assert!(phases[6].detail.ends_with("10 pointers"));
        assert_eq!(
            contents(&bucket).await?,
            before,
            "profiling must leave every object in the bucket untouched"
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_authors_cold_sync_costs_the_same_round_trips_as_a_readers() -> anyhow::Result<()> {
        let bucket = seeded_bucket().await?;

        let as_author = profile_as(&bucket, &AUTHOR).await?;
        let as_reader = profile_as(&bucket, &READER).await?;

        assert_eq!(
            (
                as_author[0].gateway.list.calls,
                as_author[0].gateway.list_page.calls
            ),
            (
                as_reader[0].gateway.list.calls,
                as_reader[0].gateway.list_page.calls
            ),
            "an author's cold sync must not re-run its pass"
        );
        assert!(
            !as_author[0].detail.contains("re-ran"),
            "{}",
            as_author[0].detail
        );
        Ok(())
    }

    #[test]
    fn a_cold_sync_with_extra_lists_is_flagged_as_re_run() {
        let phase = |lists: u64| Phase {
            name: "sync".to_owned(),
            wall: Duration::ZERO,
            gateway: BlobStats {
                list: hippius_mem_core::OpStats {
                    calls: lists,
                    ..hippius_mem_core::OpStats::default()
                },
                ..BlobStats::default()
            },
            detail: "3 notes indexed".to_owned(),
        };

        let re_run = annotate_cold_sync(phase(6), &phase(3));
        let single = annotate_cold_sync(phase(3), &phase(3));
        let with_heads = annotate_cold_sync(phase(4), &phase(3));
        assert_eq!(with_heads.detail, "3 notes indexed");

        assert_eq!(
            re_run.detail,
            "3 notes indexed; re-ran its pass (install stamp moved)"
        );
        assert_eq!(single.detail, "3 notes indexed");
    }

    #[tokio::test]
    async fn an_author_without_a_head_is_reported() -> anyhow::Result<()> {
        // The quiet refresh probe cannot see a head-less writer, so profile must
        // name one rather than let its writes look merely slow to appear.
        let bucket = seeded_bucket().await?;
        for key in bucket.list(&format!("{TEAM}/_heads/")).await? {
            bucket.delete(&key).await?;
        }

        let ops = OpLogStore::new(bucket.clone()).read_all(TEAM).await?;
        let heads = read_heads(&bucket, TEAM).await?;

        assert_eq!(
            headless_authors(&ops, &heads),
            format!("1 authors, 1 without a head (their newest op: lamport {NOTES})")
        );
        Ok(())
    }

    #[tokio::test]
    async fn rejects_arguments() {
        let result = run(&["--fast".to_owned()]).await;
        let message = result.err().map(|err| err.to_string()).unwrap_or_default();
        assert!(
            message.contains("unknown profile argument `--fast`"),
            "{message}"
        );

        // `--bogus -h` rejects `--bogus` instead of pre-scanning `-h` and printing help.
        let bogus_then_help = run(&["--bogus=SECRET_PROF".to_owned(), "-h".to_owned()]).await;
        let msg = bogus_then_help
            .err()
            .map(|err| err.to_string())
            .unwrap_or_default();
        assert!(msg.contains("--bogus"), "{msg}");
        assert!(!msg.contains("SECRET_PROF"), "{msg}");
    }

    #[test]
    fn durations_pick_a_readable_unit() {
        assert_eq!(format_duration(Duration::from_micros(250)), "250us");
        assert_eq!(format_duration(Duration::from_millis(42)), "42ms");
        assert_eq!(format_duration(Duration::from_millis(12_345)), "12.35s");
    }

    #[test]
    fn bytes_pick_a_readable_unit() {
        assert_eq!(format_bytes(512), "512B");
        assert_eq!(format_bytes(1_536), "1.5KiB");
        assert_eq!(format_bytes(25 * 1_024 * 1_024), "25.0MiB");
    }

    #[test]
    fn render_prints_one_row_per_phase() {
        let phases = [Phase {
            name: "op-log read + verify".to_owned(),
            wall: Duration::from_millis(1_500),
            gateway: BlobStats::default(),
            detail: "7 ops verified".to_owned(),
        }];

        let table = render("title", &phases);

        let row = table
            .lines()
            .find(|line| line.starts_with("op-log read + verify"))
            .unwrap_or_default();
        assert!(row.contains("1.50s"), "{row}");
        assert!(row.ends_with("7 ops verified"), "{row}");
    }
}
