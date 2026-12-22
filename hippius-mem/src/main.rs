#![forbid(unsafe_code)]
//! Hippius Memory MCP server binary entry point.
//!
//! Serves the twelve memory tools (`remember` / `recall` / `get` / `brief` / `refresh` /
//! `forget` / `redact` / `link` / `edit` / `history` / `reconcile` / `taste`) over stdio
//! (bare invocation) or loopback streamable HTTP (`hippius-mem serve`), backed by
//! the real S3-backed [`MemoryStore`](hippius_mem_core::MemoryStore) built from configuration (a TOML file
//! and/or `HIPPIUS_MEM_*` environment variables). It also dispatches the
//! `quickstart` zero-decision local trial onboarding subcommand, the `doctor`
//! bundle-validation subcommand, the `publish-membership` team-admin
//! subcommand, the `init`/`install` agent-provisioning subcommands (and,
//! under the `console` feature, `mint-token`/`invite`) before falling through
//! to serving.
//! Diagnostics go to stderr via `tracing` so stdout stays a clean MCP protocol
//! channel.

mod admin;
mod admin_roster;
mod brief;
mod bundle;
#[cfg(feature = "http-mcp")]
mod call;
mod cli;
mod config;
mod config_write;
// The loopback listeners' connection limits, shared by the `serve` daemon
// and the dashboard. The file stays beside the daemon that introduced it.
#[cfg(any(feature = "http-mcp", feature = "dashboard"))]
#[path = "http_mcp/conn.rs"]
mod conn;
#[cfg(feature = "http-mcp")]
mod daemon_client;
#[cfg(feature = "dashboard")]
mod dashboard;
mod doctor;
mod eval;
mod garden;
mod gc;
mod hook_cmd;
#[cfg(feature = "http-mcp")]
mod http_mcp;
#[cfg(feature = "import")]
mod import;
#[cfg(feature = "console")]
mod invite;
mod join_bundle;
mod labels;
mod logging;
#[cfg(feature = "console")]
mod mint;
#[cfg(feature = "http-mcp")]
mod path_notes;
mod profile;
mod quickstart;
mod rekey_cmd;
mod report;
mod resolver;
mod secret_token;
mod self_update;
mod setup;
mod setup_cmd;
mod status;
#[cfg(feature = "http-mcp")]
mod stdio_proxy;
#[cfg(feature = "http-mcp")]
mod taste_check;
#[cfg(feature = "http-mcp")]
mod taste_cmd;
#[cfg(feature = "http-mcp")]
mod taste_import;
mod team_cmd;
mod upgrade;
mod verify_history;

use std::sync::Arc;

use anyhow::Context;
use hippius_mem::server::{MemoryServer, WriteRoleGuard};
use hippius_mem_core::{KeyProbe, MemoryStore, TeamKeyCheck};
use rmcp::ServiceExt;
use rmcp::transport::stdio;

use crate::config::{Config, TeamProfile, VaultLock, VaultLockAttempt};
use crate::resolver::GitRemoteReader;

/// Operator-facing subcommand listing, printed for `--help` and echoed when an
/// unknown subcommand is rejected. Feature-gated subcommands are listed
/// unconditionally: naming one that is not compiled in already bails with the
/// exact `--features` flag to rebuild with, which is better guidance than
/// hiding it.
const USAGE: &str = "\
hippius-mem — shared, encrypted, verifiable team memory (MCP server)

Usage:
  hippius-mem                          start the MCP stdio server (requires config)
  hippius-mem serve [--port <n>] [--token-file <path>]
                                       start the loopback streamable-HTTP MCP daemon
                                       so N agent sessions share one process
                                       (--features http-mcp)
  hippius-mem status [--json]          inspect local config, teams, detected/wired
                                       agents, repo hooks, and exact next steps
  hippius-mem setup [--web | --solo | --invite <file|->] [--agent <list> | --all-detected]
                    [--init] [--json]  guided onboarding & secret-safe browser handoff
  hippius-mem team <list|create|join|invite|members|add-member|remove-member|label|route>
                                       unified team & member management (--json supported)
  hippius-mem quickstart [--team <name>] [--no-wire]
                                       zero-decision solo trial: writes a local
                                       (no-gateway) trial vault config, probes it
                                       with doctor, and wires Claude Code (skip
                                       wiring with --no-wire); refuses if a
                                       config already exists
  hippius-mem upgrade --bucket <name> --access-key-id <id>
                      [--team <name>] [--endpoint <url>]
                                       flip a quickstart trial vault to a paid Hippius
                                       bucket: probes the destination, copies every
                                       object, then rewrites the config to storage =
                                       \"s3\" (the S3 secret is prompted on the
                                       terminal, or read from stdin, never argv)
  hippius-mem init                     provision this repo (CLAUDE.md, AGENTS.md, hooks)
  hippius-mem install [--agent <name[,name...]>] [--all-detected]
                                       [--hermes-home <path>] [--hermes-profile <name>]
                                       [--hermes-all-profiles]
                                       user-global MCP registration (Hermes: a
                                       memory-provider plugin). Requires --agent or
                                       --all-detected (TTY prompt otherwise). Does
                                       not install the binary — scripts/install.sh
                                       or cargo install does that
  hippius-mem doctor [--offline] [--strict] [--json]
                                       validate the local setup bundle
  hippius-mem brief [--tokens N] [--repo <name>]
                                       print the SessionStart digest of team memory
  hippius-mem report [--since <7d|Nd|Nw>] [--json]
                                       render the team ROI digest to stdout: reused
                                       notes (all-time), then windowed activity
                                       (default window: 7d)
  hippius-mem garden [--json]          list what needs attention: notes per scope,
                                       replaced notes still live, open
                                       contradictions, likely duplicates, stale
                                       notes; read-only
  hippius-mem gc [--dry-run] [--grace-hours N] [--json]
                                       reclaim orphaned note-ciphertext blobs left
                                       by a cancelled or crashed write (default
                                       grace: 24h)
  hippius-mem profile [--json]         time each cold-start phase (store build,
                                       op-log read, checkpoint load, cold sync and
                                       re-sync, recall) against the bound team's bucket;
                                       read-only, never writes to the bucket
  hippius-mem eval [--sample N] [--json]
                                       measure recall quality on the bound team's
                                       vault: where a note ranks for a sentence from
                                       its own body, and what off-topic queries
                                       return; read-only
  hippius-mem recall <text> [--repo <name>] [--k <n>] [--type <note_type>] [--tag <tag>]...
                     [--author <ss58>] [--since <YYYY-MM-DD>] [--until <YYYY-MM-DD>]
  hippius-mem get <mem_id>...
  hippius-mem remember --type <t> --summary <s> [--body <b>] [--repo <name>]
                       [--tag <tag>]... [--force]
  hippius-mem call <tool> [<json> | -]
                                       the memory tools from a command line, as
                                       JSON, through the serve daemon; `call`
                                       reaches all twelve; each takes [--port <n>]
                                       [--token-file <path>] (--features http-mcp)
  hippius-mem self-update [--check [--json] | --rollback | --version <x.y.z> [--allow-downgrade]]
                                       install the latest signed release in place
                                       of this binary (installer installs only)
  hippius-mem hook <run|supports|list> [<name>]
                                       run a hook that ships inside this binary;
                                       called by the shims `init` writes into
                                       .claude/hooks/, so a newer binary upgrades
                                       every repository's hooks
  hippius-mem verify-history <file | ->
                                       check the anchor proofs in a saved `history`
                                       result; offline, needs no config
  hippius-mem path-notes --repo-root <dir> --file <path>
                                       print the notes tagged `path:` for a file,
                                       for the edit hook; takes [--port <n>]
                                       [--token-file <path>] (--features http-mcp)
  hippius-mem taste <list|get|append|remove|set|consolidate|proposals|accept|deny|
                     repudiate|adopt|for-file|import|check> ...
                                       manage coding-taste profiles per language or
                                       category through the serve daemon; non-owners'
                                       writes become proposals the owner accepts or
                                       denies; `import` lifts rules out of CLAUDE.md
                                       and other rule files, `check` prints a review
                                       packet for the changed files; see
                                       `hippius-mem taste --help`
                                       (--features http-mcp)
  hippius-mem join [--replace-key | --bundle [<path|->] [--orgs <host/org,...>]]
                                       join a team: consume a founder's invite bundle
                                       (writes the local config and publishes this
                                       machine's member key using author_seed_hex when
                                       none is published yet); `--bundle` with no path
                                       prompts on the terminal — just paste the bundle,
                                       then Ctrl-D on an empty line (easiest); a piped
                                       stdin reads to EOF like `--bundle -`; bare `join`
                                       publishes this machine's member key using
                                       author_seed_hex (no mnemonic needed) or keeps a
                                       matching published key; `--replace-key` (bare
                                       `join` only) explicitly replaces a different
                                       published member key
  hippius-mem provision [--no-recovery | --rotate-recovery [--force]] [--require-hybrid]
                        [--accept-rekey <ss58>]... [--retire-v2 | --retire-classical]
                        [--roster-code <code|none>]
                                       founder: wrap the team key to published member
                                       keys, and ensure a recovery key is active
                                       (preserves an existing one unless --rotate-recovery;
                                       --force with --rotate-recovery skips unsafe wraps;
                                       --accept-rekey <ss58> accepts a member's new keys;
                                       --retire-v2 retires the oldest key-wrap format;
                                       --retire-classical retires key wraps and rekey
                                       records with no post-quantum signature)
  hippius-mem recover [--force] [--roster-code <code|none>]
                                       recover the team through its recovery key when
                                       the founder key is lost (prompts for the seed on
                                       the terminal or stdin; never accepted via argv)
  hippius-mem members                  print the founder-signed membership
  hippius-mem publish-membership --members <ss58,...> [--roster-code <code|none>]
                                       founder: publish the signed membership manifest
  hippius-mem rotate [--members <ss58,...>] [--roster-code <code|none>]
                                       founder: rotate the team key to a new epoch
                                       (--members publishes a shrunk membership first)
  hippius-mem remove <ss58> [--roster-code <code|none>]
                                       founder: revoke <ss58>'s S3 sub-token in the
                                       console first, then publish the roster without
                                       them and rotate the team key
  hippius-mem admin quarantine [--json | --remove <object-key> [--yes]]
                                       inspect a persistent op-log quarantine (fork
                                       vs gap, per dropped op), or delete ONE
                                       fork-losing op object behind safety rails;
                                       --remove without --yes prints the plan only
                                       (dry-run)
  hippius-mem admin resign-anchors     re-sign this author's own legacy (unsigned)
                                       anchor records in place so reconcile's
                                       unsigned_anchor_records gauge can reach 0;
                                       every member runs it, then
                                       require_signed_anchors is safe to enable
  hippius-mem admin share-epoch-keys [--roster-code <code|none>]
                                       member: give the founder the keys of epochs it
                                       holds no wrap of; the founder's next
                                       `provision` loads them
  hippius-mem admin rekey [--status [--json] | --finish [--confirm]]
                          [--roster-code <code|none>]
                                       founder: move every note to a fresh epoch
                                       whose wraps are all hybrid, then (--finish
                                       --confirm) delete the older epochs' wraps
                                       and blobs; --status shows what is left
  hippius-mem admin reseal             member: re-seal your own notes under the
                                       rekey target (also runs on server start)
  hippius-mem admin repair-lifecycle --member <ss58> [--note <mem_id>]...
                                       list the notes a removed member's `forget`
                                       or `redact` would hide again; --note
                                       re-issues it under your key, and for a
                                       redact deletes the content for good
  hippius-mem admin roster show [--json] | confirm <code|none> | restore [--yes]
                                       | reset --yes
                                       inspect, confirm, restore, or reset this
                                       machine's confirmed team roster state
  hippius-mem admin keycheck publish [--replace]
                                       publish the team-key check for every epoch
                                       this machine holds a key for, so a wrong key
                                       is refused; --replace overwrites a wrong or
                                       unusable check
  hippius-mem mint-token --bucket <name> [--name <label>] [--out <path>]
                                       mint a gateway sub-token   (--features console)
  hippius-mem invite [--name <label>] [--team <profile>]
                                       founder: mint a teammate's sub-token and print
                                       the paste-ready invite bundle (--features console)
  hippius-mem dashboard [...]          serve the loopback browse UI (--features dashboard)
  hippius-mem import claude-mem [...]  import a claude-mem SQLite store (--features import)

Options vary by command: hippius-mem <command> --help
";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    hippius_mem::update_notice::note_running_binary();
    // Logs MUST go to stderr: stdout carries the MCP stdio protocol and any
    // stray byte there corrupts the channel.
    logging::init_stderr()?;

    // Before any TLS client exists: aws-lc-rs with hybrid post-quantum key
    // exchange first, so the model download (ureq) and chain RPC (jsonrpsee) do
    // not fall back to ring's classical-only groups. See `hippius_mem_core::tls`.
    hippius_mem_core::install_default_tls_provider();

    // Subcommands are one-shot CLI flows, not the server: dispatch them before
    // loading server config and exit. `publish-membership` still loads config
    // (it builds the store); `mint-token` does not.
    let args: Vec<String> = std::env::args().collect();
    let subcommand = args.get(1).map(String::as_str);

    if let Some(sub) = subcommand
        && let Some(result) = dispatch_console(sub, &args[2..]).await
    {
        return result;
    }

    // The `dashboard` subcommand serves the loopback browse/search UI. Gated the
    // same way as `mint-token`: without the feature the axum stack is not compiled
    // in, so bail loudly rather than fall through to the MCP stdio server.
    #[cfg(feature = "dashboard")]
    if subcommand == Some("dashboard") {
        return dashboard::run(&args[2..]).await;
    }
    #[cfg(not(feature = "dashboard"))]
    if subcommand == Some("dashboard") {
        return cli::not_built_in("dashboard", "dashboard", &args[2..]);
    }

    // Loopback streamable-HTTP MCP daemon. Gated like `dashboard`: without
    // the feature axum + rmcp's HTTP transport are not compiled in.
    #[cfg(feature = "http-mcp")]
    if subcommand == Some("serve") {
        return run_http_serve(&args[2..]).await;
    }
    #[cfg(not(feature = "http-mcp"))]
    if subcommand == Some("serve") {
        return cli::not_built_in("serve", "http-mcp", &args[2..]);
    }

    // The `import` subcommand lifts a local claude-mem SQLite store into shared
    // team memory. Gated like `dashboard`/`console`: without the feature SQLite is
    // not linked, so bail loudly rather than fall through to the stdio server.
    #[cfg(feature = "import")]
    if subcommand == Some("import") {
        return import::run(&args[2..]).await;
    }
    #[cfg(not(feature = "import"))]
    if subcommand == Some("import") {
        return cli::not_built_in("import", "import", &args[2..]);
    }

    if let Some(sub) = subcommand
        && let Some(result) = dispatch_admin(sub, &args[2..]).await
    {
        return result;
    }

    // `quickstart`/`upgrade`/`doctor`/`brief`/`report`/`gc`: unconditional,
    // config-optional one-shot subcommands sharing one signature — see
    // `dispatch_one_shot` for why each is placed here.
    if let Some(sub) = subcommand
        && let Some(result) = dispatch_one_shot(sub, &args[2..]).await
    {
        return result;
    }

    // `status` is synchronous, read-only, and config-optional — the first
    // command coding agents run to detect machine & repo state.
    if subcommand == Some("status") {
        return status::run(&args[2..]);
    }
    if subcommand == Some("setup") {
        return setup_cmd::run(&args[2..]).await;
    }
    if subcommand == Some("team") {
        return team_cmd::run(&args[2..]).await;
    }

    // `init`/`install` provision Claude Code (mandates block, hooks, MCP entry).
    // They only touch the filesystem, so they run synchronously and exit before
    // the async store boot below — no config or S3 credentials required.
    if subcommand == Some("init") {
        return setup::init(&args[2..]);
    }
    if subcommand == Some("install") {
        return setup::install(&args[2..]);
    }

    // Any argument left over is a help request or a typo, and falling through to
    // the server is the worst answer to both: `--help` would boot a silent stdio
    // loop that looks hung, and a misspelled subcommand would start the server
    // (or error about config) instead of saying "unknown subcommand". Only a
    // BARE `hippius-mem` starts the MCP stdio server.
    if let Some(arg) = subcommand {
        // Direct handle writes: operator-facing output, and the workspace
        // denies the `print!` family (stdout normally carries the protocol).
        use std::io::Write;

        if arg == "help" || arg == "--help" || arg == "-h" {
            let _ = std::io::stdout().write_all(USAGE.as_bytes());
            return Ok(());
        }
        if arg == "--version" || arg == "-V" || arg == "version" {
            let _ = writeln!(
                std::io::stdout(),
                "hippius-mem {}",
                env!("CARGO_PKG_VERSION")
            );
            return Ok(());
        }

        anyhow::bail!(
            "unknown subcommand `{}`\n\n{USAGE}",
            cli::scrub_flag_value(arg)
        );
    }

    run_stdio_serve().await
}

/// Bare `hippius-mem`: resolve the launch repository's team profile, proxy
/// through the shared loopback daemon when available, and otherwise boot an
/// in-process store and serve MCP over stdio.
async fn run_stdio_serve() -> anyhow::Result<()> {
    let cfg = Config::from_env_and_file().context(crate::config::CONFIG_LOAD_HELP)?;
    let (profile, launch_repo) = resolve_profile(&cfg)?;
    let provisioning_nudge = compute_provisioning_nudge(&cfg);

    #[cfg(feature = "http-mcp")]
    if let Some(proxy) = stdio_proxy::try_connect(
        &profile,
        launch_repo.clone(),
        provisioning_nudge.clone(),
        cfg.mcp_redact,
    )
    .await
    {
        let service = proxy.serve(stdio()).await?;
        let code = tokio::select! {
            waited = service.waiting() => match waited {
                Ok(_) => 0,
                Err(err) => {
                    tracing::warn!(error = %err, "the proxied stdio session ended with an error");
                    1
                }
            },
            () = terminated() => 0,
        };
        // Exit now rather than return: dropping the runtime would wait for
        // a proxied call still blocked on the daemon (up to its 150 s read
        // timeout) after the client has gone. The daemon runs each call in
        // its own task, so the call itself still completes there.
        exit_process(code);
    }

    let store = Arc::new(profile.build_store(&cfg).await?);
    let runtime =
        boot_profile_server(&cfg, store, profile, launch_repo, false, provisioning_nudge)?;
    let service = runtime.server.clone().serve(stdio()).await?;
    // The transport ending (the client closed stdin) or SIGTERM ends the
    // session. Either way, anchor the ops still buffered below the batch
    // threshold: they live only in this process, and nothing else anchors them
    // until a later session's own exit picks them up. A SIGKILL skips this.
    let signalled = tokio::select! {
        waited = service.waiting() => {
            waited?;
            false
        }
        () = terminated() => true,
    };
    flush_until_signal(&runtime.server).await;
    if signalled {
        exit_after_signal();
    }
    Ok(())
}

/// End the process after a signal ended the stdio session and its exit flush
/// ran.
///
/// Returning from `main` would not end it: dropping the Tokio runtime waits for
/// every blocking task, and the stdio transport reads stdin on one that returns
/// only when the client closes stdin. The handlers [`terminated`] installed
/// replace the signal's default action, so a second signal does nothing
/// either. Nothing is left to run: the session's last ops are anchored, the
/// transport stopped serving when the signal arrived, and the writer lock is
/// a file lock the kernel releases on exit.
///
/// The stdio proxy ends this way after every session, signalled or not: it
/// holds no state, and a call it forwarded may still be blocked on the daemon.
fn exit_after_signal() -> ! {
    exit_process(0)
}

/// [`exit_after_signal`] with an exit code: the stdio proxy exits 1 when its
/// session ended on a transport error.
#[expect(
    clippy::exit,
    reason = "the runtime cannot shut down while stdin is open; see `exit_after_signal`"
)]
fn exit_process(code: i32) -> ! {
    std::process::exit(code)
}

/// Run [`MemoryServer::flush_on_exit`] until it ends or the process receives
/// SIGTERM or Ctrl-C, for both `serve` paths.
///
/// A flush that anchors on chain has no time bound, since one cancelled after
/// submission can land on chain with no record of it. A signal during the
/// flush ends it, so an operator can still stop a session whose chain node
/// hangs: the session's earlier [`terminated`] installed the SIGTERM and
/// Ctrl-C handlers, and Tokio keeps them for the life of the process, so a
/// signal no longer ends the process by itself.
async fn flush_until_signal(server: &MemoryServer) {
    tokio::select! {
        () = server.flush_on_exit() => {}
        () = terminated() => tracing::warn!(
            "stopped anchoring the session's last ops at exit on a signal; the next session \
             anchors them"
        ),
    }
}

/// Resolves when the process receives SIGTERM (or Ctrl-C), the signals a
/// supervisor or a client sends to end a session.
async fn terminated() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let Ok(mut term) = signal(SignalKind::terminate()) else {
            // No SIGTERM handler could be installed: wait for Ctrl-C alone.
            let _ = tokio::signal::ctrl_c().await;
            return;
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// One booted MCP server plus the local-vault flocks it must hold for life.
struct ServeRuntime {
    server: MemoryServer,
    /// Held, never read: dropping this releases the trial-vault flocks.
    _vault_binding: Option<ServeVaultBinding>,
}

/// Wire vault locks, background warmup, repo scope, and read-only re-contest
/// around an already-constructed `store` for `profile`.
///
/// Shared by standalone stdio `hippius-mem` and every team profile hosted by
/// `hippius-mem serve`.
fn boot_profile_server(
    cfg: &Config,
    store: Arc<MemoryStore>,
    profile: TeamProfile,
    launch_repo: Option<String>,
    shared_http: bool,
    provisioning_nudge: Option<String>,
) -> anyhow::Result<ServeRuntime> {
    // Acquire the local trial vault's advisory locks for `serve`'s WHOLE
    // process lifetime (the N-reader-1-writer split): the shared liveness lock
    // is what lets `hippius-mem upgrade` detect a live session — reader or
    // writer — and refuse to migrate a moving target, and the exclusive writer
    // lock decides whether THIS session STARTS with the write role or serves
    // read-only until it wins a re-contest (see `with_read_only_vault` below
    // and `write_role_contest`). This is a `serve`-ONLY step — deliberately not
    // folded into `resolve_and_build_store` — because the one-shot commands
    // sharing that helper must NOT hold the exclusive writer lock: the op-log
    // is a concurrent multi-writer design (ops are distinct, lamport-ordered
    // objects), `gc`'s deletes are idempotent best-effort housekeeping, and
    // those commands are transient. `vault_binding` is kept bound (not
    // `let _ = `, which would drop — and so release — the flocks immediately)
    // so they stay held for the rest of `main`, until process exit releases
    // them.
    let vault_binding = acquire_serve_vault_lock(&profile)?;

    // Warm the index in the BACKGROUND so the MCP handshake is answered
    // immediately. A cold replay of a large op-log takes tens of seconds (S3
    // round-trips + embedding); doing it inline here delayed `serve` past the
    // client's connection timeout, so the server appeared to "fail to connect".
    // Index reads (`recall`/`get`) await this one warmup via the readiness
    // channel; writes, `history`, and `reconcile` are unaffected. Every slow
    // startup I/O — epoch bootstrap and the sync — moves into the background
    // warmup; both are best-effort and non-fatal exactly as the inline versions
    // were.
    let (warm_tx, warm_rx) = tokio::sync::watch::channel(false);
    let warmup_store = Arc::clone(&store);
    let warmup_profile = profile.clone();
    let max_epoch = cfg.max_epoch;

    tokio::spawn(async move {
        // Best-effort: load the epoch key-ring this member can unwrap (from
        // `HIPPIUS_MEM_MNEMONIC` when set, otherwise `author_seed_hex`) so
        // `hippius-mem serve` and stdio automatically read and write rotated
        // epochs with zero mnemonic required.
        admin::bootstrap_epochs_for_profile(&warmup_store, &warmup_profile, max_epoch).await;
        // Best-effort: add the ML-KEM-768 key to this member's published
        // member key if a release before hybrid wraps published it, so the
        // founder's next rotation seals this member a hybrid wrap.
        admin::upgrade_member_key_for_profile(&warmup_store, &warmup_profile).await;
        admin::warn_if_member_keys_not_committed(&warmup_store, &warmup_profile).await;

        // Replay the shared op-log so this machine is aware of teammates' notes. A
        // fresh/empty bucket or a transient read error must not stop serving
        // (`refresh` syncs later); the signal below fires regardless of outcome.
        //
        // `sync_recording_watermark` (below) does the same replay a bare `sync`
        // would, but ALSO records the op-count watermark this replay converged
        // to, so the first post-warmup read's `refresh_if_stale` skips repeating
        // this EXPENSIVE full sync when nothing changed — a bare `sync` here
        // left that watermark unset, so the first post-warmup read always paid
        // a second full sync purely to establish it, doubling cold-start
        // latency (session-start recalls are hook-mandated). The recorded
        // watermark is captured BEFORE this replay runs, not after, so it can
        // never claim a tip AHEAD of what the replay actually converged; the
        // first post-warmup read still pays one cheap op-log listing probe
        // (never skipped), which is what notices — and syncs in — any write
        // that lands between this call and that read. See
        // `sync_recording_watermark`'s doc for the full reasoning.
        match warmup_store.sync_recording_watermark().await {
            Ok(count) => tracing::info!(count, "synced index from op-log (warmup)"),
            Err(err) => {
                tracing::warn!(error = %err, "op-log warmup sync failed; serving with whatever is indexed");
            }
        }

        // Best-effort, and independent of the mnemonic gate above (listing the
        // `_keys/` prefix needs no identity): warn when the founder provisioned
        // an epoch this process holds no key for, whose writes are then refused.
        admin::warn_if_epoch_superseded(&warmup_store).await;

        // Compare this machine's team key with the team's published key check.
        // Before `warm_tx`, so no write runs ahead of the verdict. A mismatch
        // keeps serving reads (they are empty under a wrong key anyway) and every
        // write then fails with the error, which reaches the agent in the tool
        // result rather than only this log. Never publishes: see the core
        // `keycheck` module docs for who may.
        // A member that joined from an invite (no configured team key) and
        // that no wrap has reached yet, even after the warmup sync retried:
        // say so once; every write returns the same message to the agent, and
        // the key check below has no key to check.
        let pending = warmup_store.awaiting_provision();
        if pending {
            tracing::warn!(
                "{}",
                hippius_mem_core::MemError::AwaitingProvision {
                    team: warmup_store.team().to_owned(),
                    member: warmup_store.author().as_str().to_owned(),
                }
            );
        }
        let key_check = if pending {
            None
        } else {
            Some(warmup_store.check_team_key().await)
        };
        if let Some(key_check) = key_check {
            match key_check {
                Ok(TeamKeyCheck::Mismatch) => tracing::error!(
                    "this machine's team key is not the team's key: writes are refused until \
                 team_key_hex (or HIPPIUS_MEM_TEAM_KEY_HEX, when set) holds the right key; run \
                 `hippius-mem doctor` to confirm the fix"
                ),
                Ok(TeamKeyCheck::Matches) => {
                    tracing::info!("team key matches the team's key check");
                }
                Ok(TeamKeyCheck::Unpublished {
                    probe: Some(KeyProbe::FailsToOpen),
                }) => tracing::error!(
                    "this machine's team key opens fewer than half of the team's oldest notes it \
                 tried, so it is probably not the team's key; writes are not refused, because \
                 the team has published no key check. Fix team_key_hex (or \
                 HIPPIUS_MEM_TEAM_KEY_HEX) if it is wrong; if it is right, run `hippius-mem \
                 admin keycheck publish` so a wrong key is refused from then on"
                ),
                Ok(TeamKeyCheck::Unpublished { probe }) => tracing::warn!(
                    ?probe,
                    "the team has published no key check for this epoch, so a wrong team key \
                 would not be refused; ask the founder to run `hippius-mem admin keycheck \
                 publish` from their machine (a member's typo would lock the team out)"
                ),
                Err(err) => tracing::warn!(error = %err, "could not check the team key at boot"),
            }
        }

        // Signal "warmup attempt done" so waiting reads proceed. A send error
        // means every receiver was dropped (the server already exited) — harmless.
        // On a clean serve exit the runtime drops this still-idempotent task; the
        // op-log persists, so an interrupted warmup simply re-syncs next boot —
        // the same best-effort rationale as the omitted flush-on-shutdown below.
        let _ = warm_tx.send(true);

        // Best-effort, after reads are released: when the founder has started a
        // rekey, re-seal this member's own notes under the current epoch so the
        // old epochs can be deleted. With no rekey, or once the newest one is
        // finished, it only resolves the manifest and reads `_rekey/`: no
        // op-log read.
        rekey_cmd::reseal_own_notes_best_effort(&warmup_store).await;
    });

    // Bind the launch repo on stdio so a recall, brief, or remember without
    // `repo` falls back to it (a default recall must not silently exclude this
    // repo's notes, and a default remember must not land in the team-wide pool).
    // No remote / local-only checkout leaves `launch_repo` None on stdio.
    // The HTTP daemon does NOT bind a default_repo: its cwd is not the client's
    // repo (LaunchAgent starts in `$HOME`), so `with_shared_http` below refuses
    // an omitted `repo` on `recall`, `brief`, and `remember`.
    let mut server = MemoryServer::with_warmup(store, warm_rx);
    // This machine user's own taste for this team, kept beside the other
    // durable per-team state and never written to the bucket.
    if let Some(personal) = crate::config::personal_taste_for(&profile.name) {
        server = server.with_personal_taste(personal);
    }
    if cfg.update_check {
        server = server.with_update_notice();
    }
    if !cfg.mcp_redact {
        server = server.without_redact();
    }
    if shared_http {
        server = server.with_shared_http();
    } else {
        if let Some(repo) = launch_repo {
            server = server.with_default_repo(repo);
        }
        if let Some(nudge) = provisioning_nudge {
            server = server.with_provisioning_nudge(nudge);
        }
    }
    // A binding without the write role means another live session owned the
    // trial vault's writes AT BOOT: serve READ-ONLY — write tools refuse
    // in-band with an actionable message, reads work — instead of the
    // pre-split behavior of refusing to boot at all, which left every
    // concurrent Claude Code session but the first with NO memory and the
    // reason buried in MCP logs. Not read-only for life, though: the server
    // re-contests the role via the closure below on every write attempt, so
    // once the boot-time winner exits, the next write here simply takes the
    // role and succeeds (see `write_role_contest`).
    if vault_binding
        .as_ref()
        .is_some_and(ServeVaultBinding::is_read_only)
    {
        let profile_name = profile.name.clone();
        server = server.with_read_only_vault(profile_name, write_role_contest(profile));
    }

    Ok(ServeRuntime {
        server,
        _vault_binding: vault_binding,
    })
}

/// `hippius-mem serve`: boot every configured team profile sharing one ONNX
/// embedder and listen on loopback streamable HTTP + `/call`/`/path-notes`.
#[cfg(feature = "http-mcp")]
async fn run_http_serve(args: &[String]) -> anyhow::Result<()> {
    // Bind BEFORE booting the stores: an already-running daemon, a typo'd flag,
    // or a foreign occupant of the port must not first pay the ONNX load,
    // contest the trial vault's locks (which would make a concurrent `upgrade`
    // refuse), and kick off an op-log sync.
    let Some(bound) = http_mcp::bind(args).await? else {
        return Ok(());
    };

    // The daemon answers for every repository: the directory it was started in
    // must not choose its config (see `Config::from_env_and_file_for_daemon`).
    let cfg = Config::from_env_and_file_for_daemon().context(crate::config::CONFIG_LOAD_HELP)?;
    let profiles = cfg.all_profiles();
    if profiles.is_empty() {
        anyhow::bail!("`hippius-mem serve` refused: no team profile is configured");
    }
    // Sole catch-all profile gets direct `/mcp` and untagged `/call`/`/path-notes`
    // routing; multi-profile or org-routed configs require `?team=<name>`.
    let default_team = resolver::shared_daemon_profile(&profiles)
        .ok()
        .map(|profile| profile.name.clone());

    let embedder = cfg.build_embedder().await?;
    let mut teams = std::collections::BTreeMap::new();
    let mut runtimes = Vec::with_capacity(profiles.len());
    for profile in profiles {
        tracing::info!(
            profile = %profile.name,
            bucket = %profile.bucket,
            "bound team profile in shared daemon"
        );
        let store = Arc::new(
            profile
                .build_store_with_embedder(&cfg, Arc::clone(&embedder))
                .await?,
        );
        let team_name = profile.name.clone();
        let runtime = boot_profile_server(&cfg, store, profile, None, true, None)?;
        teams.insert(team_name, runtime.server.clone());
        runtimes.push(runtime);
    }

    if cfg.update_check {
        tokio::spawn(self_update::look_up_daily());
    } else {
        self_update::forget_last_lookup();
    }

    let servers = http_mcp::DaemonServers::new(teams, default_team);
    http_mcp::serve(bound, servers, terminated()).await?;
    flush_all_until_signal(&runtimes).await;
    Ok(())
}

/// Flush every team profile hosted by `hippius-mem serve` concurrently so N
/// teams share one 4 s `EXIT_FLUSH_TIMEOUT` window and stay well within
/// launchd's 20 s `ExitTimeOut`.
#[cfg(feature = "http-mcp")]
async fn flush_all_until_signal(runtimes: &[ServeRuntime]) {
    let mut tasks = tokio::task::JoinSet::new();
    for runtime in runtimes {
        let server = runtime.server.clone();
        tasks.spawn(async move {
            server.flush_on_exit().await;
        });
    }
    let drain = async { while tasks.join_next().await.is_some() {} };
    tokio::select! {
        () = drain => {}
        () = terminated() => tracing::warn!(
            "stopped anchoring the session's last ops at exit on a signal; the next session \
             anchors them"
        ),
    }
}

/// Run boot-time launch-repo provisioning (heal, auto-init, or nudge) and
/// return the handshake note when there is one to announce.
///
/// Runs in the stdio client's cwd (both standalone and daemon-proxied) so
/// provisioning self-heal and nudges work identically under the shared daemon.
fn compute_provisioning_nudge(cfg: &Config) -> Option<String> {
    let policy = setup::ServeProvisionPolicy {
        auto_init: cfg.auto_init,
        config_source: cfg.source_path.clone(),
    };
    let outcome = setup::provision_on_serve(&policy);
    setup::provisioning_nudge_text(&outcome, policy.config_source.as_deref())
}

/// Route the unconditional, config-optional one-shot subcommands that share
/// `async fn run(args: &[String]) -> anyhow::Result<()>`, or `None` when
/// `subcommand` is none of them (the caller falls through to the remaining
/// dispatch). Grouped for the same reason [`dispatch_admin`] and
/// `dispatch_console` are: keeping `main` under the line-count budget.
async fn dispatch_one_shot(subcommand: &str, rest: &[String]) -> Option<anyhow::Result<()>> {
    match subcommand {
        // `quickstart` is the zero-decision trial-mode onboarding subcommand: it
        // writes a local (no-gateway) trial vault config, probes it via `doctor`,
        // and wires Claude Code. Unconditional (default build, no S3 credentials
        // required) and placed here alongside the other config-free one-shot
        // subcommands.
        "quickstart" => Some(quickstart::run(rest).await),
        // `upgrade` flips a `quickstart` trial vault to a paid Hippius S3 bucket:
        // probes the destination, copies every object, then rewrites the config.
        // Unconditional (default build, no feature gate) and placed alongside
        // `quickstart` — the two ends of the trial-vault lifecycle.
        "upgrade" => Some(upgrade::run(rest).await),
        // `doctor` is unconditional (no feature gate): bundle validation must be
        // available in the default build an operator already has.
        "doctor" => Some(doctor::run(rest).await),
        // `brief` prints the SessionStart digest of the team's live memory to
        // stdout for a hook to inject. Unconditional (default build) and
        // best-effort — it never blocks or fails a session start.
        "brief" => Some(brief::run(rest).await),
        // `report` renders the team ROI digest to stdout. Unlike `brief`, a
        // real error here (bad config, unbuildable store) is not silenced.
        "report" => Some(report::run(rest).await),
        // `gc` reclaims orphaned note-ciphertext blobs (a cancelled/crashed write
        // that landed a blob but never appended its op). Unconditional — it uses
        // only core APIs — and administrative: run by an operator or cron, not on
        // every session start (see the module docs for why it is not automatic).
        "gc" => Some(gc::run(rest).await),
        // `garden` lists what needs a person's attention (replaced notes still
        // live, open contradictions, likely duplicates, stale notes, the size of
        // each scope).
        // Writes nothing to the bucket.
        "garden" => Some(garden::run(rest).await),
        // `profile` times each cold-start phase (store build, op-log read, checkpoint
        // load, cold sync and re-sync, recall) against the bound team's real bucket
        // through a read-only measuring layer. Unconditional; never writes.
        "profile" => Some(profile::run(rest).await),
        // `eval` measures recall quality (known-item rank, off-topic noise) on the
        // bound team's real vault through the same read-only layer. Never writes.
        "eval" => Some(eval::run(rest).await),
        // `verify-history` checks the anchor proofs in a saved `history` result.
        // Offline: it reads only its input.
        "verify-history" => Some(verify_history::run(rest)),
        // `hook` runs a hook that ships inside this binary, for the shims in a
        // repository's `.claude/hooks/`. Needs no config.
        "hook" => Some(hook_cmd::run(rest)),
        // `self-update` replaces this binary with a signed release, only when
        // run. It checks the ML-DSA-87 signature before unpacking anything.
        "self-update" => Some(self_update::run(rest)),
        // The memory tools from a command line, through the loopback daemon.
        #[cfg(feature = "http-mcp")]
        "call" | "recall" | "get" | "remember" => Some(call::run(subcommand, rest)),
        #[cfg(not(feature = "http-mcp"))]
        "call" | "recall" | "get" | "remember" => {
            Some(cli::not_built_in(subcommand, "http-mcp", rest))
        }
        // `path-notes` prints the notes tied to one file, for an edit hook. It
        // asks the loopback daemon, which only this feature builds.
        #[cfg(feature = "http-mcp")]
        "path-notes" => Some(path_notes::run(rest)),
        // No daemon in this build, so nothing to ask. The arm exists so a hook
        // written for either build gets silence, not an unknown-command error.
        #[cfg(not(feature = "http-mcp"))]
        "path-notes" => Some(Ok(())),
        // `taste` manages coding-taste profiles and serves `taste for-file` for
        // the edit hook, talking to the loopback daemon.
        #[cfg(feature = "http-mcp")]
        "taste" => Some(taste_cmd::run(rest)),
        #[cfg(not(feature = "http-mcp"))]
        "taste" => {
            // `for-file` and `check` serve hooks: silence, not an error.
            if rest
                .first()
                .is_some_and(|s| s == "for-file" || s == "check")
            {
                Some(Ok(()))
            } else {
                Some(cli::not_built_in(subcommand, "http-mcp", rest))
            }
        }
        _ => None,
    }
}

/// Route the team-admin one-shot subcommands, or `None` when `subcommand` is
/// not one of them (the caller falls through to the remaining dispatch).
///
/// These share a shape — build the store from config, call into the core
/// flows, exit — so they dispatch as a unit: `publish-membership` (who may
/// WRITE), `join`/`provision` (who may READ), `members` (inspect), `rotate`
/// (the revocation half: reseal future notes away from anyone removed),
/// `remove` (the member-removal runbook: shrunk membership + rotation + the
/// manual sub-token revoke reminder), `recover` (the founder-key-loss escape
/// hatch: rotate the founder itself through the team's published recovery
/// key), and the `admin` maintenance namespace (`admin quarantine`: inspect a
/// persistent op-log quarantine and, behind safety rails, remove a
/// fork-losing op object; `admin resign-anchors`: re-sign this author's own
/// legacy unsigned anchor records so the strict-mode readiness gauge can
/// reach 0).
async fn dispatch_admin(subcommand: &str, rest: &[String]) -> Option<anyhow::Result<()>> {
    match subcommand {
        "publish-membership" => Some(admin::publish_membership(rest).await),
        "provision" => Some(admin::provision(rest).await),
        "join" => Some(admin::join(rest).await),
        "members" => Some(admin::members(rest).await),
        "rotate" => Some(admin::rotate(rest).await),
        "remove" => Some(admin::remove(rest).await),
        "recover" => Some(admin::recover(rest).await),
        "admin" => Some(admin::admin(rest).await),
        _ => None,
    }
}

/// Route the console-feature subcommands — `mint-token` (bare sub-token mint)
/// and `invite` (founder onboarding: mint + paste-ready bundle) — or `None`
/// when `subcommand` is neither.
#[cfg(feature = "console")]
async fn dispatch_console(subcommand: &str, rest: &[String]) -> Option<anyhow::Result<()>> {
    match subcommand {
        "mint-token" => Some(mint::run(rest).await),
        "invite" => Some(invite::run(rest).await),
        _ => None,
    }
}

/// Without the `console` feature the mint machinery is not compiled in. Bail
/// loudly rather than fall through to the server boot, which would silently
/// ignore the subcommand and start reading the MCP stdio protocol — leaving
/// the operator believing they minted a token.
#[cfg(not(feature = "console"))]
#[expect(
    clippy::unused_async,
    reason = "must mirror the console-feature variant's signature so the one call site awaits both"
)]
async fn dispatch_console(subcommand: &str, rest: &[String]) -> Option<anyhow::Result<()>> {
    match subcommand {
        "mint-token" | "invite" => Some(cli::not_built_in(subcommand, "console", rest)),
        _ => None,
    }
}

/// Resolve the launch repo to its team profile and build that profile's store.
///
/// Shared by the MCP server boot (`main`) and the one-shot commands
/// (`brief`/`gc`/`report`/`import`) so none of them can resolve a DIFFERENT
/// profile from the same directory — the git-remote routing (profile match,
/// disabled-on-no-match) must stay identical across every entry point.
///
/// It stops at "store built": epoch-key bootstrap and the op-log sync are
/// deliberately left to each caller because their PLACEMENT differs. The server
/// runs both inside a background warmup task so the MCP handshake returns before
/// the slow op-log replay (the PR #24 fix); the dashboard runs them in the
/// foreground, having no handshake deadline. Folding either into this helper would
/// regress that separation, so the shared code ends here.
///
/// Deliberately never touches the local trial vault's exclusive writer lock.
/// Acquiring — and, critically, HOLDING — the serve locks is a `serve`-ONLY
/// concern ([`acquire_serve_vault_lock`], called by `main` right after this
/// returns): the op-log is a concurrent multi-writer design (ops are distinct,
/// lamport-ordered objects), `gc`'s deletes are idempotent best-effort
/// housekeeping, and the one-shot commands sharing this helper are transient,
/// so none of them conflict with a live `serve` session in any data-losing way.
/// The returned [`TeamProfile`] lets `main` take the serve-only locks without
/// re-resolving the profile.
///
/// # Errors
///
/// Returns an error if the repo routes to no team profile (memory is
/// disabled here) or the store cannot be built.
async fn resolve_and_build_store(
    cfg: &Config,
) -> anyhow::Result<(Arc<MemoryStore>, Option<String>, TeamProfile)> {
    let (profile, launch_repo) = resolve_profile(cfg)?;
    let store = Arc::new(profile.build_store(cfg).await?);
    Ok((store, launch_repo, profile))
}

/// Route the current directory's git remote to its team profile — the routing
/// half of [`resolve_and_build_store`], split out so `profile` can build the
/// same profile's store through its own measuring layer. Returns the profile and
/// the launch repo's bare name.
///
/// # Errors
///
/// Returns an error if the repo routes to no team profile (memory is disabled
/// here).
fn resolve_profile(cfg: &Config) -> anyhow::Result<(TeamProfile, Option<String>)> {
    let (profile, launch_repo) = resolver::resolve_cwd(cfg, &GitRemoteReader)?;

    // Never log the secret or team key — only the non-secret coordinates.
    tracing::info!(profile = %profile.name, bucket = %profile.bucket, "bound team profile");

    Ok((profile, launch_repo))
}

/// The advisory locks a local-trial-vault `serve` holds for its WHOLE process
/// lifetime, and the access mode they grant this session.
///
/// Both are non-blocking flocks inside the vault root, so a crashed session
/// releases everything the moment its process exits — no stale-lock cleanup
/// path exists or is needed.
#[derive(Debug)]
struct ServeVaultBinding {
    /// SHARED liveness flock (`{root}/.live.lock`): held by EVERY session,
    /// writer and read-only alike, so `upgrade`'s exclusive liveness probe
    /// fails while ANY session lives — a live reader must block a migration
    /// just as hard as a live writer, or the vault would be copied and the
    /// config flipped out from under it.
    _liveness: VaultLock,
    /// EXCLUSIVE write-role flock (the pre-split `{root}/.lock` file):
    /// `Some` grants this session read-write; `None` means another live
    /// session (possibly an OLDER binary's `serve`, which holds only this
    /// file) owned the write role at boot and this session STARTS read-only
    /// — its write tools refuse in-band while reads keep working. That
    /// boot-time outcome is not for life: the server re-contests the role
    /// on every write attempt ([`write_role_contest`]) and, on winning,
    /// parks the won flock inside its own state — this field stays `None`,
    /// so a `None` here means "did not win AT BOOT", not "read-only now".
    ///
    /// Scope of the role either way: it guards op-log APPENDS only. A
    /// read-only session still writes the vault on every sync — it
    /// PUTs/prunes `{team}/_snapshots/` checkpoint objects (refresh tool,
    /// pre-read auto-refresh, boot warmup), which are concurrent-writer-safe
    /// by design (atomic temp+fsync+rename puts, idempotent prunes) — so
    /// the invariant this lock guarantees is "at most one op-log appender",
    /// not "one vault writer of any kind".
    writer: Option<VaultLock>,
}

impl ServeVaultBinding {
    /// Whether this session lost the BOOT-TIME write-role race and starts
    /// read-only (it may still win the role later — see
    /// [`write_role_contest`]).
    fn is_read_only(&self) -> bool {
        self.writer.is_none()
    }
}

/// Build the re-contest closure a read-only `serve` hands the server: one
/// NON-BLOCKING attempt to take `profile`'s write-role flock, run by
/// `MemoryServer::require_writable` on each write attempt while the session
/// is still read-only.
///
/// This is what retires the role-for-life behavior: the boot-time loser used
/// to refuse writes forever while `{root}/.lock` sat free after the winner
/// exited, and its refusal text directed the agent to a session that might
/// no longer exist. A session that wins here behaves exactly like a
/// boot-time writer — the closure returns the very [`VaultLock`] a boot-time
/// winner would hold (type-erased into a [`WriteRoleGuard`], because the
/// server's `[lib]` crate cannot name this binary crate's lock type), and
/// the server parks it until process exit. The liveness lock is unaffected:
/// `main`'s [`ServeVaultBinding`] keeps holding it shared regardless of who
/// owns the write role.
///
/// Race-safe with no extra ceremony: the flock has a single exclusive
/// winner (two read-only sessions contesting at once cannot both acquire),
/// and the op-log `WriterLock` independently serializes appends.
///
/// Failure shape: an `Err` from the lock probe (vault dir vanished,
/// permissions) maps to `None` — "stay read-only for this attempt" — with a
/// WARN, because refusing one write is strictly safer than promoting on an
/// unprobed lock.
fn write_role_contest(
    profile: TeamProfile,
) -> impl Fn() -> Option<WriteRoleGuard> + Send + 'static {
    move || match profile.try_lock_vault_writer() {
        Ok(VaultLockAttempt::Acquired(lock)) => Some(Box::new(lock) as WriteRoleGuard),
        // Held: the role is still owned elsewhere. NotLocal is unreachable
        // in practice — this closure is only built for a profile whose
        // boot-time lock attempts already reported Local, and a profile's
        // storage backend never changes mid-process — but matched explicitly
        // (not wildcarded) so a future storage variant cannot silently fall
        // through. Both mean "did not win": promoting without a held lock
        // is the one wrong answer.
        Ok(VaultLockAttempt::Held | VaultLockAttempt::NotLocal) => None,
        Err(error) => {
            tracing::warn!(
                %error,
                profile = %profile.name,
                "write-role re-contest could not probe the vault lock; staying read-only \
                 for this attempt"
            );
            None
        }
    }
}

/// Acquire the local trial vault's advisory locks for `serve`'s WHOLE process
/// lifetime — a `serve`-ONLY step; see [`resolve_and_build_store`]'s doc for
/// why the one-shot commands sharing that helper must never call this.
///
/// Non-blocking (never waits): this runs before the MCP handshake, and a
/// blocking wait here would reproduce the exact "looks hung" failure the
/// op-log warmup task below was already restructured to avoid. `None` for an
/// `S3` profile — no local vault to lock.
///
/// # Errors
///
/// Returns an error if the vault's liveness lock is held exclusively (an
/// `upgrade` is migrating this vault), or the write-role lock is held by
/// another process.
fn acquire_serve_vault_lock(profile: &TeamProfile) -> anyhow::Result<Option<ServeVaultBinding>> {
    // Liveness FIRST: registering as a live session is what makes `upgrade`
    // refuse to migrate underneath us, so nothing else may happen before it.
    // Both takes are non-blocking, so the ordering against `upgrade`'s
    // (liveness-then-writer, the same order) is a UX concern, not a deadlock
    // one — whichever side loses a race simply refuses or degrades.
    let liveness = match profile.try_lock_vault_liveness_shared()? {
        VaultLockAttempt::NotLocal => return Ok(None),
        VaultLockAttempt::Acquired(lock) => lock,
        // A SHARED take only fails against an EXCLUSIVE holder, and the only
        // exclusive taker of the liveness file is `upgrade` mid-migration:
        // this vault's objects are being copied out and its config is about
        // to flip, so binding it even read-only would serve doomed state.
        VaultLockAttempt::Held => anyhow::bail!(
            "the local trial vault for profile {name:?} is being migrated by a running \
             `hippius-mem upgrade` (its liveness lock is held exclusively); wait for the \
             upgrade to finish, then start this session again (a crashed process leaves no \
             stale lock — the OS releases it on exit)",
            name = profile.name,
        ),
    };

    match profile.try_lock_vault_writer()? {
        // Unreachable in practice — the same profile just reported Local for
        // the liveness take — but matched explicitly rather than wildcarded
        // so a future storage variant cannot silently fall through.
        VaultLockAttempt::NotLocal => anyhow::bail!(
            "internal error: profile {name:?} reported a local vault for the liveness lock \
             but not for the writer lock",
            name = profile.name,
        ),
        VaultLockAttempt::Acquired(lock) => Ok(Some(ServeVaultBinding {
            _liveness: liveness,
            writer: Some(lock),
        })),
        // The write role is taken: another live session got there first (or
        // an OLDER binary's `serve` holds the pre-split exclusive lock).
        // Degrade to READ-ONLY instead of refusing — concurrent Claude Code
        // sessions are the norm for agentic work, and refusing here left
        // every session but the first with NO memory at all, visible only in
        // MCP logs. The shared liveness lock above is still held, so
        // `upgrade` keeps refusing while this reader lives; the in-band
        // write-tool refusal lives in `MemoryServer` (see
        // `with_read_only_vault`), which is what the agent actually sees,
        // and it re-contests this lock per write attempt
        // (`write_role_contest`), so the degradation lasts only as long as
        // the current holder does.
        VaultLockAttempt::Held => {
            tracing::warn!(
                profile = %profile.name,
                "another live session holds the trial vault's write lock; serving READ-ONLY \
                 (write tools will refuse in-band; reads work)"
            );
            Ok(Some(ServeVaultBinding {
                _liveness: liveness,
                writer: None,
            }))
        }
    }
}

// Gated on the whole module, not just the one test inside it: every item here
// (imports, helper, the test itself) exists ONLY to support the offline
// advisory-lock check below. Under `--features embeddings`, `build_store`
// would try to download a model — mirrors
// `config::tests::build_store_uses_fs_backend_for_local_profiles`'s own
// per-test gate, but applied at the module level since this module has no
// OTHER, always-compiled test that would otherwise keep these imports/`expect`s
// alive when embeddings is enabled.
#[cfg(all(test, not(feature = "embeddings")))]
mod tests {
    #![expect(
        clippy::panic_in_result_fn,
        reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
    )]
    #![expect(
        clippy::expect_used,
        reason = "tests assert on hand-built fixtures where construction cannot fail"
    )]

    use crate::config::{Config, StorageBackend};
    use crate::{acquire_serve_vault_lock, resolve_and_build_store};

    /// A `storage = "local"` primary-profile config over `root` — no `[[teams]]`,
    /// so `resolver::resolve` binds the catch-all primary regardless of this
    /// process's actual git remote (an empty `orgs` normalizes to `catch_all`).
    fn local_config(root: &std::path::Path) -> Config {
        let mut cfg = Config::default();
        "trial".clone_into(&mut cfg.team);
        cfg.team_key_hex = "ab".repeat(32);
        cfg.author_seed_hex = "cd".repeat(32);
        cfg.storage = StorageBackend::Local;
        cfg.local_root = Some(root.to_path_buf());
        cfg
    }

    /// `--help` names every subcommand `main` dispatches, and every `admin` one.
    #[test]
    fn the_help_lists_every_subcommand() {
        /// The names a match arm (`"a" | "b" => …`) or `== Some("a")` dispatches.
        fn names(source: &str) -> Vec<&str> {
            source
                .lines()
                .map(str::trim)
                .filter_map(|line| match line.split_once("subcommand == Some(") {
                    Some((_, name)) => Some(name),
                    None => line
                        .starts_with('"')
                        .then(|| line.split_once("=>").map(|(arm, _)| arm))
                        .flatten(),
                })
                .flat_map(|arm| arm.split('"').skip(1).step_by(2))
                .collect()
        }
        let (dispatch, _) = include_str!("main.rs")
            .split_once("\nmod tests {")
            .expect("tests come last");
        let (_, dispatch) = dispatch.split_once("async fn main()").expect("main");
        let admin = include_str!("admin.rs")
            .split_once("async fn admin(")
            .and_then(|(_, rest)| rest.split_once("\n}\n"))
            .expect("the admin router")
            .0;
        let (top, admin) = (names(dispatch), names(admin));
        assert!(top.contains(&"import") && top.contains(&"gc"), "{top:?}");
        assert!(admin.contains(&"repair-lifecycle"), "{admin:?}");
        for command in top
            .into_iter()
            .map(|name| format!("  hippius-mem {name}"))
            .chain(
                admin
                    .into_iter()
                    .map(|name| format!("  hippius-mem admin {name}")),
            )
        {
            assert!(
                super::USAGE
                    .lines()
                    .filter_map(|line| line.strip_prefix(command.as_str()))
                    .any(|rest| rest.is_empty() || rest.starts_with(' ')),
                "`--help` does not list `{}`",
                command.trim()
            );
        }
    }

    /// Under the N-reader-1-writer split: a second `serve` bind over the SAME
    /// local trial vault must boot READ-ONLY — not refuse outright (concurrent
    /// Claude Code sessions are the norm for agentic work), and not silently
    /// interleave writes with the first either. The write role is granted to at
    /// most one live session: every later bind comes back read-only, and the
    /// server refuses its write tools in-band (pinned by the `server.rs`
    /// read-only tests). Exercised via `acquire_serve_vault_lock` directly (the
    /// serve-only step), since `resolve_and_build_store` itself never touches
    /// the locks — see the regression test right below this one.
    #[tokio::test]
    async fn a_second_bind_over_the_same_local_vault_boots_read_only() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = local_config(dir.path());

        let (_store, _launch_repo, profile) = resolve_and_build_store(&cfg).await?;
        let first = acquire_serve_vault_lock(&profile)?
            .expect("binding a local profile must acquire the vault locks");
        assert!(
            !first.is_read_only(),
            "the first bind must win the write role"
        );

        let second = acquire_serve_vault_lock(&profile)?
            .expect("a second bind over the same vault must still return a binding");
        assert!(
            second.is_read_only(),
            "a second concurrent bind must degrade to read-only, never claim the write role"
        );

        // The write role is never granted twice: with the first session still
        // live, EVERY later bind is read-only, not just the second.
        let third = acquire_serve_vault_lock(&profile)?
            .expect("a third bind over the same vault must still return a binding");
        assert!(
            third.is_read_only(),
            "the write role must stay with the first live session"
        );

        // Once every session has exited (locks drop with the bindings), a
        // fresh bind wins the write role again — nothing stale survives.
        //
        // "Again" is EVENTUAL, not instant, inside this test process: an flock
        // is released only when every duplicate of its file description
        // closes, and a concurrent test thread spawning a child (plenty of
        // tests here shell out to `git`) can transiently duplicate ALL open
        // fds — these lock fds included — until the child's exec completes.
        // Whether that window exists is platform- and spawn-shape-specific:
        // on Linux it always does (glibc's posix_spawn is clone+exec, and
        // the O_CLOEXEC these fds carry closes them only AT the exec), while
        // on macOS the kernel's posix_spawn syscall never materializes
        // O_CLOEXEC fds in the child at all, so the window opens only for
        // the Command shapes std must fall back to classic fork+exec for. A
        // single immediate re-take therefore flakes read-only roughly once
        // per ten full-suite runs where the window applies. The bounded
        // retry keeps the property honest (the role frees on drop, with no
        // stale-lock path) without asserting an instant release the OS never
        // promised.
        drop(first);
        drop(second);
        drop(third);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let fresh = loop {
            let bind = acquire_serve_vault_lock(&profile)?
                .expect("a bind over a vault with no live sessions must acquire the locks");
            if !bind.is_read_only() || std::time::Instant::now() >= deadline {
                break bind;
            }
            drop(bind);
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert!(
            !fresh.is_read_only(),
            "the write role must be free again once every earlier session exited"
        );

        Ok(())
    }

    /// The re-contest closure over REAL flocks (the unit half lives in
    /// `server.rs`, which fakes the contest): it must LOSE while any holder
    /// lives, WIN once every holder exited, and — the "wins means writer"
    /// property — hold the very lock a boot-time winner would, so a fresh
    /// bind sees the role taken again.
    #[tokio::test]
    async fn the_write_role_contest_wins_only_after_every_holder_exits() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = local_config(dir.path());

        let (_store, _launch_repo, profile) = resolve_and_build_store(&cfg).await?;
        let boot_winner = acquire_serve_vault_lock(&profile)?
            .expect("binding a local profile must acquire the vault locks");

        let contest = crate::write_role_contest(profile.clone());
        assert!(
            contest().is_none(),
            "the re-contest must lose while the boot-time writer lives"
        );

        drop(boot_winner);
        // EVENTUALLY winnable, not instantly — the same fork+exec fd-window
        // tolerance as `a_second_bind_over_the_same_local_vault_boots_read_only`
        // (see the full platform note there).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let won = loop {
            if let Some(guard) = contest() {
                break Some(guard);
            }
            if std::time::Instant::now() >= deadline {
                break None;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let won = won.expect("the re-contest must win once every holder exited");

        // A re-contest winner is indistinguishable from a boot-time writer:
        // while the won guard lives, a fresh serve bind loses the role.
        let later_bind =
            acquire_serve_vault_lock(&profile)?.expect("a later bind must still return a binding");
        assert!(
            later_bind.is_read_only(),
            "a fresh bind must see the re-contest winner holding the write role"
        );

        drop(won);
        Ok(())
    }

    /// Locks are per-vault: a live writer session on one trial vault must not
    /// demote a session over a DIFFERENT vault root to read-only.
    #[tokio::test]
    async fn vault_bindings_do_not_contend_across_different_vault_roots() -> anyhow::Result<()> {
        let dir_a = tempfile::tempdir()?;
        let dir_b = tempfile::tempdir()?;
        let cfg_a = local_config(dir_a.path());
        let cfg_b = local_config(dir_b.path());

        let (_store_a, _repo_a, profile_a) = resolve_and_build_store(&cfg_a).await?;
        let (_store_b, _repo_b, profile_b) = resolve_and_build_store(&cfg_b).await?;

        let _first =
            acquire_serve_vault_lock(&profile_a)?.expect("binding vault A must acquire its locks");
        let other = acquire_serve_vault_lock(&profile_b)?
            .expect("binding vault B must acquire its own locks");
        assert!(
            !other.is_read_only(),
            "vault B's bind must win its own write role while vault A's writer is live"
        );

        Ok(())
    }

    /// Preserved property (not new behavior — under the pre-split single
    /// lock, `serve` also refused while `upgrade` held it): a `serve` bind
    /// must refuse outright while an `upgrade` holds the liveness lock
    /// exclusively, because the vault's objects are being copied out and the
    /// config is about to flip — binding it even read-only would serve
    /// doomed state.
    #[tokio::test]
    async fn a_serve_bind_refuses_while_an_upgrade_holds_the_liveness_lock() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = local_config(dir.path());

        let (_store, _launch_repo, profile) = resolve_and_build_store(&cfg).await?;
        // Simulate `hippius-mem upgrade` mid-migration: it holds the liveness
        // lock exclusively for the whole copy + config rewrite.
        let _migrating = profile.try_lock_vault_liveness_exclusive()?;

        let err = acquire_serve_vault_lock(&profile)
            .expect_err("a serve bind must refuse while an upgrade owns the vault");
        assert!(
            err.to_string().contains("upgrade"),
            "the refusal must name the migration as the cause: {err}"
        );

        Ok(())
    }

    /// `report`/`brief`/`gc`/`import` share `resolve_and_build_store`, so
    /// `resolve_and_build_store` must never contend with a held vault lock: a
    /// second caller building a store over the same vault (mirroring a one-shot
    /// command run alongside a live `serve`) must succeed even while
    /// `acquire_serve_vault_lock` (the serve-only step) holds it.
    #[tokio::test]
    async fn resolve_and_build_store_never_contends_with_the_vault_lock() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = local_config(dir.path());

        let (_store, _launch_repo, profile) = resolve_and_build_store(&cfg).await?;
        // Simulate a live `serve` session already bound to this vault.
        let _held = acquire_serve_vault_lock(&profile)?;

        resolve_and_build_store(&cfg)
            .await
            .map(|_| ())
            .expect("resolve_and_build_store must never contend with a held vault lock");

        Ok(())
    }
}
