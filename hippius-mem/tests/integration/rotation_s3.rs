//! A member removal, end to end through the real binary against a live
//! S3-compatible endpoint: three machines `join`, the founder publishes the
//! roster and runs `remove`, and a remaining member's MCP server is then asked
//! to write.
//!
//! Every process is configured only through the file `HIPPIUS_MEM_CONFIG`
//! names, as the installed daemon is, plus `HIPPIUS_MEM_MNEMONIC` where a
//! command needs an identity. Endpoint coordinates follow the environment
//! contract of `tests/gc_s3.rs`. `#[ignore]`d; run with `--ignored`.

#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
)]

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use anyhow::{Context as _, bail};
use hippius_mem_core::{
    BlobStore, Identity, MemberKey, NetworkPrefix, OpLogStore, S3BlobStore, SecretKey, Signer as _,
    Sr25519Signer, Ss58, derive_identity, load_member_keys, publish_member_key, rotate_team_key,
    wrap_team_key, wrapped_key_key,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// The team namespace this test owns, cleared before and after the run.
const TEAM: &str = "rw-rotation-live";

/// The team namespace the bundle-join test owns, apart from [`TEAM`] so the
/// two tests can run at once.
const JOIN_TEAM: &str = "rw-join-bundle-live";

/// The team key every machine starts with (epoch 0).
const TEAM_KEY_HEX: &str = "24acd7ca317cb31b657364ac6aa260e1a3ed469a2c296973ad21d5b42e0b1835";

/// How long one MCP reply may take: the server's first sync and the first
/// write each talk to the gateway. Arbitrary headroom.
const REPLY_DEADLINE: Duration = Duration::from_secs(120);

/// One machine: its own home directory, config file, author seed and
/// mnemonic.
struct Machine {
    home: tempfile::TempDir,
    seed: [u8; 32],
    mnemonic: &'static str,
}

impl Machine {
    fn new(seed_byte: u8, mnemonic: &'static str) -> anyhow::Result<Self> {
        Ok(Self {
            home: tempfile::tempdir()?,
            seed: [seed_byte; 32],
            mnemonic,
        })
    }

    fn address(&self) -> anyhow::Result<String> {
        let signer = Sr25519Signer::from_seed_with_prefix(&self.seed, NetworkPrefix::HIPPIUS)?;
        Ok(signer.author_ss58().as_str().to_owned())
    }

    fn config_path(&self) -> PathBuf {
        self.home.path().join("hippius-mem.toml")
    }

    fn write_config(&self, live: &Live, team: &str, founder: &str) -> anyhow::Result<()> {
        let toml = format!(
            "s3_endpoint = \"{endpoint}\"\ns3_region = \"{region}\"\nbucket = \"{bucket}\"\n\
             access_key_id = \"{access}\"\nsecret = \"{secret}\"\nteam = \"{team}\"\n\
             team_key_hex = \"{TEAM_KEY_HEX}\"\nauthor_seed_hex = \"{seed}\"\n\
             founder_ss58 = \"{founder}\"\nsemantic_embeddings = false\n",
            endpoint = live.endpoint,
            region = live.region,
            bucket = live.bucket,
            access = live.access_key_id,
            secret = live.secret,
            seed = hippius_mem_core::hex::encode(self.seed),
        );
        std::fs::write(self.config_path(), toml)?;
        Ok(())
    }

    /// The binary, with no inherited `HIPPIUS_MEM_*` or XDG setting, `HOME`
    /// in this machine's directory and its config named by
    /// `HIPPIUS_MEM_CONFIG`.
    fn command(&self, mnemonic: Mnemonic) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hippius-mem"));
        for (name, _) in std::env::vars_os() {
            if name
                .to_str()
                .is_some_and(|name| name.starts_with("HIPPIUS_MEM_") || name.starts_with("XDG_"))
            {
                command.env_remove(name);
            }
        }
        command
            .current_dir(self.home.path())
            .env("HOME", self.home.path())
            .env("HIPPIUS_MEM_STATE_DIR", self.home.path().join("state"))
            .env("HIPPIUS_MEM_CONFIG", self.config_path())
            .env("RUST_LOG", "info");
        // The test endpoint is plain-HTTP loopback, which the binary refuses
        // unless told otherwise.
        if std::env::var_os("HIPPIUS_MEM_ALLOW_INSECURE_ENDPOINT").is_some() {
            command.env("HIPPIUS_MEM_ALLOW_INSECURE_ENDPOINT", "1");
        }
        if mnemonic == Mnemonic::Set {
            command.env("HIPPIUS_MEM_MNEMONIC", self.mnemonic);
        }
        command
    }

    /// Run one CLI command with this machine's mnemonic and fail on a
    /// non-zero exit, naming the command and its stderr.
    fn run(&self, args: &[&str]) -> anyhow::Result<String> {
        self.run_with(Mnemonic::Set, args)
    }

    /// Inspect and confirm the live bucket roster on this machine via
    /// `admin roster show` + `admin roster confirm <code>`.
    fn confirm_roster(&self) -> anyhow::Result<()> {
        let shown = self.run(&["admin", "roster", "show"])?;
        let code = shown
            .lines()
            .find_map(|line| line.strip_prefix("roster code: "))
            .map(str::trim)
            .with_context(|| format!("admin roster show printed no roster code: {shown}"))?;
        let show_json = || -> anyhow::Result<Value> {
            Ok(serde_json::from_str(
                &self.run(&["admin", "roster", "show", "--json"])?,
            )?)
        };
        let before = show_json()?;
        self.run(&["admin", "roster", "confirm", code])?;
        let after = show_json()?;
        anyhow::ensure!(
            before["manifest"]["roster_code"].as_str().unwrap_or("none") == code
                && after["confirmed"] == true
                && after["manifest"] == before["manifest"],
            "`admin roster show --json` disagrees with the text: {before:#} {after:#}"
        );
        Ok(())
    }

    /// Run one CLI command WITHOUT `HIPPIUS_MEM_MNEMONIC` and fail on a
    /// non-zero exit, naming the command and its stderr.
    fn run_headless(&self, args: &[&str]) -> anyhow::Result<String> {
        self.run_with(Mnemonic::Unset, args)
    }

    fn run_with(&self, mnemonic: Mnemonic, args: &[&str]) -> anyhow::Result<String> {
        let output = self.command(mnemonic).args(args).output()?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        if !output.status.success() {
            bail!(
                "`hippius-mem {}` failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        Ok(stdout)
    }
}

/// Whether a spawned process gets the machine's mnemonic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mnemonic {
    Set,
    Unset,
}

/// The live endpoint, from the same variables as the other live suites.
struct Live {
    endpoint: String,
    bucket: String,
    access_key_id: String,
    secret: String,
    region: String,
}

impl Live {
    fn from_env() -> anyhow::Result<Self> {
        Ok(Self {
            endpoint: std::env::var("HIPPIUS_MEM_TEST_S3_ENDPOINT")
                .context("set HIPPIUS_MEM_TEST_S3_ENDPOINT to the throwaway S3 endpoint")?,
            bucket: std::env::var("HIPPIUS_MEM_TEST_BUCKET").context(
                "set HIPPIUS_MEM_TEST_BUCKET to a bucket that already exists on the endpoint",
            )?,
            access_key_id: std::env::var("HIPPIUS_MEM_TEST_ACCESS_KEY_ID")
                .unwrap_or_else(|_| "test".to_owned()),
            secret: std::env::var("HIPPIUS_MEM_TEST_SECRET")
                .unwrap_or_else(|_| "testtest1".to_owned()),
            region: std::env::var("HIPPIUS_MEM_TEST_S3_REGION")
                .unwrap_or_else(|_| "us-east-1".to_owned()),
        })
    }

    fn raw_bucket(&self) -> S3BlobStore {
        S3BlobStore::new(
            self.endpoint.clone(),
            self.bucket.clone(),
            self.access_key_id.clone(),
            self.secret.clone(),
            self.region.clone(),
        )
    }
}

/// Every object under `prefix`, with its bytes.
async fn objects_under(
    bucket: &dyn BlobStore,
    prefix: &str,
) -> anyhow::Result<Vec<(String, Vec<u8>)>> {
    let mut objects = Vec::new();
    for key in bucket.list(prefix).await? {
        let bytes = bucket.get(&key).await?;
        objects.push((key, bytes));
    }
    Ok(objects)
}

async fn clear_team(bucket: &dyn BlobStore, team: &str) {
    for key in bucket
        .list(&format!("{team}/"))
        .await
        .unwrap_or_else(|_| Vec::new())
    {
        let _ = bucket.delete(&key).await;
    }
}

/// A running stdio MCP server, killed on drop.
struct Server {
    child: Child,
    stdin: std::process::ChildStdin,
    lines: mpsc::Receiver<String>,
    next_id: u64,
}

impl Server {
    fn spawn(machine: &Machine, mnemonic: Mnemonic) -> anyhow::Result<Self> {
        let mut child = machine
            .command(mnemonic)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdin = child.stdin.take().context("stdin is piped")?;
        let stdout = child.stdout.take().context("stdout is piped")?;
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut server = Self {
            child,
            stdin,
            lines,
            next_id: 1,
        };
        server.request(
            "initialize",
            &json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "rotation-live-test", "version": "0" }
            }),
        )?;
        server.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))?;
        Ok(server)
    }

    fn send(&mut self, message: &Value) -> anyhow::Result<()> {
        writeln!(self.stdin, "{message}")?;
        self.stdin.flush()?;
        Ok(())
    }

    fn request(&mut self, method: &str, params: &Value) -> anyhow::Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))?;
        loop {
            let line = self
                .lines
                .recv_timeout(REPLY_DEADLINE)
                .with_context(|| format!("no reply to {method} within {REPLY_DEADLINE:?}"))?;
            let reply: Value = serde_json::from_str(&line)?;
            if reply["id"] == id {
                return Ok(reply);
            }
        }
    }

    /// Call `remember` and return the tool result (`isError` and text).
    fn remember(&mut self, summary: &str) -> anyhow::Result<(bool, String)> {
        self.call(
            "remember",
            &json!({
                "note_type": "decision",
                "summary": summary,
                "body": "written after the removal",
                "repo": "global",
            }),
        )
    }

    /// Call `remember`, require it to succeed, and return the new note's id.
    fn remember_id(&mut self, summary: &str) -> anyhow::Result<String> {
        let (refused, text) = self.remember(summary)?;
        if refused {
            bail!("remember was refused: {text}");
        }
        let answer: Value = serde_json::from_str(&text)?;
        answer["id"]
            .as_str()
            .map(str::to_owned)
            .with_context(|| format!("remember answer has no id: {text}"))
    }

    /// Call the tool `name` and return the tool result (`isError` and text).
    fn call(&mut self, name: &str, arguments: &Value) -> anyhow::Result<(bool, String)> {
        let reply = self.request(
            "tools/call",
            &json!({ "name": name, "arguments": arguments }),
        )?;
        let result = &reply["result"];
        let text = result["content"][0]["text"]
            .as_str()
            .with_context(|| format!("{name} reply has no text: {reply}"))?
            .to_owned();
        Ok((result["isError"].as_bool() == Some(true), text))
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The key epoch of each of `author`'s ops on the bucket, in Lamport order.
async fn key_epochs_of(bucket: S3BlobStore, author: &str) -> anyhow::Result<Vec<u64>> {
    key_epochs_of_team(bucket, TEAM, author).await
}

/// [`key_epochs_of`] for `team`.
async fn key_epochs_of_team(
    bucket: S3BlobStore,
    team: &str,
    author: &str,
) -> anyhow::Result<Vec<u64>> {
    let blob: std::sync::Arc<dyn BlobStore> = std::sync::Arc::new(bucket);
    let ops = OpLogStore::new(blob).read_all(team).await?;
    let mut ops: Vec<_> = ops
        .iter()
        .filter(|op| op.author.as_str() == author)
        .map(|op| (op.lamport, op.key_epoch))
        .collect();
    ops.sort_unstable();
    Ok(ops.into_iter().map(|(_, epoch)| epoch).collect())
}

/// Assert that a legacy mnemonic-keyed machine spawned WITHOUT its mnemonic
/// refuses writes, fails `doctor`, warns in `brief`, names the missing epoch on
/// `get`, and reports `keyless_notes` on `refresh`/`recall`.
async fn assert_keyless_member_refusals(
    legacy: &Machine,
    bucket: S3BlobStore,
    sealed_at_1: &str,
) -> anyhow::Result<()> {
    let mut headless = Server::spawn(legacy, Mnemonic::Unset)?;
    let (refused, text) = headless.remember("sealed under the key the removed member holds")?;
    assert!(
        refused && text.contains("rotated its key to epoch 1"),
        "a server without the new key must refuse the write: {text}"
    );
    let (failed, text) = headless.call("get", &json!({ "id": sealed_at_1 }))?;
    assert!(
        failed && text.contains("no team key for epoch 1"),
        "get names the missing epoch: {text}"
    );
    for (tool, arguments) in [
        ("refresh", json!({})),
        (
            "recall",
            json!({ "text": "sealed under the rotated key", "repo": "global" }),
        ),
    ] {
        let (failed, text) = headless.call(tool, &arguments)?;
        assert!(
            !failed && text.contains("keyless_notes") && text.contains("epoch 1"),
            "{tool} warns that notes are left out: {text}"
        );
    }
    drop(headless);

    let doctor = legacy.command(Mnemonic::Unset).arg("doctor").output()?;
    let doctor_err = String::from_utf8_lossy(&doctor.stderr);
    assert!(
        !doctor.status.success()
            && doctor_err.contains("rotated to epoch 1")
            && doctor_err.contains("HIPPIUS_MEM_MNEMONIC is not set"),
        "doctor must fail for a machine that cannot open the newest epoch: {doctor_err}"
    );
    let brief = legacy.command(Mnemonic::Unset).arg("brief").output()?;
    let brief_err = String::from_utf8_lossy(&brief.stderr);
    assert!(
        brief.status.success() && brief_err.contains("rotated its key to epoch 1"),
        "brief must warn that this process holds no key for epoch 1: {brief_err}"
    );
    assert!(
        key_epochs_of(bucket, &legacy.address()?).await?.is_empty(),
        "nothing was written by the keyless legacy server"
    );
    Ok(())
}

/// After the founder removes C headless, a remaining member who ran `join`
/// unwraps and seals under epoch 1 WITHOUT `HIPPIUS_MEM_MNEMONIC` (and even
/// when an unrelated valid `HIPPIUS_MEM_MNEMONIC` is exported), whereas a
/// legacy member whose published `MemberKey` used a mnemonic refuses writes
/// until `HIPPIUS_MEM_MNEMONIC` is set (additive unwrap).
#[tokio::test]
#[ignore = "needs a live S3-compatible endpoint (the MinIO CI job, or a local MinIO)"]
async fn after_a_removal_a_member_server_seals_only_under_the_new_key() -> anyhow::Result<()> {
    let live = Live::from_env()?;
    clear_team(&live.raw_bucket(), TEAM).await;

    let founder = Machine::new(
        31,
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk",
    )?;
    let member = Machine::new(
        32,
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )?;
    let removed = Machine::new(
        33,
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
    )?;
    let legacy = Machine::new(
        35,
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )?;
    let founder_address = founder.address()?;
    for machine in [&founder, &member, &removed, &legacy] {
        machine.write_config(&live, TEAM, &founder_address)?;
    }

    for machine in [&founder, &member, &removed] {
        machine.run_headless(&["join"])?;
    }
    let legacy_signer = Sr25519Signer::from_seed_with_prefix(&legacy.seed, NetworkPrefix::HIPPIUS)?;
    let legacy_id = derive_identity(legacy.mnemonic, NetworkPrefix::HIPPIUS)?;
    publish_member_key(
        &live.raw_bucket(),
        TEAM,
        &MemberKey::create_signed(&legacy_signer, &legacy_id),
    )
    .await?;

    let roster = [
        founder.address()?,
        member.address()?,
        removed.address()?,
        legacy.address()?,
    ]
    .join(",");
    founder.run_headless(&["publish-membership", "--members", &roster])?;
    founder.run_headless(&["provision", "--no-recovery"])?;

    let mut before_removal = Server::spawn(&member, Mnemonic::Unset)?;
    let (refused, text) = before_removal.remember("written before the removal")?;
    assert!(!refused, "a write before any rotation succeeds: {text}");
    drop(before_removal);

    let removal = founder.run_headless(&["remove", &removed.address()?])?;
    assert!(
        removal.contains("rotated team"),
        "headless remove rotates the key from author_seed_hex: {removal}"
    );

    // Headless `member` (joined via `hippius-mem join`) unwraps and seals under
    // epoch 1 WITHOUT `HIPPIUS_MEM_MNEMONIC`.
    let mut headless_member = Server::spawn(&member, Mnemonic::Unset)?;
    let sealed_at_1 = headless_member.remember_id("sealed under the rotated key")?;
    drop(headless_member);
    assert_eq!(
        key_epochs_of(live.raw_bucket(), &member.address()?).await?,
        [0, 1],
        "the headless member's write after the removal is sealed under epoch 1"
    );
    let founder_doctor = founder.command(Mnemonic::Unset).arg("doctor").output()?;
    assert!(
        founder_doctor.status.success(),
        "headless founder doctor passes after join + remove: {}",
        String::from_utf8_lossy(&founder_doctor.stderr)
    );

    // Legacy mnemonic-keyed member refuses without its mnemonic, then unwraps
    // additively once `HIPPIUS_MEM_MNEMONIC` is provided.
    assert_keyless_member_refusals(&legacy, live.raw_bucket(), &sealed_at_1).await?;
    let mut with_mnemonic = Server::spawn(&legacy, Mnemonic::Set)?;
    with_mnemonic.remember_id("legacy member seals under epoch 1 with mnemonic")?;
    drop(with_mnemonic);
    assert_eq!(
        key_epochs_of(live.raw_bucket(), &legacy.address()?).await?,
        [1],
        "legacy member seals under epoch 1 via additive mnemonic unwrap"
    );

    clear_team(&live.raw_bucket(), TEAM).await;
    Ok(())
}

/// `join --bundle` WITHOUT `HIPPIUS_MEM_MNEMONIC` publishes this machine's
/// `author_seed_hex`-derived member key unconditionally, so the founder's next
/// `provision` wraps rotated keys to it without requiring a mnemonic.
#[tokio::test]
#[ignore = "needs a live S3-compatible endpoint (the MinIO CI job, or a local MinIO)"]
async fn joining_by_bundle_without_a_mnemonic_publishes_the_member_key() -> anyhow::Result<()> {
    let live = Live::from_env()?;
    clear_team(&live.raw_bucket(), JOIN_TEAM).await;

    let joiner = Machine::new(
        34,
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
    )?;
    let bundle_path = joiner.home.path().join("invite.toml");
    std::fs::write(
        &bundle_path,
        format!(
            "s3_endpoint = \"{endpoint}\"\nbucket = \"{bucket}\"\nteam = \"{JOIN_TEAM}\"\n\
             max_epoch = 1\naccess_key_id = \"{access}\"\nsecret = \"{secret}\"\n",
            endpoint = live.endpoint,
            bucket = live.bucket,
            access = live.access_key_id,
            secret = live.secret,
        ),
    )?;
    let stdout = joiner.run_headless(&["join", "--bundle", &bundle_path.to_string_lossy()])?;
    assert!(
        stdout.contains("Member key published to the team bucket") && stdout.contains("PENDING"),
        "the joiner publishes its key without HIPPIUS_MEM_MNEMONIC and is pending: {stdout}"
    );

    let member_keys = load_member_keys(&live.raw_bucket(), JOIN_TEAM).await?;
    assert_eq!(member_keys.len(), 1, "one member key: {member_keys:?}");
    let written = std::fs::read_to_string(joiner.config_path())?;
    assert!(
        !written.contains("team_key_hex"),
        "an invite carries no team key: {written}"
    );
    let seed_hex = written
        .lines()
        .find_map(|line| line.strip_prefix("author_seed_hex = \""))
        .context("written config carries author_seed_hex")?
        .trim_end_matches('"');
    let seed: [u8; 32] = hippius_mem_core::hex::decode(seed_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("author_seed_hex is 32 bytes"))?;
    let expected = Identity::from_seed(Zeroizing::new(seed), NetworkPrefix::HIPPIUS)?;
    assert_eq!(member_keys[0].x25519_public, expected.x25519_public());

    clear_team(&live.raw_bucket(), JOIN_TEAM).await;
    Ok(())
}

/// The team namespace the member-provision test owns.
const PROVISION_TEAM: &str = "rw-provision-live";

/// After a rotation, a member's `provision` (with or without a recovery key)
/// fails before it writes: every wrap and the manifest stay byte for byte, and
/// the founder still reads its epoch-1 note from a fresh session. A member's
/// `provision` used to replace the founder's wraps with ones only it signed,
/// which no reader accepts, so the epoch-1 notes became unreadable to everyone.
#[tokio::test]
#[ignore = "needs a live S3-compatible endpoint (the MinIO CI job, or a local MinIO)"]
async fn a_members_provision_changes_no_wrap_and_the_founder_keeps_reading() -> anyhow::Result<()> {
    let live = Live::from_env()?;
    let bucket = live.raw_bucket();
    clear_team(&bucket, PROVISION_TEAM).await;

    let founder = Machine::new(
        41,
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk",
    )?;
    let member = Machine::new(
        42,
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )?;
    let founder_address = founder.address()?;
    for machine in [&founder, &member] {
        machine.write_config(&live, PROVISION_TEAM, &founder_address)?;
        machine.run(&["join"])?;
    }
    founder.run(&["publish-membership", "--members", &member.address()?])?;
    founder.run(&["provision", "--no-recovery"])?;
    founder.run(&["rotate"])?;
    let mut session = Server::spawn(&founder, Mnemonic::Set)?;
    let id = session.remember_id("sealed under epoch one by the founder")?;
    drop(session);

    let keys = format!("{PROVISION_TEAM}/_keys/");
    let manifests = format!("{PROVISION_TEAM}/_manifest/");
    let wraps_before = objects_under(&bucket, &keys).await?;
    let manifests_before = objects_under(&bucket, &manifests).await?;
    member.confirm_roster()?;
    for args in [&["provision", "--no-recovery"][..], &["provision"][..]] {
        let output = member.command(Mnemonic::Set).args(args).output()?;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success()
                && stderr.contains("only the team founder")
                && !stderr.contains("key shares failed"),
            "a member's `{}` must be refused, as itself: {stderr}",
            args.join(" ")
        );
    }
    assert_eq!(objects_under(&bucket, &keys).await?, wraps_before);
    assert_eq!(objects_under(&bucket, &manifests).await?, manifests_before);

    let mut session = Server::spawn(&founder, Mnemonic::Set)?;
    let (failed, text) = session.call("get", &json!({ "id": id }))?;
    assert!(
        !failed && text.contains("written after the removal"),
        "the founder reads its epoch-1 note: {text}"
    );
    drop(session);

    clear_team(&bucket, PROVISION_TEAM).await;
    Ok(())
}

/// The team namespace the rekey status test owns.
const REKEY_STATUS_TEAM: &str = "rw-rekey-status-live";

/// `admin rekey --status --json` reports the rekey a founder just ran.
#[tokio::test]
#[ignore = "needs a live S3-compatible endpoint (the MinIO CI job, or a local MinIO)"]
async fn rekey_status_json_reports_a_rekey() -> anyhow::Result<()> {
    let live = Live::from_env()?;
    let bucket = live.raw_bucket();
    clear_team(&bucket, REKEY_STATUS_TEAM).await;
    let founder = Machine::new(
        47,
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk",
    )?;
    let address = founder.address()?;
    founder.write_config(&live, REKEY_STATUS_TEAM, &address)?;
    founder.run(&["join"])?;
    founder.run(&["publish-membership", "--members", &address])?;
    founder.run(&["provision", "--no-recovery"])?;
    founder.run(&["admin", "rekey"])?;

    let status: Value =
        serde_json::from_str(&founder.run(&["admin", "rekey", "--status", "--json"])?)?;
    clear_team(&bucket, REKEY_STATUS_TEAM).await;
    assert_eq!(status["target_epoch"], 1, "{status:#}");
    assert_eq!(status["finished"], false, "{status:#}");
    assert_eq!(status["pending"], serde_json::json!([]), "{status:#}");
    Ok(())
}

/// The team namespace the recovery-key retirement test owns.
const RECOVERY_TEAM: &str = "rw-recovery-wraps-live";

/// The recovery seed a `provision` printed: the line after its banner.
fn printed_recovery_seed(stdout: &str) -> anyhow::Result<[u8; 32]> {
    let line = stdout
        .lines()
        .skip_while(|line| !line.contains("RECOVERY SEED"))
        .nth(1)
        .with_context(|| format!("provision printed no recovery seed: {stdout}"))?;
    let bytes = hippius_mem_core::hex::decode(line.trim())?;
    <[u8; 32]>::try_from(bytes.as_slice()).context("a recovery seed is 32 bytes")
}

/// A founder's bare re-`provision` preserves an existing recovery key, while
/// `provision --rotate-recovery` names a new recovery key and leaves every
/// member able to read an epoch whose wraps the previous recovery key signed
/// (the wraps are signed again by the founder in the same run).
#[tokio::test]
#[ignore = "needs a live S3-compatible endpoint (the MinIO CI job, or a local MinIO)"]
async fn retiring_the_recovery_key_keeps_the_epochs_it_wrapped_readable() -> anyhow::Result<()> {
    let live = Live::from_env()?;
    let bucket = live.raw_bucket();
    clear_team(&bucket, RECOVERY_TEAM).await;

    let founder = Machine::new(
        45,
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk",
    )?;
    let member = Machine::new(
        46,
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )?;
    let founder_address = founder.address()?;
    for machine in [&founder, &member] {
        machine.write_config(&live, RECOVERY_TEAM, &founder_address)?;
        machine.run(&["join"])?;
    }
    founder.run(&["publish-membership", "--members", &member.address()?])?;
    let seed = printed_recovery_seed(&founder.run(&["provision"])?)?;

    // Epoch 1, wrapped to both machines by the recovery key's holder.
    let recovery = Sr25519Signer::from_seed_with_prefix(&seed, NetworkPrefix::HIPPIUS)?;
    let wrapped = rotate_team_key(
        &bucket,
        RECOVERY_TEAM,
        &SecretKey::from_bytes([92_u8; 32]),
        1,
        &load_member_keys(&bucket, RECOVERY_TEAM).await?,
        Some(&Ss58::new(&founder_address)?),
        &recovery,
    )
    .await?;
    assert_eq!(
        wrapped.len(),
        2,
        "epoch 1 reaches the founder and the member"
    );
    let mut session = Server::spawn(&member, Mnemonic::Set)?;
    let id = session.remember_id("sealed under the epoch the recovery key wrapped")?;
    drop(session);

    let preserved = founder.run(&["provision"])?;
    assert!(
        preserved.contains("existing recovery key") && !preserved.contains("RECOVERY SEED"),
        "bare re-provision must preserve the existing recovery key: {preserved}"
    );

    let provision = founder.run(&["provision", "--rotate-recovery"])?;
    assert!(
        provision.contains("REPLACES the previous recovery seed"),
        "{provision}"
    );

    for machine in [&member, &founder] {
        let mut session = Server::spawn(machine, Mnemonic::Set)?;
        let (failed, text) = session.call("get", &json!({ "id": id }))?;
        assert!(!failed, "the epoch-1 note is still readable: {text}");
    }

    clear_team(&bucket, RECOVERY_TEAM).await;
    Ok(())
}

/// The team namespace the classical-signature retirement test owns.
const CLASSICAL_TEAM: &str = "rw-retire-classical-live";

/// `provision --retire-classical` publishes the cut-off, running it again
/// changes nothing, and members keep reading and writing across it and across
/// the next rotation.
#[tokio::test]
#[ignore = "needs a live S3-compatible endpoint (the MinIO CI job, or a local MinIO)"]
async fn retiring_classical_signatures_keeps_the_team_working() -> anyhow::Result<()> {
    let live = Live::from_env()?;
    let bucket = live.raw_bucket();
    clear_team(&bucket, CLASSICAL_TEAM).await;
    let founder = Machine::new(
        61,
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk",
    )?;
    let member = Machine::new(
        62,
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )?;
    let founder_address = founder.address()?;
    for machine in [&founder, &member] {
        machine.write_config(&live, CLASSICAL_TEAM, &founder_address)?;
        machine.run(&["join"])?;
    }
    founder.run(&["publish-membership", "--members", &member.address()?])?;
    founder.run(&["provision", "--no-recovery"])?;
    founder.run(&["rotate"])?;
    let before = Server::spawn(&member, Mnemonic::Set)?.remember_id("before the cut-off")?;

    for _ in 0..2 {
        founder.run(&["provision", "--no-recovery", "--retire-classical"])?;
        let manifest = hippius_mem_core::load_manifest(&bucket, CLASSICAL_TEAM, None)
            .await?
            .context("a live manifest")?;
        assert!(manifest.retires_classical_signatures());
    }

    founder.run(&["rotate"])?;
    let after = Server::spawn(&member, Mnemonic::Set)?.remember_id("after the cut-off")?;
    for machine in [&founder, &member] {
        let mut session = Server::spawn(machine, Mnemonic::Set)?;
        for id in [&before, &after] {
            let (failed, text) = session.call("get", &json!({ "id": id }))?;
            assert!(!failed, "{id} is readable: {text}");
        }
    }
    clear_team(&bucket, CLASSICAL_TEAM).await;
    Ok(())
}

/// The team namespace the late-member test owns.
const LATE_TEAM: &str = "rw-late-member-live";

/// A member who joins after two rotations is first told by `doctor` which
/// epochs it cannot read, and after the founder's `provision` reads the notes
/// of every epoch. `provision` used to wrap only the current epoch, and
/// `doctor` passed while the epoch-1 notes stayed unreadable.
#[tokio::test]
#[ignore = "needs a live S3-compatible endpoint (the MinIO CI job, or a local MinIO)"]
async fn a_member_who_joins_after_two_rotations_reads_every_epoch() -> anyhow::Result<()> {
    let live = Live::from_env()?;
    let bucket = live.raw_bucket();
    clear_team(&bucket, LATE_TEAM).await;

    let founder = Machine::new(
        51,
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk",
    )?;
    let member = Machine::new(
        52,
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )?;
    let late = Machine::new(
        53,
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
    )?;
    let founder_address = founder.address()?;
    for machine in [&founder, &member, &late] {
        machine.write_config(&live, LATE_TEAM, &founder_address)?;
    }
    founder.run(&["join"])?;
    member.run(&["join"])?;
    founder.run(&["publish-membership", "--members", &member.address()?])?;
    founder.run(&["provision", "--no-recovery"])?;
    let mut ids = Vec::new();
    for summary in ["sealed under epoch one", "sealed under epoch two"] {
        founder.run(&["rotate"])?;
        let mut session = Server::spawn(&member, Mnemonic::Set)?;
        ids.push(session.remember_id(summary)?);
    }

    late.run(&["join"])?;
    let roster = [member.address()?, late.address()?].join(",");
    founder.run(&["publish-membership", "--members", &roster])?;
    let doctor = late.command(Mnemonic::Set).arg("doctor").output()?;
    let doctor_err = String::from_utf8_lossy(&doctor.stderr);
    assert!(
        doctor_err.contains("1 note(s) are sealed under epoch 1, which this machine"),
        "doctor names the epoch the late member cannot read: {doctor_err}"
    );

    founder.run(&["provision", "--no-recovery"])?;
    let mut session = Server::spawn(&late, Mnemonic::Set)?;
    for id in &ids {
        let (failed, text) = session.call("get", &json!({ "id": id }))?;
        assert!(!failed, "the late member reads {id}: {text}");
    }
    drop(session);
    let doctor = late.command(Mnemonic::Set).arg("doctor").output()?;
    let doctor_err = String::from_utf8_lossy(&doctor.stderr);
    assert!(
        doctor.status.success() && !doctor_err.contains("holds no key for"),
        "doctor passes once every epoch is wrapped: {doctor_err}"
    );

    clear_team(&bucket, LATE_TEAM).await;
    Ok(())
}

/// The team namespace the mnemonic-mismatch test owns.
const MISMATCH_TEAM: &str = "rw-mnemonic-mismatch-live";

/// `rotate` and `remove` when the founder's published `_memberkeys/` entry has
/// a different X25519 key (e.g. a legacy mnemonic-derived key that does not
/// match `author_seed_hex`), or run by a non-founder member, or with nothing to
/// rotate, write nothing: the published member keys and the wraps stay byte for
/// byte.
#[tokio::test]
#[ignore = "needs a live S3-compatible endpoint (the MinIO CI job, or a local MinIO)"]
async fn a_rotation_with_another_mnemonic_writes_nothing() -> anyhow::Result<()> {
    const OTHER_MNEMONIC: &str =
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
    let live = Live::from_env()?;
    let bucket = live.raw_bucket();
    clear_team(&bucket, MISMATCH_TEAM).await;

    let founder = Machine::new(
        47,
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk",
    )?;
    let member = Machine::new(
        48,
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )?;
    let outsider = Machine::new(49, OTHER_MNEMONIC)?;
    let founder_address = founder.address()?;
    for machine in [&founder, &member, &outsider] {
        machine.write_config(&live, MISMATCH_TEAM, &founder_address)?;
    }
    // Plant a legacy mnemonic-derived MemberKey for the founder so `rotate` and
    // `remove` see a conflicting X25519 key under `_memberkeys/{founder}`.
    let founder_signer =
        Sr25519Signer::from_seed_with_prefix(&founder.seed, NetworkPrefix::HIPPIUS)?;
    let legacy_founder_id = derive_identity(founder.mnemonic, NetworkPrefix::HIPPIUS)?;
    publish_member_key(
        &bucket,
        MISMATCH_TEAM,
        &MemberKey::create_signed(&founder_signer, &legacy_founder_id),
    )
    .await?;
    member.run_headless(&["join"])?;
    founder.run(&["publish-membership", "--members", &member.address()?])?;
    founder.run(&["provision", "--no-recovery"])?;

    let watched = [
        format!("{MISMATCH_TEAM}/_memberkeys/"),
        format!("{MISMATCH_TEAM}/_keys/"),
        format!("{MISMATCH_TEAM}/_manifest/"),
    ];
    let mut before = Vec::new();
    for prefix in &watched {
        before.push(objects_under(&bucket, prefix).await?);
    }

    let member_address = member.address()?;
    outsider.confirm_roster()?;
    let attempts: [(&Machine, &[&str], &str); 4] = [
        (&founder, &["rotate"], "made with another mnemonic"),
        (
            &founder,
            &["remove", &member_address],
            "made with another mnemonic",
        ),
        (&outsider, &["rotate"], "only the team founder"),
        (
            &founder,
            &["remove", &outsider.address()?],
            "skipping rotation",
        ),
    ];
    for (machine, args, expected) in attempts {
        let output = machine
            .command(Mnemonic::Unset)
            .env("HIPPIUS_MEM_MNEMONIC", OTHER_MNEMONIC)
            .args(args)
            .output()?;
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(said.contains(expected), "`{}`: {said}", args.join(" "));
    }
    for (prefix, before) in watched.iter().zip(&before) {
        assert_eq!(
            &objects_under(&bucket, prefix).await?,
            before,
            "{prefix} unchanged"
        );
    }

    clear_team(&bucket, MISMATCH_TEAM).await;
    Ok(())
}

/// The team namespace the never-joined-founder test owns.
const FOUNDER_TEAM: &str = "rw-founder-live";

/// A founder that follows the runbook without `join` and runs `rotate` WITHOUT
/// `HIPPIUS_MEM_MNEMONIC` still reads the epoch it minted: `rotate` publishes
/// the founder's `author_seed_hex`-derived member key first and says so, the
/// new epoch is wrapped to the founder, its headless session reads a member's
/// note sealed under epoch 1, and exporting an unrelated valid
/// `HIPPIUS_MEM_MNEMONIC` does not break `doctor` or the server.
#[tokio::test]
#[ignore = "needs a live S3-compatible endpoint (the MinIO CI job, or a local MinIO)"]
async fn a_founder_who_never_joined_reads_the_epoch_its_rotate_mints() -> anyhow::Result<()> {
    const UNRELATED_MNEMONIC: &str =
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
    let live = Live::from_env()?;
    let bucket = live.raw_bucket();
    clear_team(&bucket, FOUNDER_TEAM).await;

    let founder = Machine::new(
        61,
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk",
    )?;
    let member = Machine::new(
        62,
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )?;
    let founder_address = founder.address()?;
    for machine in [&founder, &member] {
        machine.write_config(&live, FOUNDER_TEAM, &founder_address)?;
    }
    member.run_headless(&["join"])?;
    founder.run_headless(&["publish-membership", "--members", &member.address()?])?;
    founder.run_headless(&["provision", "--no-recovery"])?;

    let rotation = founder.run_headless(&["rotate"])?;
    assert!(
        rotation.contains("published this machine's member key")
            && rotation.contains(&format!("  {founder_address}")),
        "headless rotate publishes the founder's key and wraps the founder: {rotation}"
    );
    let mut session = Server::spawn(&member, Mnemonic::Unset)?;
    let id = session.remember_id("sealed under epoch one by a member")?;
    drop(session);

    let mut session = Server::spawn(&founder, Mnemonic::Unset)?;
    let (failed, text) = session.call("get", &json!({ "id": id }))?;
    assert!(
        !failed,
        "the headless founder reads the member's epoch-1 note: {text}"
    );
    drop(session);
    let doctor = founder.command(Mnemonic::Unset).arg("doctor").output()?;
    assert!(
        doctor.status.success(),
        "doctor passes headless for the founder: {}",
        String::from_utf8_lossy(&doctor.stderr)
    );
    let doctor_with_unrelated = founder
        .command(Mnemonic::Unset)
        .env("HIPPIUS_MEM_MNEMONIC", UNRELATED_MNEMONIC)
        .arg("doctor")
        .output()?;
    assert!(
        doctor_with_unrelated.status.success(),
        "an unrelated HIPPIUS_MEM_MNEMONIC does not shadow author_seed_hex: {}",
        String::from_utf8_lossy(&doctor_with_unrelated.stderr)
    );

    clear_team(&bucket, FOUNDER_TEAM).await;
    Ok(())
}

/// The team namespace the stranded-epoch repair test owns.
const STRANDED_TEAM: &str = "rw-stranded-live";

/// An epoch an older release minted without the founder (wrapped by the
/// founder to the member only) is repaired: `doctor` names the repair, the
/// member's `admin share-epoch-keys` sends the founder the opening of its own
/// founder-signed wrap, and the founder's `provision` loads the key from that
/// wrap and wraps it to the founder, whose fresh session then reads the
/// member's note. Before, no command could give the founder that epoch.
#[tokio::test]
#[ignore = "needs a live S3-compatible endpoint (the MinIO CI job, or a local MinIO)"]
async fn a_founder_stranded_by_an_older_rotation_recovers_the_epoch() -> anyhow::Result<()> {
    let live = Live::from_env()?;
    let bucket = live.raw_bucket();
    clear_team(&bucket, STRANDED_TEAM).await;

    let founder = Machine::new(
        71,
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk",
    )?;
    let member = Machine::new(
        72,
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )?;
    let founder_address = founder.address()?;
    for machine in [&founder, &member] {
        machine.write_config(&live, STRANDED_TEAM, &founder_address)?;
    }
    member.run(&["join"])?;
    founder.run(&["publish-membership", "--members", &member.address()?])?;
    founder.run(&["provision", "--no-recovery"])?;

    // What an older `rotate` by a founder that never joined left behind.
    let founder_signer =
        Sr25519Signer::from_seed_with_prefix(&founder.seed, NetworkPrefix::HIPPIUS)?;
    let member_keys = load_member_keys(&bucket, STRANDED_TEAM).await?;
    let founder_pin = Ss58::new(&founder_address)?;
    let wrapped = rotate_team_key(
        &bucket,
        STRANDED_TEAM,
        &SecretKey::from_bytes([91_u8; 32]),
        1,
        &member_keys,
        Some(&founder_pin),
        &founder_signer,
    )
    .await?;
    assert_eq!(wrapped.len(), 1, "epoch 1 reaches the member only");
    let mut session = Server::spawn(&member, Mnemonic::Set)?;
    let id = session.remember_id("sealed under the stranded epoch")?;
    drop(session);

    founder.run(&["join"])?;
    let doctor = founder.command(Mnemonic::Set).arg("doctor").output()?;
    let doctor_err = String::from_utf8_lossy(&doctor.stderr);
    assert!(
        !doctor.status.success() && doctor_err.contains("admin share-epoch-keys"),
        "doctor names the repair: {doctor_err}"
    );

    member.confirm_roster()?;
    let shared = member.run(&["admin", "share-epoch-keys"])?;
    assert!(
        shared.contains("shared the key of epoch 0, 1 with"),
        "{shared}"
    );
    let provision = founder.run(&["provision", "--no-recovery"])?;
    assert!(
        provision.contains("loaded the key of epoch 1"),
        "provision loads the shared epoch: {provision}"
    );

    let mut session = Server::spawn(&founder, Mnemonic::Set)?;
    let (failed, text) = session.call("get", &json!({ "id": id }))?;
    assert!(
        !failed,
        "the founder reads the stranded epoch's note: {text}"
    );
    drop(session);
    let doctor = founder.command(Mnemonic::Set).arg("doctor").output()?;
    assert!(
        doctor.status.success(),
        "doctor passes once the founder holds the epoch: {}",
        String::from_utf8_lossy(&doctor.stderr)
    );

    clear_team(&bucket, STRANDED_TEAM).await;
    Ok(())
}

/// The team namespace the unrecoverable-epoch test owns.
const LOST_TEAM: &str = "rw-lost-epoch-live";

/// When the founder lacks an epoch and the member's own wrap of it is one no
/// reader accepts (what a member's 0.8.0 `provision` left), `admin
/// share-epoch-keys` fails and names the epoch, and `doctor` on the founder's
/// machine says such an epoch cannot be recovered. The command used to exit 0
/// saying the founder already held every epoch.
#[tokio::test]
#[ignore = "needs a live S3-compatible endpoint (the MinIO CI job, or a local MinIO)"]
async fn an_epoch_no_member_can_share_is_named_as_lost() -> anyhow::Result<()> {
    let live = Live::from_env()?;
    let bucket = live.raw_bucket();
    clear_team(&bucket, LOST_TEAM).await;

    let founder = Machine::new(
        73,
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk",
    )?;
    let member = Machine::new(
        74,
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )?;
    let founder_address = founder.address()?;
    for machine in [&founder, &member] {
        machine.write_config(&live, LOST_TEAM, &founder_address)?;
    }
    member.run(&["join"])?;
    founder.run(&["publish-membership", "--members", &member.address()?])?;
    founder.run(&["provision", "--no-recovery"])?;

    // Epoch 1 reached only the member, and the member's wrap of it was then
    // replaced by one the member signed.
    let epoch_key = SecretKey::from_bytes([93_u8; 32]);
    let founder_signer =
        Sr25519Signer::from_seed_with_prefix(&founder.seed, NetworkPrefix::HIPPIUS)?;
    let member_keys = load_member_keys(&bucket, LOST_TEAM).await?;
    let founder_pin = Ss58::new(&founder_address)?;
    rotate_team_key(
        &bucket,
        LOST_TEAM,
        &epoch_key,
        1,
        &member_keys,
        Some(&founder_pin),
        &founder_signer,
    )
    .await?;
    let mut session = Server::spawn(&member, Mnemonic::Set)?;
    session.remember_id("sealed under the epoch that is lost")?;
    drop(session);
    let member_signer = Sr25519Signer::from_seed_with_prefix(&member.seed, NetworkPrefix::HIPPIUS)?;
    let member_address = member.address()?;
    let member_key = member_keys
        .iter()
        .find(|key| key.ss58.as_str() == member_address)
        .context("the member joined")?;
    let replaced = wrap_team_key(
        LOST_TEAM,
        &epoch_key,
        &member_key.ss58,
        &member_key.x25519_public,
        None,
        1,
        &member_signer,
    )?;
    bucket
        .put(
            &wrapped_key_key(LOST_TEAM, 1, &member_address),
            serde_json::to_vec(&replaced)?,
        )
        .await?;

    founder.run(&["join"])?;
    member.confirm_roster()?;
    let shared = member
        .command(Mnemonic::Set)
        .args(["admin", "share-epoch-keys"])
        .output()?;
    let shared_err = String::from_utf8_lossy(&shared.stderr);
    assert!(
        !shared.status.success() && shared_err.contains("could not share epoch 1"),
        "share-epoch-keys names the epoch it cannot share: {shared_err}"
    );
    let doctor = founder.command(Mnemonic::Set).arg("doctor").output()?;
    let doctor_err = String::from_utf8_lossy(&doctor.stderr);
    assert!(
        doctor_err.contains("the epoch cannot be recovered"),
        "doctor says when the epoch is lost: {doctor_err}"
    );

    clear_team(&bucket, LOST_TEAM).await;
    Ok(())
}

/// The team namespace the live-session removal test owns.
const SESSION_TEAM: &str = "rw-live-session-live";

/// A member's session that wrote a moment before the founder removed someone
/// is refused its next write, after `refresh` and without one, instead of
/// sealing it under the key the removed member holds. The session used to
/// keep sealing under the old key for a minute after its last write.
#[tokio::test]
#[ignore = "needs a live S3-compatible endpoint (the MinIO CI job, or a local MinIO)"]
async fn a_session_that_just_wrote_is_refused_after_a_removal() -> anyhow::Result<()> {
    let live = Live::from_env()?;
    let bucket = live.raw_bucket();
    clear_team(&bucket, SESSION_TEAM).await;

    let founder = Machine::new(
        81,
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk",
    )?;
    let member = Machine::new(
        82,
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )?;
    let removed = Machine::new(
        83,
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
    )?;
    let founder_address = founder.address()?;
    for machine in [&founder, &member, &removed] {
        machine.write_config(&live, SESSION_TEAM, &founder_address)?;
        machine.run(&["join"])?;
    }
    let roster = [member.address()?, removed.address()?].join(",");
    founder.run(&["publish-membership", "--members", &roster])?;
    founder.run(&["provision", "--no-recovery"])?;

    let mut session = Server::spawn(&member, Mnemonic::Set)?;
    session.remember_id("written before the removal")?;
    founder.run(&["remove", &removed.address()?])?;

    let (refused, text) = session.remember("written right after the removal")?;
    assert!(
        refused && text.contains("rotated its key to epoch 1"),
        "the session refuses at once: {text}"
    );
    let (failed, text) = session.call("refresh", &json!({}))?;
    assert!(!failed, "{text}");
    let (refused, text) = session.remember("written after a refresh")?;
    assert!(
        refused && text.contains("rotated its key to epoch 1"),
        "the session refuses after a refresh: {text}"
    );
    drop(session);
    assert_eq!(
        key_epochs_of_team(live.raw_bucket(), SESSION_TEAM, &member.address()?).await?,
        [0],
        "nothing was sealed after the removal"
    );

    clear_team(&bucket, SESSION_TEAM).await;
    Ok(())
}

/// The team namespace the never-rotated removal test owns.
const UNROTATED_TEAM: &str = "rw-unrotated-live";

/// A roster that shrank while the team stayed at epoch 0 (what `remove` left
/// when it could not rotate before 0.8.1) is flagged by `doctor`, a `remove`
/// re-run says it did not rotate instead of pointing at "the rotation above",
/// and `rotate` clears the warning. `doctor` used to pass such a team.
#[tokio::test]
#[ignore = "needs a live S3-compatible endpoint (the MinIO CI job, or a local MinIO)"]
async fn a_removal_that_never_rotated_is_flagged_until_a_rotation() -> anyhow::Result<()> {
    let live = Live::from_env()?;
    let bucket = live.raw_bucket();
    clear_team(&bucket, UNROTATED_TEAM).await;

    let founder = Machine::new(
        91,
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk",
    )?;
    let kept = Machine::new(
        92,
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
    )?;
    let removed = Machine::new(
        93,
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
    )?;
    let founder_address = founder.address()?;
    founder.write_config(&live, UNROTATED_TEAM, &founder_address)?;
    let removed_address = removed.address()?;
    let both = [kept.address()?, removed_address.clone()].join(",");
    founder.run(&["publish-membership", "--members", &both])?;
    founder.run(&["publish-membership", "--members", &kept.address()?])?;

    let doctor = founder.command(Mnemonic::Set).arg("doctor").output()?;
    let doctor_err = String::from_utf8_lossy(&doctor.stderr);
    assert!(
        doctor_err.contains(&format!(
            "{removed_address} was removed from the roster, but the team key was never rotated"
        )),
        "doctor flags the unrotated removal: {doctor_err}"
    );

    let removal = founder.run(&["remove", &removed_address])?;
    assert!(
        removal.contains("already excludes")
            && removal.contains("This run did not rotate")
            && !removal.contains("the rotation above"),
        "the banner does not claim a rotation: {removal}"
    );

    founder.run(&["rotate"])?;
    let doctor = founder.command(Mnemonic::Set).arg("doctor").output()?;
    let doctor_err = String::from_utf8_lossy(&doctor.stderr);
    assert!(
        !doctor_err.contains("was removed from the roster"),
        "a rotation clears the warning: {doctor_err}"
    );

    clear_team(&bucket, UNROTATED_TEAM).await;
    Ok(())
}

/// The primary profile's namespace in the routing test.
const ROUTING_PRIMARY: &str = "rw-routing-primary-live";

/// Run `members`, `admin quarantine`, `provision` and `recover` from
/// `checkout`, as the routing test's founder, and check each answered for the
/// routed team.
fn other_team_commands_act_on(founder: &Machine, checkout: &std::path::Path) -> anyhow::Result<()> {
    let routed = |args: &[&str]| {
        founder
            .command(Mnemonic::Set)
            .current_dir(checkout)
            .args(args)
            .output()
    };
    let members = routed(&["members"])?;
    assert!(
        String::from_utf8_lossy(&members.stdout).contains(&founder.address()?),
        "members lists the routed roster: {}",
        String::from_utf8_lossy(&members.stderr)
    );
    let quarantine = routed(&["admin", "quarantine"])?;
    assert!(
        quarantine.status.success()
            && String::from_utf8_lossy(&quarantine.stderr).contains("no quarantine"),
        "admin quarantine inspects the routed op-log: {}",
        String::from_utf8_lossy(&quarantine.stderr)
    );
    let provision = routed(&["provision"])?;
    let seed = printed_recovery_seed(&String::from_utf8_lossy(&provision.stdout))?;
    let mut recover = founder
        .command(Mnemonic::Set)
        .current_dir(checkout)
        .arg("recover")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    writeln!(
        recover.stdin.take().context("stdin is piped")?,
        "{}",
        hippius_mem_core::hex::encode(seed)
    )?;
    let recovered = recover.wait_with_output()?;
    assert!(
        recovered.status.success()
            && String::from_utf8_lossy(&recovered.stdout).contains("New founder"),
        "recover acts on the routed team: {}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    Ok(())
}

/// The `[[teams]]` profile's namespace in the routing test.
const ROUTING_TEAM: &str = "rw-routing-team-live";

/// Team commands (`publish-membership`, `members`, `admin quarantine`,
/// `provision`, `recover`) run from a checkout whose remote routes to a
/// `[[teams]]` profile act on that profile, as `doctor` and the server do. Team commands
/// used to act on the primary profile wherever they ran, so a founder of an
/// org-routed team published its roster into the personal namespace.
#[tokio::test]
#[ignore = "needs a live S3-compatible endpoint (the MinIO CI job, or a local MinIO)"]
async fn a_team_command_acts_on_the_profile_the_remote_routes_to() -> anyhow::Result<()> {
    let live = Live::from_env()?;
    let bucket = live.raw_bucket();
    for team in [ROUTING_PRIMARY, ROUTING_TEAM] {
        clear_team(&bucket, team).await;
    }

    let founder = Machine::new(
        95,
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk",
    )?;
    // Both profiles share the bucket, credentials, key and seed; only the
    // namespace tells them apart.
    let profile = format!(
        "bucket = \"{bucket}\"\naccess_key_id = \"{access}\"\nsecret = \"{secret}\"\n\
         team_key_hex = \"{TEAM_KEY_HEX}\"\nauthor_seed_hex = \"{seed}\"\n\
         founder_ss58 = \"{founder}\"\n",
        bucket = live.bucket,
        access = live.access_key_id,
        secret = live.secret,
        seed = hippius_mem_core::hex::encode(founder.seed),
        founder = founder.address()?,
    );
    std::fs::write(
        founder.config_path(),
        format!(
            "s3_endpoint = \"{endpoint}\"\ns3_region = \"{region}\"\nsemantic_embeddings = false\n\
             team = \"{ROUTING_PRIMARY}\"\n{primary}\n[[teams]]\nname = \"{ROUTING_TEAM}\"\n\
             orgs = [\"github.com/acme\"]\n{routed}",
            endpoint = live.endpoint,
            region = live.region,
            primary = profile,
            routed = profile,
        ),
    )?;
    let checkout = founder.home.path().join("app");
    std::fs::create_dir_all(&checkout)?;
    for args in [
        &["init", "-q"][..],
        &["remote", "add", "origin", "git@github.com:acme/app.git"][..],
    ] {
        let status = Command::new("git")
            .args(args)
            .current_dir(&checkout)
            .status()?;
        assert!(status.success(), "git {}", args.join(" "));
    }

    let output = founder
        .command(Mnemonic::Set)
        .current_dir(&checkout)
        .args(["publish-membership", "--members", &founder.address()?])
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        bucket
            .list(&format!("{ROUTING_TEAM}/_manifest/"))
            .await?
            .len(),
        1,
        "the routed profile's roster is published"
    );
    other_team_commands_act_on(&founder, &checkout)?;
    assert_eq!(
        bucket
            .list(&format!("{ROUTING_TEAM}/_manifest/"))
            .await?
            .len(),
        3,
        "the roster, the recovery key and the recovery, all on the routed profile"
    );
    assert!(
        bucket
            .list(&format!("{ROUTING_PRIMARY}/_manifest/"))
            .await?
            .is_empty(),
        "the primary profile is untouched"
    );

    for team in [ROUTING_PRIMARY, ROUTING_TEAM] {
        clear_team(&bucket, team).await;
    }
    Ok(())
}
