//! End-to-end CLI tests for `hippius-mem join --bundle -`: the real binary,
//! the real stdin path, and the real filesystem — the exact surface a joiner
//! touches. Uses a loopback mock S3 listener so `join --bundle` never touches
//! an external network while verifying unconditional `MemberKey` publication
//! from `author_seed_hex` (without `HIPPIUS_MEM_MNEMONIC`).

#![expect(
    clippy::panic_in_result_fn,
    reason = "Result-returning tests use `?` for setup but still assert on outcomes; the assertions are the test"
)]
#![expect(
    clippy::expect_used,
    reason = "tests assert on hand-built fixtures where construction cannot fail"
)]

use crate::support;

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// 64 hex chars decoding to 32 bytes — valid team-key material.
fn hex64(byte: &str) -> String {
    byte.repeat(32)
}

type RecordedPut = (String, Vec<u8>);

/// Minimal loopback S3 responder recording `PUT` uploads (`(path, body)`).
struct MockS3 {
    endpoint: String,
    puts: Arc<Mutex<Vec<RecordedPut>>>,
    stop: Arc<AtomicBool>,
    addr: std::net::SocketAddr,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl MockS3 {
    fn spawn(allow_writes: bool) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let puts = Arc::new(Mutex::new(Vec::new()));
        let puts_bg = Arc::clone(&puts);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let worker = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if stop_bg.load(Ordering::Relaxed) {
                    break;
                }
                handle_mock_s3_conn(stream, allow_writes, &puts_bg);
            }
        });
        Ok(Self {
            endpoint: format!("http://{addr}"),
            puts,
            stop,
            addr,
            worker: Some(worker),
        })
    }

    fn recorded_puts(&self) -> Vec<RecordedPut> {
        self.puts.lock().expect("puts mutex").clone()
    }

    /// Probe whether the current execution environment permits loopback TCP
    /// `connect` (false inside a network-isolated Seatbelt sandbox, true on
    /// developer machines and CI runners).
    fn loopback_connect_permitted(&self) -> bool {
        let Ok(mut stream) = TcpStream::connect(self.addr) else {
            return false;
        };
        let _ = stream.write_all(b"HEAD /probe HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        let mut sink = [0_u8; 256];
        let _ = stream.read(&mut sink);
        true
    }
}

impl Drop for MockS3 {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Only join the listener thread when waking it via loopback connect
        // succeeded; inside a network-isolated sandbox where `connect` returns
        // `PermissionDenied`, joining would block forever on `accept`.
        if TcpStream::connect(self.addr).is_ok()
            && let Some(worker) = self.worker.take()
        {
            let _ = worker.join();
        }
    }
}

fn handle_mock_s3_conn(mut stream: TcpStream, allow_writes: bool, puts: &Mutex<Vec<RecordedPut>>) {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
    let Some((method, path, body)) = read_http_request(&mut stream) else {
        return;
    };
    if !allow_writes {
        let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                   <Error><Code>AccessDenied</Code><Message>offline</Message></Error>";
        let resp = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/xml\r\n\
             x-amz-request-id: req-offline\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
            xml.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        return;
    }
    if method == "PUT" {
        puts.lock().expect("puts mutex").push((path, body));
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\nETag: \"1\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
    } else {
        let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                   <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
                   <IsTruncated>false</IsTruncated></ListBucketResult>";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{xml}",
            xml.len()
        );
        let _ = stream.write_all(resp.as_bytes());
    }
}

fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = head.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();
    let content_len = lines
        .find_map(|line| {
            let (name, val) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| val.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body_end = (body_start + content_len).min(buf.len());
    Some((method, path, buf[body_start..body_end].to_vec()))
}

/// A minimal always-present-fields bundle pointing at `endpoint`, matching the
/// shape `invite` emits (no team key).
fn bundle_text(endpoint: &str) -> String {
    format!(
        "s3_endpoint = \"{endpoint}\"\nbucket = \"team-bucket\"\nteam = \"acme\"\n\
         access_key_id = \"AKIAJOIN\"\nsecret = \"shown-once\"\n"
    )
}

#[test]
fn stdin_bundle_writes_0600_config_and_publishes_member_key_without_mnemonic() -> anyhow::Result<()>
{
    use hippius_mem_core::{Identity, MemberKey, NetworkPrefix};
    use zeroize::Zeroizing;

    let s3 = MockS3::spawn(true)?;
    let loopback_permitted = s3.loopback_connect_permitted();
    let dir = tempfile::tempdir()?;
    let config_path = dir.path().join("hippius-mem.toml");

    let mut child = support::binary()
        .args(["join", "--bundle", "-"])
        .env("HIPPIUS_MEM_CONFIG", &config_path)
        .env("HIPPIUS_MEM_ALLOW_INSECURE_ENDPOINT", "1")
        .env("RUST_LOG", "warn")
        .env_remove("HIPPIUS_MEM_MNEMONIC")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .expect("stdin was piped")
        .write_all(format!("{}max_epoch = 2\n", bundle_text(&s3.endpoint)).as_bytes())?;
    let output = child.wait_with_output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "join --bundle - failed: {stderr}");

    #[cfg(unix)]
    {
        let mode = std::fs::metadata(&config_path)?.permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "config must be owner-only: {mode:o}");
    }
    let written = std::fs::read_to_string(&config_path)?;
    assert!(written.contains("team = \"acme\""));
    assert!(
        !written.contains("team_key_hex"),
        "a joined config carries no team key: {written}"
    );
    let seed = written
        .lines()
        .find_map(|line| line.strip_prefix("author_seed_hex = \""))
        .expect("a generated author_seed_hex line")
        .trim_end_matches('"');
    let seed_bytes: [u8; 32] = hippius_mem_core::hex::decode(seed)?
        .try_into()
        .expect("32-byte seed");
    let expected_identity =
        Identity::from_seed(Zeroizing::new(seed_bytes), NetworkPrefix::HIPPIUS)?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("DELETE"), "{stdout}");
    assert!(stdout.contains("PENDING"), "{stdout}");
    assert!(
        !stdout.contains("shown-once") && !stdout.contains(&hex64("ab")),
        "secrets must never be echoed back"
    );

    if loopback_permitted {
        let puts = s3.recorded_puts();
        assert_eq!(
            puts.len(),
            1,
            "join --bundle must publish _memberkeys/{{ss58}} without HIPPIUS_MEM_MNEMONIC: {puts:?}"
        );
        assert!(
            puts[0].0.starts_with("/team-bucket/acme/_memberkeys/"),
            "unexpected PUT path: {}",
            puts[0].0
        );
        let published: MemberKey = serde_json::from_slice(&puts[0].1)?;
        assert!(published.verify(), "published MemberKey must self-verify");
        assert_eq!(
            published.x25519_public,
            expected_identity.x25519_public(),
            "published MemberKey must derive from author_seed_hex"
        );
        assert!(
            stdout.contains("Member key published to the team bucket"),
            "bundle join must confirm member-key publication without mnemonic: {stdout}"
        );
    } else {
        // Inside a network-isolated OS sandbox where TCP connect returns
        // PermissionDenied, verify the binary still attempted unconditional
        // MemberKey publication without HIPPIUS_MEM_MNEMONIC (`join_bundle::tests`
        // verifies the uploaded MemberKey bytes directly over FsBlobStore).
        assert!(
            stderr.contains("publishing the member key to the bucket failed"),
            "join --bundle must attempt member-key publication without HIPPIUS_MEM_MNEMONIC: {stderr}"
        );
    }
    Ok(())
}

/// When the S3 gateway is unreachable or refuses the upload during
/// `join --bundle`, the `0600` config is still written and the rotated-team
/// next steps tell the joiner to run `hippius-mem join` later rather than
/// falsely claiming the member key was published.
#[test]
fn a_rotated_team_joined_when_publish_fails_is_told_to_publish_later() -> anyhow::Result<()> {
    let s3 = MockS3::spawn(false)?;
    let dir = tempfile::tempdir()?;
    let config_path = dir.path().join("hippius-mem.toml");

    let mut child = support::binary()
        .args(["join", "--bundle", "-"])
        .env("HIPPIUS_MEM_CONFIG", &config_path)
        .env("HIPPIUS_MEM_ALLOW_INSECURE_ENDPOINT", "1")
        .env_remove("HIPPIUS_MEM_MNEMONIC")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .expect("stdin was piped")
        .write_all(format!("{}max_epoch = 2\n", bundle_text(&s3.endpoint)).as_bytes())?;
    let output = child.wait_with_output()?;
    assert!(
        output.status.success(),
        "join --bundle - failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("hippius-mem install --all-detected"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Publish this machine's member key"),
        "{stdout}"
    );
    assert!(stdout.contains("PENDING"), "{stdout}");
    assert!(
        !stdout.contains("Member key published to the team bucket"),
        "{stdout}"
    );
    Ok(())
}

#[test]
fn parse_failure_stderr_never_echoes_the_secret() -> anyhow::Result<()> {
    // The confirmed spec-review repro: an unterminated `secret = "...` string
    // made toml's span rendering print the raw secret line to stderr. The
    // sanitized error must fail WITHOUT the sentinel anywhere in the output.
    let dir = tempfile::tempdir()?;
    let config_path = dir.path().join("hippius-mem.toml");

    let mut child = support::binary()
        .args(["join", "--bundle", "-"])
        .env("HIPPIUS_MEM_CONFIG", &config_path)
        .env_remove("HIPPIUS_MEM_MNEMONIC")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .expect("stdin was piped")
        .write_all(b"bucket = \"b\"\nteam = \"t\"\nsecret = \"SUPERSECRETVALUE123\n")?;
    let output = child.wait_with_output()?;
    assert!(!output.status.success(), "a malformed bundle must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stderr.contains("SUPERSECRETVALUE123") && !stdout.contains("SUPERSECRETVALUE123"),
        "the secret must never be echoed back: {stderr}"
    );
    assert!(!config_path.exists(), "no half-config may be left behind");
    Ok(())
}

#[test]
fn malformed_bundle_fails_naming_the_missing_field() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let config_path = dir.path().join("hippius-mem.toml");

    let mut child = support::binary()
        .args(["join", "--bundle", "-"])
        .env("HIPPIUS_MEM_CONFIG", &config_path)
        .env_remove("HIPPIUS_MEM_MNEMONIC")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .expect("stdin was piped")
        .write_all(b"team = \"acme\"\n")?;
    let output = child.wait_with_output()?;
    assert!(!output.status.success(), "a field-less bundle must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("bucket"),
        "the error must name the first missing field: {stderr}"
    );
    assert!(!config_path.exists(), "no half-config may be left behind");
    Ok(())
}
