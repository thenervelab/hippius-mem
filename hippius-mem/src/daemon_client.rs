//! A minimal HTTP client for this machine's own loopback daemon
//! (`hippius-mem serve`).
//!
//! Hand-written over `std::net` on purpose. The two callers (`path-notes` and
//! the `call` family) each send one small request to `127.0.0.1` and read one
//! bounded answer (fixed-length or `Transfer-Encoding: chunked`), avoiding an
//! extra HTTP client crate and TLS stack in every build.

use std::fmt::Write as _;
use std::io::{Read, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context as _;

use crate::http_mcp::default_token_path_from_env;
use crate::setup::mcp::{read_token_file, response_proves_token};

/// Longest wait for the daemon to accept the connection. Loopback connects in
/// well under a millisecond or is refused at once; arbitrary headroom.
const CONNECT_TIMEOUT: Duration = Duration::from_millis(300);

/// Upper bound on any single HTTP response read from the loopback socket, so a
/// hostile or runaway local port occupant cannot exhaust memory in `call` or
/// `path-notes`.
const MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;

/// The token file a client reads: `--token-file` when given, as `serve`
/// takes it, else the file beside the config `serve` loads.
pub(crate) fn token_path(token_file: Option<&str>) -> PathBuf {
    token_file.map_or_else(default_token_path_from_env, PathBuf::from)
}

/// The daemon's bearer token, read from `path` (see [`token_path`]).
///
/// # Errors
///
/// Returns an error if the file cannot be read, which is what a machine
/// without the daemon looks like.
pub(crate) fn token(path: &Path) -> anyhow::Result<String> {
    if std::fs::symlink_metadata(path).is_err() {
        anyhow::bail!(
            "no daemon token at {}; `hippius-mem install` sets up the daemon, and \
             `--token-file` names a token `serve` was given elsewhere",
            path.display()
        );
    }
    read_token_file(path)
}

/// Longest wait on a read of the `/token-proof` answer: one keyed hash.
/// Arbitrary headroom.
const PROOF_TIMEOUT: Duration = Duration::from_millis(500);

/// Largest `/token-proof` answer read: headers plus a 64-hex body.
const MAX_PROOF_RESPONSE_BYTES: usize = 8 * 1024;

/// The listener accepted the connection but did not answer the token
/// challenge within [`PROOF_TIMEOUT`].
///
/// That is what a `hippius-mem serve` looks like between binding its port and
/// serving it (it loads its config, model and stores in between): the kernel
/// accepts connections for it, and nothing reads them yet. A caller that
/// would otherwise start a second writer for the same identity waits and
/// tries again; see `stdio_proxy::try_connect`.
#[derive(Debug, thiserror::Error)]
#[error(
    "port {0} accepted the connection but did not answer the token challenge in time (a \
     hippius-mem serve that is still starting, or a stalled process)"
)]
pub(crate) struct DaemonSilent(pub(crate) u16);

/// A process on the daemon's port answered the token challenge without
/// proving it holds this user's token: another user's daemon, a `serve`
/// older than the challenge, or not hippius-mem.
#[derive(Debug, thiserror::Error)]
#[error(
    "port {0} is held by a process that does not prove it holds this user's daemon token \
     (another user's daemon, an older hippius-mem serve, or not hippius-mem); not sending it \
     the token"
)]
pub(crate) struct DaemonUnproven(pub(crate) u16);

/// One request to the daemon.
pub(crate) struct Request<'a> {
    /// The daemon's loopback port.
    pub(crate) port: u16,
    /// Path and query, already percent-encoded.
    pub(crate) target: &'a str,
    /// A JSON body makes the request a `POST`; `None` makes it a `GET`.
    pub(crate) body: Option<&'a str>,
    /// Longest wait on any one socket read. Not a bound on the whole
    /// exchange: a daemon that trickles bytes can take longer.
    pub(crate) read_timeout: Duration,
}

/// Send `request` with the bearer `token` and return the status code and body.
///
/// The token is sent only after the listener answers a fresh `/token-proof`
/// challenge with the proof of `token`. With the daemon down, another local
/// process (another user's daemon on a shared host, or any program) may hold
/// its port, and an edit hook runs this on every first edit of a file: without
/// the check that process would be handed the token. The MCP clients that
/// `install` configures do not make this check.
///
/// # Errors
///
/// Returns an error if the daemon cannot be reached, the listener does not
/// prove it holds `token`, it does not answer within the timeouts, or it answers something
/// that is not an HTTP response.
pub(crate) fn send(request: &Request<'_>, token: &str) -> anyhow::Result<(u16, String)> {
    send_within(request, token, CONNECT_TIMEOUT)
}

/// Whether `err` says no process listens on the port: the only daemon
/// failure that proves no daemon will write.
pub(crate) fn nothing_listens(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::ConnectionRefused)
    })
}

/// Longest connect that still tells "nothing listens" from "no answer" on
/// every platform. Linux and macOS refuse a closed loopback port at once;
/// Windows retries the refused connect for about two seconds before it
/// fails with `WSAECONNREFUSED`, so a shorter wait there reads as a timeout.
pub(crate) const REFUSAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// [`send`], waiting up to `connect_timeout` for the connection: a caller
/// that acts on [`std::io::ErrorKind::ConnectionRefused`] passes
/// [`REFUSAL_CONNECT_TIMEOUT`].
///
/// # Errors
///
/// As [`send`].
pub(crate) fn send_within(
    request: &Request<'_>,
    token: &str,
    connect_timeout: Duration,
) -> anyhow::Result<(u16, String)> {
    let Request {
        port,
        target,
        body,
        read_timeout,
    } = *request;
    // During a connection flood the daemon may close a connection that has
    // not sent the token yet, which this one has not until the call below:
    // one retry covers that. Nothing has been sent but the token challenge,
    // so nothing can run twice.
    let mut stream = match proven_connection(port, token, connect_timeout) {
        Ok(stream) => stream,
        Err(Unproven::Closed(err)) => {
            tracing::debug!(port, error = %err, "the daemon closed the connection before the call; retrying once");
            proven_connection(port, token, connect_timeout).map_err(Unproven::into_error)?
        }
        Err(Unproven::Failed(err)) => return Err(err),
    };

    let method = if body.is_some() { "POST" } else { "GET" };
    let mut request = format!(
        "{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
         Authorization: Bearer {token}\r\nConnection: close\r\n"
    );
    if let Some(body) = body {
        // Writing to a `String` cannot fail.
        let _ = write!(
            request,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        );
    }
    request.push_str("\r\n");
    request.push_str(body.unwrap_or_default());
    stream.set_read_timeout(Some(read_timeout))?;
    stream.set_write_timeout(Some(read_timeout))?;
    stream
        .write_all(request.as_bytes())
        .map_err(anyhow::Error::from)
        .and_then(|()| read_bounded(&mut stream, MAX_RESPONSE_BYTES))
        .and_then(|response| decode_response(&response))
        .context(CallSent)
}

/// In the chain of a [`send`] error that came after the call started to go
/// out, so the daemon may have run it. An error without it means the daemon
/// never saw the call.
#[derive(Debug, thiserror::Error)]
#[error("the call was sent but got no usable answer")]
pub(crate) struct CallSent;

/// Why no connection that proved the token was had.
enum Unproven {
    /// The listener closed the connection before the call was sent: worth
    /// one more try.
    Closed(anyhow::Error),
    /// Anything else: no daemon, a silent or wrong listener, a bad answer.
    Failed(anyhow::Error),
}

impl Unproven {
    fn into_error(self) -> anyhow::Error {
        match self {
            Self::Closed(err) | Self::Failed(err) => err,
        }
    }
}

/// Connect to `port` and check that the listener proves it holds `token`,
/// leaving the connection open for the call.
fn proven_connection(
    port: u16,
    token: &str,
    connect_timeout: Duration,
) -> Result<TcpStream, Unproven> {
    let mut stream = connect(port, connect_timeout).map_err(Unproven::Failed)?;
    let io = |err: std::io::Error| {
        if is_closed(&err) {
            Unproven::Closed(err.into())
        } else {
            Unproven::Failed(err.into())
        }
    };
    // The challenge and the request share one connection: the token goes to
    // the process that just proved it holds it, and a call costs one
    // connection instead of two.
    stream.set_read_timeout(Some(PROOF_TIMEOUT)).map_err(io)?;
    stream.set_write_timeout(Some(PROOF_TIMEOUT)).map_err(io)?;
    let nonce = hippius_mem_core::Ulid::new().to_string();
    stream
        .write_all(
            format!("GET /token-proof?nonce={nonce} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
                .as_bytes(),
        )
        .map_err(io)?;
    let proof = match read_one_response(&mut stream, MAX_PROOF_RESPONSE_BYTES) {
        Ok(proof) => proof,
        Err(err) if is_timeout(&err) => return Err(Unproven::Failed(DaemonSilent(port).into())),
        Err(err) if is_closed(&err) => {
            return Err(Unproven::Closed(anyhow::Error::from(err).context(format!(
                "port {port} closed the connection during the token challenge"
            ))));
        }
        Err(err) => {
            return Err(Unproven::Failed(anyhow::Error::from(err).context(format!(
                "port {port} did not answer the token challenge with an HTTP response"
            ))));
        }
    };
    if !response_proves_token(&proof, token, &nonce) {
        return Err(Unproven::Failed(DaemonUnproven(port).into()));
    }
    if peer_closed(&stream) {
        return Err(Unproven::Closed(anyhow::anyhow!(
            "port {port} closed the connection after the token challenge"
        )));
    }
    Ok(stream)
}

/// Whether a socket error means the peer closed or reset the connection.
fn is_closed(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
    )
}

/// Whether the peer has already closed `stream` (or reset it), checked
/// without waiting: a connection the daemon dropped after answering the
/// challenge is retried before the call is written to it.
fn peer_closed(stream: &TcpStream) -> bool {
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    let mut byte = [0_u8; 1];
    let closed = match stream.peek(&mut byte) {
        Ok(0) => true,
        Ok(_) => false,
        Err(err) => is_closed(&err),
    };
    // A socket left non-blocking would fail the call's writes with
    // `WouldBlock`; treat a failure to switch back as a closed connection.
    stream.set_nonblocking(false).is_err() || closed
}

/// Connect to the loopback `port`, waiting up to `timeout`.
fn connect(port: u16, timeout: Duration) -> anyhow::Result<TcpStream> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&addr, timeout).with_context(|| {
        format!("no hippius-mem daemon on {addr}; start it with `hippius-mem serve`")
    })
}

/// Whether a socket read failed because its timeout elapsed.
fn is_timeout(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

/// Read exactly one HTTP/1.1 response with a `Content-Length` body from a
/// connection that stays open, and return its raw bytes (head and body).
///
/// At most `limit` bytes are read. A response without `Content-Length`
/// (chunked, or delimited by close) is refused: the `/token-proof` route
/// answers with a fixed-length body, and the connection is reused after it.
fn read_one_response(reader: &mut impl Read, limit: usize) -> std::io::Result<Vec<u8>> {
    let invalid =
        |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_owned());
    let mut raw = Vec::with_capacity(512);
    let mut chunk = [0_u8; 512];
    let head_end = loop {
        if let Some(pos) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() >= limit {
            return Err(invalid("the response headers are too large"));
        }
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the connection closed before the response headers ended",
            ));
        }
        raw.extend_from_slice(&chunk[..read]);
    };
    let head =
        std::str::from_utf8(&raw[..head_end]).map_err(|_| invalid("headers are not UTF-8"))?;
    let length: usize = head
        .lines()
        .skip(1)
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse().ok())
                .flatten()
        })
        .ok_or_else(|| invalid("the response has no Content-Length"))?;
    let total = head_end
        .checked_add(length)
        .filter(|total| *total <= limit)
        .ok_or_else(|| invalid("the response is too large"))?;
    while raw.len() < total {
        let read = reader.read(&mut chunk)?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the connection closed before the response body ended",
            ));
        }
        raw.extend_from_slice(&chunk[..read]);
    }
    if raw.len() > total {
        return Err(invalid("the daemon sent more than one response"));
    }
    Ok(raw)
}

/// Split raw HTTP/1.1 response bytes into `(status, body)`, decoding
/// `Transfer-Encoding: chunked` when present.
fn decode_response(raw: &[u8]) -> anyhow::Result<(u16, String)> {
    let Some(split) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
        anyhow::bail!("the daemon's answer is not an HTTP response");
    };
    let head = std::str::from_utf8(&raw[..split])
        .context("the daemon's response headers are not UTF-8")?;
    let raw_body = &raw[split + 4..];
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .context("the daemon's answer has no status line")?;
    let is_chunked = head.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value
                    .split(',')
                    .any(|coding| coding.trim().eq_ignore_ascii_case("chunked"))
        })
    });
    let body_bytes = if is_chunked {
        unchunk(raw_body)?
    } else {
        raw_body.to_vec()
    };
    let body = String::from_utf8(body_bytes).context("the daemon's answer is not UTF-8")?;
    Ok((status, body))
}

/// Decode an HTTP/1.1 `Transfer-Encoding: chunked` payload, ignoring optional
/// `;...` chunk extensions on each chunk-size line.
fn unchunk(mut rest: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(line_end) = rest.windows(2).position(|window| window == b"\r\n") else {
            anyhow::bail!("truncated chunk size line in HTTP response");
        };
        let size_line = std::str::from_utf8(&rest[..line_end])
            .context("chunk size line in HTTP response is not UTF-8")?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        anyhow::ensure!(
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid chunk size `{hex}` in HTTP response"
        );
        let size = usize::from_str_radix(hex, 16)
            .with_context(|| format!("invalid chunk size `{hex}` in HTTP response"))?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            anyhow::ensure!(
                valid_chunked_tail(rest),
                "missing or malformed trailer section after final chunk"
            );
            return Ok(out);
        }
        let Some(chunk_and_crlf) = size.checked_add(2).and_then(|end| rest.get(..end)) else {
            anyhow::bail!("truncated chunk body in HTTP response");
        };
        let (chunk, crlf) = chunk_and_crlf.split_at(size);
        anyhow::ensure!(crlf == b"\r\n", "missing CRLF after chunk data");
        out.extend_from_slice(chunk);
        rest = &rest[size + 2..];
    }
}

/// Validate the bytes immediately following `0[;ext]\r\n`: either an immediate
/// `\r\n` (no trailers) or one or more `Header-Name: value` trailer lines
/// terminated by `\r\n\r\n` at the exact end of `rest` with no trailing bytes.
fn valid_chunked_tail(rest: &[u8]) -> bool {
    if rest == b"\r\n" {
        return true;
    }
    let Some(mut trailers) = rest.strip_suffix(b"\r\n\r\n") else {
        return false;
    };
    if trailers.is_empty() {
        return false;
    }
    loop {
        let (line, remainder) = match trailers.windows(2).position(|window| window == b"\r\n") {
            Some(pos) => (&trailers[..pos], Some(&trailers[pos + 2..])),
            None => (trailers, None),
        };
        if line.contains(&b'\r')
            || line.contains(&b'\n')
            || line
                .iter()
                .position(|&b| b == b':')
                .is_none_or(|pos| pos == 0)
        {
            return false;
        }
        match remainder {
            Some(rem) => trailers = rem,
            None => return true,
        }
    }
}

/// Read up to `limit` bytes from `reader`, failing if more than `limit` bytes
/// are sent.
fn read_bounded(mut reader: impl Read, limit: u64) -> anyhow::Result<Vec<u8>> {
    let mut response = Vec::new();
    (&mut reader)
        .take(limit)
        .read_to_end(&mut response)
        // The daemon runs a tool call in its own task, so one it had started
        // is not cancelled by this side giving up.
        .context(
            "the hippius-mem daemon did not answer in time; a call it had started still runs \
             to completion",
        )?;
    if u64::try_from(response.len()) == Ok(limit) {
        let mut extra = [0_u8; 1];
        anyhow::ensure!(
            reader.read(&mut extra).unwrap_or(0) == 0,
            "the daemon's answer exceeds {limit} bytes"
        );
    }
    Ok(response)
}

/// Parse a `GET /teams` reply: a bare JSON array of team profile names.
pub(crate) fn parse_teams(body: &str) -> serde_json::Result<Vec<String>> {
    serde_json::from_str(body)
}

/// Percent-encode everything outside RFC 3986's unreserved set.
pub(crate) fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            // Writing to a `String` cannot fail.
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    #![expect(
        clippy::unwrap_used,
        reason = "tests assert on fixed HTTP response and slice fixtures"
    )]

    use super::*;

    /// A path with a space, `&` or `#` must reach the daemon as one value.
    #[test]
    fn reserved_bytes_are_percent_encoded() {
        assert_eq!(percent_encode("a b&c#d/é.rs"), "a%20b%26c%23d%2F%C3%A9.rs");
        assert_eq!(percent_encode("Az09-._~"), "Az09-._~");
    }

    #[test]
    fn chunked_responses_with_extensions_and_trailers_are_decoded() {
        let raw = b"HTTP/1.1 200 OK\r\n\
            Transfer-Encoding: chunked\r\n\
            Content-Type: application/json\r\n\r\n\
            7;ext=1;foo=\"bar;baz\"\r\n\
            {\"ok\":t\r\n\
            4 ; token = abc\r\n\
            rue}\r\n\
            0;last=true\r\n\
            X-Trailer: ignored\r\n\r\n";
        let (status, body) = decode_response(raw).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, "{\"ok\":true}");

        // Multi-byte UTF-8 (`é` = C3 A9) split across a chunk boundary.
        let split_utf8 = b"1;part=hi\r\n\xC3\r\n1;part=lo\r\n\xA9\r\n0\r\n\r\n";
        assert_eq!(unchunk(split_utf8).unwrap(), "é".as_bytes());

        assert!(unchunk(b";ext_without_size\r\n0\r\n\r\n").is_err());
        assert!(unchunk(b"5\r\nhi\r\n0\r\n\r\n").is_err());
        assert!(unchunk(b"2\r\nok\r\n0\r\n").is_err());
        // `+10` is accepted by `usize::from_str_radix` if not gated to ASCII hex digits.
        assert!(
            unchunk(b"+2\r\nok\r\n0\r\n\r\n").is_err(),
            "leading `+` in chunk size must be rejected"
        );
        assert!(
            unchunk(b"+10\r\n0123456789abcdef\r\n0\r\n\r\n").is_err(),
            "`+10` chunk size must be rejected"
        );
        // Trailing bytes after `0\r\n\r\n` or colon-less trailer lines must be rejected.
        assert!(
            unchunk(b"2\r\nok\r\n0\r\n\r\ngarbage").is_err(),
            "trailing garbage after terminating CRLF must be rejected"
        );
        assert!(
            unchunk(b"2\r\nok\r\n0\r\nnot-a-trailer\r\n\r\n").is_err(),
            "colon-less trailer line must be rejected"
        );
        assert!(
            unchunk(b"2\r\nok\r\n0\r\nX-Ok: 1\r\n\r\nsmuggled\r\n\r\n").is_err(),
            "trailing bytes after trailer section must be rejected"
        );
    }

    /// A stand-in daemon on an ephemeral loopback port that starts accepting
    /// connections only after `accept_after` (as `serve` does between binding
    /// and serving), proves `token`, and answers every other request with
    /// `["team"]`. It counts the connections it served.
    pub(crate) struct FakeDaemon {
        pub(crate) port: u16,
        pub(crate) connections: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl FakeDaemon {
        pub(crate) fn start(token: &'static str, accept_after: Duration) -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let connections = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let counted = std::sync::Arc::clone(&connections);
            std::thread::spawn(move || {
                std::thread::sleep(accept_after);
                for stream in listener.incoming() {
                    let Ok(stream) = stream else { return };
                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    std::thread::spawn(move || serve_fake(stream, token));
                }
            });
            Self { port, connections }
        }
    }

    /// The target a [`FakeDaemon`] reads and then closes on without answering.
    pub(crate) const HANG_UP: &str = "/hang-up";

    fn serve_fake(mut stream: TcpStream, token: &str) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        loop {
            let mut head = Vec::new();
            let mut byte = [0_u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match stream.read(&mut byte) {
                    Ok(1) => head.push(byte[0]),
                    _ => return,
                }
            }
            let head = String::from_utf8_lossy(&head).into_owned();
            let target = head
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            let close = head.to_ascii_lowercase().contains("connection: close");
            if target == HANG_UP {
                return;
            }
            let body = if let Some(nonce) = target.strip_prefix("/token-proof?nonce=") {
                hippius_mem_core::token_proof(token, nonce)
            } else {
                "[\"team\"]".to_owned()
            };
            let reply = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            );
            if stream.write_all(reply.as_bytes()).is_err() || close {
                return;
            }
        }
    }

    /// The token challenge and the request travel on one connection.
    #[test]
    fn a_call_proves_the_daemon_and_asks_on_one_connection() {
        const TOKEN: &str = "0123456789abcdef0123456789abcdef";
        let daemon = FakeDaemon::start(TOKEN, Duration::ZERO);
        let request = Request {
            port: daemon.port,
            target: "/teams",
            body: None,
            read_timeout: Duration::from_secs(2),
        };
        let (status, body) = send(&request, TOKEN).unwrap();
        assert_eq!((status, body.as_str()), (200, "[\"team\"]"));
        assert_eq!(
            daemon.connections.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    /// A listener that accepts connections and does not answer is reported
    /// as [`DaemonSilent`], not as "no daemon".
    #[test]
    fn a_listener_that_does_not_answer_yet_is_told_apart_from_no_daemon() {
        const TOKEN: &str = "0123456789abcdef0123456789abcdef";
        let silent = FakeDaemon::start(TOKEN, Duration::from_secs(30));
        let request = |port| Request {
            port,
            target: "/teams",
            body: None,
            read_timeout: Duration::from_secs(2),
        };
        let err = send(&request(silent.port), TOKEN).unwrap_err();
        assert!(err.downcast_ref::<DaemonSilent>().is_some(), "{err:#}");

        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = closed.local_addr().unwrap().port();
        drop(closed);
        let err = send(&request(port), TOKEN).unwrap_err();
        assert!(err.downcast_ref::<DaemonSilent>().is_none(), "{err:#}");
    }

    /// The connect budget of a caller that acts on a refusal outlasts the
    /// roughly two seconds Windows spends retrying a refused loopback
    /// connect, with room for a loaded machine.
    #[test]
    fn the_refusal_budget_outlasts_the_windows_connect_retry() {
        assert!(REFUSAL_CONNECT_TIMEOUT >= Duration::from_secs(4));
        assert!(REFUSAL_CONNECT_TIMEOUT > CONNECT_TIMEOUT);
    }

    /// How a [`Dropper`] treats each connection it accepts.
    #[derive(Clone, Copy)]
    enum DropAt {
        /// Read the token challenge and close without answering.
        BeforeProof,
        /// Answer the challenge, read the call, and close without answering.
        AfterCall,
    }

    /// A stand-in daemon that drops its first connection as `first` says and
    /// serves every later one. It records the target of each call it read.
    struct Dropper {
        port: u16,
        connections: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        calls: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl Dropper {
        fn start(token: &'static str, first: DropAt) -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let connections = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let (counted, recorded) = (
                std::sync::Arc::clone(&connections),
                std::sync::Arc::clone(&calls),
            );
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { return };
                    let n = counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    while let Some(target) = read_head(&mut stream) {
                        let proof = target.strip_prefix("/token-proof?nonce=");
                        if proof.is_none() {
                            recorded.lock().unwrap().push(target.clone());
                        }
                        let close_now = n == 0
                            && match first {
                                DropAt::BeforeProof => true,
                                DropAt::AfterCall => proof.is_none(),
                            };
                        if close_now {
                            break;
                        }
                        let body = proof.map_or_else(
                            || "[\"team\"]".to_owned(),
                            |nonce| hippius_mem_core::token_proof(token, nonce),
                        );
                        let reply = format!(
                            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        if stream.write_all(reply.as_bytes()).is_err() {
                            break;
                        }
                        // The call asks to close after its answer.
                        if proof.is_none() {
                            break;
                        }
                    }
                }
            });
            Self {
                port,
                connections,
                calls,
            }
        }
    }

    /// Read one request head and return its target, or `None` at the end.
    fn read_head(stream: &mut TcpStream) -> Option<String> {
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => return None,
            }
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        Some(
            head.split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned(),
        )
    }

    fn teams_request(port: u16) -> Request<'static> {
        Request {
            port,
            target: "/teams",
            body: None,
            read_timeout: Duration::from_secs(5),
        }
    }

    /// A connection closed during the token challenge (as the daemon closes
    /// an unproven one in a flood) is retried once, and the call is sent once.
    #[test]
    fn a_connection_closed_during_the_challenge_is_retried_once() {
        const TOKEN: &str = "0123456789abcdef0123456789abcdef";
        let daemon = Dropper::start(TOKEN, DropAt::BeforeProof);
        let (status, body) = send(&teams_request(daemon.port), TOKEN).unwrap();
        assert_eq!((status, body.as_str()), (200, "[\"team\"]"));
        assert_eq!(
            daemon.connections.load(std::sync::atomic::Ordering::SeqCst),
            2
        );
        assert_eq!(*daemon.calls.lock().unwrap(), ["/teams"]);
    }

    /// A connection the listener closed after answering the challenge is
    /// seen as closed before the call is written to it.
    #[test]
    fn a_connection_closed_after_the_challenge_is_seen_before_the_call() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (server, _) = listener.accept().unwrap();
        assert!(!peer_closed(&client), "an open connection is not closed");
        drop(server);
        // The close reaches a loopback peer at once; allow the kernel a moment.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !peer_closed(&client) {
            assert!(
                std::time::Instant::now() < deadline,
                "the close was never seen"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        // And the socket is blocking again, ready for the call.
        let mut client = client;
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut byte = [0_u8; 1];
        assert_eq!(client.read(&mut byte).unwrap(), 0);
    }

    /// Once the call has been written it is never sent again, even when the
    /// connection then closes without an answer.
    #[test]
    fn a_call_already_sent_is_not_retried() {
        const TOKEN: &str = "0123456789abcdef0123456789abcdef";
        let daemon = Dropper::start(TOKEN, DropAt::AfterCall);
        assert!(send(&teams_request(daemon.port), TOKEN).is_err());
        assert_eq!(*daemon.calls.lock().unwrap(), ["/teams"]);
        assert_eq!(
            daemon.connections.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[test]
    fn read_bounded_enforces_the_response_limit() {
        let exact = [b'x'; 64];
        assert_eq!(read_bounded(&exact[..], 64).unwrap().len(), 64);

        let over = [b'x'; 65];
        let err = read_bounded(&over[..], 64).unwrap_err();
        assert!(err.to_string().contains("exceeds 64 bytes"), "{err}");
    }
}
