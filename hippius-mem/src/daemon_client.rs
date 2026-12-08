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
use crate::setup::mcp::{response_proves_token, token_proof_request};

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
    let token = std::fs::read_to_string(path).with_context(|| {
        format!(
            "no daemon token at {}; `hippius-mem install` sets up the daemon, and \
             `--token-file` names a token `serve` was given elsewhere",
            path.display()
        )
    })?;
    Ok(token.trim().to_owned())
}

/// Longest wait on a read of the `/token-proof` answer: one keyed hash.
/// Arbitrary headroom.
const PROOF_TIMEOUT: Duration = Duration::from_millis(500);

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
    let Request {
        port,
        target,
        body,
        read_timeout,
    } = *request;
    let nonce = hippius_mem_core::Ulid::new().to_string();
    let proof = exchange(port, &token_proof_request(port, &nonce), PROOF_TIMEOUT)?;
    anyhow::ensure!(
        response_proves_token(&proof, token, &nonce),
        "port {port} is held by a process that does not prove it holds this user's daemon \
         token (another user's daemon, an older hippius-mem serve, or not hippius-mem); not \
         sending it the token"
    );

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
    let response = exchange(port, &request, read_timeout)?;
    decode_response(&response)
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

/// Open a connection to the loopback `port`, write `request`, and read the
/// bounded answer (the requests all say `Connection: close`).
fn exchange(port: u16, request: &str, read_timeout: Duration) -> anyhow::Result<Vec<u8>> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).with_context(|| {
        format!("no hippius-mem daemon on {addr}; start it with `hippius-mem serve`")
    })?;
    stream.set_read_timeout(Some(read_timeout))?;
    stream.set_write_timeout(Some(read_timeout))?;
    stream.write_all(request.as_bytes())?;
    read_bounded(&mut stream, MAX_RESPONSE_BYTES)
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
mod tests {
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

    #[test]
    fn read_bounded_enforces_the_response_limit() {
        let exact = [b'x'; 64];
        assert_eq!(read_bounded(&exact[..], 64).unwrap().len(), 64);

        let over = [b'x'; 65];
        let err = read_bounded(&over[..], 64).unwrap_err();
        assert!(err.to_string().contains("exceeds 64 bytes"), "{err}");
    }
}
