//! Connection limits of the loopback listeners: the `serve` daemon's and the
//! dashboard's.
//!
//! The loopback port is shared by every user of the machine, so a connection
//! proves nothing until one of its requests carries this user's bearer token
//! (the daemon) or session (the dashboard).
//! Until then it is *unproven*: unproven connections are few (a soft cap past
//! which the oldest is closed to make room, and a hard cap), short-lived (a
//! short wait for each request), and never make the daemon stop accepting, so
//! a process without the token cannot hold the slots this user's agents need.
//! A connection whose request carried the token is *proven* and is not
//! counted against the cap: only the token's holder can open those.
//!
//! The caps are sized from the process's open-file limit
//! ([`Limits::for_open_files`]): sockets and files share one descriptor
//! table, so unproven connections may use only part of it, and the rest stays
//! for the store, the logs, the bucket's connections and proven connections.
//! When `accept` fails anyway (the table is full), the oldest unproven
//! connections are closed and accepting goes on.
//!
//! Idleness is measured only between requests. While a request is being
//! handled, a response body is being written, or a streamed response (SSE) of
//! a proven connection is open, no timer runs: a tool call may take minutes,
//! and the first call after idle routinely takes 20 s and more. Once the
//! stream ends, the connection's next request is held to the same deadlines
//! as any other.
//!
//! What this does not bound: a connection is unproven until its first request
//! with the token arrives, so an agent's fresh connection can be closed to make
//! room during a flood. `hippius-mem`'s own client retries once when that
//! happens before its call is sent (`daemon_client::send`); a connection
//! closed after the call was sent fails that call, and the agent sees an
//! error. And a flood of raw connection attempts fills the kernel's accept
//! backlog before any of this runs, which no server-side limit prevents.

use std::collections::VecDeque;
use std::future::Future as _;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use axum::body::HttpBody as _;
use axum::extract::Request;
use axum::extract::connect_info::{ConnectInfo, Connected};
use axum::middleware::Next;
use axum::response::Response;
use axum::serve::IncomingStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

/// The daemon's limits: [`Limits::for_open_files`] in production, shorter in
/// tests.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// Unproven connections kept open before the oldest is closed for a new
    /// one. A burst of agents starting together opens one connection each.
    pub(crate) unproven_soft_cap: usize,
    /// A connection younger than this is not closed to make room unless the
    /// hard cap is reached: it has had no time to send its first request.
    pub(crate) unproven_grace: Duration,
    /// Unproven connections never exceeded: past it the oldest is closed
    /// whatever its age.
    pub(crate) unproven_hard_cap: usize,
    /// How long an unproven connection may wait, between requests, before
    /// its next request starts arriving.
    pub(crate) unproven_keep_alive: Duration,
    /// How long a proven connection may wait between requests.
    pub(crate) proven_idle: Duration,
    /// How long any request's headers may take once their first byte came.
    pub(crate) request_head: Duration,
}

impl Limits {
    /// The daemon's limits where the process has no open-file limit.
    pub(crate) const DAEMON: Self = Self {
        unproven_soft_cap: 64,
        unproven_grace: Duration::from_secs(2),
        unproven_hard_cap: 512,
        unproven_keep_alive: Duration::from_secs(5),
        proven_idle: Duration::from_secs(600),
        request_head: Duration::from_secs(10),
    };

    /// Descriptors kept out of the unproven connections' share whatever the
    /// limit: the store, its index and logs, the bucket's HTTPS connections,
    /// the model files, and this user's own agents.
    const RESERVED_FILES: u64 = 64;

    /// The fewest unproven connections allowed, so a very low limit still
    /// admits a few clients to prove their token.
    const MIN_HARD_CAP: usize = 4;

    /// The daemon's limits for a process allowed `open_files` descriptors
    /// (`None`: no limit). Unproven connections get at most half of what is
    /// left after [`Self::RESERVED_FILES`], and never more than
    /// [`Self::DAEMON`] allows: with launchd's default of 256 that is 96, and
    /// 160 descriptors stay free for everything else.
    pub(crate) fn for_open_files(open_files: Option<u64>) -> Self {
        let Some(open_files) = open_files else {
            return Self::DAEMON;
        };
        let share = open_files.saturating_sub(Self::RESERVED_FILES) / 2;
        let hard = usize::try_from(share)
            .unwrap_or(usize::MAX)
            .clamp(Self::MIN_HARD_CAP, Self::DAEMON.unproven_hard_cap);
        Self {
            unproven_hard_cap: hard,
            unproven_soft_cap: (hard / 2).clamp(1, Self::DAEMON.unproven_soft_cap),
            ..Self::DAEMON
        }
    }
}

/// State one connection shares between its socket ([`GuardedIo`]), the
/// listener's register of unproven connections, and the request middleware
/// ([`track_requests`], [`ConnHandle::mark_proven`]).
#[derive(Debug)]
struct ConnShared {
    accepted: Instant,
    /// [`UNPROVEN`], [`PROVEN`] or [`EVICTED`]. One value changed only by
    /// compare-and-swap out of `UNPROVEN`, so a connection is never both: one
    /// proven while the listener was choosing whom to close is not closed.
    state: AtomicU8,
    /// Requests whose handler is running.
    busy: AtomicUsize,
    /// Requests started on this connection, so the socket can tell that a
    /// request came and went between two of its reads.
    served: AtomicUsize,
    /// The reader's waker, to close an evicted connection that is waiting.
    waker: Mutex<Option<Waker>>,
    /// The writer's waker, to close an evicted connection parked on write
    /// backpressure (e.g. a full kernel TCP send buffer).
    write_waker: Mutex<Option<Waker>>,
}

/// No request with the token yet.
const UNPROVEN: u8 = 0;
/// A request carried the token.
const PROVEN: u8 = 1;
/// Closed to make room before it proved anything.
const EVICTED: u8 = 2;

impl ConnShared {
    fn new() -> Self {
        Self {
            accepted: Instant::now(),
            state: AtomicU8::new(UNPROVEN),
            busy: AtomicUsize::new(0),
            served: AtomicUsize::new(0),
            waker: Mutex::new(None),
            write_waker: Mutex::new(None),
        }
    }

    fn is_proven(&self) -> bool {
        self.state.load(Ordering::Acquire) == PROVEN
    }

    fn is_evicted(&self) -> bool {
        self.state.load(Ordering::Acquire) == EVICTED
    }

    /// Move an unproven connection to `to`; `false` when it was already
    /// proven or evicted, which then stays as it was.
    fn leave_unproven(&self, to: u8) -> bool {
        self.state
            .compare_exchange(UNPROVEN, to, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn wake(&self) {
        let waker = self
            .waker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(waker) = waker {
            waker.wake();
        }
        let write_waker = self
            .write_waker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(waker) = write_waker {
            waker.wake();
        }
    }
}

/// Unproven connections, oldest first.
type Register = Arc<Mutex<VecDeque<Weak<ConnShared>>>>;

/// The daemon's listener: it never stops accepting, and closes the oldest
/// unproven connection when too many are open (see the module docs).
pub(crate) struct GuardedListener {
    inner: tokio::net::TcpListener,
    limits: Limits,
    unproven: Register,
    /// Consecutive resource accept errors that had zero unproven connections
    /// to shed; backs off retry sleep and rate-limits warn logs.
    empty_accept_errors: u32,
}

impl GuardedListener {
    /// Guard `inner` with `limits`.
    pub(crate) fn with_limits(inner: tokio::net::TcpListener, limits: Limits) -> Self {
        Self {
            inner,
            limits,
            unproven: Register::default(),
            empty_accept_errors: 0,
        }
    }

    /// Register `conn` and close the oldest unproven connections past the caps.
    fn admit(&self, conn: &Arc<ConnShared>) {
        let mut unproven = self.unproven.lock().unwrap_or_else(PoisonError::into_inner);
        prune(&mut unproven);
        unproven.push_back(Arc::downgrade(conn));
        let now = Instant::now();
        while unproven.len() > self.limits.unproven_soft_cap {
            let Some(oldest) = unproven.front().and_then(Weak::upgrade) else {
                unproven.pop_front();
                continue;
            };
            let old_enough = now.duration_since(oldest.accepted) >= self.limits.unproven_grace;
            if !old_enough && unproven.len() <= self.limits.unproven_hard_cap {
                break;
            }
            unproven.pop_front();
            // One proven since the prune above only leaves the register.
            evict(&oldest);
        }
    }

    /// `accept` failed for want of descriptors: close the older half of the
    /// unproven connections, whatever their age, to free some. Returns how
    /// many were closed.
    fn shed(&self) -> usize {
        let mut unproven = self.unproven.lock().unwrap_or_else(PoisonError::into_inner);
        prune(&mut unproven);
        let count = unproven.len().div_ceil(2);
        unproven
            .drain(..count)
            .filter(|weak| weak.upgrade().is_some_and(|conn| evict(&conn)))
            .count()
    }

    /// What to do after `accept` failed with `err`: `None` to retry at once
    /// (the error concerned only the connection being accepted), else the
    /// pause to take once the oldest unproven connections were closed to free
    /// descriptors.
    fn after_accept_error(&mut self, err: &std::io::Error) -> Option<Duration> {
        if is_connection_error(err) {
            return None;
        }
        let closed = self.shed();
        if closed > 0 {
            self.empty_accept_errors = 0;
            tracing::warn!(
                error = %err,
                closed,
                "accepting a connection failed; closed the oldest connections without the token"
            );
            return Some(ACCEPT_RETRY);
        }
        self.empty_accept_errors = self.empty_accept_errors.saturating_add(1);
        let shift = self.empty_accept_errors.saturating_sub(1).min(6);
        let pause = ACCEPT_RETRY
            .saturating_mul(1_u32 << shift)
            .min(Duration::from_secs(1));
        if self.empty_accept_errors == 1 || self.empty_accept_errors.is_multiple_of(50) {
            tracing::warn!(
                error = %err,
                closed,
                consecutive = self.empty_accept_errors,
                "accepting a connection failed with no unproven connections to close"
            );
        }
        Some(pause)
    }
}

/// Drop the register's entries that are gone, proven or already closed.
fn prune(unproven: &mut VecDeque<Weak<ConnShared>>) {
    unproven.retain(|weak| {
        weak.upgrade()
            .is_some_and(|c| c.state.load(Ordering::Acquire) == UNPROVEN)
    });
}

/// Close `conn` if it is still unproven; `false` when it was proven (or
/// closed) meanwhile, and is left alone.
fn evict(conn: &ConnShared) -> bool {
    let evicted = conn.leave_unproven(EVICTED);
    if evicted {
        conn.wake();
    }
    evicted
}

/// An `accept` error that concerns only the one connection being accepted:
/// retry at once. Any other (out of descriptors, out of memory) is retried
/// after making room and a short pause.
fn is_connection_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::Interrupted
    )
}

/// The pause after an `accept` that failed for want of resources, so freed
/// descriptors are released before the next try. Short: agents are waiting.
const ACCEPT_RETRY: Duration = Duration::from_millis(20);

impl axum::serve::Listener for GuardedListener {
    type Io = GuardedIo;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (io, addr) = loop {
            match self.inner.accept().await {
                Ok(accepted) => {
                    self.empty_accept_errors = 0;
                    break accepted;
                }
                Err(err) => {
                    if let Some(pause) = self.after_accept_error(&err) {
                        tokio::time::sleep(pause).await;
                    }
                }
            }
        };
        let shared = Arc::new(ConnShared::new());
        self.admit(&shared);
        let io = GuardedIo {
            io,
            limits: self.limits,
            shared,
            waiting_since: None,
            first_byte: None,
            seen: 0,
            deadline: Box::pin(tokio::time::sleep(Duration::ZERO)),
            write_blocked: false,
            write_stalled_since: None,
        };
        (io, addr)
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// One accepted connection. Its reads fail, which makes the server close it,
/// when it was closed to make room, or when it waits between requests longer
/// than its limit, or takes too long to send a request's headers.
pub(crate) struct GuardedIo {
    io: tokio::net::TcpStream,
    limits: Limits,
    shared: Arc<ConnShared>,
    /// When the connection last became idle (no request, no response).
    waiting_since: Option<Instant>,
    /// When the first byte of the next request arrived, while idle.
    first_byte: Option<Instant>,
    /// [`ConnShared::served`] when the idle span above began.
    seen: usize,
    deadline: Pin<Box<Sleep>>,
    /// A write could not complete (the client is not reading yet): a
    /// response is still in progress.
    write_blocked: bool,
    /// When an unproven connection's write first returned `Pending`, so a
    /// pipelining client that stops reading cannot hold an unproven socket
    /// open past `unproven_keep_alive`.
    write_stalled_since: Option<Instant>,
}

impl GuardedIo {
    fn busy(&self) -> bool {
        (self.write_blocked && self.shared.is_proven())
            || self.shared.busy.load(Ordering::Acquire) > 0
    }

    /// The deadline while idle, or `None` while busy.
    fn idle_deadline(&mut self, now: Instant) -> Option<Instant> {
        let served = self.shared.served.load(Ordering::Acquire);
        if served != self.seen {
            // A request came and went since the span began: a new one starts.
            self.seen = served;
            self.waiting_since = None;
            self.first_byte = None;
        }
        if self.busy() {
            self.waiting_since = None;
            self.first_byte = None;
            return None;
        }
        let since = *self.waiting_since.get_or_insert(now);
        Some(match self.first_byte {
            Some(first) => first + self.limits.request_head,
            None if self.shared.is_proven() => since + self.limits.proven_idle,
            None => since + self.limits.unproven_keep_alive,
        })
    }
}

fn closed(why: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, why.to_owned())
}

impl AsyncRead for GuardedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.shared.is_evicted() {
            return Poll::Ready(Err(closed("closed to make room for a newer connection")));
        }
        let before = buf.filled().len();
        match Pin::new(&mut this.io).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let now = Instant::now();
                if buf.filled().len() > before
                    && this.idle_deadline(now).is_some()
                    && this.first_byte.is_none()
                {
                    this.first_byte = Some(now);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => {
                *this
                    .shared
                    .waker
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(cx.waker().clone());
                // Evicted between the check above and storing the waker.
                if this.shared.is_evicted() {
                    return Poll::Ready(Err(closed("closed to make room for a newer connection")));
                }
                let Some(deadline) = this.idle_deadline(Instant::now()) else {
                    return Poll::Pending;
                };
                if this.deadline.deadline() != deadline {
                    this.deadline.as_mut().reset(deadline);
                }
                if this.deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(closed(if this.first_byte.is_some() {
                        "the request's headers did not arrive in time"
                    } else {
                        "the connection was idle too long between requests"
                    })));
                }
                Poll::Pending
            }
        }
    }
}

impl GuardedIo {
    fn note_write<T>(
        &mut self,
        cx: &mut Context<'_>,
        written: Poll<std::io::Result<T>>,
    ) -> Poll<std::io::Result<T>> {
        let was_blocked = self.write_blocked;
        self.write_blocked = written.is_pending();
        if written.is_pending() {
            *self
                .shared
                .write_waker
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(cx.waker().clone());
            if self.shared.is_evicted() {
                return Poll::Ready(Err(closed("closed to make room for a newer connection")));
            }
            if !self.shared.is_proven() {
                let now = Instant::now();
                let since = *self.write_stalled_since.get_or_insert(now);
                let deadline = since + self.limits.unproven_keep_alive;
                if self.deadline.deadline() != deadline {
                    self.deadline.as_mut().reset(deadline);
                }
                if self.deadline.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(closed(
                        "unproven connection stalled while reading response",
                    )));
                }
            }
            return Poll::Pending;
        }
        self.write_stalled_since = None;
        if was_blocked {
            // As in `BusyGuard::drop`: let a parked read arm the idle limit.
            self.shared.wake();
        }
        written
    }
}

impl AsyncWrite for GuardedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.shared.is_evicted() {
            return Poll::Ready(Err(closed("closed to make room for a newer connection")));
        }
        let written = Pin::new(&mut this.io).poll_write(cx, buf);
        this.note_write(cx, written)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.shared.is_evicted() {
            return Poll::Ready(Err(closed("closed to make room for a newer connection")));
        }
        let flushed = Pin::new(&mut this.io).poll_flush(cx);
        this.note_write(cx, flushed)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.shared.is_evicted() {
            return Poll::Ready(Err(closed("closed to make room for a newer connection")));
        }
        let written = Pin::new(&mut this.io).poll_write_vectored(cx, bufs);
        this.note_write(cx, written)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}

/// A request's view of its connection, from axum's connect info.
#[derive(Clone, Debug)]
pub(crate) struct ConnHandle(Arc<ConnShared>);

impl Connected<IncomingStream<'_, GuardedListener>> for ConnHandle {
    fn connect_info(stream: IncomingStream<'_, GuardedListener>) -> Self {
        Self(Arc::clone(&stream.io().shared))
    }
}

impl ConnHandle {
    /// The connection of `request`, when it came through a
    /// [`GuardedListener`] (in-process tests have none).
    pub(crate) fn of(request: &Request) -> Option<Self> {
        request
            .extensions()
            .get::<ConnectInfo<Self>>()
            .map(|info| info.0.clone())
    }

    /// A request on this connection carried the bearer token: it no longer
    /// counts against the unproven cap, and waits between requests as long
    /// as [`Limits::proven_idle`].
    ///
    /// A connection already closed to make room stays closed and returns
    /// `false` so the caller can refuse to run a mutating handler on it.
    pub(crate) fn mark_proven(&self) -> bool {
        self.0.leave_unproven(PROVEN) || self.0.is_proven()
    }
}

/// Ends a request's busy span when dropped: with its handler's future, or,
/// for a streamed response, with the end of its body ([`StreamGuard`]).
#[derive(Debug)]
struct BusyGuard(Arc<ConnShared>);

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.busy.fetch_sub(1, Ordering::AcqRel);
        // The server's read of this connection may be parked with no timer
        // (it was busy): wake it so the idle limit starts counting.
        self.0.wake();
    }
}

/// Middleware: mark the connection busy while the request is handled and
/// its response written. A response of unknown length (a stream) keeps a
/// proven connection busy until the stream ends or is dropped; an unproven
/// connection never stays busy past its handler, so no route can exempt a
/// connection without the token from its limits.
pub(crate) async fn track_requests(request: Request, next: Next) -> Response {
    let Some(conn) = ConnHandle::of(&request) else {
        return next.run(request).await;
    };
    conn.0.busy.fetch_add(1, Ordering::AcqRel);
    conn.0.served.fetch_add(1, Ordering::AcqRel);
    let guard = BusyGuard(Arc::clone(&conn.0));
    let response = next.run(request).await;
    let streamed = response.body().size_hint().exact().is_none();
    if streamed && conn.0.is_proven() {
        return response.map(|body| {
            axum::body::Body::new(StreamGuard {
                body,
                guard: Some(guard),
            })
        });
    }
    // A sized body is written right after this returns; the socket's own
    // write state (`write_blocked`) covers a client slow to read it.
    drop(guard);
    response
}

/// A streamed response body that holds its connection's [`BusyGuard`] until
/// the stream ends or the body is dropped.
struct StreamGuard {
    body: axum::body::Body,
    guard: Option<BusyGuard>,
}

impl axum::body::HttpBody for StreamGuard {
    type Data = axum::body::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let frame = Pin::new(&mut this.body).poll_frame(cx);
        if matches!(frame, Poll::Ready(None | Some(Err(_)))) {
            this.guard = None;
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::expect_used,
        clippy::unwrap_used,
        reason = "tests assert on fixtures where construction cannot fail"
    )]

    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use axum::Router;
    use axum::middleware::{from_fn, from_fn_with_state};
    use axum::routing::get;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpStream;

    use super::{ConnHandle, GuardedListener, Limits, track_requests};

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";
    /// Generous: only a hang or a cut connection fails the tests, never a
    /// slow machine.
    const PATIENCE: Duration = Duration::from_secs(20);

    /// A streamed body that sends one event and then stays open, like an
    /// MCP SSE stream waiting for its next message.
    struct Endless(bool);

    impl axum::body::HttpBody for Endless {
        type Data = axum::body::Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            if self.0 {
                return std::task::Poll::Pending;
            }
            self.0 = true;
            std::task::Poll::Ready(Some(Ok(http_body::Frame::data(
                axum::body::Bytes::from_static(b"event: tick\n\n"),
            ))))
        }
    }

    fn endless() -> axum::body::Body {
        axum::body::Body::new(Endless(false))
    }

    /// The daemon's own bearer check, so these tests also prove that it
    /// marks an authenticated connection proven.
    #[cfg(feature = "http-mcp")]
    use crate::http_mcp::require_bearer;

    /// The daemon's bearer check in miniature (exact match; the tests need
    /// no constant-time compare), for a build with only the dashboard.
    #[cfg(not(feature = "http-mcp"))]
    async fn require_bearer(
        axum::extract::State(token): axum::extract::State<Arc<str>>,
        request: axum::extract::Request,
        next: axum::middleware::Next,
    ) -> axum::response::Response {
        use axum::response::IntoResponse as _;
        let presented = request
            .headers()
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        if presented == Some(token.as_ref()) {
            if let Some(conn) = ConnHandle::of(&request) {
                conn.mark_proven();
            }
            next.run(request).await
        } else {
            (axum::http::StatusCode::UNAUTHORIZED, "unauthorized").into_response()
        }
    }

    /// A server like the daemon's: `/health` and `/open-stream` open,
    /// `/secret`, `/stream`, `/short-stream` and `/slow` behind the bearer
    /// token, the connection tracking outermost.
    async fn serve(limits: Limits) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token: Arc<str> = Arc::from(TOKEN);
        let private = Router::new()
            .route("/secret", get(|| async { "secret" }))
            .route("/stream", get(|| async { endless() }))
            .route(
                "/short-stream",
                get(|| async {
                    axum::body::Body::from_stream(
                        axum::body::Body::from("event: tick\n\n").into_data_stream(),
                    )
                }),
            )
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    "late"
                }),
            )
            .layer(from_fn_with_state(token, require_bearer));
        let app = Router::new()
            .route("/health", get(|| async { "ok" }))
            .route("/open-stream", get(|| async { endless() }))
            .merge(private)
            .layer(from_fn(track_requests));
        tokio::spawn(async move {
            axum::serve(
                GuardedListener::with_limits(listener, limits),
                app.into_make_service_with_connect_info::<ConnHandle>(),
            )
            .await
            .unwrap();
        });
        addr
    }

    fn limits() -> Limits {
        Limits {
            unproven_soft_cap: 2,
            unproven_grace: Duration::ZERO,
            unproven_hard_cap: 4,
            unproven_keep_alive: Duration::from_secs(60),
            proven_idle: Duration::from_secs(60),
            request_head: Duration::from_secs(60),
        }
    }

    /// Send one keep-alive request and read its whole response; `None` when
    /// the server closed the connection instead.
    async fn ask(stream: &mut TcpStream, path: &str, bearer: bool) -> Option<String> {
        let auth = if bearer {
            format!("Authorization: Bearer {TOKEN}\r\n")
        } else {
            String::new()
        };
        let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}\r\n");
        stream.write_all(request.as_bytes()).await.ok()?;
        tokio::time::timeout(PATIENCE, read_response(stream))
            .await
            .expect("the server answered or closed in time")
    }

    async fn read_response(stream: &mut TcpStream) -> Option<String> {
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).await.ok()? == 0 {
                return None;
            }
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap();
        let length: usize = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length: "))
            .and_then(|n| n.trim().parse().ok())
            .unwrap_or(0);
        let mut body = vec![0_u8; length];
        stream.read_exact(&mut body).await.ok()?;
        Some(format!("{}{}", head, String::from_utf8(body).unwrap()))
    }

    /// Whether the server closed `stream` (reads EOF or an error).
    async fn closed(stream: &mut TcpStream) -> bool {
        let mut buf = [0_u8; 64];
        matches!(
            tokio::time::timeout(PATIENCE, stream.read(&mut buf)).await,
            Ok(Ok(0) | Err(_))
        )
    }

    /// Connections that made one unauthenticated request and then hold on
    /// cannot keep this user's agents out: newer connections push the oldest
    /// out, and a connection that showed the token is never pushed out.
    #[tokio::test]
    async fn connections_without_the_token_cannot_hold_the_daemon() {
        let addr = serve(limits()).await;
        let mut agent = TcpStream::connect(addr).await.unwrap();
        assert!(ask(&mut agent, "/secret", true).await.is_some());

        let mut holders = Vec::new();
        for _ in 0..6 {
            let mut holder = TcpStream::connect(addr).await.unwrap();
            assert!(ask(&mut holder, "/health", false).await.is_some());
            holders.push(holder);
        }
        let mut fresh = TcpStream::connect(addr).await.unwrap();
        let answer = ask(&mut fresh, "/secret", true).await;
        assert!(answer.is_some_and(|a| a.ends_with("secret")));
        // The oldest holders were closed to make room; the cap is two.
        assert!(closed(&mut holders[0]).await, "the oldest holder was kept");
        assert!(closed(&mut holders[1]).await, "the second holder was kept");
        // The agent's connection, proven by its token, survived the flood.
        assert!(ask(&mut agent, "/secret", true).await.is_some());
    }

    /// A connection that showed the daemon its token outlives the deadline
    /// an unauthenticated connection is closed at.
    #[tokio::test]
    async fn only_an_authenticated_connection_outlives_the_unproven_deadline() {
        let addr = serve(Limits {
            unproven_keep_alive: Duration::from_millis(200),
            ..limits()
        })
        .await;
        let mut agent = TcpStream::connect(addr).await.unwrap();
        assert!(ask(&mut agent, "/secret", true).await.is_some());
        let mut stranger = TcpStream::connect(addr).await.unwrap();
        assert!(ask(&mut stranger, "/health", false).await.is_some());
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(
            closed(&mut stranger).await,
            "the unauthenticated connection stayed open"
        );
        let answer = ask(&mut agent, "/secret", true).await;
        assert!(
            answer.is_some_and(|a| a.ends_with("secret")),
            "the authenticated connection was closed at the unproven deadline"
        );
    }

    /// Agents starting together are not pushed out while they have not yet
    /// had time to send their token.
    #[tokio::test]
    async fn a_burst_of_agents_starting_together_is_served() {
        let addr = serve(Limits {
            unproven_grace: Duration::from_secs(30),
            unproven_hard_cap: 64,
            ..limits()
        })
        .await;
        let mut agents = Vec::new();
        for _ in 0..20 {
            agents.push(TcpStream::connect(addr).await.unwrap());
        }
        for agent in &mut agents {
            assert!(ask(agent, "/secret", true).await.is_some());
        }
    }

    /// Every request's headers are held to the deadline, not only the
    /// first request's.
    #[tokio::test]
    async fn a_stalled_second_request_is_closed() {
        let addr = serve(Limits {
            request_head: Duration::from_millis(200),
            ..limits()
        })
        .await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        assert!(ask(&mut stream, "/health", false).await.is_some());
        stream.write_all(b"GET /health HTTP/1.1\r\n").await.unwrap();
        assert!(closed(&mut stream).await);
    }

    /// The idle limit applies only between requests: a response slower than
    /// it is delivered, and the connection is closed once idle past it.
    #[tokio::test]
    async fn a_slow_response_is_not_cut_by_the_idle_limit() {
        // Every limit shorter than the handler: the request's head deadline
        // is the one armed first, and hyper reads the socket while the
        // handler runs.
        let addr = serve(Limits {
            proven_idle: Duration::from_millis(200),
            unproven_keep_alive: Duration::from_millis(200),
            request_head: Duration::from_millis(200),
            ..limits()
        })
        .await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let answer = ask(&mut stream, "/slow", true).await;
        assert!(answer.is_some_and(|a| a.ends_with("late")));
        assert!(closed(&mut stream).await, "an idle connection is closed");
    }

    /// A connection that carried a streamed response (an MCP SSE stream) is
    /// never closed as idle: its end cannot be told from its bytes.
    #[tokio::test]
    async fn a_streamed_response_is_never_timed_out() {
        let addr = serve(Limits {
            proven_idle: Duration::from_millis(100),
            unproven_keep_alive: Duration::from_millis(100),
            ..limits()
        })
        .await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "GET /stream HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TOKEN}\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut seen = Vec::new();
        let mut buf = [0_u8; 256];
        while !String::from_utf8_lossy(&seen).contains("event: tick") {
            let n = tokio::time::timeout(PATIENCE, stream.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "closed before the event");
            seen.extend_from_slice(&buf[..n]);
        }
        // Well past the idle limit, the connection is still open.
        tokio::time::sleep(Duration::from_millis(600)).await;
        let open = tokio::time::timeout(Duration::from_millis(200), stream.read(&mut buf)).await;
        assert!(
            open.is_err(),
            "the streamed connection was closed: {open:?}"
        );
    }

    /// Read from `stream` until `needle` has arrived.
    async fn read_until(stream: &mut TcpStream, needle: &str) {
        let mut seen = Vec::new();
        let mut buf = [0_u8; 256];
        while !String::from_utf8_lossy(&seen).contains(needle) {
            let n = tokio::time::timeout(PATIENCE, stream.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "closed before {needle:?}");
            seen.extend_from_slice(&buf[..n]);
        }
    }

    /// Once a streamed response has ended, the connection's next request
    /// is held to the header deadline like any other.
    #[tokio::test]
    async fn an_ended_stream_leaves_the_next_request_to_its_deadline() {
        let addr = serve(Limits {
            request_head: Duration::from_millis(200),
            ..limits()
        })
        .await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "GET /short-stream HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TOKEN}\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        // The chunked body's last chunk.
        read_until(&mut stream, "0\r\n\r\n").await;
        stream.write_all(b"GET /secret HTTP/1.1\r\n").await.unwrap();
        assert!(closed(&mut stream).await, "the stalled request was kept");
    }

    /// A connection without the token is never exempt from its limits, even
    /// when a route it may reach answers with a stream.
    #[tokio::test]
    async fn a_stream_does_not_exempt_a_connection_without_the_token() {
        let addr = serve(Limits {
            unproven_keep_alive: Duration::from_millis(200),
            ..limits()
        })
        .await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /open-stream HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        read_until(&mut stream, "event: tick").await;
        assert!(closed(&mut stream).await, "the unproven stream was kept");
    }

    /// The caps leave most of a low open-file limit to the daemon itself, and
    /// stay at the fixed caps when the limit is high or absent.
    #[test]
    fn the_caps_fit_the_open_file_limit() {
        for (open_files, hard, soft) in [
            (Some(256), 96, 48),
            (Some(128), 32, 16),
            (Some(64), Limits::MIN_HARD_CAP, 2),
            (Some(16), Limits::MIN_HARD_CAP, 2),
            (Some(1024), 480, 64),
            (Some(8192), 512, 64),
            (None, 512, 64),
        ] {
            let limits = Limits::for_open_files(open_files);
            assert_eq!(limits.unproven_hard_cap, hard, "{open_files:?}");
            assert_eq!(limits.unproven_soft_cap, soft, "{open_files:?}");
            if let Some(open_files) = open_files.filter(|n| *n >= 128) {
                let left = open_files - u64::try_from(limits.unproven_hard_cap).unwrap();
                assert!(left >= open_files / 2, "{open_files}: only {left} left");
            }
        }
    }

    /// A connection proven while the listener was choosing whom to close is
    /// not closed, and one already closed is not revived by a late proof.
    #[test]
    fn eviction_and_proof_never_both_win() {
        let conn = Arc::new(super::ConnShared::new());
        ConnHandle(Arc::clone(&conn)).mark_proven();
        assert!(!super::evict(&conn), "a proven connection was closed");
        assert!(conn.is_proven() && !conn.is_evicted());

        let conn = Arc::new(super::ConnShared::new());
        assert!(super::evict(&conn));
        ConnHandle(Arc::clone(&conn)).mark_proven();
        assert!(conn.is_evicted() && !conn.is_proven());
    }

    /// Accepting that fails for want of descriptors closes the older half of
    /// the connections without the token, never a proven one; a failure that
    /// concerns one connection closes nothing. Deterministic: the failures
    /// are made up, no descriptors are exhausted.
    #[tokio::test]
    async fn a_failed_accept_closes_the_oldest_unproven_connections() {
        let inner = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut listener = GuardedListener::with_limits(
            inner,
            Limits {
                unproven_soft_cap: 100,
                unproven_hard_cap: 100,
                ..limits()
            },
        );
        let conns: Vec<_> = (0..5).map(|_| Arc::new(super::ConnShared::new())).collect();
        for conn in &conns {
            listener.admit(conn);
        }
        ConnHandle(Arc::clone(&conns[0])).mark_proven();
        let evicted = || conns.iter().map(|c| c.is_evicted()).collect::<Vec<_>>();

        let reset = std::io::Error::from(std::io::ErrorKind::ConnectionReset);
        assert_eq!(listener.after_accept_error(&reset), None);
        assert_eq!(evicted(), [false; 5]);

        let out_of_files = std::io::Error::other("too many open files");
        assert_eq!(
            listener.after_accept_error(&out_of_files),
            Some(super::ACCEPT_RETRY)
        );
        assert_eq!(evicted(), [false, true, true, false, false]);
        assert!(conns[0].is_proven());
    }
}
