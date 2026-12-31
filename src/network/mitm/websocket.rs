//! WebSocket handshake validation, hop-by-hop header filtering, and bounded byte relay
//! integrated with `rama::http::ws` (`HttpWebSocketRelayServiceRequestMatcher`) and
//! `rama::http::layer::upgrade::mitm::HttpUpgradeMitmRelayLayer`.

use std::convert::Infallible;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use rama::Service;
use rama::http::header::{CONNECTION, CONTENT_LENGTH, HOST, TE, TRANSFER_ENCODING, UPGRADE};
use rama::http::{Body, HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, Version};
use rama::io::{BridgeIo, Io};
use seleniumbase_rs::common::shutdown::cleanup_within;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::sync::watch;
use tokio::time::Instant;

use super::MitmError;

/// Header fields describing a single hop (plus proxy auth), never forwarded verbatim.
pub(super) const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// The sole `TE` value permitted upstream (RFC 9113).
const TE_TRAILERS: &str = "trailers";
/// The one protocol an upgrade may name.
const WEBSOCKET: &str = "websocket";
/// The `Connection` token marking an upgrade.
const UPGRADE_TOKEN: &str = "upgrade";
/// Canonical `Connection` value written on both legs of a WebSocket handshake.
const CONNECTION_UPGRADE: &str = "Upgrade";
/// Title-case `Connection` header name for HTTP/1.1 WebSocket wire spelling.
const CONNECTION_HEADER: HeaderName = HeaderName::from_static("Connection");
/// Title-case `Upgrade` header name for HTTP/1.1 WebSocket wire spelling.
const UPGRADE_HEADER: HeaderName = HeaderName::from_static("Upgrade");
/// Grace window to shut down both halves once a relay ends.
const CLOSE_GRACE: Duration = Duration::from_secs(5);

/// Lower-case field names dropped in addition to [`HOP_BY_HOP`]: headers listed in `Connection`,
/// plus `content-length` whenever `Transfer-Encoding` is also present (prevents CL/TE smuggling).
pub(super) fn dropped_fields(headers: &HeaderMap) -> Vec<String> {
    let mut fields: Vec<String> = headers
        .get_all(CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|&byte| byte == b','))
        .filter_map(|token| std::str::from_utf8(token.trim_ascii()).ok())
        .filter(|token| !token.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    if headers.contains_key(TRANSFER_ENCODING) {
        fields.push(CONTENT_LENGTH.as_str().to_owned());
    }
    fields
}

/// Whether one request header is forwarded upstream.
pub(super) fn keeps_request_header(
    name: &HeaderName,
    value: &HeaderValue,
    listed: &[String],
) -> bool {
    if *name == HOST
        || listed
            .iter()
            .any(|token| token.eq_ignore_ascii_case(name.as_str()))
    {
        return false;
    }
    if *name == TE {
        return value
            .as_bytes()
            .eq_ignore_ascii_case(TE_TRAILERS.as_bytes());
    }
    !HOP_BY_HOP
        .iter()
        .any(|hop| hop.eq_ignore_ascii_case(name.as_str()))
}

/// Request headers forwarded upstream in browser order without `Host`, hop-by-hop, or listed fields.
pub(super) fn forwarded_request_headers(headers: &HeaderMap) -> Vec<(HeaderName, HeaderValue)> {
    let listed = dropped_fields(headers);
    headers
        .ordered_iter()
        .filter(|(name, value)| keeps_request_header(name, value, &listed))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

/// Response headers forwarded to the browser without hop-by-hop, `Connection`-listed, or smuggled length fields.
pub(super) fn forwarded_response_headers(headers: &HeaderMap) -> HeaderMap {
    let listed = dropped_fields(headers);
    let mut kept = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers.ordered_iter() {
        let hop = HOP_BY_HOP
            .iter()
            .any(|h| h.eq_ignore_ascii_case(name.as_str()))
            || listed
                .iter()
                .any(|token| token.eq_ignore_ascii_case(name.as_str()));
        if !hop {
            kept.append(name.clone(), value.clone());
        }
    }
    kept
}

/// Whether a message announces an explicit body length or chunked encoding.
pub(super) fn announced_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

/// Whether a message announces a body larger than `limit` bytes.
pub(super) fn exceeds(headers: &HeaderMap, limit: usize) -> bool {
    let limit = u64::try_from(limit).unwrap_or(u64::MAX);
    announced_length(headers).is_some_and(|length| length > limit)
}

/// What a request asks of its connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ask {
    /// An ordinary request: no upgrade.
    Plain,
    /// An RFC 6455 WebSocket opening handshake.
    WebSocket,
}

/// Refusal status sent to the browser paired with the logged error.
pub(super) type Refusal = (StatusCode, MitmError);

/// Classifies an incoming request as plain HTTP, a valid WebSocket handshake, or a refusal.
pub(super) fn ask(method: &Method, version: Version, headers: &HeaderMap) -> Result<Ask, Refusal> {
    let asks_upgrade = connection_lists_upgrade(headers);
    match upgrade_protocol(headers) {
        Protocol::Absent if asks_upgrade => {
            return Err(malformed("Connection: upgrade names no protocol"));
        }
        Protocol::Absent => return Ok(Ask::Plain),
        Protocol::Other => {
            return Err((
                StatusCode::BAD_GATEWAY,
                MitmError::NotIntercepted("only WebSocket upgrades are relayed"),
            ));
        }
        Protocol::WebSocket => {}
    }
    if !asks_upgrade {
        return Err(malformed("Upgrade without Connection: upgrade"));
    }
    if *method != Method::GET {
        return Err(malformed("a WebSocket handshake is a GET"));
    }
    if version != Version::HTTP_11 {
        return Err(malformed("a WebSocket handshake is HTTP/1.1"));
    }
    if announces_body(headers) {
        return Err(malformed("a WebSocket handshake has no body"));
    }
    Ok(Ask::WebSocket)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protocol {
    Absent,
    WebSocket,
    Other,
}

fn upgrade_protocol(headers: &HeaderMap) -> Protocol {
    let mut values = headers.get_all(UPGRADE).iter();
    let Some(first) = values.next() else {
        return Protocol::Absent;
    };
    let websocket = values.next().is_none()
        && first
            .as_bytes()
            .trim_ascii()
            .eq_ignore_ascii_case(WEBSOCKET.as_bytes());
    if websocket {
        Protocol::WebSocket
    } else {
        Protocol::Other
    }
}

fn connection_lists_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case(UPGRADE_TOKEN))
}

fn malformed(reason: &'static str) -> Refusal {
    (StatusCode::BAD_REQUEST, MitmError::MalformedUpgrade(reason))
}

/// Rewrites handshake headers in browser order, keeping only the canonical `Connection: Upgrade`
/// and `Upgrade: websocket` hop-by-hop pair.
pub(super) fn handshake_headers(headers: &HeaderMap) -> Vec<(HeaderName, HeaderValue)> {
    let listed = dropped_fields(headers);
    let mut kept = Vec::with_capacity(headers.len());
    let (mut connection, mut upgrade) = (false, false);
    for (name, value) in headers.ordered_iter() {
        if *name == CONNECTION {
            if !connection {
                connection = true;
                kept.push((
                    CONNECTION_HEADER.clone(),
                    HeaderValue::from_static(CONNECTION_UPGRADE),
                ));
            }
        } else if *name == UPGRADE {
            if !upgrade {
                upgrade = true;
                kept.push((UPGRADE_HEADER.clone(), HeaderValue::from_static(WEBSOCKET)));
            }
        } else if keeps_request_header(name, value, &listed) {
            kept.push((name.clone(), value.clone()));
        }
    }
    kept
}

/// Whether an upstream `101` response switches to WebSocket.
pub(super) fn switched_to_websocket(headers: &HeaderMap) -> bool {
    upgrade_protocol(headers) == Protocol::WebSocket && connection_lists_upgrade(headers)
}

/// Builds the sanitized `101 Switching Protocols` response forwarded to the browser.
pub(super) fn switching_protocols(upstream: &HeaderMap) -> Response<Body> {
    let mut headers = forwarded_response_headers(upstream);
    headers.remove(CONTENT_LENGTH);
    headers.insert(
        CONNECTION_HEADER.clone(),
        HeaderValue::from_static(CONNECTION_UPGRADE),
    );
    headers.insert(UPGRADE_HEADER.clone(), HeaderValue::from_static(WEBSOCKET));
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    *response.headers_mut() = headers;
    response
}

/// Limits enforced on one relayed WebSocket tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Bounds {
    /// Maximum idle interval with zero bytes moving in either direction.
    pub(super) idle: Duration,
    /// Maximum bytes carried in each direction.
    pub(super) max_bytes: u64,
}

/// Why a relayed WebSocket tunnel ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ended {
    /// Both sides closed cleanly.
    Closed,
    /// No byte moved within the idle timeout.
    Idle,
    /// One direction exceeded its byte cap.
    TooLarge,
    /// The proxy initiated shutdown.
    Stopped,
    /// An I/O error occurred on either side.
    Failed,
}

/// Summary of one completed WebSocket relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Relayed {
    /// Termination reason.
    pub(super) ended: Ended,
    /// Bytes copied from browser to upstream.
    pub(super) to_upstream: u64,
    /// Bytes copied from upstream to browser.
    pub(super) to_browser: u64,
}

/// `rama::Service` bridging upgraded WebSocket streams through [`pump`] with idle, byte, and
/// shutdown bounds for [`rama::http::ws::handshake::matcher::HttpWebSocketRelayServiceRequestMatcher`].
#[derive(Debug, Clone)]
pub(super) struct BoundedWsRelay {
    bounds: Bounds,
    stop: watch::Receiver<bool>,
}

impl BoundedWsRelay {
    /// Creates a bounded WebSocket bridge service.
    pub(super) fn new(bounds: Bounds, stop: watch::Receiver<bool>) -> Self {
        Self { bounds, stop }
    }
}

impl<S, T> Service<BridgeIo<S, T>> for BoundedWsRelay
where
    S: Io + Unpin,
    T: Io + Unpin,
{
    type Output = ();
    type Error = Infallible;

    async fn serve(&self, bridge: BridgeIo<S, T>) -> Result<Self::Output, Self::Error> {
        let mut stop = self.stop.clone();
        let relayed = pump(bridge.ingress, bridge.egress, self.bounds, &mut stop).await;
        tracing::debug!(
            ended = ?relayed.ended,
            to_upstream = relayed.to_upstream,
            to_browser = relayed.to_browser,
            "WebSocket relay ended"
        );
        Ok(())
    }
}

/// Copies bytes bidirectionally between `browser` and `upstream` until one bound fires, then shuts
/// both halves down within [`CLOSE_GRACE`].
pub(super) async fn pump<A, B>(
    browser: A,
    upstream: B,
    bounds: Bounds,
    stop: &mut watch::Receiver<bool>,
) -> Relayed
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let activity = Activity::new();
    let mut browser = Metered::new(browser, bounds.max_bytes, &activity);
    let mut upstream = Metered::new(upstream, bounds.max_bytes, &activity);
    let ended = tokio::select! {
        copied = tokio::io::copy_bidirectional(&mut browser, &mut upstream) => {
            if copied.is_ok() { Ended::Closed } else { Ended::Failed }
        }
        () = activity.idle_for(bounds.idle) => Ended::Idle,
        () = stopped(stop) => Ended::Stopped,
    };
    let ended = if browser.over || upstream.over {
        Ended::TooLarge
    } else {
        ended
    };
    let _closed = cleanup_within(CLOSE_GRACE, async {
        let (_browser, _upstream) = tokio::join!(browser.shutdown(), upstream.shutdown());
    })
    .await;
    Relayed {
        ended,
        to_upstream: browser.passed,
        to_browser: upstream.passed,
    }
}

pub(super) async fn stopped(stop: &mut watch::Receiver<bool>) {
    if *stop.borrow_and_update() {
        return;
    }
    if stop.wait_for(|flag| *flag).await.is_err() {
        tracing::debug!("WebSocket stop channel closed");
    }
}

#[derive(Debug)]
struct Activity {
    started: Instant,
    last: AtomicU64,
}

impl Activity {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            last: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let elapsed = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last.store(elapsed, Ordering::Relaxed);
    }

    async fn idle_for(&self, idle: Duration) {
        loop {
            let last = Duration::from_millis(self.last.load(Ordering::Relaxed));
            let Some(deadline) = self
                .started
                .checked_add(last)
                .and_then(|moved| moved.checked_add(idle))
            else {
                return std::future::pending().await;
            };
            if Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

struct Metered<'a, S> {
    inner: S,
    limit: u64,
    passed: u64,
    over: bool,
    activity: &'a Activity,
}

impl<'a, S> Metered<'a, S> {
    fn new(inner: S, limit: u64, activity: &'a Activity) -> Self {
        Self {
            inner,
            limit,
            passed: 0,
            over: false,
            activity,
        }
    }
}

fn too_large(limit: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("a WebSocket direction carried more than {limit} bytes"),
    )
}

impl<S: AsyncRead + Unpin> AsyncRead for Metered<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.over {
            return Poll::Ready(Err(too_large(this.limit)));
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        let read = u64::try_from(buf.filled().len().saturating_sub(before)).unwrap_or(u64::MAX);
        if read > 0 {
            this.activity.touch();
            this.passed = this.passed.saturating_add(read);
            if this.passed > this.limit {
                this.over = true;
                return Poll::Ready(Err(too_large(this.limit)));
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Metered<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = ready!(Pin::new(&mut this.inner).poll_write(cx, buf))?;
        if written > 0 {
            this.activity.touch();
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(super) fn announces_body(headers: &HeaderMap) -> bool {
    headers.contains_key(TRANSFER_ENCODING)
        || headers
            .get_all(CONTENT_LENGTH)
            .iter()
            .any(|value| value.as_bytes().trim_ascii() != b"0")
}

#[cfg(test)]
mod tests;
